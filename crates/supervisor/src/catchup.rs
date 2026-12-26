//! Webhook catch-up. GitHub does not retry failed webhook deliveries by itself, so mentions made
//! while the supervisor was down or unreachable would be lost. Every 15 minutes (checked by the
//! tick), the supervisor lists the App's recent deliveries and asks GitHub to redeliver every
//! event that never got a 2xx answer. Redeliveries keep their delivery guid, and the webhook
//! handler ignores guids it has already processed.

use std::collections::HashMap;
use std::sync::Arc;

use anyhow::Result;
use ellmender_core::now_unix;
use reqwest::Method;
use serde::{Deserialize, Serialize};

use crate::state::AppState;
use crate::store::Expect;

const INTERVAL_SECS: i64 = 15 * 60;
/// How far back to look: since the last run plus a margin, at most a day.
const MAX_WINDOW_SECS: i64 = 24 * 3600;
const MARGIN_SECS: i64 = 3600;
const MAX_PAGES: usize = 5;
const MAX_ATTEMPTS_PER_GUID: u32 = 3;
const RETRY_AFTER_SECS: i64 = 10 * 60;

#[derive(Debug, Clone, Deserialize)]
pub struct Delivery {
    pub id: u64,
    pub guid: String,
    pub delivered_at: String,
    #[serde(default)]
    pub status_code: u16,
}

impl Delivery {
    fn delivered_unix(&self) -> Option<i64> {
        time::OffsetDateTime::parse(&self.delivered_at, &time::format_description::well_known::Rfc3339)
            .ok()
            .map(|t| t.unix_timestamp())
    }
}

/// Our own redelivery requests: guid → (count, last request time).
pub type Attempts = HashMap<String, (u32, i64)>;

/// Which deliveries to redeliver: per guid, if no delivery of it succeeded, its newest delivery,
/// unless we already asked too often or too recently.
pub fn plan(deliveries: &[Delivery], since: i64, attempts: &Attempts, now: i64) -> Vec<(String, u64)> {
    let mut by_guid: HashMap<&str, Vec<&Delivery>> = HashMap::new();
    for d in deliveries {
        by_guid.entry(d.guid.as_str()).or_default().push(d);
    }
    let mut out: Vec<(String, u64)> = by_guid
        .into_iter()
        .filter(|(_, ds)| !ds.iter().any(|d| (200..300).contains(&d.status_code)))
        .filter_map(|(guid, ds)| {
            let newest = ds.iter().max_by_key(|d| d.id)?;
            let first = ds.iter().filter_map(|d| d.delivered_unix()).min()?;
            if first < since {
                return None;
            }
            match attempts.get(guid) {
                Some((n, _)) if *n >= MAX_ATTEMPTS_PER_GUID => None,
                Some((_, last)) if now - last < RETRY_AFTER_SECS => None,
                _ => Some((guid.to_string(), newest.id)),
            }
        })
        .collect();
    out.sort_by_key(|(_, id)| *id);
    out
}

/// The path of the `rel="next"` page in a `Link` header.
pub fn next_page(link: &str) -> Option<String> {
    link.split(',').find(|p| p.contains("rel=\"next\"")).and_then(|p| {
        let url = p.split(';').next()?.trim().trim_start_matches('<').trim_end_matches('>');
        url.strip_prefix("https://api.github.com").map(str::to_string)
    })
}

async fn list(state: &AppState, since: i64) -> Result<Vec<Delivery>> {
    let mut out = Vec::new();
    let mut path = "/app/hook/deliveries?per_page=100".to_string();
    for _ in 0..MAX_PAGES {
        let (page, link) = state.app.app_api(Method::GET, &path).await?;
        let page: Vec<Delivery> = serde_json::from_value(page)?;
        let done = page.is_empty() || page.iter().filter_map(|d| d.delivered_unix()).min().is_some_and(|t| t < since);
        out.extend(page);
        match link.as_deref().and_then(next_page) {
            Some(next) if !done => path = next,
            _ => break,
        }
    }
    Ok(out)
}

#[derive(Default, Serialize, Deserialize)]
struct CatchupState {
    last_run: i64,
    attempts: Attempts,
}

/// Run the catch-up if 15 minutes have passed since the last run. The run is claimed with a
/// conditional write, so concurrent ticks (several Lambda instances) run it once.
pub async fn run_if_due(state: &Arc<AppState>) -> Result<()> {
    let now = now_unix();
    let item = state.store.get("catchup", "state").await?;
    let (mut cs, expect) = match &item {
        Some(i) => (serde_json::from_str::<CatchupState>(&i.value).unwrap_or_default(), Expect::Version(i.version)),
        None => (CatchupState::default(), Expect::Absent),
    };
    if now - cs.last_run < INTERVAL_SECS {
        return Ok(());
    }
    let since = if cs.last_run == 0 { now - MAX_WINDOW_SECS } else { (cs.last_run - MARGIN_SECS).max(now - MAX_WINDOW_SECS) };
    cs.last_run = now;
    if !state.store.put("catchup", "state", &serde_json::to_string(&cs)?, expect, None).await? {
        return Ok(()); // another instance is on it
    }
    // Not webhooks, but due as often: ended grants, counters with IP addresses in their names, and finished tasks.
    for pk in ["grant", "rate", "task"] {
        if let Err(e) = state.store.purge(pk).await {
            tracing::warn!("deleting expired items ({pk}): {e:#}");
        }
    }
    run_once(state, since, &mut cs.attempts).await?;
    // Remember our redelivery requests; losing this update only means a possible extra retry.
    if let Some(i) = state.store.get("catchup", "state").await? {
        let _ = state.store.put("catchup", "state", &serde_json::to_string(&cs)?, Expect::Version(i.version), None).await;
    }
    Ok(())
}

async fn run_once(state: &AppState, since: i64, attempts: &mut Attempts) -> Result<()> {
    let now = now_unix();
    let deliveries = list(state, since).await?;
    let todo = plan(&deliveries, since, attempts, now);
    if !todo.is_empty() {
        tracing::info!(count = todo.len(), "redelivering missed webhook deliveries");
    }
    for (guid, id) in todo {
        let entry = attempts.entry(guid.clone()).or_insert((0, 0));
        entry.0 += 1;
        entry.1 = now;
        if let Err(e) = state.app.app_api(Method::POST, &format!("/app/hook/deliveries/{id}/attempts")).await {
            tracing::warn!(%guid, "redelivery request failed: {e:#}");
        }
    }
    attempts.retain(|_, (_, last)| now - *last < MAX_WINDOW_SECS);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(id: u64, guid: &str, at: &str, status: u16) -> Delivery {
        Delivery { id, guid: guid.into(), delivered_at: at.into(), status_code: status }
    }

    #[test]
    fn plans_redeliveries() {
        let now = 1_767_225_600; // 2026-01-01T00:00:00Z
        let ds = vec![
            d(1, "ok", "2025-12-31T23:00:00Z", 202),
            d(2, "failed", "2025-12-31T23:10:00Z", 502),
            d(3, "failed", "2025-12-31T23:20:00Z", 0),
            d(4, "retried-ok", "2025-12-31T23:30:00Z", 502),
            d(5, "retried-ok", "2025-12-31T23:40:00Z", 204),
            d(6, "old", "2025-12-30T00:00:00Z", 502),
            d(7, "given-up", "2025-12-31T23:50:00Z", 502),
            d(8, "recent-try", "2025-12-31T23:50:00Z", 502),
        ];
        let mut attempts = Attempts::new();
        attempts.insert("given-up".into(), (3, now - 3600));
        attempts.insert("recent-try".into(), (1, now - 60));
        let plan = plan(&ds, now - 24 * 3600, &attempts, now);
        assert_eq!(plan, vec![("failed".to_string(), 3)]);
    }

    #[test]
    fn link_pagination() {
        let link = "<https://api.github.com/app/hook/deliveries?per_page=100&cursor=v1_123>; rel=\"next\", \
                    <https://api.github.com/app/hook/deliveries?per_page=100>; rel=\"first\"";
        assert_eq!(next_page(link).as_deref(), Some("/app/hook/deliveries?per_page=100&cursor=v1_123"));
        assert_eq!(next_page("<https://api.github.com/x>; rel=\"prev\""), None);
    }
}
