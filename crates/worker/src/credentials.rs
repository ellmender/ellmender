//! Removes credentials from what a job publishes, by rules and without the model. The model is asked
//! to take back private information itself (`journal.rs`), but often does not notice it.
//!
//! The rules are those of Gitleaks 8.30.1 (`credentials/gitleaks`, unchanged, MIT license) and a few
//! of our own (`credentials/own.toml`). They know the formats of many services' keys, and values that
//! are assigned to names like `api_key` and look random. They cannot know everything: a password in a
//! sentence, encoded credentials or personal data are not found.
//!
//! A value that was found once is removed wherever it appears from then on, also without the context that
//! gave it away. Only the published copy changes: the model and the live transcript still have the value,
//! so a wrong match costs readers a word, but cannot break the job.

use std::collections::BTreeMap;
use std::sync::OnceLock;

use aho_corasick::{AhoCorasick, MatchKind};
use anyhow::{Context, Result};
use regex::bytes::{Regex, RegexBuilder};
use serde::Deserialize;
use serde_json::Value;

const GITLEAKS: &str = include_str!("../credentials/gitleaks/gitleaks.toml");
const OWN: &str = include_str!("../credentials/own.toml");
/// Shorter values could be parts of ordinary words.
const MIN_LEN: usize = 6;

#[derive(Deserialize)]
struct RuleFile {
    rules: Vec<RuleSource>,
    allowlist: Option<AllowSource>,
}

/// The parts of a Gitleaks rule that matter for text without a file name.
#[derive(Deserialize)]
struct RuleSource {
    id: String,
    regex: Option<String>,
    #[serde(default)]
    keywords: Vec<String>,
    #[serde(default)]
    entropy: f64,
    #[serde(default, rename = "secretGroup")]
    group: usize,
    #[serde(default)]
    allowlists: Vec<AllowSource>,
}

/// What is not a credential although it matches: if any of these applies.
#[derive(Deserialize)]
struct AllowSource {
    #[serde(default)]
    condition: String,
    #[serde(default, rename = "regexTarget")]
    target: String,
    #[serde(default)]
    regexes: Vec<String>,
    #[serde(default)]
    stopwords: Vec<String>,
}

struct Rule {
    id: String,
    regex: Regex,
    keywords: Vec<String>,
    entropy: f64,
    group: usize,
    allow: Vec<Allow>,
}

struct Allow {
    target: String,
    regexes: Vec<Regex>,
    stopwords: Vec<String>,
}

struct Rules {
    rules: Vec<Rule>,
    allow: Vec<Allow>,
}

fn rules() -> &'static Rules {
    static RULES: OnceLock<Rules> = OnceLock::new();
    RULES.get_or_init(|| load().expect("built-in rules, loaded by the tests"))
}

fn load() -> Result<Rules> {
    let mut all = Rules { rules: vec![], allow: vec![] };
    for text in [GITLEAKS, OWN] {
        let file: RuleFile = toml::from_str(text)?;
        all.allow.extend(allow(file.allowlist.into_iter().collect())?);
        for r in file.rules {
            let Some(regex) = &r.regex else { continue }; // only about file names
            let regex = compile(regex).with_context(|| r.id.clone())?;
            all.rules.push(Rule { regex, allow: allow(r.allowlists)?, id: r.id, keywords: r.keywords, entropy: r.entropy, group: r.group });
        }
    }
    Ok(all)
}

fn allow(sources: Vec<AllowSource>) -> Result<Vec<Allow>> {
    // "AND" combines with file names, which we don't have.
    let sources = sources.into_iter().filter(|a| a.condition != "AND");
    sources
        .map(|a| {
            let regexes = a.regexes.iter().map(|r| compile(r)).collect::<Result<_>>()?;
            Ok(Allow { target: a.target, regexes, stopwords: a.stopwords })
        })
        .collect()
}

/// Like Go, for which the rules are written: classes such as `\w` are ASCII only, and a brace that does
/// not start a repetition is an ordinary character.
fn compile(pattern: &str) -> Result<Regex> {
    let build = |p: &str| RegexBuilder::new(p).unicode(false).size_limit(1 << 26).build();
    build(pattern).or_else(|_| build(&escape_braces(pattern))).with_context(|| pattern.to_owned())
}

fn escape_braces(pattern: &str) -> String {
    let mut out = String::new();
    let mut escaped = false;
    for (i, c) in pattern.char_indices() {
        let repetition = || {
            let inner = pattern[i + 1..].split('}').next().unwrap_or_default();
            inner.starts_with(|c: char| c.is_ascii_digit()) && inner.chars().all(|c| c.is_ascii_digit() || c == ',')
        };
        if c == '{' && !escaped && !repetition() {
            out.push('\\');
        }
        out.push(c);
        escaped = c == '\\' && !escaped;
    }
    out
}

impl Rule {
    fn find(&self, text: &str, lower: &str, allow: &[Allow], found: &mut BTreeMap<String, String>) {
        if !self.keywords.is_empty() && !self.keywords.iter().any(|k| lower.contains(&k.to_ascii_lowercase())) {
            return;
        }
        for c in self.regex.captures_iter(text.as_bytes()) {
            let whole = c.get(0).expect("group 0");
            // As in Gitleaks: the first group with content, unless the rule names one.
            let secret = match self.group {
                0 => c.iter().skip(1).flatten().find(|m| !m.is_empty()).unwrap_or(whole),
                n => c.get(n).unwrap_or(whole),
            };
            let secret = widen(text, secret.start(), secret.end()).trim();
            let allowed = || self.allow.iter().chain(allow).any(|a| a.applies(text, whole.start(), whole.end(), secret));
            if secret.len() >= MIN_LEN && !(self.entropy > 0.0 && entropy(secret) <= self.entropy) && !found.contains_key(secret) && !allowed() {
                found.insert(secret.to_owned(), self.id.clone());
            }
        }
    }
}

impl Allow {
    fn applies(&self, text: &str, start: usize, end: usize, secret: &str) -> bool {
        let target = match self.target.as_str() {
            "match" => &text.as_bytes()[start..end],
            "line" => {
                let bytes = text.as_bytes();
                let from = bytes[..start].iter().rposition(|b| *b == b'\n').map_or(0, |i| i + 1);
                let to = bytes[end..].iter().position(|b| *b == b'\n').map_or(bytes.len(), |i| end + i);
                &bytes[from..to]
            }
            _ => secret.as_bytes(),
        };
        let lower = secret.to_ascii_lowercase();
        self.regexes.iter().any(|r| r.is_match(target)) || self.stopwords.iter().any(|w| lower.contains(&w.to_ascii_lowercase()))
    }
}

/// The rules match bytes, so a match may begin or end within a character.
fn widen(text: &str, mut start: usize, mut end: usize) -> &str {
    while !text.is_char_boundary(start) {
        start -= 1;
    }
    while !text.is_char_boundary(end) {
        end += 1;
    }
    &text[start..end]
}

/// Shannon entropy in bits per character.
fn entropy(s: &str) -> f64 {
    let mut counts: BTreeMap<char, f64> = BTreeMap::new();
    for c in s.chars() {
        *counts.entry(c).or_default() += 1.0;
    }
    let n: f64 = counts.values().sum();
    counts.values().map(|c| -(c / n) * (c / n).log2()).sum()
}

/// The credentials that a job has come across.
#[derive(Default)]
pub struct Credentials {
    /// Value → id of the rule.
    found: BTreeMap<String, String>,
}

impl Credentials {
    /// Look for credentials in every string of a transcript entry.
    pub fn learn(&mut self, v: &Value) {
        match v {
            Value::String(s) => self.learn_text(s),
            Value::Array(a) => a.iter().for_each(|v| self.learn(v)),
            Value::Object(o) => {
                for (k, v) in o {
                    self.learn(v);
                    // The name of an argument may be what gives it away.
                    if let Some(s) = v.as_str().filter(|s| s.len() < 1000) {
                        self.learn_text(&format!("{k}=\"{s}\""));
                    }
                }
            }
            _ => {}
        }
    }

    fn learn_text(&mut self, text: &str) {
        let lower = text.to_ascii_lowercase();
        let Rules { rules, allow } = rules();
        rules.iter().for_each(|r| r.find(text, &lower, allow, &mut self.found));
    }

    /// What removes the values found so far. If this fails, nothing may be published.
    pub fn mask(&self) -> Result<Mask> {
        let search = AhoCorasick::builder().match_kind(MatchKind::LeftmostLongest).build(self.found.keys()).context("credential search")?;
        Ok(Mask { search, marks: self.found.values().map(|id| format!("[credential removed: {id}]")).collect() })
    }
}

pub struct Mask {
    search: AhoCorasick,
    marks: Vec<String>,
}

impl Mask {
    pub fn text(&self, s: &str) -> String {
        self.search.replace_all(s, &self.marks)
    }

    pub fn entry(&self, v: &Value) -> Value {
        match v {
            Value::String(s) => Value::String(self.text(s)),
            Value::Array(a) => a.iter().map(|v| self.entry(v)).collect(),
            Value::Object(o) => Value::Object(o.iter().map(|(k, v)| (k.clone(), self.entry(v))).collect()),
            v => v.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn masked(text: &str) -> String {
        let mut c = Credentials::default();
        c.learn(&json!(text));
        c.mask().unwrap().text(text)
    }
    /// Made up, and put together here so that no scanner takes this file for a leak.
    fn token(prefix: &str, len: usize) -> String {
        let chars = b"q7Rz2LmX9vKc4TnB8wYd3HsJ6gFp5ZtQ1aVe0NuC";
        prefix.to_owned() + &(0..len).map(|i| chars[(i * 7 + i / 40) % 40] as char).collect::<String>()
    }

    #[test]
    fn every_rule_loads() {
        let r = load().unwrap();
        assert_eq!(r.rules.len(), 221 + 6);
        assert_eq!(r.allow.len(), 1);
    }

    #[test]
    fn credentials_are_removed() {
        let pem = |end: &str| format!("-----BEGIN RSA {} KEY-----\n{}\n{}\n{end}", "PRIVATE", token("", 64), token("", 64));
        for secret in [
            token("ghp_", 36),
            token("ghs_", 200),
            token("github_pat_", 82),
            token("sk-ant-api03-", 95),
            token("sk-proj-", 60),
            token("ya29.", 120),
            "AKIA".to_owned() + "Q3ZXR7LMNP2VWK5T",
            pem("-----END RSA PRIVATE KEY-----"),
            pem(""), // cut off
        ] {
            let out = masked(&format!("before {secret}\n(after)"));
            let rule = out.strip_prefix("before [credential removed: ").and_then(|o| o.trim_end_matches("(after)").trim_end().strip_suffix(']'));
            assert!(rule.is_some_and(|r| !r.contains(']')) && out.ends_with("(after)"), "{secret} → {out}");
        }
        let random = token("", 40);
        for (text, secret) in [
            (format!("API_KEY={random}"), random.as_str()),
            (format!("{{\"client_secret\": \"{random}\"}}"), &random),
            (format!("  aws_secret_access_key = {random}\n"), &random),
            ("DATABASE_URL=postgres://app:s3cr3t-pw@db.internal/main".into(), "s3cr3t-pw"),
            ("postgres://app:correcthorsebattery@db/main".into(), "correcthorsebattery"),
            ("password: Summer2026!".into(), "Summer2026!"),
            ("DB_PASSWORD=\"zebra-7731\"".into(), "zebra-7731"),
            ("é password=\u{fc}ber-geheim-1 é".into(), "geheim"),
        ] {
            let out = masked(&text);
            assert!(!out.contains(secret) && out.contains("[credential removed: "), "{text} → {out}");
        }
    }

    #[test]
    fn ordinary_text_is_left_alone() {
        for text in [
            "password = get_password_v2()", "let password = config.password1;", "password: ${DB_PASSWORD}", "password: required, 12 characters",
            "https://github.com/ellmender/ellmender/commit/327d72a0c1", "git clone https://x-access-token:$TOKEN@github.com/o/r",
            "token = os.environ[\"GITHUB_TOKEN\"]", "api_key: ${{ secrets.API_KEY }}", "keyword arguments: max_tokens=4096",
            "sha256:cc23aad4b06e4c0666b29f40e05dcd2687a37c2488e69114a2663ee426d20661", "postgres://user:password@localhost/db",
            "Put it between -----BEGIN PRIVATE KEY----- and -----END PRIVATE KEY-----.",
        ] {
            assert_eq!(masked(text), text);
        }
    }

    #[test]
    fn a_value_is_removed_wherever_it_appears() {
        let secret = token("", 32);
        let mut c = Credentials::default();
        c.learn(&json!({"role": "assistant", "content": [{"type": "tool_use", "id": "t1", "name": "x", "input": {"api_key": secret, "n": 1}}]}));
        let later = json!({"role": "user", "content": [{"type": "text", "text": format!("It is {secret}.")}]});
        let out = c.mask().unwrap().entry(&later);
        assert_eq!(out, json!({"role": "user", "content": [{"type": "text", "text": "It is [credential removed: generic-api-key]."}]}));
    }

    #[test]
    fn without_credentials_nothing_changes() {
        let v = json!({"role": "user", "content": [{"text": "a", "n": [1, null, true]}]});
        assert_eq!(Credentials::default().mask().unwrap().entry(&v), v);
    }

    #[test]
    fn large_entries_and_many_values_are_fast() {
        let mut text = include_str!("journal.rs").repeat(40);
        for i in 0..5000 {
            text += &format!("token_{i} = \"{}{i:05}\"\n", token("", 30));
        }
        let start = std::time::Instant::now();
        let out = masked(&text);
        assert!(!out.contains(&token("", 30)));
        assert!(start.elapsed().as_secs() < 20, "{:?}", start.elapsed()); // unoptimized
        println!("{} bytes: {:?}", text.len(), start.elapsed());
    }
}
