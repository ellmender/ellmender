//! Minimal AWS Signature Version 4.
//!
//! Implemented by hand (instead of pulling in the AWS SDK) so that the supervisor stays small and,
//! more importantly, so that every AWS URL we talk to is built by [`crate::policy::endpoints`]:
//! there is no endpoint resolution, no profile / environment configuration and no way for a
//! funder to redirect requests.

use anyhow::Result;
use hmac::{Hmac, Mac};
use percent_encoding::{utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};
use sha2::{Digest, Sha256};

use crate::policy::AwsCredentials;

const UNRESERVED: &AsciiSet = &NON_ALPHANUMERIC.remove(b'-').remove(b'_').remove(b'.').remove(b'~');

fn hmac(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("any key length");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

fn uri_encode(s: &str) -> String {
    utf8_percent_encode(s, UNRESERVED).to_string()
}

/// Compute the headers that must be added to a request: `authorization`, `x-amz-date` and, for
/// temporary credentials, `x-amz-security-token`. `headers` are the other headers that will be
/// sent and must be signed (at least `host` is added automatically).
#[allow(clippy::too_many_arguments)]
pub fn sign(
    method: &str,
    url: &url::Url,
    headers: &[(&str, &str)],
    body: &[u8],
    creds: &AwsCredentials,
    region: &str,
    service: &str,
    amz_date: &str,
) -> Result<Vec<(String, String)>> {
    let date = &amz_date[..8];
    let host = url.host_str().unwrap_or_default().to_string();

    let mut all: Vec<(String, String)> = headers
        .iter()
        .map(|(k, v)| (k.to_ascii_lowercase(), v.trim().to_string()))
        .collect();
    all.push(("host".into(), host));
    all.push(("x-amz-date".into(), amz_date.into()));
    if let Some(token) = &creds.session_token {
        all.push(("x-amz-security-token".into(), token.clone()));
    }
    all.sort();

    let canonical_headers: String = all.iter().map(|(k, v)| format!("{k}:{v}\n")).collect();
    let signed_headers = all.iter().map(|(k, _)| k.as_str()).collect::<Vec<_>>().join(";");

    let mut query: Vec<(String, String)> =
        url.query_pairs().map(|(k, v)| (uri_encode(&k), uri_encode(&v))).collect();
    query.sort();
    let canonical_query = query.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join("&");

    let canonical_uri = {
        let p = url.path();
        if p.is_empty() {
            "/".to_string()
        } else {
            p.split('/').map(uri_encode).collect::<Vec<_>>().join("/")
        }
    };

    let canonical_request = format!(
        "{method}\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{}",
        sha256_hex(body)
    );
    let scope = format!("{date}/{region}/{service}/aws4_request");
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
        sha256_hex(canonical_request.as_bytes())
    );
    let k_date = hmac(format!("AWS4{}", creds.secret_access_key).as_bytes(), date.as_bytes());
    let k_region = hmac(&k_date, region.as_bytes());
    let k_service = hmac(&k_region, service.as_bytes());
    let k_signing = hmac(&k_service, b"aws4_request");
    let signature = hex::encode(hmac(&k_signing, string_to_sign.as_bytes()));

    let mut out = vec![
        (
            "authorization".to_string(),
            format!(
                "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed_headers}, Signature={signature}",
                creds.access_key_id
            ),
        ),
        ("x-amz-date".to_string(), amz_date.to_string()),
    ];
    if let Some(token) = &creds.session_token {
        out.push(("x-amz-security-token".to_string(), token.clone()));
    }
    Ok(out)
}

pub fn amz_now() -> String {
    let fmt = time::macros::format_description!("[year][month][day]T[hour][minute][second]Z");
    time::OffsetDateTime::now_utc().format(&fmt).expect("valid format")
}

/// Send a signed request. `content_type` is signed as well.
#[allow(clippy::too_many_arguments)]
pub async fn send(
    http: &reqwest::Client,
    method: reqwest::Method,
    url: &str,
    content_type: &str,
    extra_headers: &[(&str, &str)],
    body: Vec<u8>,
    creds: &AwsCredentials,
    region: &str,
    service: &str,
) -> Result<reqwest::Response> {
    let parsed = url::Url::parse(url)?;
    let mut headers: Vec<(&str, &str)> = vec![("content-type", content_type)];
    headers.extend_from_slice(extra_headers);
    let auth = sign(method.as_str(), &parsed, &headers, &body, creds, region, service, &amz_now())?;
    let mut req = http.request(method, parsed);
    for (k, v) in headers {
        req = req.header(k, v);
    }
    for (k, v) in auth {
        req = req.header(k, v);
    }
    Ok(req.body(body).send().await?)
}

/// POST an AWS Query-protocol action (STS, EC2).
pub async fn query_action(
    http: &reqwest::Client,
    url: &str,
    params: &[(&str, String)],
    creds: &AwsCredentials,
    region: &str,
    service: &str,
) -> Result<String> {
    let body = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(params.iter().map(|(k, v)| (*k, v.as_str())))
        .finish();
    let resp = send(
        http,
        reqwest::Method::POST,
        url,
        "application/x-www-form-urlencoded; charset=utf-8",
        &[],
        body.into_bytes(),
        creds,
        region,
        service,
    )
    .await?;
    let status = resp.status();
    let text = resp.text().await?;
    if !status.is_success() {
        anyhow::bail!("AWS {service} returned {status}: {}", truncate(&text, 600));
    }
    Ok(text)
}

pub(crate) fn truncate(s: &str, n: usize) -> &str {
    match s.char_indices().nth(n) {
        Some((i, _)) => &s[..i],
        None => s,
    }
}

/// Extract the text of the first `<tag>…</tag>` in an XML response. AWS Query APIs return
/// small, predictable documents; a full XML parser is not needed for the fields we read.
pub fn xml_text<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)? + start;
    Some(xml[start..end].trim())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The worked example from the AWS SigV4 documentation (IAM ListUsers).
    #[test]
    fn aws_documentation_vector() {
        let creds = AwsCredentials {
            access_key_id: "AKIDEXAMPLE".into(),
            secret_access_key: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY".into(),
            session_token: None,
            region: "us-east-1".into(),
        };
        let url = url::Url::parse("https://iam.amazonaws.com/?Action=ListUsers&Version=2010-05-08").unwrap();
        let headers = [("content-type", "application/x-www-form-urlencoded; charset=utf-8")];
        let out = sign("GET", &url, &headers, b"", &creds, "us-east-1", "iam", "20150830T123600Z").unwrap();
        assert!(
            out[0].1.ends_with("Signature=5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7"),
            "{}",
            out[0].1
        );
    }

    #[test]
    fn xml() {
        assert_eq!(xml_text("<a><Account>123</Account></a>", "Account"), Some("123"));
    }
}
