//! Publishing npm packages of the organization's repositories.
//!
//! Like PyPI releases (`pypi.rs`), a release takes two organization actions, and workers never
//! see the npm token:
//!
//! 1. `build_npm_package`: a fixed workflow in the reserved dists repository (`dists.rs`,
//!    `deploy/terraform/github/files/npm.yml`) installs, builds and packs a repository at one
//!    commit and keeps the tarball as an artifact.
//! 2. `publish_npm`: the supervisor downloads the tarball of the successful run, checks it (see
//!    [`inspect`]) and publishes it, in a task.
//!
//! Repository `<org>/<repo>` publishes only the package `@<scope>/<repo>` (lower case), so a job
//! working on one repository cannot publish another one's package. The first release creates the
//! package.
//!
//! The token is a granular access token that bypasses 2FA. That is the only way to create packages
//! without a person: trusted publishing (OIDC) needs an existing package. npm has announced that
//! it will end direct publishing with such tokens (target: 2027-02-28). `publish_npm` then fails
//! until npm offers a replacement, such as the account-level trusted publishing it is exploring.

use std::collections::BTreeSet;
use std::io::Read;

use anyhow::{bail, ensure, Context, Result};
use base64::Engine;
use ellmender_core::github::Gh;
use semver::Version;
use serde::Deserialize;
use serde_json::{json, Map, Value};

use crate::dists;

pub const REGISTRY: &str = "https://registry.npmjs.org";
/// Largest tarball accepted. The upload is one JSON document with the tarball in base64, and the
/// supervisor holds all of it in little memory.
const MAX_TARBALL: u64 = 32 * 1024 * 1024;
const MAX_ARTIFACT: u64 = MAX_TARBALL + 1024 * 1024;
/// Largest unpacked size, to stop decompression bombs.
const MAX_UNPACKED: u64 = 512 * 1024 * 1024;
const MAX_PACKAGE_JSON: u64 = 1024 * 1024;
/// How much of the README goes into the metadata, for the package's page.
const MAX_README: usize = 64 * 1024;

/// `[npm]` in the supervisor configuration. Without it, the npm actions are refused.
#[derive(Debug, Clone, Deserialize)]
pub struct NpmConfig {
    /// The npm organization (without `@`) that owns every package.
    #[serde(default = "default_scope")]
    pub scope: String,
    /// Reserved repository (inside the organization) whose workflow builds the packages.
    #[serde(default = "dists::default_repo")]
    pub dists_repo: String,
}

fn default_scope() -> String { "ellmender".into() }

impl NpmConfig {
    pub fn check(&self) -> Result<()> {
        let re = regex::Regex::new(r"^[a-z0-9][a-z0-9._-]*$").expect("static regex");
        ensure!(re.is_match(&self.scope), "scope must be an npm organization name without @");
        Ok(())
    }

    /// npm names are lower case. GitHub repository names are unique regardless of case, so two
    /// repositories never share a package.
    pub fn package_for_repo(&self, repo: &str) -> String {
        format!("@{}/{}", self.scope, repo.to_ascii_lowercase())
    }
}

pub fn package_url(package: &str) -> String {
    format!("https://www.npmjs.com/package/{package}")
}

/// A checked package, ready to publish.
#[derive(Debug, Clone)]
pub struct Package {
    pub name: String,
    pub version: Version,
    pub tarball: Vec<u8>,
    /// The `package.json` as the registry should store it.
    manifest: Map<String, Value>,
}

/// Inspect a tarball from `npm pack`: it must hold the package `name`, and nothing in it may be
/// ambiguous, so that what is checked here is what npm installs.
pub fn inspect(name: &str, tarball: Vec<u8>) -> Result<Package> {
    ensure!(tarball.len() as u64 <= MAX_TARBALL, "the package is larger than {MAX_TARBALL} bytes");
    let mut package_json = None;
    let mut readme = None;
    let mut gyp = false;
    let mut seen = BTreeSet::new();
    // One byte more than allowed, so that a longer stream is noticed below.
    let mut archive = tar::Archive::new(flate2::read::MultiGzDecoder::new(tarball.as_slice()).take(MAX_UNPACKED + 1));
    let mut unpacked = 0u64;
    for entry in archive.entries()? {
        let mut entry = entry.context("reading the package")?;
        unpacked = unpacked.saturating_add(entry.size());
        ensure!(unpacked <= MAX_UNPACKED, "the unpacked package is larger than {MAX_UNPACKED} bytes");
        let path = String::from_utf8(entry.path_bytes().into_owned()).context("file name is not UTF-8")?;
        let kind = entry.header().entry_type();
        if kind.is_dir() {
            continue;
        }
        ensure!(kind.is_file(), "{path}: only regular files are published");
        let inner = path.strip_prefix("package/").with_context(|| format!("{path} is outside package/"))?;
        ensure!(
            !inner.contains('\\') && inner.split('/').all(|s| !matches!(s, "" | "." | "..")),
            "unsafe file name {path:?}"
        );
        // Case-insensitive file systems would merge names that differ only in case.
        if inner.eq_ignore_ascii_case("package.json") {
            ensure!(inner == "package.json", "unsafe file name {path:?}");
        }
        ensure!(seen.insert(inner.to_string()), "{path} appears twice");
        if inner == "package.json" {
            package_json = Some(dists::read_limited(&mut entry, MAX_PACKAGE_JSON, "package.json")?);
        } else if inner == "binding.gyp" {
            gyp = true;
        } else if readme.is_none() && matches!(inner.to_ascii_lowercase().as_str(), "readme.md" | "readme" | "readme.markdown") {
            let mut buf = Vec::new();
            entry.by_ref().take(MAX_README as u64).read_to_end(&mut buf)?;
            readme = Some(String::from_utf8_lossy(&buf).into_owned());
        }
    }
    let text = package_json.context("the package has no package.json")?;
    let manifest: Map<String, Value> = serde_json::from_slice(&text).context("package.json is not a JSON object")?;
    let found = manifest.get("name").and_then(Value::as_str).unwrap_or_default();
    ensure!(found == name, "package.json names the package {found:?}, but this repository publishes only {name:?}");
    let v = manifest.get("version").and_then(Value::as_str).context("package.json has no version")?;
    let version = Version::parse(v).with_context(|| format!("version {v:?} is not a semantic version"))?;
    ensure!(version.build.is_empty(), "version {v:?}: npm does not support build metadata (+…)");
    ensure!(matches!(manifest.get("private"), None | Some(Value::Bool(false))), "package.json marks the package as private");
    check_dependencies(&manifest)?;
    let manifest = normalize(manifest, name, readme, gyp);
    Ok(Package { name: name.to_string(), version, tarball, manifest })
}

/// Refuse dependencies that only resolve inside the project's own checkout.
fn check_dependencies(manifest: &Map<String, Value>) -> Result<()> {
    for field in ["dependencies", "optionalDependencies", "peerDependencies"] {
        for (dep, spec) in manifest.get(field).and_then(Value::as_object).into_iter().flatten() {
            let spec = spec.as_str().with_context(|| format!("{field}: {dep} has no version range"))?;
            let local = ["workspace:", "catalog:", "file:", "link:", "portal:", "patch:"].iter().any(|p| spec.starts_with(p));
            ensure!(!local, "{field}: {dep} is {spec:?}, which users cannot install");
        }
    }
    Ok(())
}

/// The normalizations of the npm CLI that installers and the website rely on.
fn normalize(mut m: Map<String, Value>, name: &str, readme: Option<String>, gyp: bool) -> Map<String, Value> {
    m.retain(|k, _| !k.starts_with('_') && !matches!(k.as_str(), "dist" | "gitHead" | "readme"));
    if let Some(b) = m.remove("bundledDependencies") {
        m.entry("bundleDependencies").or_insert(b);
    }
    if let Some(Value::String(path)) = m.get("bin").cloned() {
        let command = name.rsplit('/').next().unwrap_or(name);
        m.insert("bin".into(), json!({ command: path }));
    }
    if let Some(Value::Object(bin)) = m.get_mut("bin") {
        for path in bin.values_mut() {
            if let Some(p) = path.as_str().and_then(|p| p.strip_prefix("./")) {
                *path = json!(p);
            }
        }
    }
    if let Some(Value::String(r)) = m.get("repository").cloned() {
        let short = r.strip_prefix("github:").unwrap_or(&r);
        let url = if !short.contains(':') && short.split('/').count() == 2 { format!("git+https://github.com/{short}.git") } else { r };
        m.insert("repository".into(), json!({"type": "git", "url": url}));
    }
    if let Some(Value::String(b)) = m.get("bugs").cloned() {
        m.insert("bugs".into(), json!({ "url": b }));
    }
    // npm compiles packages with a binding.gyp when they are installed.
    if gyp && m.get("gypfile") != Some(&json!(false)) {
        let scripts = m.entry("scripts").or_insert_with(|| json!({}));
        if let Some(s) = scripts.as_object_mut().filter(|s| !s.contains_key("install") && !s.contains_key("preinstall")) {
            s.insert("install".into(), json!("node-gyp rebuild"));
            m.insert("gypfile".into(), json!(true));
        }
    }
    if let Some(r) = readme {
        m.insert("readme".into(), json!(r));
    }
    m
}

/// The dist-tag of a release. `npm install` takes `latest`, so that must stay the highest stable
/// version: prereleases become `next`, and a fix for an older line `release-<major>.<minor>`.
pub fn dist_tag(version: &Version, latest: Option<&Version>) -> String {
    if !version.pre.is_empty() {
        "next".into()
    } else if latest.is_some_and(|l| l.pre.is_empty() && l > version) {
        format!("release-{}.{}", version.major, version.minor)
    } else {
        "latest".into()
    }
}

fn integrity(tarball: &[u8]) -> String {
    use sha2::Digest;
    format!("sha512-{}", base64::engine::general_purpose::STANDARD.encode(sha2::Sha512::digest(tarball)))
}

/// The body of the registry's publish request.
fn publish_body(registry: &str, p: &Package, tag: &str, git_head: Option<&str>) -> Value {
    use sha1::Digest;
    let version = p.version.to_string();
    let unscoped = p.name.rsplit('/').next().unwrap_or(&p.name);
    let mut manifest = p.manifest.clone();
    manifest.insert("_id".into(), json!(format!("{}@{version}", p.name)));
    if let Some(sha) = git_head {
        manifest.insert("gitHead".into(), json!(sha));
    }
    manifest.insert(
        "dist".into(),
        json!({
            "integrity": integrity(&p.tarball),
            "shasum": hex::encode(sha1::Sha1::digest(&p.tarball)),
            "tarball": format!("{registry}/{}/-/{unscoped}-{version}.tgz", p.name),
        }),
    );
    json!({
        "_id": p.name,
        "name": p.name,
        "description": p.manifest.get("description"),
        "dist-tags": { tag: version },
        "versions": { version.as_str(): manifest },
        "access": "public",
        "_attachments": {
            format!("{}-{version}.tgz", p.name): {
                "content_type": "application/octet-stream",
                "data": base64::engine::general_purpose::STANDARD.encode(&p.tarball),
                "length": p.tarball.len(),
            }
        },
    })
}

/// An explanation for the reader of the thread, if npm did not accept the token.
fn token_hint(status: reqwest::StatusCode, text: &str) -> &'static str {
    let text = text.to_ascii_lowercase();
    if status == 401 || ["stage", "two-factor", "one-time", "otp"].iter().any(|w| text.contains(w)) {
        " (the token may have expired, or npm may have ended direct publishing with tokens that bypass 2FA, announced for \
         2027-02-28; the operator has to look into it)"
    } else {
        ""
    }
}

/// Publish a package; returns its dist-tag. Publishing the identical tarball again succeeds, so a
/// retried task is safe.
pub async fn publish(http: &reqwest::Client, registry: &str, token: &str, p: &Package, git_head: Option<&str>) -> Result<String> {
    let url = format!("{registry}/{}", p.name.replace('/', "%2f"));
    let resp = http.get(&url).bearer_auth(token).header("accept", "application/json").header("cache-control", "no-cache").send().await?;
    let existing: Value = match resp.status() {
        reqwest::StatusCode::NOT_FOUND => Value::Null,
        s if s.is_success() => resp.json().await?,
        s => bail!("looking up {} → {s}{}", p.name, token_hint(s, "")),
    };
    let version = p.version.to_string();
    if let Some(old) = existing["versions"].get(&version) {
        ensure!(
            old["dist"]["integrity"] == integrity(&p.tarball).as_str(),
            "{} {version} is already published with other contents; a version can never be replaced, so release a new one",
            p.name
        );
        let tags = existing["dist-tags"].as_object();
        let tag = tags.into_iter().flatten().find(|(_, v)| **v == version.as_str()).map(|(t, _)| t.clone());
        return Ok(tag.unwrap_or_else(|| "none".into()));
    }
    let latest = existing["dist-tags"]["latest"].as_str().and_then(|v| Version::parse(v).ok());
    let tag = dist_tag(&p.version, latest.as_ref());
    let resp = http
        .put(&url)
        .bearer_auth(token)
        .json(&publish_body(registry, p, &tag, git_head))
        .timeout(std::time::Duration::from_secs(600))
        .send()
        .await?;
    let status = resp.status();
    if !status.is_success() {
        let text = resp.text().await.unwrap_or_default();
        bail!("publishing {} {version} → {status}: {}{}", p.name, ellmender_core::sigv4::truncate(&text, 300), token_hint(status, &text));
    }
    Ok(tag)
}

/// Download the run's tarball and check it.
pub async fn collect(gh: &Gh, org: &str, cfg: &NpmConfig, run_id: u64, package: &str) -> Result<Package> {
    let artifacts = dists::artifacts(gh, org, &cfg.dists_repo, run_id, "npm-package", MAX_ARTIFACT).await?;
    ensure!(artifacts.len() == 1, "expected one npm-package artifact, found {}", artifacts.len());
    let mut files = dists::download(gh, org, &cfg.dists_repo, &artifacts[0], MAX_ARTIFACT, MAX_TARBALL).await?;
    ensure!(files.len() == 1, "expected one tarball, found {} files", files.len());
    let (filename, bytes) = files.remove(0);
    ensure!(filename.ends_with(".tgz"), "{filename} is not an npm package");
    inspect(package, bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tgz(files: &[(&str, &str)]) -> Vec<u8> {
        let mut tar = tar::Builder::new(flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast()));
        for (path, data) in files {
            let mut h = tar::Header::new_ustar();
            // Written directly: the safe setters refuse the names these tests need.
            h.as_old_mut().name[..path.len()].copy_from_slice(path.as_bytes());
            h.set_size(data.len() as u64);
            h.set_mode(0o644);
            h.set_cksum();
            tar.append(&h, data.as_bytes()).unwrap();
        }
        tar.into_inner().unwrap().finish().unwrap()
    }

    fn package(json: &str) -> Result<Package> {
        inspect("@ellmender/thing", tgz(&[("package/package.json", json)]))
    }

    fn v(s: &str) -> Version { Version::parse(s).unwrap() }

    #[test]
    fn names() {
        let cfg = NpmConfig { scope: "ellmender".into(), dists_repo: "dists".into() };
        cfg.check().unwrap();
        assert_eq!(cfg.package_for_repo("Left_Pad.js"), "@ellmender/left_pad.js");
        assert!(NpmConfig { scope: "@ellmender".into(), dists_repo: "dists".into() }.check().is_err());
    }

    #[test]
    fn manifest_and_body() {
        let json = r#"{"name":"@ellmender/thing","version":"1.2.3","description":"d","bin":"./cli.js","repository":"ellmender/thing","_x":1,
            "gitHead":"forged","dist":{"tarball":"https://evil"}}"#;
        let p = inspect("@ellmender/thing", tgz(&[("package/package.json", json), ("package/README.md", "# hi"), ("package/binding.gyp", "{}")])).unwrap();
        let body = publish_body("https://r", &p, "latest", Some("abc"));
        let m = &body["versions"]["1.2.3"];
        assert_eq!(m["bin"], json!({"thing": "cli.js"}));
        assert_eq!(m["repository"]["url"], "git+https://github.com/ellmender/thing.git");
        assert_eq!(m["scripts"]["install"], "node-gyp rebuild");
        assert_eq!(m["readme"], "# hi");
        assert_eq!(m["gitHead"], "abc");
        assert_eq!(m["_id"], "@ellmender/thing@1.2.3");
        assert!(m.get("_x").is_none());
        assert_eq!(m["dist"]["tarball"], "https://r/@ellmender/thing/-/thing-1.2.3.tgz");
        assert_eq!(body["dist-tags"], json!({"latest": "1.2.3"}));
        assert_eq!(body["access"], "public");
        assert_eq!(body["_attachments"]["@ellmender/thing-1.2.3.tgz"]["length"], p.tarball.len());
    }

    #[test]
    fn refused_packages() {
        let err = |json: &str| package(json).unwrap_err().to_string();
        assert!(package(r#"{"name":"@ellmender/thing","version":"1.0.0-rc.1","dependencies":{"a":"^1"}}"#).is_ok());
        assert!(err(r#"{"name":"thing","version":"1.0.0"}"#).contains("publishes only"));
        assert!(err(r#"{"name":"@ellmender/other","version":"1.0.0"}"#).contains("publishes only"));
        assert!(err(r#"{"name":"@ellmender/thing","version":"v1.0"}"#).contains("semantic version"));
        assert!(err(r#"{"name":"@ellmender/thing","version":"1.0.0+b"}"#).contains("build metadata"));
        assert!(err(r#"{"name":"@ellmender/thing","version":"1.0.0","private":true}"#).contains("private"));
        assert!(err(r#"{"name":"@ellmender/thing","version":"1.0.0","dependencies":{"a":"workspace:*"}}"#).contains("cannot install"));
    }

    #[test]
    fn refused_tarballs() {
        let ok = ("package/package.json", r#"{"name":"@ellmender/thing","version":"1.0.0"}"#);
        let err = |files: &[(&str, &str)]| inspect("@ellmender/thing", tgz(files)).unwrap_err().to_string();
        assert!(err(&[ok, ok]).contains("twice"));
        assert!(err(&[ok, ("package/./package.json", "{}")]).contains("unsafe"));
        assert!(err(&[ok, ("package/Package.json", "{}")]).contains("unsafe"));
        assert!(err(&[ok, ("package/../x", "")]).contains("unsafe"));
        assert!(err(&[ok, ("other/package.json", "{}")]).contains("outside"));
        assert!(err(&[("package/index.js", "")]).contains("no package.json"));
    }

    #[test]
    fn tags() {
        assert_eq!(dist_tag(&v("1.0.0"), None), "latest");
        assert_eq!(dist_tag(&v("2.0.0"), Some(&v("1.9.0"))), "latest");
        assert_eq!(dist_tag(&v("1.2.5"), Some(&v("2.0.0"))), "release-1.2");
        assert_eq!(dist_tag(&v("2.0.0-rc.1"), Some(&v("1.0.0"))), "next");
        // A first release that was a prerelease holds `latest` until a stable one follows.
        assert_eq!(dist_tag(&v("1.0.0"), Some(&v("2.0.0-rc.1"))), "latest");
    }
}
