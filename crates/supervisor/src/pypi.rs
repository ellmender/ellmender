//! Publishing Python distributions of the organization's repositories to PyPI.
//!
//! Workers never see the PyPI token. A release takes two organization actions:
//!
//! 1. `build_python_dists`: the supervisor resolves the requested ref of an organization repository
//!    to a commit and sends a `repository_dispatch` event to the reserved dists repository. Its
//!    fixed workflow (`deploy/github/dists.yml`) builds the sdist and the wheels of that commit
//!    and keeps them as workflow artifacts. Building runs the project's code, so it happens there:
//!    never in the supervisor, and never in the source repository whose releases workers boot.
//! 2. `publish_pypi`: the supervisor finds the successful run for that repository and commit,
//!    downloads its artifacts, checks every file (see [`check_release`]) and uploads them with the
//!    token, in a task (an upload can take longer than a request may).
//!
//! The PyPI project is bound to the repository by name: repository `<org>/<repo>` publishes only
//! the project `<project_prefix><repo>` (normalized). PyPI has no namespaces, so the prefix is the
//! ellmender's namespace, and a job working on one fork cannot publish another fork's project. A
//! new project is created by its first upload.

use std::io::Read;

use anyhow::{bail, ensure, Context, Result};
use ellmender_core::github::Gh;
use serde::Deserialize;
use serde_json::{json, Value};

/// Largest distribution file accepted (PyPI's default upload limit is 100 MB).
const MAX_FILE: u64 = 100 * 1024 * 1024;
/// Largest workflow artifact downloaded (the supervisor holds one artifact in memory at a time).
const MAX_ARTIFACT: u64 = 120 * 1024 * 1024;
/// Largest metadata file read from a distribution.
const MAX_METADATA: u64 = 4 * 1024 * 1024;
/// Most files in one release.
const MAX_FILES: usize = 200;
/// The workflow in the dists repository (`deploy/github/dists.yml`).
pub const DISTS_WORKFLOW: &str = ".github/workflows/dists.yml";

/// The package index to publish to. Only these two are possible: no configurable URLs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Index {
    #[default]
    Pypi,
    /// test.pypi.org, for trying out the flow.
    Testpypi,
}

impl Index {
    pub fn upload_url(self) -> &'static str {
        match self {
            Index::Pypi => "https://upload.pypi.org/legacy/",
            Index::Testpypi => "https://test.pypi.org/legacy/",
        }
    }

    pub fn project_url(self, project: &str) -> String {
        match self {
            Index::Pypi => format!("https://pypi.org/project/{project}/"),
            Index::Testpypi => format!("https://test.pypi.org/project/{project}/"),
        }
    }
}

/// `[pypi]` in the supervisor configuration. Without it, the PyPI actions are refused.
#[derive(Debug, Clone, Deserialize)]
pub struct PypiConfig {
    #[serde(default)]
    pub index: Index,
    /// Every project is `<project_prefix><repository name>`, normalized.
    #[serde(default = "default_prefix")]
    pub project_prefix: String,
    /// Reserved repository (inside the organization) whose workflow builds the distributions.
    #[serde(default = "default_dists_repo")]
    pub dists_repo: String,
}

fn default_prefix() -> String { "ellmender-".into() }
fn default_dists_repo() -> String { "dists".into() }

impl PypiConfig {
    pub fn project_for_repo(&self, repo: &str) -> String {
        normalize(&format!("{}{repo}", self.project_prefix))
    }
}

/// PEP 503 name normalization: lower case, runs of `-`, `_`, `.` become one `-`.
pub fn normalize(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    let mut sep = false;
    for c in name.chars() {
        if matches!(c, '-' | '_' | '.') {
            sep = true;
        } else {
            if sep && !out.is_empty() {
                out.push('-');
            }
            sep = false;
            out.extend(c.to_lowercase());
        }
    }
    out
}

/// A distribution file, inspected and ready for upload.
#[derive(Debug, Clone)]
pub struct Dist {
    pub filename: String,
    pub bytes: Vec<u8>,
    /// `bdist_wheel` or `sdist`.
    pub filetype: &'static str,
    /// The wheel's Python tag, `source` for an sdist.
    pub pyversion: String,
    pub name: String,
    pub version: String,
    /// Core metadata as upload form fields, in file order.
    pub metadata: Vec<(String, String)>,
}

/// Inspect a distribution: its file name, and the core metadata inside it, which must agree.
pub fn inspect(filename: &str, bytes: Vec<u8>) -> Result<Dist> {
    ensure!(
        !filename.is_empty() && !filename.contains(['/', '\\']) && filename.is_ascii() && !filename.starts_with('.'),
        "unsafe file name {filename:?}"
    );
    ensure!(bytes.len() as u64 <= MAX_FILE, "{filename} is larger than {MAX_FILE} bytes");
    let (name, version, filetype, pyversion, metadata_text) = if let Some(stem) = filename.strip_suffix(".whl") {
        // {name}-{version}(-{build})?-{python}-{abi}-{platform}.whl
        let parts: Vec<&str> = stem.split('-').collect();
        ensure!(matches!(parts.len(), 5 | 6), "{filename} is not a valid wheel file name");
        let platform = parts[parts.len() - 1];
        ensure!(
            !platform.split('.').any(|p| p.starts_with("linux_")),
            "{filename}: PyPI accepts Linux wheels only with manylinux or musllinux tags"
        );
        let text = wheel_metadata(&bytes).with_context(|| format!("reading the metadata of {filename}"))?;
        (parts[0].to_string(), parts[1].to_string(), "bdist_wheel", parts[parts.len() - 3].to_string(), text)
    } else if let Some(stem) = filename.strip_suffix(".tar.gz") {
        let (name, version) = stem.rsplit_once('-').with_context(|| format!("{filename} is not a valid sdist file name"))?;
        let text = sdist_metadata(&bytes, stem).with_context(|| format!("reading the metadata of {filename}"))?;
        (name.to_string(), version.to_string(), "sdist", "source".to_string(), text)
    } else {
        bail!("{filename}: only wheels (.whl) and sdists (.tar.gz) are published");
    };
    ensure!(!name.is_empty() && !version.is_empty(), "{filename} has no name or version");
    let metadata = parse_metadata(&metadata_text)?;
    let field = |k: &str| metadata.iter().find(|(f, _)| f == k).map(|(_, v)| v.as_str()).unwrap_or_default();
    ensure!(normalize(field("name")) == normalize(&name), "{filename}: metadata names project {:?}", field("name"));
    ensure!(field("version") == version, "{filename}: metadata names version {:?}", field("version"));
    ensure!(!field("metadata_version").is_empty(), "{filename}: no Metadata-Version");
    Ok(Dist { filename: filename.to_string(), bytes, filetype, pyversion, name, version, metadata })
}

fn read_limited(r: impl Read, limit: u64, what: &str) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    r.take(limit + 1).read_to_end(&mut out)?;
    ensure!(out.len() as u64 <= limit, "{what} is larger than {limit} bytes");
    Ok(out)
}

fn wheel_metadata(bytes: &[u8]) -> Result<String> {
    let mut zip = zip::ZipArchive::new(std::io::Cursor::new(bytes))?;
    let names: Vec<String> = zip
        .file_names()
        .filter(|n| n.ends_with(".dist-info/METADATA") && n.matches('/').count() == 1)
        .map(str::to_string)
        .collect();
    ensure!(names.len() == 1, "expected one .dist-info/METADATA, found {}", names.len());
    let entry = zip.by_name(&names[0])?;
    Ok(String::from_utf8(read_limited(entry, MAX_METADATA, "METADATA")?)?)
}

fn sdist_metadata(bytes: &[u8], stem: &str) -> Result<String> {
    let mut tar = tar::Archive::new(flate2::read::GzDecoder::new(bytes));
    let wanted = format!("{stem}/PKG-INFO");
    for entry in tar.entries()? {
        let entry = entry?;
        if entry.path()?.to_str() == Some(wanted.as_str()) {
            return Ok(String::from_utf8(read_limited(entry, MAX_METADATA, "PKG-INFO")?)?);
        }
    }
    bail!("no {wanted}")
}

/// Core metadata (RFC 822 style headers, then the description as body) as the form fields of
/// PyPI's upload API: lower case with `_`, multiple-use fields repeated.
pub fn parse_metadata(text: &str) -> Result<Vec<(String, String)>> {
    let text = text.replace("\r\n", "\n");
    let (head, body) = match text.split_once("\n\n") {
        Some((h, b)) => (h.to_string(), Some(b)),
        None => (text.clone(), None),
    };
    let mut fields: Vec<(String, String)> = Vec::new();
    for line in head.lines() {
        if line.starts_with([' ', '\t']) {
            // A folded continuation of the previous field.
            let (_, v) = fields.last_mut().context("metadata starts with a continuation line")?;
            v.push('\n');
            v.push_str(line.trim_start());
            continue;
        }
        let (k, v) = line.split_once(':').with_context(|| format!("invalid metadata line {line:?}"))?;
        let key = match k.trim().to_ascii_lowercase().replace('-', "_").as_str() {
            "classifier" => "classifiers".to_string(),
            "project_url" => "project_urls".to_string(),
            other => other.to_string(),
        };
        fields.push((key, v.trim().to_string()));
    }
    if let Some(b) = body.filter(|b| !b.trim().is_empty()) {
        fields.retain(|(k, _)| k != "description");
        fields.push(("description".into(), b.to_string()));
    }
    Ok(fields)
}

/// The checks a release passes before anything is uploaded: every file belongs to the project of
/// the repository, all have the same version, and no file name repeats. Returns the version.
pub fn check_release(project: &str, dists: &[Dist]) -> Result<String> {
    ensure!(!dists.is_empty(), "the build produced no distributions");
    ensure!(dists.len() <= MAX_FILES, "more than {MAX_FILES} files");
    let version = dists[0].version.clone();
    let mut seen = std::collections::BTreeSet::new();
    for d in dists {
        ensure!(
            normalize(&d.name) == project,
            "{} belongs to project {:?}, but this repository publishes only {project:?}",
            d.filename,
            normalize(&d.name)
        );
        ensure!(d.version == version, "{} has version {}, others {version}", d.filename, d.version);
        ensure!(seen.insert(d.filename.clone()), "{} appears twice", d.filename);
    }
    Ok(version)
}

/// Upload one file with PyPI's upload API. Re-uploading an identical file succeeds (PyPI treats
/// it as a no-op), so a retried publish is safe.
pub async fn upload(http: &reqwest::Client, index: Index, token: &str, d: &Dist) -> Result<()> {
    use sha2::Digest;
    let mut form = reqwest::multipart::Form::new()
        .text(":action", "file_upload")
        .text("protocol_version", "1")
        .text("filetype", d.filetype)
        .text("pyversion", d.pyversion.clone())
        .text("sha256_digest", hex::encode(sha2::Sha256::digest(&d.bytes)));
    for (k, v) in &d.metadata {
        form = form.text(k.clone(), v.clone());
    }
    let part = reqwest::multipart::Part::bytes(d.bytes.clone()).file_name(d.filename.clone()).mime_str("application/octet-stream")?;
    form = form.part("content", part);
    let resp = http
        .post(index.upload_url())
        .basic_auth("__token__", Some(token))
        .multipart(form)
        .timeout(std::time::Duration::from_secs(600))
        .send()
        .await?;
    let status = resp.status();
    if !status.is_success() {
        let text = resp.text().await.unwrap_or_default();
        bail!("uploading {} → {status}: {}", d.filename, ellmender_core::sigv4::truncate(&text, 300));
    }
    Ok(())
}

/// The title the dists workflow gives a run (`run-name`), which binds a run to its inputs.
pub fn run_title(repo: &str, sha: &str) -> String {
    format!("dists {repo}@{sha}")
}

/// Ask the dists repository to build `repo` at `sha`.
pub async fn dispatch_build(gh: &Gh, org: &str, cfg: &PypiConfig, repo: &str, sha: &str) -> Result<()> {
    gh.api(
        reqwest::Method::POST,
        &format!("/repos/{org}/{}/dispatches", cfg.dists_repo),
        Some(&json!({"event_type": "build", "client_payload": {"repo": repo, "sha": sha}})),
    )
    .await?;
    Ok(())
}

/// The newest successful run of the dists workflow for `repo` at `sha`.
pub async fn find_run(gh: &Gh, org: &str, cfg: &PypiConfig, repo: &str, sha: &str) -> Result<Value> {
    let dists = format!("{org}/{}", cfg.dists_repo);
    let default_branch = gh.repo(&dists).await?["default_branch"].as_str().unwrap_or("main").to_string();
    let runs = gh
        .get(&format!("/repos/{dists}/actions/workflows/dists.yml/runs?event=repository_dispatch&status=success&per_page=100"))
        .await?;
    let title = run_title(repo, sha);
    runs["workflow_runs"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|r| {
            r["display_title"] == title.as_str()
                && r["path"] == DISTS_WORKFLOW
                && r["head_branch"] == default_branch.as_str()
                && r["conclusion"] == "success"
        })
        .cloned()
        .with_context(|| format!("no successful build of {org}/{repo}@{sha} in {dists}; request build_python_dists first and wait for its run"))
}

/// Download the run's `dists-*` artifacts, inspect every file and check the release as a whole.
pub async fn collect(gh: &Gh, org: &str, cfg: &PypiConfig, run_id: u64, project: &str) -> Result<Vec<Dist>> {
    let dists = format!("{org}/{}", cfg.dists_repo);
    let list = gh.get(&format!("/repos/{dists}/actions/runs/{run_id}/artifacts?per_page=100")).await?;
    let mut out = Vec::new();
    for a in list["artifacts"].as_array().into_iter().flatten() {
        let name = a["name"].as_str().unwrap_or_default();
        if !name.starts_with("dists-") || a["expired"] == true {
            continue;
        }
        ensure!(a["size_in_bytes"].as_u64().unwrap_or(u64::MAX) <= MAX_ARTIFACT, "artifact {name} is too large");
        let id = a["id"].as_u64().context("artifact id")?;
        let zip_bytes = gh.download(&format!("/repos/{dists}/actions/artifacts/{id}/zip"), MAX_ARTIFACT).await?;
        let mut zip = zip::ZipArchive::new(std::io::Cursor::new(zip_bytes)).with_context(|| format!("artifact {name}"))?;
        for i in 0..zip.len() {
            let entry = zip.by_index(i)?;
            if entry.is_dir() {
                continue;
            }
            let filename = entry.name().to_string();
            let bytes = read_limited(entry, MAX_FILE, &filename)?;
            out.push(inspect(&filename, bytes)?);
            ensure!(out.len() <= MAX_FILES, "more than {MAX_FILES} files");
        }
    }
    check_release(project, &out)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wheel(name: &str, version: &str, filename: &str) -> Vec<u8> {
        use std::io::Write;
        let mut buf = std::io::Cursor::new(Vec::new());
        let mut z = zip::ZipWriter::new(&mut buf);
        let opts = zip::write::SimpleFileOptions::default();
        z.start_file(format!("{}-{version}.dist-info/METADATA", name.replace('-', "_")), opts).unwrap();
        write!(z, "Metadata-Version: 2.4\nName: {name}\nVersion: {version}\nSummary: s\nClassifier: A\nClassifier: B\nLicense: line one\n        line two\nProject-URL: Source, https://x\n\nLong\n\ndescription\n").unwrap();
        z.start_file("pkg/__init__.py", opts).unwrap();
        z.finish().unwrap();
        let _ = filename;
        buf.into_inner()
    }

    fn sdist(stem: &str, name: &str, version: &str) -> Vec<u8> {
        let mut tar = tar::Builder::new(flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast()));
        let data = format!("Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n");
        let mut h = tar::Header::new_gnu();
        h.set_size(data.len() as u64);
        h.set_mode(0o644);
        h.set_cksum();
        tar.append_data(&mut h, format!("{stem}/PKG-INFO"), data.as_bytes()).unwrap();
        tar.into_inner().unwrap().finish().unwrap()
    }

    #[test]
    fn normalization() {
        assert_eq!(normalize("Ellmender__NumExpr"), "ellmender-numexpr");
        assert_eq!(normalize("a.-_b"), "a-b");
        let cfg = PypiConfig { index: Index::Testpypi, project_prefix: "ellmender-".into(), dists_repo: "dists".into() };
        assert_eq!(cfg.project_for_repo("numexpr"), "ellmender-numexpr");
        assert_eq!(cfg.project_for_repo("Py_Thing"), "ellmender-py-thing");
    }

    #[test]
    fn metadata_fields() {
        let f = parse_metadata("Metadata-Version: 2.4\nName: x\nClassifier: A\nClassifier: B\nLicense: one\n  two\nProject-URL: S, u\n\nbody\n").unwrap();
        let get = |k: &str| f.iter().filter(|(a, _)| a == k).map(|(_, v)| v.as_str()).collect::<Vec<_>>();
        assert_eq!(get("metadata_version"), ["2.4"]);
        assert_eq!(get("classifiers"), ["A", "B"]);
        assert_eq!(get("license"), ["one\ntwo"]);
        assert_eq!(get("project_urls"), ["S, u"]);
        assert_eq!(get("description"), ["body\n"]);
    }

    #[test]
    fn wheels_and_sdists() {
        let fname = "ellmender_numexpr-2.14.3-cp312-cp312-manylinux_2_28_x86_64.whl";
        let d = inspect(fname, wheel("ellmender-numexpr", "2.14.3", fname)).unwrap();
        assert_eq!((d.filetype, d.pyversion.as_str(), d.version.as_str()), ("bdist_wheel", "cp312", "2.14.3"));
        assert!(d.metadata.iter().any(|(k, v)| k == "description" && v.starts_with("Long\n\ndescription")));

        let s = inspect("ellmender_numexpr-2.14.3.tar.gz", sdist("ellmender_numexpr-2.14.3", "ellmender-numexpr", "2.14.3")).unwrap();
        assert_eq!((s.filetype, s.pyversion.as_str()), ("sdist", "source"));
        assert_eq!(check_release("ellmender-numexpr", &[d.clone(), s.clone()]).unwrap(), "2.14.3");

        // Another project, a mismatching version, duplicates: refused.
        let other = "ellmender_other-2.14.3-py3-none-any.whl";
        let o = inspect(other, wheel("ellmender-other", "2.14.3", other)).unwrap();
        assert!(check_release("ellmender-numexpr", &[d.clone(), o]).is_err());
        let v2 = "ellmender_numexpr-2.14.4-py3-none-any.whl";
        let v = inspect(v2, wheel("ellmender-numexpr", "2.14.4", v2)).unwrap();
        assert!(check_release("ellmender-numexpr", &[d.clone(), v]).is_err());
        assert!(check_release("ellmender-numexpr", &[d.clone(), d]).is_err());
    }

    #[test]
    fn refused_files() {
        let plain = "ellmender_numexpr-2.14.3-cp312-cp312-linux_x86_64.whl";
        assert!(inspect(plain, wheel("ellmender-numexpr", "2.14.3", plain)).unwrap_err().to_string().contains("manylinux"));
        // The metadata must agree with the file name.
        let lie = "ellmender_numexpr-2.14.3-py3-none-any.whl";
        assert!(inspect(lie, wheel("numexpr", "2.14.3", lie)).is_err());
        assert!(inspect(lie, wheel("ellmender-numexpr", "2.14.2", lie)).is_err());
        assert!(inspect("../x-1.tar.gz", vec![]).is_err());
        assert!(inspect("x-1.zip", vec![]).is_err());
    }
}
