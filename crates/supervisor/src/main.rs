//! The ellmender supervisor.
//!
//! Small, cheap and mostly idle. It runs as two Cloud Run services (`serve`, state in Cloud
//! Storage, see `deploy/terraform/modules/supervisor-gcp`), as two AWS Lambda functions (detected
//! through `AWS_LAMBDA_RUNTIME_API`; state in DynamoDB, `modules/supervisor-aws`), or locally as
//! one server with its state in a file. It holds exactly two
//! secrets: the GitHub App key of the organization and the envelope decryption key (plus the
//! grants it accepted, stored encrypted to that key). It never runs LLM inference or untrusted
//! code itself: those run in an attested VM in the funder's cloud account, so that every
//! expensive thing is paid for by the funder.

mod audit;
mod aws;
mod catchup;
mod config;
mod dists;
mod federation;
mod google;
mod grants;
mod jobs;
mod mention;
mod models;
mod npm;
mod org_actions;
mod pypi;
#[cfg(test)]
mod retry_tests;
mod signin;
mod state;
mod store;
mod takedown;
mod tasks;
mod webhook;
mod worker_api;

use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, Result};
use axum::routing::{get, post};
use clap::{Parser, Subcommand};
use ellmender_core::envelope::{self, Header, SupervisorKey};
use ellmender_core::policy::{ComputeChoice, SecretPayload};
use ellmender_core::prices;

#[derive(Parser)]
#[command(version, about = "ellmender supervisor: autonomous, user-funded OSS maintainer")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Server mode (local development): listen on a port, keep state in a file.
    Serve {
        #[arg(long, default_value = "supervisor.toml")]
        config: PathBuf,
    },
    /// Generate a new envelope key pair. Prints the public key document for the funding page.
    Keygen {
        #[arg(long)]
        out: PathBuf,
        /// Public URL of this supervisor, written into the key document as `endpoint`.
        #[arg(long)]
        endpoint: Option<String>,
    },
    /// Print the public key document (site/supervisor-key.json) for an existing key.
    Pubkey {
        #[arg(long)]
        key: PathBuf,
        /// Public URL of this supervisor, written into the key document as `endpoint`.
        #[arg(long)]
        endpoint: Option<String>,
    },
    /// Encrypt a grant envelope from the command line (alternative to the funding page). Submit
    /// it with `curl -X POST <public_url>/v1/grants -H 'authorization: Bearer <session>' -H 'content-type: application/json'
    /// -d '{"envelope":"…"}'`. The session is `token` in what `POST /v1/session` answers when you sign in on the funding page.
    Seal {
        /// Public key document (site/supervisor-key.json).
        #[arg(long)]
        public: PathBuf,
        /// Header JSON (beneficiaries, budget, expires_at, optional starting_point and spot; the rest is filled in).
        #[arg(long)]
        header: PathBuf,
        /// Secret payload JSON (credentials).
        #[arg(long)]
        secret: PathBuf,
    },
    /// Decrypt an envelope and show its header and a redacted summary of the payload.
    Inspect {
        #[arg(long)]
        key: PathBuf,
        /// File containing the envelope; `-` for stdin.
        #[arg(long, default_value = "-")]
        envelope: String,
    },
    /// Print the SHA-256 of the compiled-in constitution.
    Constitution,
    /// Check distribution files with the same rules as `publish_pypi` and upload them: for the
    /// operator, and to try a PyPI or TestPyPI token. The files must belong to `<prefix><repo>`.
    PublishPypi {
        /// `pypi` or `testpypi`.
        #[arg(long, default_value = "testpypi")]
        index: String,
        #[arg(long)]
        token_file: PathBuf,
        #[arg(long, default_value = "ellmender-")]
        prefix: String,
        /// Repository name inside the organization.
        #[arg(long)]
        repo: String,
        /// Only check, do not upload.
        #[arg(long)]
        dry_run: bool,
        files: Vec<PathBuf>,
    },
    /// Check a tarball from `npm pack` with the same rules as `publish_npm` and publish it: for the
    /// operator, and to try the npm token. It must hold the package `@<scope>/<repo>`.
    PublishNpm {
        /// Another registry, for trying the flow (npm has no test registry).
        #[arg(long, default_value = npm::REGISTRY)]
        registry: String,
        #[arg(long)]
        token_file: PathBuf,
        #[arg(long, default_value = "ellmender")]
        scope: String,
        /// Repository name inside the organization.
        #[arg(long)]
        repo: String,
        /// Only check, do not publish.
        #[arg(long)]
        dry_run: bool,
        file: PathBuf,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .without_time() // Lambda / Cloud Run / journald add their own timestamps
        .with_ansi(std::io::IsTerminal::is_terminal(&std::io::stdout()))
        .init();
    if std::env::var_os("AWS_LAMBDA_RUNTIME_API").is_some() {
        return lambda_main().await;
    }
    match Cli::parse().cmd {
        Cmd::Serve { config } => serve(config).await,
        Cmd::Keygen { out, endpoint } => {
            anyhow::ensure!(!out.exists(), "{} exists; refusing to overwrite a key", out.display());
            let key = SupervisorKey::generate();
            write_secret(&out, &key.to_b64())?;
            println!("{}", serde_json::to_string_pretty(&key_document(&key, endpoint.as_deref()))?);
            Ok(())
        }
        Cmd::Pubkey { key, endpoint } => {
            let key = SupervisorKey::from_b64(&std::fs::read_to_string(key)?)?;
            println!("{}", serde_json::to_string_pretty(&key_document(&key, endpoint.as_deref()))?);
            Ok(())
        }
        Cmd::Seal { public, header, secret } => {
            let pubdoc: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(public)?)?;
            let pk: [u8; 32] = base64_url(pubdoc["x25519_public"].as_str().context("x25519_public")?)?
                .try_into()
                .map_err(|_| anyhow::anyhow!("bad public key"))?;
            let mut h: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(header)?)?;
            let now = ellmender_core::now_unix();
            for (k, v) in [("v", serde_json::json!(1)), ("kid", "".into()), ("epk", "".into()), ("created_at", now.into())] {
                h.as_object_mut().context("header must be an object")?.entry(k).or_insert(v);
            }
            if h.get("grant_id").is_none() {
                let mut id = [0u8; 16];
                rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut id);
                h["grant_id"] = hex::encode(id).into();
            }
            let h: Header = serde_json::from_value(h)?;
            let s: SecretPayload = serde_json::from_str(&std::fs::read_to_string(secret)?)?;
            s.validate(&catalog_llm())?;
            let env = envelope::seal(&x25519_dalek_pk(pk), h, &s)?;
            println!("{env}");
            Ok(())
        }
        Cmd::Inspect { key, envelope: path } => {
            let key = SupervisorKey::from_b64(&std::fs::read_to_string(key)?)?;
            let text = if path == "-" { std::io::read_to_string(std::io::stdin())? } else { std::fs::read_to_string(path)? };
            let opened = key.open(text.trim())?;
            println!("{}", serde_json::to_string_pretty(&opened.header)?);
            println!("{:?}", opened.secret);
            opened.check(ellmender_core::now_unix())?;
            opened.secret.validate(&catalog_llm())?;
            println!("grant valid");
            Ok(())
        }
        Cmd::PublishPypi { index, token_file, prefix, repo, dry_run, files } => {
            let index: ellmender_core::protocol::PypiIndex = serde_json::from_value(serde_json::json!(index)).context("--index must be pypi or testpypi")?;
            let cfg = pypi::PypiConfig { project_prefix: prefix, dists_repo: String::new() };
            let project = cfg.project_for_repo(&repo);
            let mut dists = Vec::new();
            for f in &files {
                let name = f.file_name().and_then(|n| n.to_str()).context("file name")?;
                dists.push(pypi::inspect(name, std::fs::read(f)?)?);
            }
            let version = pypi::check_release(&project, &dists)?;
            println!("{project} {version}: {} files pass the checks", dists.len());
            if !dry_run {
                let token = std::fs::read_to_string(token_file)?.trim().to_string();
                let http = http_client()?;
                for d in &dists {
                    pypi::upload(&http, index, &token, d).await?;
                    println!("uploaded {}", d.filename);
                }
                println!("{}", index.project_url(&project));
            }
            Ok(())
        }
        Cmd::PublishNpm { registry, token_file, scope, repo, dry_run, file } => {
            let cfg = npm::NpmConfig { scope, dists_repo: String::new() };
            cfg.check()?;
            let package = npm::inspect(&cfg.package_for_repo(&repo), std::fs::read(file)?)?;
            println!("{} {} passes the checks", package.name, package.version);
            if !dry_run {
                let token = std::fs::read_to_string(token_file)?.trim().to_string();
                let tag = npm::publish(&http_client()?, registry.trim_end_matches('/'), &token, &package, None).await?;
                println!("published with the tag {tag}");
            }
            Ok(())
        }
        Cmd::Constitution => {
            println!("{}", ellmender_core::prompt::constitution_sha256());
            Ok(())
        }
    }
}

/// Every model of the compiled catalog. Offline commands cannot know the operator's `[llm]`
/// choice; the supervisor checks a grant against it when the grant is submitted.
fn catalog_llm() -> ellmender_core::policy::LlmConfig {
    ellmender_core::policy::LlmConfig { models: ellmender_core::policy::MODELS.iter().map(|m| m.id.to_string()).collect(), providers: None }
}

/// The key document for the funding page (`site/supervisor-key.json`).
fn key_document(key: &SupervisorKey, endpoint: Option<&str>) -> serde_json::Value {
    let mut doc = key.public_json();
    if let Some(e) = endpoint {
        doc["endpoint"] = e.trim_end_matches('/').into();
    }
    doc
}

fn x25519_dalek_pk(bytes: [u8; 32]) -> ellmender_core::envelope::PublicKey {
    ellmender_core::envelope::PublicKey::from(bytes)
}

fn base64_url(s: &str) -> Result<Vec<u8>> {
    use base64::Engine;
    Ok(base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(s.trim())?)
}

fn write_secret(path: &std::path::Path, content: &str) -> Result<()> {
    use std::io::Write;
    #[cfg(unix)]
    use std::os::unix::fs::OpenOptionsExt;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    opts.mode(0o600);
    opts.open(path)?.write_all(content.as_bytes())?;
    Ok(())
}

fn http_client() -> Result<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .user_agent("ellmender-supervisor")
        .timeout(std::time::Duration::from_secs(120))
        .build()?)
}

fn build_state(
    cfg: config::Config,
    secrets: config::Secrets,
    http: reqwest::Client,
    store: store::Store,
    dispatcher: tasks::Dispatcher,
    aws: Option<aws::Aws>,
    federation: federation::Federation,
) -> Result<Arc<state::AppState>> {
    if cfg.insecure_dev_mode {
        tracing::warn!("INSECURE DEV MODE: unattested workers are accepted and no VMs are launched");
    }
    let key = SupervisorKey::from_b64(&secrets.envelope_key).context("envelope key")?;
    let app = ellmender_core::github::App::new(http.clone(), cfg.github_app_id, cfg.org.clone(), &secrets.github_app_key)?;
    tracing::info!(kid = %key.kid(), constitution = %ellmender_core::prompt::constitution_sha256(), "supervisor starting");
    let cipher = store::StateCipher::new(key.state_key());
    let sign_in = signin::SignIn::new(cfg.github_oauth_client_id.as_deref(), secrets.oauth_client_secret)?;
    if sign_in.is_none() {
        tracing::warn!("no OAuth app configured: funders cannot sign in, so no grants can be submitted");
    }
    Ok(Arc::new(state::AppState {
        cfg,
        key,
        webhook_secret: secrets.webhook_secret,
        pypi_token: secrets.pypi_token,
        testpypi_token: secrets.testpypi_token,
        npm_token: secrets.npm_token,
        sign_in,
        app,
        http,
        store,
        cipher,
        dispatcher,
        aws,
        federation,
        gcp_tokens: Default::default(),
        aws_sessions: Default::default(),
    }))
}

/// The funding page with the data that it would otherwise have to request before it can show anything.
fn funding_html(public_key: &serde_json::Value, policy: &serde_json::Value) -> String {
    const NO_DATA: &str = r#"<script type="application/json" id="boot">null</script>"#;
    // "<" could end the script element.
    let data = serde_json::json!({"key": public_key, "policy": policy}).to_string().replace('<', "\\u003c");
    let html = include_str!("../../../site/index.html").replace(" __SUPERVISOR_ORIGIN__", "");
    assert!(html.contains(NO_DATA), "site/index.html has no place for the data");
    html.replace(NO_DATA, &NO_DATA.replace("null", &data))
}

fn router(state: Arc<state::AppState>) -> axum::Router {
    let origin = state.cfg.funding_origin();
    let public_key = key_document(&state.key, Some(&state.cfg.public_url));
    // What the funding page offers: the providers, each with the best model it is used for now.
    let llm = &state.cfg.llm;
    let providers: Vec<_> = llm.accepted().into_iter().map(|p| serde_json::json!({"id": p, "model": llm.models_of(p)[0].id})).collect();
    let policy = serde_json::json!({"providers": providers, "max_job_minutes": state.cfg.max_job_minutes, "viewer_url": state.cfg.viewer_url, "federation": state.federation.describe(),
        "compute_usd_per_hour": {
            "aws": prices::by_region(&state.cfg.worker, ComputeChoice::Aws),
            "gcp": prices::by_region(&state.cfg.worker, ComputeChoice::Gcp),
        },
        "sign_in": state.sign_in.as_ref().map(|s| s.describe(&state.cfg.funding_page))});
    let funding_key = public_key.clone();
    let funding_html = funding_html(&public_key, &policy);
    let funding_page = axum::Router::new()
        .route("/fund", get(|axum::extract::OriginalUri(uri): axum::extract::OriginalUri| async move {
            let target = uri.query().map_or_else(|| "/fund/".to_owned(), |query| format!("/fund/?{query}"));
            axum::response::Redirect::temporary(&target)
        }))
        .route("/fund/", get(move || async move { axum::response::Html(funding_html) }))
        .route("/fund/supervisor-key.json", get(move || async move { axum::Json(funding_key) }))
        .route("/fund/style.css", get(|| async { ([("content-type", "text/css; charset=utf-8")], include_str!("../../../site/style.css")) }))
        .route("/fund/app.js", get(|| async { ([("content-type", "text/javascript; charset=utf-8")], include_str!("../../../site/app.js")) }))
        .route("/fund/envelope.js", get(|| async { ([("content-type", "text/javascript; charset=utf-8")], include_str!("../../../site/envelope.js")) }))
        .route("/fund/beneficiaries.js", get(|| async { ([("content-type", "text/javascript; charset=utf-8")], include_str!("../../../site/beneficiaries.js")) }))
        .route("/fund/links.js", get(|| async { ([("content-type", "text/javascript; charset=utf-8")], include_str!("../../../site/links.js")) }))
        .route("/fund/prefill.js", get(|| async { ([("content-type", "text/javascript; charset=utf-8")], include_str!("../../../site/prefill.js")) }))
        .route("/fund/regions.js", get(|| async { ([("content-type", "text/javascript; charset=utf-8")], include_str!("../../../site/regions.js")) }))
        .route("/fund/signin.js", get(|| async { ([("content-type", "text/javascript; charset=utf-8")], include_str!("../../../site/signin.js")) }))
        .route("/fund/federation.js", get(|| async { ([("content-type", "text/javascript; charset=utf-8")], include_str!("../../../site/federation.js")) }));
    let grant_api = axum::Router::new()
        .route("/v1/policy", get(move || async move { axum::Json(policy) }))
        .route("/v1/session", post(signin::create))
        .route("/v1/grants", post(grants::create).get(grants::list))
        .route("/v1/grants/:id", axum::routing::delete(grants::revoke))
        .layer(axum::extract::DefaultBodyLimit::max(64 * 1024))
        .layer(axum::middleware::from_fn(grants::client_ip_layer))
        .layer(axum::middleware::from_fn(move |req, next| cors(origin.clone(), req, next)));
    // The viewer is on another origin than the funding page, and may do only this.
    let viewer = state.cfg.viewer_origin().unwrap_or_default();
    let live_api = axum::Router::new()
        .route("/v1/grants/:id/live", post(grants::live).options(|| async {}))
        .layer(axum::middleware::from_fn(move |req, next| cors(viewer.clone(), req, next)));
    axum::Router::new()
        .merge(grant_api)
        .merge(live_api)
        .merge(funding_page)
        .route("/webhook", post(webhook::handle))
        .route("/v1/worker/hello", post(worker_api::hello))
        .route("/v1/worker/report", post(worker_api::report))
        .route("/v1/worker/credentials", post(worker_api::credentials))
        .route("/v1/worker/sandbox", post(worker_api::sandbox))
        .route("/v1/worker/runner", post(worker_api::runner))
        .route("/v1/public-key", get(move || async move { axum::Json(public_key) }))
        .route("/healthz", get(|| async { "ok" }))
        // Cloud Run reserves paths ending in "z".
        .route("/health", get(|| async { "ok" }))
        // Lambda function URLs accept at most 6 MB; workers keep reports below that.
        .layer(axum::extract::DefaultBodyLimit::max(6 * 1024 * 1024))
        .with_state(state)
}

/// Server mode. Locally: one process, state in a file, tasks and the tick in-process. On Cloud
/// Run, environment variables select the shared backends and the service's role:
///
/// * `ELLMENDER_STATE_BUCKET`: Cloud Storage bucket for the state store;
/// * `ELLMENDER_TASKS_QUEUE`, `ELLMENDER_TASKS_URL`, `ELLMENDER_TASKS_SERVICE_ACCOUNT`: Cloud
///   Tasks queue, the private tasks service's URL, and the identity tasks are sent with;
/// * `ELLMENDER_FEDERATION_SERVICE_ACCOUNT`, `ELLMENDER_FEDERATION_SUBJECT`: email and unique id of
///   the identity that funders' clouds trust (`federation.rs`); unset: funders can only use keys;
/// * `ELLMENDER_ROLE`: `http` (public endpoints) or `tasks` (`POST /task`, reachable only
///   through Cloud Run IAM); unset: both, plus an in-process tick;
/// * `PORT`: set by Cloud Run.
async fn serve(config: PathBuf) -> Result<()> {
    let cfg = config::Config::load(&config)?;
    let secrets = cfg.secrets_from_files()?;
    let http = http_client()?;
    let google = Arc::new(google::Google::new(http.clone()));
    let store = match std::env::var("ELLMENDER_STATE_BUCKET") {
        Ok(bucket) => store::Store::Gcs(store::GcsStore::new(google.clone(), bucket)?),
        Err(_) => store::Store::File(store::FileStore::open(cfg.state_dir.join("state.json"))?),
    };
    let dispatcher = match std::env::var("ELLMENDER_TASKS_QUEUE") {
        Ok(queue) => {
            let env = |k: &str| std::env::var(k).with_context(|| format!("{k} is not set"));
            let base = env("ELLMENDER_TASKS_URL")?.trim_end_matches('/').to_string();
            tasks::Dispatcher::CloudTasks {
                google: google.clone(),
                queue,
                url: format!("{base}/task"),
                audience: base,
                service_account: env("ELLMENDER_TASKS_SERVICE_ACCOUNT")?,
            }
        }
        Err(_) => tasks::Dispatcher::Local,
    };
    let listen = match std::env::var("PORT") {
        Ok(port) => format!("0.0.0.0:{port}"),
        Err(_) => cfg.listen.clone(),
    };
    let role = std::env::var("ELLMENDER_ROLE").unwrap_or_default();
    let local = matches!(dispatcher, tasks::Dispatcher::Local);
    let state = build_state(cfg, secrets, http, store, dispatcher, None, federation::Federation::google_from_env(google)?)?;
    let app = match role.as_str() {
        "http" => router(state),
        "tasks" => tasks_router(state),
        "" => {
            if local {
                let st = state.clone();
                tokio::spawn(async move {
                    let mut every = tokio::time::interval(std::time::Duration::from_secs(60));
                    loop {
                        every.tick().await;
                        if let Err(e) = tasks::run_queued(&st, tasks::Queued { id: None, task: tasks::Task::Tick }, None).await {
                            tracing::warn!("tick failed: {e:#}");
                        }
                    }
                });
            }
            router(state.clone()).merge(tasks_router(state))
        }
        other => anyhow::bail!("unknown ELLMENDER_ROLE {other:?}"),
    };
    let listener = tokio::net::TcpListener::bind(&listen).await?;
    tracing::info!(role = %role, "listening on {listen}");
    axum::serve(listener, app.into_make_service_with_connect_info::<std::net::SocketAddr>()).await?;
    Ok(())
}

/// The private tasks endpoint (Cloud Run: only Cloud Tasks and Cloud Scheduler may invoke the
/// service). Runs the task to completion before answering.
fn tasks_router(state: Arc<state::AppState>) -> axum::Router {
    axum::Router::new()
        .route(
            "/task",
            post(|axum::extract::State(st): axum::extract::State<Arc<state::AppState>>, headers: axum::http::HeaderMap, axum::Json(task): axum::Json<tasks::Queued>| async move {
                // From Cloud Tasks; it includes attempts that did not get here.
                let retries = headers.get("x-cloudtasks-taskretrycount").and_then(|v| v.to_str().ok()?.parse().ok());
                match tasks::run_queued(&st, task, retries).await {
                    Ok(()) => axum::http::StatusCode::OK,
                    Err(e) => {
                        tracing::warn!("task failed: {e:#}");
                        axum::http::StatusCode::INTERNAL_SERVER_ERROR
                    }
                }
            }),
        )
        .with_state(state)
}

/// Lambda mode. One deployment package, two functions:
///
/// * `ELLMENDER_ROLE=http`: the function URL (webhooks, grants, worker API) via `lambda_http`.
/// * `ELLMENDER_ROLE=tasks`: asynchronous tasks and the EventBridge Scheduler tick.
///
/// Configuration: `ELLMENDER_CONFIG_PARAMETER` (SSM parameter with the TOML configuration),
/// `ELLMENDER_SECRETS_ARN` (Secrets Manager JSON with the three secrets), `ELLMENDER_TABLE`
/// (DynamoDB table) and `ELLMENDER_TASKS_FUNCTION` (name of the tasks function). Optional:
/// `ELLMENDER_FEDERATION_ROLE` and `ELLMENDER_FEDERATION_ISSUER` (`federation.rs`).
async fn lambda_main() -> Result<()> {
    let env = |k: &str| std::env::var(k).with_context(|| format!("{k} is not set"));
    let http = http_client()?;
    let aws = aws::Aws::new(http.clone());
    // Outside AWS (tests, other hosts speaking the Lambda runtime API) the configuration, secrets
    // and state can come from files instead.
    let (cfg, secrets) = match std::env::var("ELLMENDER_CONFIG_FILE") {
        Ok(path) => {
            let cfg = config::Config::load(std::path::Path::new(&path))?;
            let secrets = cfg.secrets_from_files()?;
            (cfg, secrets)
        }
        Err(_) => (
            config::Config::parse(&aws.parameter(&env("ELLMENDER_CONFIG_PARAMETER")?).await.context("loading configuration")?)?,
            config::Secrets::from_json(&aws.secret_string(&env("ELLMENDER_SECRETS_ARN")?).await.context("loading secrets")?)?,
        ),
    };
    let store = match std::env::var("ELLMENDER_TABLE") {
        Ok(table) => store::Store::Dynamo(store::DynamoStore::new(aws.clone(), table)),
        Err(_) => store::Store::File(store::FileStore::open(cfg.state_dir.join("state.json"))?),
    };
    let dispatcher = match std::env::var("ELLMENDER_TASKS_FUNCTION") {
        Ok(function) => tasks::Dispatcher::Lambda { function },
        Err(_) => tasks::Dispatcher::Local,
    };
    let state = build_state(cfg, secrets, http, store, dispatcher, Some(aws), federation::Federation::aws_from_env())?;
    match env("ELLMENDER_ROLE")?.as_str() {
        "http" => lambda_http::run(router(state)).await.map_err(|e| anyhow::anyhow!("{e}")),
        "tasks" => lambda_runtime::run(lambda_runtime::service_fn(move |ev: lambda_runtime::LambdaEvent<serde_json::Value>| {
            let st = state.clone();
            async move {
                let task: tasks::Queued = serde_json::from_value(ev.payload)?;
                tasks::run_queued(&st, task, None).await.map_err(|e| lambda_runtime::Error::from(format!("{e:#}")))
            }
        }))
        .await
        .map_err(|e| anyhow::anyhow!("{e}")),
        other => anyhow::bail!("unknown ELLMENDER_ROLE {other:?}"),
    }
}

/// CORS: only pages of `origin` may call these routes from a browser.
async fn cors(origin: String, req: axum::extract::Request, next: axum::middleware::Next) -> axum::response::Response {
    use axum::http::{header, HeaderValue, Method, StatusCode};
    use axum::response::IntoResponse;
    let allowed = req.headers().get(header::ORIGIN).and_then(|v| v.to_str().ok()) == Some(origin.as_str());
    let mut resp = if req.method() == Method::OPTIONS {
        StatusCode::NO_CONTENT.into_response()
    } else {
        next.run(req).await
    };
    if allowed {
        let h = resp.headers_mut();
        if let Ok(v) = HeaderValue::from_str(&origin) {
            h.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, v);
        }
        h.insert(header::ACCESS_CONTROL_ALLOW_METHODS, HeaderValue::from_static("POST, DELETE"));
        h.insert(header::ACCESS_CONTROL_ALLOW_HEADERS, HeaderValue::from_static("content-type, authorization"));
        h.insert(header::ACCESS_CONTROL_MAX_AGE, HeaderValue::from_static("600"));
        h.insert(header::VARY, HeaderValue::from_static("origin"));
    }
    resp
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_funding_page_contains_its_data() {
        let (key, policy) = (serde_json::json!({"kid": "k"}), serde_json::json!({"viewer_url": "</script><b>"}));
        let html = funding_html(&key, &policy);
        let data = html.split_once(r#"id="boot">"#).unwrap().1.split_once("</script>").unwrap().0;
        assert_eq!(serde_json::from_str::<serde_json::Value>(data).unwrap(), serde_json::json!({"key": key, "policy": policy}));
        assert!(!html.contains("__SUPERVISOR_ORIGIN__"));
    }
}
