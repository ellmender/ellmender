//! What happens when a task, a report or an attestation is interrupted and repeated, against a
//! stand-in for GitHub that fails at chosen requests.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::Json;
use base64::Engine;
use ellmender_core::compute::Role;
use ellmender_core::envelope::{ThreadKind, ThreadRef};
use ellmender_core::now_unix;
use ellmender_core::protocol::{Evidence, Hello, JobSpec, OrgAction, Report, ReportAck, ReportKind, SealedRequest};
use ellmender_core::seal::{Direction, Session, WorkerKey};
use serde_json::{json, Value};

use crate::state::{AppState, BookedReport};
use crate::store::Expect;
use crate::tasks::{run_queued, Queued, Task, MAX_ATTEMPTS};
use crate::webhook::Post;
use crate::{grants, jobs, worker_api};

#[derive(Default)]
struct GitHub {
    files: HashMap<String, String>,
    comments: Vec<String>,
    archived: usize,
    /// The bodies of the requests for tokens.
    tokens: Vec<Value>,
    /// The next request with this method whose path contains this text fails; if the flag is set,
    /// after it took effect.
    fail: Option<(&'static str, &'static str, bool)>,
}

type Shared = Arc<Mutex<GitHub>>;

async fn answer(State(gh): State<Shared>, req: Request) -> (StatusCode, Json<Value>) {
    let (method, path) = (req.method().to_string(), req.uri().path().to_string());
    let body = axum::body::to_bytes(req.into_body(), usize::MAX).await.unwrap();
    let body: Value = serde_json::from_slice(&body).unwrap_or_default();
    let mut gh = gh.lock().unwrap();
    let fails = gh.fail.filter(|(m, p, _)| *m == method && path.contains(p)).map(|(_, _, after)| after);
    let error = (StatusCode::BAD_GATEWAY, Json(json!({})));
    if fails.is_some() {
        gh.fail = None;
    }
    if fails == Some(false) {
        return error;
    }
    let b64 = base64::engine::general_purpose::STANDARD;
    let (status, reply) = match (method.as_str(), path.as_str()) {
        (_, p) if p.ends_with("/installation") => (200, json!({"id": 1})),
        (_, p) if p.ends_with("/access_tokens") => {
            gh.tokens.push(body);
            (201, json!({"token": "t", "expires_at": "2099-01-01T00:00:00Z"}))
        }
        ("GET", p) if p.ends_with("/repos") => (200, json!([{"name": "foo", "archived": false}])),
        ("GET", p) if p.ends_with("/comments") => {
            let list = gh.comments.iter().enumerate();
            (200, list.map(|(i, c)| json!({"id": i, "body": c, "user": {"login": "x"}, "created_at": "2026-12-26T00:00:00Z"})).collect())
        }
        ("POST", p) if p.ends_with("/comments") => {
            gh.comments.push(body["body"].as_str().unwrap().into());
            (201, json!({}))
        }
        ("GET", p) if p.contains("/issues/") => (200, json!({"html_url": "https://github.com/o/r/issues/1", "title": "t", "user": {"login": "alice"}, "body": "b"})),
        ("GET", p) if p.contains("/contents/") => match gh.files.get(p) {
            Some(text) => (200, json!({"content": b64.encode(text), "sha": "s"})),
            None => (404, json!({})),
        },
        ("PUT", p) if p.contains("/contents/") => {
            if gh.files.contains_key(p) && body["sha"].is_null() {
                (422, json!({}))
            } else {
                gh.files.insert(p.into(), String::from_utf8(b64.decode(body["content"].as_str().unwrap()).unwrap()).unwrap());
                (200, json!({}))
            }
        }
        ("PATCH", _) => {
            gh.archived += 1;
            (200, json!({}))
        }
        _ => (404, json!({})),
    };
    if fails == Some(true) {
        return error;
    }
    (StatusCode::from_u16(status).unwrap(), Json(reply))
}

struct Setup {
    state: Arc<AppState>,
    github: Shared,
    path: std::path::PathBuf,
}

impl Drop for Setup {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// A supervisor that launches no VMs, with one grant for alice.
async fn setup() -> Setup {
    let github = Shared::default();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api = format!("http://{}", listener.local_addr().unwrap());
    let app = axum::Router::new().fallback(answer).with_state(github.clone());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let path = std::env::temp_dir().join(format!("ellmender-retry-{}.json", hex::encode(rand::random::<[u8; 8]>())));
    let mut state = jobs::store_tests::test_state(path.clone());
    let s = Arc::get_mut(&mut state).unwrap();
    s.app.api = api;
    s.cfg.insecure_dev_mode = true;
    s.cfg.worker.aws_amis.insert("us-east-1".into(), "ami-1".into());
    let env = grants::tests::envelope_for(&state.key, "alice", &"a".repeat(32), now_unix() - 10, now_unix() + 86_400);
    let mut grant = grants::tests::grant(&state.key, &env);
    let aws = grant.secret.aws.as_mut().unwrap();
    (aws.access_key_id, aws.secret_access_key) = ("AKIAIOSFODNN7EXAMPLE".into(), "s".repeat(40));
    let env = ellmender_core::envelope::seal(&state.key.public(), grant.header.clone(), &grant.secret).unwrap();
    state.grants().insert(&env, grants::tests::grant(&state.key, &env)).await.unwrap();
    Setup { state, github, path }
}

fn mention(state: &AppState) -> Queued {
    let post = Post {
        repo: format!("{}/foo", state.cfg.org),
        repo_is_public: true,
        thread: ThreadRef { kind: ThreadKind::Issue, number: 1 },
        author: "alice".into(),
        author_is_bot: false,
        body: format!("{} please", state.cfg.mention),
        opening: false,
        comment_id: Some("7".into()),
    };
    Queued { id: Some("task".into()), task: Task::Post { post } }
}

#[tokio::test]
async fn an_interrupted_start_is_continued_as_the_same_job() {
    // Every request that a start makes and that changes something, or that it depends on.
    for fail in [
        ("GET", "/issues/1", false),
        ("GET", "/takedowns/", false),
        ("PUT", "/record.md", false),
        ("PUT", "/record.md", true),
        ("PUT", "/ledger/", true),
        ("POST", "/comments", false),
        ("POST", "/comments", true),
    ] {
        let s = setup().await;
        s.github.lock().unwrap().fail = Some(fail);
        let first = run_queued(&s.state, mention(&s.state), None).await;
        if s.github.lock().unwrap().fail.is_some() {
            panic!("{fail:?} was never requested");
        }
        let before = jobs::list(&s.state).await.unwrap();
        if first.is_err() {
            run_queued(&s.state, mention(&s.state), None).await.unwrap();
        }
        let after = jobs::list(&s.state).await.unwrap();
        assert_eq!(after.len(), 1, "{fail:?}");
        if let Some(job) = before.first() {
            assert_eq!((&job.id, &job.prompt), (&after[0].id, &after[0].prompt), "{fail:?}");
        }
        let gh = s.github.lock().unwrap();
        assert_eq!(gh.comments.len(), 1, "{fail:?}: {:?}", gh.comments);
        assert!(gh.comments[0].starts_with("Working on this"), "{fail:?}: {:?}", gh.comments);
        let ledger = gh.files.iter().find(|(p, _)| p.contains("/ledger/")).unwrap().1;
        assert_eq!(ledger.matches(&after[0].id).count(), 1, "{fail:?}");
        assert_eq!(ledger.matches(&after[0].audit_dir).count(), 1, "{fail:?}");
        let records: Vec<_> = gh.files.iter().filter(|(p, _)| p.ends_with("/record.md")).collect();
        assert!(records.len() == 1 && records[0].1.contains(&after[0].id), "{fail:?}");
        assert!(records[0].1.contains(&format!("/grants/{}.md)", after[0].header.grant_id)), "{}", records[0].1);
    }
}

#[tokio::test]
async fn a_finished_task_is_not_repeated_and_the_last_attempt_explains() {
    let s = setup().await;
    run_queued(&s.state, mention(&s.state), None).await.unwrap();
    run_queued(&s.state, mention(&s.state), Some(1)).await.unwrap();
    let comments = s.github.lock().unwrap().comments.clone();
    assert_eq!((jobs::list(&s.state).await.unwrap().len(), comments.len()), (1, 1), "{comments:?}");

    // Another mention in the thread is refused at once.
    let other = Queued { id: Some("other".into()), ..mention(&s.state) };
    run_queued(&s.state, other, None).await.unwrap();
    assert!(s.github.lock().unwrap().comments[1].contains("already working on this thread"));

    // What keeps failing is reported by the last attempt, which also releases the thread.
    let s = setup().await;
    for number in 1..=MAX_ATTEMPTS {
        s.github.lock().unwrap().fail = Some(("GET", "/takedowns/", false));
        assert_eq!(run_queued(&s.state, mention(&s.state), None).await.is_ok(), number == MAX_ATTEMPTS);
    }
    let comments = s.github.lock().unwrap().comments.clone();
    assert!(comments.len() == 1 && comments[0].contains("could not start"), "{comments:?}");
    assert!(s.state.store.query("thread").await.unwrap().is_empty());

    // Attempts that never got here count too.
    let s = setup().await;
    s.github.lock().unwrap().fail = Some(("PUT", "/record.md", false));
    run_queued(&s.state, mention(&s.state), Some(MAX_ATTEMPTS - 1)).await.unwrap();
    assert!(jobs::list(&s.state).await.unwrap().is_empty());
    assert!(s.github.lock().unwrap().comments[0].contains("could not start"));
}

/// The state of a job whose proxy has attested, and the worker's end of the channel.
async fn attested(s: &Setup) -> (String, WorkerKey, Session) {
    run_queued(&s.state, mention(&s.state), None).await.unwrap();
    let id = jobs::list(&s.state).await.unwrap()[0].id.clone();
    let key = WorkerKey::generate();
    let (session, _) = hello(s, &id, &key).await.unwrap();
    (id, key, session)
}

async fn hello(s: &Setup, id: &str, key: &WorkerKey) -> Result<(Session, JobSpec), (StatusCode, String)> {
    let hello = Hello {
        job_id: id.into(),
        role: Role::Proxy,
        address: None,
        worker_pk: base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(key.public()),
        evidence: Evidence::InsecureDev,
        constitution_sha256: "c".into(),
        reviewer_prompt_sha256: "r".into(),
    };
    let Json(r) = worker_api::hello(State(s.state.clone()), Json(hello)).await?;
    let session = key.accept(&r.supervisor_epk).unwrap();
    let spec = session.open_json(Direction::SupervisorToWorker, id, &r.job).unwrap();
    Ok((session, spec))
}

#[tokio::test]
async fn only_the_same_proxy_can_attest_again() {
    let s = setup().await;
    let (id, key, first) = attested(&s).await;
    let (again, spec) = hello(&s, &id, &key).await.unwrap();
    assert_eq!(spec.attempt, 1);
    // Both answers are for the same channel, whichever arrives.
    let sealed = first.seal_json(Direction::WorkerToSupervisor, &id, &1).unwrap();
    assert_eq!(again.open_json::<u32>(Direction::WorkerToSupervisor, &id, &sealed).unwrap(), 1);
    assert_eq!(hello(&s, &id, &WorkerKey::generate()).await.unwrap_err().0, StatusCode::FORBIDDEN);
    // When something else fails, the worker is asked to try again.
    s.github.lock().unwrap().fail = Some(("GET", "/repos", false));
    assert_eq!(hello(&s, &id, &key).await.unwrap_err().0, StatusCode::SERVICE_UNAVAILABLE);
}

/// Anyone can boot the public AMI with a job's id, so the evidence must name the launched instance.
#[tokio::test]
async fn an_aws_worker_must_wait_until_its_instance_is_known() {
    use ellmender_core::compute::InstanceHandle;
    let mut s = setup().await;
    let program = serde_json::json!({"version": "1", "url": "https://example.com/w", "sha256": "a".repeat(64)});
    let program: ellmender_core::compute::WorkerProgram = serde_json::from_value(program).unwrap();
    let cfg = &mut Arc::get_mut(&mut s.state).unwrap().cfg;
    cfg.aws_attestation = Some(serde_json::from_value(serde_json::json!({"reference_measurements": []})).unwrap());
    cfg.worker.programs = vec![program.clone()];
    run_queued(&s.state, mention(&s.state), None).await.unwrap();
    let id = jobs::list(&s.state).await.unwrap()[0].id.clone();
    let aws = |id: &str| Some(InstanceHandle::Aws { region: "us-east-1".into(), instance_id: id.into() });
    let gcp = Some(InstanceHandle::Gcp { project: "p".into(), zone: "z".into(), name: "n".into() });
    for (role, own, other, status, message) in [
        // The other role's VM does not count. Without a record yet, the worker is asked to try again.
        (Role::Proxy, None, aws("i-2"), StatusCode::SERVICE_UNAVAILABLE, "not recorded yet"),
        (Role::Sandbox, None, aws("i-1"), StatusCode::SERVICE_UNAVAILABLE, "not recorded yet"),
        (Role::Proxy, gcp, None, StatusCode::FORBIDDEN, "not on AWS"),
        // Once it is known, the document is looked at.
        (Role::Proxy, aws("i-1"), None, StatusCode::FORBIDDEN, "CBOR"),
        (Role::Sandbox, aws("i-2"), None, StatusCode::FORBIDDEN, "CBOR"),
    ] {
        jobs::update(&s.state, &id, |j| {
            j.secret.compute = ellmender_core::policy::ComputeChoice::Aws;
            j.worker = Some(program.clone());
            (j.instance, j.sandbox.instance) =
                if role == Role::Proxy { (own.clone(), other.clone()) } else { (other.clone(), own.clone()) };
            true
        })
        .await
        .unwrap();
        let hello = Hello {
            job_id: id.clone(),
            role,
            address: Some("10.0.0.3:7411".into()),
            worker_pk: base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(WorkerKey::generate().public()),
            evidence: Evidence::AwsNitroTpm { document: String::new() },
            constitution_sha256: String::new(),
            reviewer_prompt_sha256: String::new(),
        };
        let e = worker_api::hello(State(s.state.clone()), Json(hello)).await.err().unwrap();
        assert!(e.0 == status && e.1.contains(message), "{}: {e:?}", role.name());
    }
}

#[tokio::test]
async fn runner_vms_exist_only_when_asked_for() {
    use ellmender_core::protocol::{RunnerReply, RunnerRequest, SandboxStatus, SealedRequest};
    let mut s = setup().await;
    Arc::get_mut(&mut s.state).unwrap().cfg.review_changes = true;
    run_queued(&s.state, mention(&s.state), None).await.unwrap();
    let id = jobs::list(&s.state).await.unwrap()[0].id.clone();
    let key = WorkerKey::generate();
    let (session, spec) = hello(&s, &id, &key).await.unwrap();
    assert_eq!(spec.review.unwrap().last_runner, 0);
    assert_eq!(jobs::list(&s.state).await.unwrap()[0].prompts.constitution, "c");

    // The proxy gets a runner VM when it asks, and not before.
    let runner = |key: &WorkerKey| Hello {
        job_id: id.clone(),
        role: Role::Runner,
        address: Some("10.0.0.3:7411".into()),
        worker_pk: base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(key.public()),
        evidence: Evidence::InsecureDev,
        constitution_sha256: String::new(),
        reviewer_prompt_sha256: String::new(),
    };
    let ask = |number, stop| {
        let body = session.seal_json(Direction::WorkerToSupervisor, &id, &RunnerRequest { number, stop, max_secs: 600 }).unwrap();
        let (state, request) = (s.state.clone(), SealedRequest { job_id: id.clone(), body });
        async {
            let Json(r) = worker_api::runner(State(state), Json(request)).await.map_err(|e| e.0)?;
            let reply: RunnerReply = session.open_json(Direction::SupervisorToWorker, &id, &r.body).unwrap();
            Ok::<SandboxStatus, StatusCode>(reply.vm)
        }
    };
    let vm = WorkerKey::generate();
    assert!(worker_api::hello(State(s.state.clone()), Json(runner(&vm))).await.is_err(), "not asked for");
    assert!(matches!(ask(1, false).await, Ok(SandboxStatus::Starting)));
    let _ = worker_api::hello(State(s.state.clone()), Json(runner(&vm))).await.unwrap();
    assert!(worker_api::hello(State(s.state.clone()), Json(runner(&WorkerKey::generate()))).await.is_err(), "taken");
    assert!(matches!(ask(1, false).await, Ok(SandboxStatus::Ready { number: 1, .. })));
    assert!(matches!(ask(1, true).await, Ok(SandboxStatus::Unavailable { .. })));
    assert!(worker_api::hello(State(s.state.clone()), Json(runner(&vm))).await.is_err(), "retired");
    assert!(ask(3, false).await.is_err());
}

#[tokio::test]
async fn jobs_can_only_propose_changes_to_the_source() {
    for (fork, offered) in [(None, false), (Some("missing"), false), (Some("Foo"), true)] {
        let mut s = setup().await;
        Arc::get_mut(&mut s.state).unwrap().cfg.source_fork = fork.map(str::to_owned);
        run_queued(&s.state, mention(&s.state), None).await.unwrap();
        let id = jobs::list(&s.state).await.unwrap()[0].id.clone();
        let (_, spec) = hello(&s, &id, &WorkerKey::generate()).await.unwrap();
        let source = spec.credentials.source.map(|a| (a.repo, a.fork));
        assert_eq!(source, offered.then(|| ("ellmender".into(), "foo".into())), "{fork:?}");
        let gh = s.github.lock().unwrap();
        // Tokens without restrictions are the supervisor's own.
        let tokens: Vec<_> = gh.tokens.iter().filter(|t| t["repositories"].as_array().is_some_and(|r| r.contains(&json!("ellmender")))).collect();
        assert_eq!(tokens.len(), offered as usize, "{fork:?}");
        for t in tokens {
            assert_eq!(t["repositories"], json!(["ellmender"]));
            assert_eq!(t["permissions"]["contents"], "read");
            for absent in ["workflows", "administration"] {
                assert!(t["permissions"][absent].is_null(), "{absent}");
            }
        }
    }
}

#[tokio::test]
async fn a_repeated_report_is_answered_but_not_acted_on() {
    let s = setup().await;
    let (id, _, session) = attested(&s).await;
    let report = |number| {
        let action = OrgAction::Archive { repo: "foo".into(), rationale: "r".into() };
        let report = Report { number, kind: ReportKind::Progress, usage: Default::default(), org_actions: vec![action], summary: String::new() };
        let body = session.seal_json(Direction::WorkerToSupervisor, &id, &report).unwrap();
        let (state, id, session) = (s.state.clone(), id.clone(), session.clone());
        async move {
            let Json(r) = worker_api::report(State(state), Json(SealedRequest { job_id: id.clone(), body })).await.map_err(|e| e.0)?;
            Ok::<ReportAck, StatusCode>(session.open_json(Direction::SupervisorToWorker, &id, &r.body).unwrap())
        }
    };
    let book = |at: i64| {
        let (state, id) = (s.state.clone(), id.clone());
        async move {
            let (mut job, version) = jobs::load(&state, &id).await.unwrap().unwrap();
            job.last_report = Some(BookedReport { number: 2, at, ack: None });
            assert!(jobs::save(&state, &job, Expect::Version(version)).await.unwrap());
        }
    };
    assert!(report(1).await.unwrap().org_action_results[0].ok);
    assert!(report(1).await.unwrap().org_action_results[0].ok);
    assert_eq!(s.github.lock().unwrap().archived, 1);
    // Its first try is still running, or was interrupted.
    book(now_unix()).await;
    assert_eq!(report(2).await.unwrap_err(), StatusCode::SERVICE_UNAVAILABLE);
    book(now_unix() - 1000).await;
    let result = &report(2).await.unwrap().org_action_results[0];
    assert!(!result.ok && result.detail.contains("may or may not"));
    assert_eq!(report(1).await.unwrap_err(), StatusCode::FORBIDDEN, "late");
    assert_eq!(s.github.lock().unwrap().archived, 1);
    // Older workers do not number their reports.
    report(0).await.unwrap();
    report(0).await.unwrap();
    assert_eq!(s.github.lock().unwrap().archived, 3);
}

#[tokio::test]
async fn the_requester_can_choose_the_grant() {
    let ask = |s: &Setup, text: &str| {
        let mut q = mention(&s.state);
        let Task::Post { post } = &mut q.task else { unreachable!() };
        post.body = format!("{} {text}", s.state.cfg.mention);
        q
    };
    let (older, newer) = ("a".repeat(32), format!("{}b", "a".repeat(31)));
    // (what follows the mention, the grant that pays or what the refusal says)
    for (text, expected) in [
        ("please".to_string(), Ok(&newer)),
        (format!("grant={older} please"), Ok(&older)),
        (format!("grant={newer}"), Ok(&newer)),
        ("grant=aaaaaaaaaaaa".into(), Err("several of your grants")),
        ("grant=bbbbbbbbbbbb".into(), Err("you have no active grant")),
        ("grant=aaaaaaaaaaaa;machine=large".into(), Err("the only one is `grant`")),
    ] {
        let s = setup().await;
        let env = {
            let old = s.state.grants().get(&older).await.unwrap().unwrap();
            let mut header = old.header.clone();
            (header.grant_id, header.created_at) = (newer.clone(), header.created_at + 5);
            ellmender_core::envelope::seal(&s.state.key.public(), header, &old.secret).unwrap()
        };
        s.state.grants().insert(&env, grants::tests::grant(&s.state.key, &env)).await.unwrap();
        run_queued(&s.state, ask(&s, &text), None).await.unwrap();
        let jobs = jobs::list(&s.state).await.unwrap();
        let comments = s.github.lock().unwrap().comments.clone();
        assert_eq!(comments.len(), 1, "{text}: {comments:?}");
        match expected {
            Ok(id) => assert_eq!(&jobs[0].header.grant_id, id, "{text}"),
            Err(why) => {
                assert!(jobs.is_empty() && comments[0].contains(why), "{text}: {comments:?}");
                assert!(s.state.store.query("thread").await.unwrap().is_empty(), "{text}");
            }
        }
    }
}

#[tokio::test]
async fn no_other_grant_replaces_the_chosen_one() {
    let s = setup().await;
    let chosen = "c".repeat(32);
    let old = s.state.grants().get(&"a".repeat(32)).await.unwrap().unwrap();
    let mut header = old.header.clone();
    header.grant_id = chosen.clone();
    header.budget.max_llm_usd = 0.1;
    let env = ellmender_core::envelope::seal(&s.state.key.public(), header, &old.secret).unwrap();
    s.state.grants().insert(&env, grants::tests::grant(&s.state.key, &env)).await.unwrap();
    let mut q = mention(&s.state);
    let Task::Post { post } = &mut q.task else { unreachable!() };
    post.body = format!("{} grant={}", s.state.cfg.mention, &chosen[..12]);
    run_queued(&s.state, q, None).await.unwrap();
    assert!(jobs::list(&s.state).await.unwrap().is_empty());
    let comments = s.github.lock().unwrap().comments.clone();
    assert!(comments[0].contains("the grant that you chose cannot be used") && comments[0].contains("budget is used up"), "{comments:?}");
}
