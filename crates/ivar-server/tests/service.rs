//! The core service end to end through its HTTP API.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use http_body_util::BodyExt;
use ivar_contracts::sign::{sign_policy, KeyPair, Keyring};
use ivar_core::policy::spec_default_policy;
use ivar_server::responders::Responders;
use ivar_server::state::{AppState, StartOptions};
use ivar_server::store::FileEvidenceStore;
use serde_json::{json, Value};
use std::sync::Arc;
use tower::ServiceExt;

struct Fixture {
    state: Arc<AppState>,
    policy_key: KeyPair,
    _dir: tempfile::TempDir,
}

fn bundle(version: u64, keys: &[&KeyPair], enforce: bool) -> String {
    let mut p = spec_default_policy(0);
    p.version = version;
    p.policy_version = format!("test-{version}");
    p.expires_at = i64::MAX / 2;
    if enforce {
        p.settings.insert("detection_mode".into(), json!("enforce"));
    }
    B64.encode(sign_policy(&p, keys).unwrap().to_archive().unwrap())
}

fn fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let state = start(dir.path());
    Fixture { state, policy_key: KeyPair::ed25519_from_seed("policy-1", [1; 32]), _dir: dir }
}

/// A core over `dir`, configured with policy version 1.
fn start(dir: &std::path::Path) -> Arc<AppState> {
    start_with(dir, 0)
}

fn start_with(dir: &std::path::Path, replay_max_records: u64) -> Arc<AppState> {
    let policy_key = KeyPair::ed25519_from_seed("policy-1", [1; 32]);
    let evidence_key = KeyPair::ed25519_from_seed("evidence-0", [2; 32]);
    let action_key = KeyPair::ed25519_from_seed("action-0", [3; 32]);
    let mut ring = Keyring::default();
    ring.add(policy_key.public(), &["policy"]);
    ring.add(evidence_key.public(), &["evidence"]);
    AppState::start(StartOptions {
        evidence: FileEvidenceStore::open(&dir.join("evidence.jsonl")).unwrap(),
        policy_archive_b64: bundle(1, &[&policy_key], true),
        keyring: ring,
        evidence_key,
        redaction_key: vec![7; 16],
        public_url: "https://ivar.test".into(),
        expected_layers: vec!["edge".into(), "app_sdk".into()],
        sinks: vec![],
        responders: Responders::empty(action_key),
        shard: 0,
        shards: 1,
        policy_dir: Some(dir.join("policies")),
        access: Default::default(),
        replay_max_records,
    })
    .unwrap()
}

async fn call(f: &Fixture, method: &str, uri: &str, body: Value, operator: Option<&str>) -> (StatusCode, Value) {
    let mut req = Request::builder().method(method).uri(uri).header("content-type", "application/json");
    if let Some(roles) = operator {
        req = req.header("x-ivar-operator", "alice").header("x-ivar-roles", roles).header("x-ivar-hardware-2fa", "true");
    }
    let body = if body.is_string() { Body::from(body.as_str().unwrap().to_string()) } else { Body::from(body.to_string()) };
    let res = ivar_server::http::router(f.state.clone()).oneshot(req.body(body).unwrap()).await.unwrap();
    let status = res.status();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::String(String::from_utf8_lossy(&bytes).to_string())))
}

#[tokio::test]
async fn an_operator_lifts_a_block_and_every_sensor_hears_it() {
    let f = fixture();
    let decoy = json!({"activity_name": "http.request", "src_endpoint": {"ip": "203.0.113.77"}, "http_request": {"http_method": "GET", "url_path": "/.env.backup"}, "http_response": {"code": 404}, "ivar": {"sensor_id": "sdk-1", "sensor_type": "app_sdk", "sensor_seq": 1}});
    call(&f, "POST", "/v1/events", json!({"sensor_id": "sdk-1", "events": [decoy]}), None).await;
    let (s, standing) = call(&f, "GET", "/v1/verdicts/standing", json!(null), Some("analyst")).await;
    assert_eq!(s, StatusCode::OK);
    assert!(standing.as_array().unwrap().iter().any(|e| e["entity"] == "ip:203.0.113.77"), "{standing}");

    let (s, _) = call(&f, "POST", "/v1/verdicts/lift", json!({"entity": "ip:203.0.113.77", "reason": "pen test from our office"}), Some("analyst")).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "an analyst may read but not lift");
    let (s, _) = call(&f, "POST", "/v1/verdicts/lift", json!({"entity": "ip:203.0.113.77"}), Some("incident_lead")).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "a lift needs a reason");
    let (s, body) = call(&f, "POST", "/v1/verdicts/lift", json!({"entity": "ip:203.0.113.77", "reason": "pen test from our office"}), Some("incident_lead")).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    assert_eq!(body["verdict"]["decision"], "allow");

    let (_, standing) = call(&f, "GET", "/v1/verdicts/standing", json!(null), Some("analyst")).await;
    assert!(!standing.as_array().unwrap().iter().any(|e| e["entity"] == "ip:203.0.113.77"), "nothing stands after the lift");
    let feed = f.state.inner.lock().unwrap().feed.since(0, ivar_server::state::now_ms());
    assert!(feed.iter().any(|v| v.decision == "allow" && v.entity.as_ref().map(|e| e.id.as_str()) == Some("203.0.113.77")), "the lift goes out on the feed");
    let (s, _) = call(&f, "POST", "/v1/verdicts/lift", json!({"entity": "ip:203.0.113.77", "reason": "again"}), Some("incident_lead")).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn open_incidents_survive_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let id = {
        let f = Fixture { state: start(dir.path()), policy_key: KeyPair::ed25519_from_seed("policy-1", [1; 32]), _dir: tempfile::tempdir().unwrap() };
        let tool_call = json!({"activity_name": "ai.tool_call", "actor": {"user": {"uid": "support-bot", "type": "agent"}}, "ivar": {"sensor_id": "aigw-1", "sensor_type": "ai_gateway", "sensor_seq": 1, "attributes": {"tool": "export_all_customers"}}});
        call(&f, "POST", "/v1/events", json!({"sensor_id": "aigw-1", "events": [tool_call]}), None).await;
        f.state.tick();
        let (_, incidents) = call(&f, "GET", "/v1/incidents", json!(null), Some("analyst")).await;
        incidents[0]["incident_id"].as_str().unwrap().to_string()
    };
    let f = Fixture { state: start(dir.path()), policy_key: KeyPair::ed25519_from_seed("policy-1", [1; 32]), _dir: tempfile::tempdir().unwrap() };
    let (_, incidents) = call(&f, "GET", "/v1/incidents", json!(null), Some("analyst")).await;
    assert_eq!(incidents[0]["incident_id"], id.as_str(), "the restarted shard still has the incident: {incidents}");
}

#[tokio::test]
async fn a_replay_too_large_for_the_shard_is_refused_not_attempted() {
    let dir = tempfile::tempdir().unwrap();
    let f = Fixture { state: start_with(dir.path(), 1), policy_key: KeyPair::ed25519_from_seed("policy-1", [1; 32]), _dir: dir };
    let tool_call = json!({"activity_name": "ai.tool_call", "actor": {"user": {"uid": "support-bot", "type": "agent"}}, "ivar": {"sensor_id": "aigw-1", "sensor_type": "ai_gateway", "sensor_seq": 1, "attributes": {"tool": "export_all_customers"}}});
    call(&f, "POST", "/v1/events", json!({"sensor_id": "aigw-1", "events": [tool_call]}), None).await;
    let (_, incidents) = call(&f, "GET", "/v1/incidents", json!(null), Some("analyst")).await;
    let id = incidents[0]["incident_id"].as_str().unwrap().to_string();
    let (s, body) = call(&f, "GET", &format!("/v1/incidents/{id}/replay"), json!(null), Some("analyst")).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert!(body["error"].as_str().unwrap().contains("replay_max_records"));
}

#[tokio::test]
async fn ingest_incident_replay_and_operator_rules() {
    let f = fixture();
    let tool_call = json!({"activity_name": "ai.tool_call", "actor": {"user": {"uid": "support-bot", "type": "agent"}}, "ivar": {"sensor_id": "aigw-1", "sensor_type": "ai_gateway", "sensor_seq": 1, "attributes": {"tool": "export_all_customers"}}});
    let (s, ack) = call(&f, "POST", "/v1/events", json!({"sensor_id": "aigw-1", "events": [tool_call]}), None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(ack["verdicts"][0]["decision"], "contain");

    let falco = r#"{"hostname":"node-1","priority":"Critical","rule":"Terminal shell in container","time":"2026-11-19T02:15:00Z","output_fields":{"proc.name":"sh","proc.pname":"php-fpm","proc.pid":42}}"#;
    let (s, ack) = call(&f, "POST", "/v1/adapters/falco", json!(falco), None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(ack["accepted"], 1);

    let (s, _) = call(&f, "GET", "/v1/incidents", json!(null), None).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED, "operator identity required");
    let (s, incidents) = call(&f, "GET", "/v1/incidents", json!(null), Some("analyst")).await;
    assert_eq!(s, StatusCode::OK);
    let id = incidents[0]["incident_id"].as_str().unwrap().to_string();

    let (s, bundle) = call(&f, "GET", &format!("/v1/incidents/{id}/replay"), json!(null), Some("analyst")).await;
    assert_eq!(s, StatusCode::OK, "{bundle}");
    assert_eq!(bundle["re_execution"]["matched"], true);
    assert_eq!(bundle["signature"]["key_id"], "evidence-0", "served replays are signed by the shard (section 13)");
    let mut ring = Keyring::default();
    ring.add(KeyPair::ed25519_from_seed("evidence-0", [2; 32]).public(), &["evidence", "replay"]);
    let parsed: ivar_contracts::ReplayBundle = serde_json::from_value(bundle.clone()).unwrap();
    ivar_replay::reverify_bundle(&parsed, Some(&ring), &[7; 16]).expect("a partner re verifies the served bundle");
    assert!(bundle["frames"].as_array().unwrap().iter().all(|fr| !fr["evidence_ids"].as_array().unwrap().is_empty() || fr["kind"] == "gap"));

    let (s, _) = call(&f, "POST", "/v1/policy", json!(bundle_forged()), Some("analyst")).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "analysts may not change policy");
}

fn bundle_forged() -> String {
    bundle(2, &[&KeyPair::ed25519_from_seed("policy-1", [9; 32])], true)
}

#[tokio::test]
async fn policy_updates_are_verified_and_rollback_refused() {
    let f = fixture();
    let (s, r) = call(&f, "POST", "/v1/policy", json!(bundle_forged()), Some("incident_lead")).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{r}");
    let (s, r) = call(&f, "POST", "/v1/policy", json!(bundle(3, &[&f.policy_key], true)), Some("incident_lead")).await;
    assert_eq!(s, StatusCode::OK, "{r}");
    let (s, _) = call(&f, "POST", "/v1/policy", json!(bundle(2, &[&f.policy_key], true)), Some("incident_lead")).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "rollback");
    let (s, b) = call(&f, "GET", "/v1/policy/bundle?have=1", json!(null), None).await;
    assert_eq!(s, StatusCode::OK);
    assert!(b.as_str().unwrap().len() > 100);
    let (s, _) = call(&f, "GET", "/metrics", json!(null), None).await;
    assert_eq!(s, StatusCode::OK);
}

#[tokio::test]
async fn sink_reports_open_incidents() {
    let f = fixture();
    let (s, r) = call(&f, "POST", "/v1/sink-decisions", json!({"subject": {"type": "session", "id": "ses_1", "role": 1}, "decision": {"outcome": {"outcome": "refused", "reason": "no intent chain"}, "open_incident": true}}), None).await;
    assert_eq!(s, StatusCode::OK);
    assert!(r["incident"].is_string());
}

#[tokio::test]
async fn a_restart_resumes_at_the_newest_applied_policy() {
    let dir = tempfile::tempdir().unwrap();
    let key = KeyPair::ed25519_from_seed("policy-1", [1; 32]);
    {
        let state = start(dir.path());
        assert_eq!(state.update_policy(&bundle(2, &[&key], true)).unwrap(), 2);
    }
    // The config still names version 1; the core must not fall back to it.
    let restarted = start(dir.path());
    assert_eq!(restarted.inner.lock().unwrap().core.policy().version, 2);
    assert!(restarted.update_policy(&bundle(1, &[&key], true)).is_err(), "rollback still refused");
}
