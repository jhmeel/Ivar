//! Running IVAR in front of signed-in users: the preset, partial rule
//! overrides, intent chains declared by policy, and refused requests that
//! neither multiply evidence nor escalate.

use ivar_core::detect::vocabulary as v;
use ivar_core::detect::RuleCatalog;
use ivar_core::evidence::EvidenceStore;
use ivar_core::intent::{chain_for, IntentIssuer};
use ivar_core::policy::spec_default_policy;
use ivar_core::sensor::{ocsf_class as c, EventBuilder};
use ivar_core::{engine::CoreOptions, DecisionCore};
use serde_json::json;
use std::collections::BTreeMap;

fn policy() -> ivar_contracts::PolicyContent {
    let mut p = spec_default_policy(0);
    p.settings.insert("detection_mode".into(), json!("enforce"));
    p
}

#[test]
fn the_signed_in_preset_relaxes_browsing_limits_and_records_new_network_signals() {
    let mut p = policy();
    p.settings.insert("preset".into(), json!("signed_in"));
    let cat = RuleCatalog::from_policy(&p);
    assert_eq!(cat.param_u64("route_scan_burst", "distinct_routes", 0), 60);
    assert_eq!(cat.param_u64("object_enumeration", "distinct_objects", 0), 30);
    assert!(!cat.enforced("token_new_context"), "a new network is recorded, not enforced");
    assert!(!cat.enforced("new_device"));
    assert!(cat.enforced("auth_spray"), "attacks on the login stay enforced");
}

#[test]
fn a_partial_override_changes_only_what_it_names() {
    let mut p = policy();
    p.settings.insert("rule_overrides".into(), json!([{ "rule_id": "route_scan_burst", "params": { "distinct_routes": 45 } }, { "rule_id": "new_device", "enforce": false }]));
    let cat = RuleCatalog::from_policy(&p);
    assert_eq!(cat.param_u64("route_scan_burst", "distinct_routes", 0), 45);
    assert_eq!(cat.param_u64("route_scan_burst", "window_secs", 0), 300, "the other params are kept");
    assert!(!cat.enforced("new_device"));
    let default = RuleCatalog::from_policy(&policy());
    assert_eq!(cat.get("route_scan_burst").unwrap().confidence, default.get("route_scan_burst").unwrap().confidence);
}

#[test]
fn a_policy_can_declare_chains_for_its_own_actions_but_not_weaken_built_in_ones() {
    let mut p = policy();
    p.settings.insert("intent_chains".into(), json!({ "account_delete": ["admin_request", "second_approver", "delete"], "payout": ["anything"] }));
    let _core = DecisionCore::new(p, CoreOptions::default()).unwrap();
    assert_eq!(chain_for("account_delete").unwrap().steps, vec!["admin_request", "second_approver", "delete"]);
    assert_eq!(chain_for("payout").unwrap().steps.len(), 4, "built in chains keep their steps");
    let issuer = IntentIssuer::from_seed(&[9; 32]).unwrap();
    assert!(issuer.mint("i1", "account_delete", "ses_1", &BTreeMap::new(), 4_102_444_800_000).is_ok(), "a declared action can be minted");
}

#[test]
fn a_refused_request_under_a_standing_verdict_is_recorded_not_judged_again() {
    let mut core = DecisionCore::new(policy(), CoreOptions::default()).unwrap();
    let decoy = EventBuilder::new(c::HTTP_ACTIVITY, v::HTTP_REQUEST, 1_000, "sdk-1", "app_sdk", 1).src_ip("203.0.113.66").http("GET", "/.env.backup", &[], 404).build();
    let out = core.process(decoy, 1_000);
    let standing = out.verdicts.iter().find(|v| v.decision == "contain").expect("the decoy hit contains the source");

    let before = core.evidence().records().len();
    for k in 0..20u64 {
        let refused = EventBuilder::new(c::HTTP_ACTIVITY, v::HTTP_REQUEST, 2_000 + k as i64, "sdk-1", "app_sdk", 2 + k)
            .src_ip("203.0.113.66")
            .http("GET", "/.env.backup", &[], 403)
            .attr("refused_by", &standing.verdict_id)
            .build();
        let out = core.process(refused, 2_000 + k as i64);
        assert!(out.verdicts.is_empty() && out.findings.is_empty(), "no new judgement for a refused request");
    }
    assert_eq!(core.evidence().records().len() - before, 20, "one record per refused request, not seven");

    let outsider = EventBuilder::new(c::HTTP_ACTIVITY, v::HTTP_REQUEST, 3_000, "sdk-1", "app_sdk", 99).src_ip("198.51.100.1").http("GET", "/.env.backup", &[], 404).attr("refused_by", "vrd_FORGED").build();
    assert!(!core.process(outsider, 3_000).verdicts.is_empty(), "a refusal claimed without a standing verdict is judged as usual");
}

#[test]
fn extra_body_fields_follow_the_route_mode() {
    use ivar_core::declare::compile_openapi;
    let api = "openapi: 3.0.3\npaths:\n  /notes:\n    post:\n      x-ivar-extra-fields: allow\n      requestBody:\n        content:\n          application/json:\n            schema: { type: object, properties: { title: { type: string } } }\n  /profile:\n    patch:\n      requestBody:\n        content:\n          application/json:\n            schema: { type: object, additionalProperties: true, properties: { name: { type: string }, role: { type: string, x-ivar-privileged: true } } }\n  /settings:\n    patch:\n      requestBody:\n        content:\n          application/json:\n            schema: { type: object, properties: { theme: { type: string } } }\n";
    let mut p = policy();
    p.declared = compile_openapi("api.yaml", api).unwrap().to_value();
    let write = |path: &str, keys: &[&str], seq: u64| EventBuilder::new(c::HTTP_ACTIVITY, v::HTTP_REQUEST, 1_000 + seq as i64, "sdk-1", "app_sdk", seq).src_ip("198.51.100.9").user("u1", "human").http(if path == "/notes" { "POST" } else { "PATCH" }, path, keys, 200).build();
    let rules = |core: &mut DecisionCore, path: &str, keys: &[&str], seq: u64| core.process(write(path, keys, seq), 1_000 + seq as i64).findings.iter().map(|f| f.rule.clone()).collect::<Vec<_>>();

    let mut core = DecisionCore::new(p.clone(), CoreOptions::default()).unwrap();
    assert!(rules(&mut core, "/notes", &["title", "colour"], 1).is_empty(), "allow: an extra field is fine");
    assert!(rules(&mut core, "/profile", &["name", "nickname"], 2).is_empty(), "additionalProperties: true allows extras");
    assert_eq!(rules(&mut core, "/profile", &["role"], 3), vec!["privileged_field_write"], "privileged fields are still checked");
    assert_eq!(rules(&mut core, "/settings", &["theme", "font"], 4), vec!["mass_assignment"], "block is the default");

    p.settings.insert("extra_fields".into(), json!("record"));
    let mut core = DecisionCore::new(p, CoreOptions::default()).unwrap();
    let out = core.process(write("/settings", &["theme", "font"], 5), 1_005);
    assert!(out.findings.is_empty() && out.observe_only.iter().any(|f| f.rule == "undeclared_field"), "record: noted, never enforced");
}

#[test]
fn each_instance_owns_its_chains() {
    let with = |chains: serde_json::Value| {
        let mut p = policy();
        p.settings.insert("intent_chains".into(), chains);
        p
    };
    let first = DecisionCore::new(with(json!({ "refund_owned_a": ["request", "approve", "refund"] })), CoreOptions::default()).unwrap();
    let mut second = DecisionCore::new(with(json!({ "transfer_owned_b": ["request", "transfer"] })), CoreOptions::default()).unwrap();
    assert!(chain_for("refund_owned_a").is_some(), "a second instance does not replace the first one's chains");
    assert!(chain_for("transfer_owned_b").is_some());

    second.update_policy(policy(), 1_000).unwrap();
    assert!(chain_for("transfer_owned_b").is_none(), "a policy without intent_chains removes the chains it declared");
    assert!(chain_for("refund_owned_a").is_some(), "and leaves the other instance's alone");

    let owner = ivar_core::intent::ChainOwner::new();
    let errors = owner.register(&json!({ "intent_chains": { "refund_owned_a": ["request", "refund"] } }));
    assert!(errors.iter().any(|e| e.contains("another IVAR instance")), "a conflicting declaration is reported: {errors:?}");
    assert_eq!(chain_for("refund_owned_a").unwrap().steps.len(), 3, "the first declaration stays in force");

    drop(first);
    assert_eq!(chain_for("refund_owned_a").unwrap().steps.len(), 2, "once the first instance is gone, the other declaration applies");
    drop(owner);
    assert!(chain_for("refund_owned_a").is_none(), "a dropped instance leaves nothing behind");
}
