//! The decision core and the sensor local fast path.

use crate::err;
use ivar_contracts::{PolicyContent, SecurityEvent};
use ivar_core::engine::CoreOptions;
use ivar_core::sensor::{LocalDecision, SensorPolicy};
use ivar_core::DecisionCore;
use serde_json::json;
pub struct Core {
    inner: DecisionCore,
    redaction_key: Vec<u8>,
    /// The policy the core started under, and every one applied since by
    /// version, so a replay re-judges evidence under the policy in force then.
    first_policy: PolicyContent,
    history: std::collections::BTreeMap<u64, PolicyContent>,
}
impl Core {
    /// `policy_json` is a PolicyContent; `redaction_key_hex` the deployment's
    /// keyed hash key.
    pub fn new(policy_json: &str, redaction_key_hex: &str) -> Result<Core, String> {
        let policy: PolicyContent = serde_json::from_str(policy_json).map_err(err)?;
        let key = hex::decode(redaction_key_hex).map_err(err)?;
        let inner = DecisionCore::new(policy.clone(), CoreOptions { evidence_signer: None, redaction_key: key.clone() }).map_err(err)?;
        let mut history = std::collections::BTreeMap::new();
        history.insert(policy.version, policy.clone());
        Ok(Core { inner, redaction_key: key, first_policy: policy, history })
    }

    /// Apply a newer verified PolicyContent without losing the trust graph,
    /// risk, incidents or evidence. A policy the core refuses leaves the
    /// current one in force. Returns the rules whose content changed.
    pub fn update_policy(&mut self, policy_json: &str, now_ms: f64) -> String {
        let policy: PolicyContent = match serde_json::from_str(policy_json) {
            Ok(p) => p,
            Err(e) => return err(e),
        };
        match self.inner.update_policy(policy.clone(), now_ms as i64) {
            Ok(changed) => {
                self.history.insert(policy.version, policy);
                json!({ "applied": true, "changed_rules": changed }).to_string()
            }
            Err(e) => err(e),
        }
    }

    /// Judge one SecurityEvent. Returns decision, verdicts, findings, actions and incidents.
    pub fn process(&mut self, event_json: &str, now_ms: f64) -> String {
        let ev: SecurityEvent = match serde_json::from_str(event_json) {
            Ok(e) => e,
            Err(e) => return err(e),
        };
        let out = self.inner.process(ev, now_ms as i64);
        json!({
            "evidence_id": out.evidence_id,
            "decision": out.decision(),
            "verdicts": out.verdicts,
            "findings": out.findings,
            "observe_only": out.observe_only,
            "risks": out.risks,
            "actions": out.actions.iter().map(|a| json!({"request": a.planned.request, "needs_approval": a.planned.needs_approval, "review": format!("{:?}", a.review)})).collect::<Vec<_>>(),
            "incidents": out.incidents,
        })
        .to_string()
    }

    /// Evidence records sealed so far (for replay and export).
    pub fn evidence(&self) -> String {
        use ivar_core::evidence::EvidenceStore;
        serde_json::to_string(&self.inner.evidence().records()).unwrap_or_else(err)
    }

    pub fn incidents(&self) -> String {
        serde_json::to_string(&self.inner.incidents().all().collect::<Vec<_>>()).unwrap_or_else(err)
    }

    pub fn drift(&self) -> String {
        serde_json::to_string(&self.inner.drift_report()).unwrap_or_else(err)
    }

    /// Up to `limit` records from sequence `from`, as the exact JSON text of
    /// the stored records, so a window verifies on its own; with the chain
    /// head and the oldest sequence still held.
    pub fn evidence_from(&self, from: f64, limit: f64) -> String {
        use ivar_core::evidence::EvidenceStore;
        let ev = self.inner.evidence();
        let records = ev.records_from(from.max(1.0) as u64, limit.max(1.0) as usize);
        let (head_seq, head) = ev.head();
        json!({ "records": records, "head_seq": head_seq, "head": head, "first_seq": ev.first_seq() }).to_string()
    }

    /// Build a verified replay of one incident from the evidence this core
    /// holds: re-executed, and refused if any verdict does not reproduce.
    /// With `counterfactual_json` (a PolicyContent), the same evidence is
    /// judged under that policy too, inside the replay only.
    pub fn replay(&self, incident_id: &str, counterfactual_json: &str) -> String {
        use ivar_core::evidence::EvidenceStore;
        let Some(inc) = self.inner.incidents().get(incident_id) else { return err("unknown incident") };
        let cf: Option<PolicyContent> = if counterfactual_json.trim().is_empty() {
            None
        } else {
            match serde_json::from_str(counterfactual_json) {
                Ok(p) => Some(p),
                Err(e) => return err(e),
            }
        };
        let records = self.inner.evidence().records();
        let later = self.history.iter().filter(|(v, _)| **v != self.first_policy.version).map(|(k, v)| (*k, v.clone())).collect();
        let req = ivar_replay::ReplayRequest {
            records: &records,
            live_policy: &self.first_policy,
            counterfactual_policy: cf.as_ref(),
            incident_id,
            entity_keys: inc.affected_entities.iter().map(|e| e.key()).collect(),
            keyring: None,
            redaction_key: self.redaction_key.clone(),
            expected_layers: vec!["app_sdk"],
            signer: None,
            policy_history: later,
        };
        match ivar_replay::build_replay(&req) {
            Ok(b) => serde_json::to_string(&b).unwrap_or_else(err),
            Err(e) => err(e),
        }
    }

    /// Keep at most `n` evidence records in memory (0: no limit).
    pub fn set_evidence_limit(&mut self, n: f64) {
        self.inner.evidence_mut().set_limit(n.max(0.0) as usize);
    }

    /// Entities under a standing verdict and when each lapses.
    pub fn standing(&self, now_ms: f64) -> String {
        json!(self.inner.standing_verdicts(now_ms as i64).into_iter().map(|(entity, until)| json!({ "entity": entity, "until": until })).collect::<Vec<_>>()).to_string()
    }

    /// Lift what stands against an entity; returns the allow verdict sensors
    /// must receive, or an error when nothing stood.
    pub fn lift(&mut self, entity: &str, by: &str, reason: &str, now_ms: f64) -> String {
        match self.inner.lift(entity, by, reason, now_ms as i64) {
            Some(v) => serde_json::to_string(&v).unwrap_or_else(err),
            None => err("nothing stands against that entity"),
        }
    }

    pub fn tick(&mut self, now_ms: f64) -> String {
        serde_json::to_string(&self.inner.tick(now_ms as i64)).unwrap_or_else(err)
    }
}

/// The sensor local fast path: blocks known attacks in about a millisecond.
pub struct LocalSensor {
    inner: SensorPolicy,
}
impl LocalSensor {
    pub fn new(policy_json: &str) -> Result<LocalSensor, String> {
        let policy: PolicyContent = serde_json::from_str(policy_json).map_err(err)?;
        Ok(LocalSensor { inner: SensorPolicy::try_from_policy(&policy)? })
    }

    pub fn decide(&self, event_json: &str, now_ms: f64) -> String {
        let ev: SecurityEvent = match serde_json::from_str(event_json) {
            Ok(e) => e,
            Err(e) => return err(e),
        };
        match self.inner.decide(&ev, now_ms as i64) {
            LocalDecision::Block(v) => json!({"local": "block", "verdict": v}),
            LocalDecision::Cached(v) => json!({"local": "cached", "verdict": v}),
            LocalDecision::Forward => json!({"local": "forward"}),
        }
        .to_string()
    }
    /// Adopt a newer verified policy (PolicyContent JSON), keeping cached verdicts.
    pub fn update_policy(&mut self, policy_json: &str) -> String {
        let policy: PolicyContent = match serde_json::from_str(policy_json) {
            Ok(p) => p,
            Err(e) => return err(e),
        };
        match self.inner.replace_policy(&policy) {
            Ok(()) => json!({ "ok": true, "version": policy.version }).to_string(),
            Err(e) => err(e),
        }
    }
    pub fn push_verdict(&mut self, verdict_json: &str) -> bool {
        match serde_json::from_str(verdict_json) {
            Ok(v) => {
                self.inner.push_verdict(v);
                true
            }
            Err(_) => false,
        }
    }
}

/// Compile declarations: `kind` is openapi, iam, kubernetes, github_workflow,
/// npm_lockfile or terraform_plan.
pub fn compile_declarations(kind: &str, file: &str, text: &str, holder: &str) -> String {
    use ivar_core::declare as d;
    let r = match kind {
        "openapi" => d::compile_openapi(file, text),
        "iam" => d::compile_iam_policy(file, holder, "", text),
        "kubernetes" => d::compile_kubernetes(file, text),
        "github_workflow" => d::compile_github_workflow(file, text),
        "npm_lockfile" => d::compile_npm_lockfile(file, text),
        "terraform_plan" => d::compile_terraform_plan(file, text),
        other => return err(format!("unknown declaration kind {other}")),
    };
    match r {
        Ok(decl) => decl.to_value().to_string(),
        Err(e) => err(e),
    }
}
