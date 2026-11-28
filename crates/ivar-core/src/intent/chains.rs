//! The chain each high consequence action must carry (section 6.2 table).

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IntentChain {
    pub action: &'static str,
    /// Ordered steps; the first is the origin that mints the token.
    pub steps: &'static [&'static str],
    pub checked_at: &'static str,
}

pub const CHAINS: &[IntentChain] = &[
    IntentChain { action: "payout", steps: &["customer_request", "authenticated_session", "ledger_entry", "payout_instruction"], checked_at: "payout service or signer" },
    IntentChain { action: "signing", steps: &["customer_request", "authenticated_session", "ledger_entry", "signing_request"], checked_at: "signer" },
    IntentChain { action: "deploy", steps: &["reviewed_commit", "approved_change", "build_provenance", "deploy"], checked_at: "deploy controller" },
    IntentChain { action: "role_grant", steps: &["admin_request", "second_approver", "grant"], checked_at: "application SDK and identity connector" },
    IntentChain { action: "bulk_export", steps: &["business_task", "owner_approval", "export_job"], checked_at: "database sensor or export API" },
    IntentChain { action: "agent_action", steps: &["human_delegation", "task_scope", "tool_call"], checked_at: "AI gateway sensor" },
];

/// A chain an organisation declared for its own action (policy setting
/// `intent_chains`: action to ordered steps, the first being the origin).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeclaredChain {
    pub action: String,
    pub steps: Vec<String>,
}

static DECLARED: std::sync::RwLock<Vec<DeclaredChain>> = std::sync::RwLock::new(Vec::new());

fn ident(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.' || b == b'-')
}

/// Replace the declared chains with those in a policy's settings, when it
/// declares any. Built in
/// actions keep their chains: a policy cannot shorten the chain a payout
/// needs, only add chains for actions of its own. Invalid entries are
/// skipped and returned as errors.
pub fn register_chains(settings: &serde_json::Value) -> Vec<String> {
    let mut errors = Vec::new();
    let mut next = Vec::new();
    // A policy without the setting leaves the registry as it is, so cores
    // built for other purposes (a replay, a counterfactual) never erase the
    // chains the live policy declared.
    let Some(map) = settings.get("intent_chains").and_then(|v| v.as_object()) else { return errors };
    {
        for (action, steps) in map {
            let steps: Vec<String> = steps.as_array().map(|a| a.iter().filter_map(|s| s.as_str().map(String::from)).collect()).unwrap_or_default();
            if CHAINS.iter().any(|c| c.action == action) {
                errors.push(format!("{action}: built in chains cannot be redefined"));
            } else if !ident(action) || steps.len() < 2 || !steps.iter().all(|s| ident(s)) {
                errors.push(format!("{action}: needs a name and at least two steps of letters, digits, . _ or -"));
            } else {
                next.push(DeclaredChain { action: action.clone(), steps });
            }
        }
    }
    if let Ok(mut d) = DECLARED.write() {
        *d = next;
    }
    errors
}

/// The chain an action must carry: built in, else declared by policy.
pub fn chain_for(action: &str) -> Option<DeclaredChain> {
    if let Some(c) = CHAINS.iter().find(|c| c.action == action) {
        return Some(DeclaredChain { action: c.action.into(), steps: c.steps.iter().map(|s| s.to_string()).collect() });
    }
    DECLARED.read().ok()?.iter().find(|c| c.action == action).cloned()
}
