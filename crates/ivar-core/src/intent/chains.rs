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

/// Chains declared by every live instance in the process, in the order the
/// instances registered. Each instance replaces only its own entry and
/// removes it when dropped.
static DECLARED: std::sync::Mutex<Vec<(u64, Vec<DeclaredChain>)>> = std::sync::Mutex::new(Vec::new());
static NEXT_OWNER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

fn ident(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.' || b == b'-')
}

fn declared() -> std::sync::MutexGuard<'static, Vec<(u64, Vec<DeclaredChain>)>> {
    DECLARED.lock().unwrap_or_else(|e| e.into_inner())
}

/// The intent chains one IVAR instance (a decision core, a sensor) declared
/// from its policy. Registering again replaces that instance's chains and
/// nobody else's; a policy without `intent_chains` removes them; dropping
/// the instance removes them too. Two instances in one process may declare
/// different actions. When both declare the same action with different
/// steps, the one that registered first stays in force and the other is
/// told so, until the first is dropped.
#[derive(Debug)]
pub struct ChainOwner {
    id: u64,
}

impl Default for ChainOwner {
    fn default() -> Self {
        Self::new()
    }
}

impl ChainOwner {
    pub fn new() -> Self {
        ChainOwner { id: NEXT_OWNER.fetch_add(1, std::sync::atomic::Ordering::Relaxed) }
    }

    /// Take up the chains in a policy's settings. Built in actions keep
    /// their chains: a policy cannot shorten the chain a payout needs, only
    /// add chains for actions of its own. Invalid entries are skipped, and
    /// they and any conflicts are returned as errors.
    pub fn register(&self, settings: &serde_json::Value) -> Vec<String> {
        let (mine, mut errors) = parse_chains(settings);
        let mut d = declared();
        for c in &mine {
            if let Some((_, other)) = d.iter().filter(|(o, _)| *o != self.id).flat_map(|(o, l)| l.iter().map(move |x| (o, x))).find(|(_, x)| x.action == c.action && x.steps != c.steps) {
                errors.push(format!("{}: another IVAR instance in this process declares it as {}; that chain stays in force until it is closed", c.action, other.steps.join(" > ")));
            }
        }
        match d.iter_mut().find(|(o, _)| *o == self.id) {
            Some(entry) => entry.1 = mine,
            None if !mine.is_empty() => d.push((self.id, mine)),
            None => {}
        }
        d.retain(|(_, l)| !l.is_empty());
        errors
    }

    /// The chains this instance declared.
    pub fn chains(&self) -> Vec<DeclaredChain> {
        declared().iter().find(|(o, _)| *o == self.id).map(|(_, l)| l.clone()).unwrap_or_default()
    }
}

impl Drop for ChainOwner {
    fn drop(&mut self) {
        declared().retain(|(o, _)| *o != self.id);
    }
}

/// The valid chains in a policy's `intent_chains` setting, and why any
/// entry was refused.
pub fn parse_chains(settings: &serde_json::Value) -> (Vec<DeclaredChain>, Vec<String>) {
    let mut errors = Vec::new();
    let mut out = Vec::new();
    let Some(map) = settings.get("intent_chains").and_then(|v| v.as_object()) else { return (out, errors) };
    for (action, steps) in map {
        let steps: Vec<String> = steps.as_array().map(|a| a.iter().filter_map(|s| s.as_str().map(String::from)).collect()).unwrap_or_default();
        if CHAINS.iter().any(|c| c.action == action) {
            errors.push(format!("{action}: built in chains cannot be redefined"));
        } else if !ident(action) || steps.len() < 2 || !steps.iter().all(|s| ident(s)) {
            errors.push(format!("{action}: needs a name and at least two steps of letters, digits, . _ or -"));
        } else {
            out.push(DeclaredChain { action: action.clone(), steps });
        }
    }
    (out, errors)
}

/// The chain an action must carry: built in, else declared by a live
/// instance (the earliest registered, when several declare it).
pub fn chain_for(action: &str) -> Option<DeclaredChain> {
    if let Some(c) = CHAINS.iter().find(|c| c.action == action) {
        return Some(DeclaredChain { action: c.action.into(), steps: c.steps.iter().map(|s| s.to_string()).collect() });
    }
    declared().iter().flat_map(|(_, l)| l.iter()).find(|c| c.action == action).cloned()
}
