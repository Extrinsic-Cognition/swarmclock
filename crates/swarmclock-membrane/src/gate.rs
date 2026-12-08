//! The directional gates and one decision for a crossing (membrane-v1; gis-v1 "Declassification Policy").
//!
//! "All boundary crossings MUST pass through a directional gate." "No silent crossing is permitted." The pipeline is classify,
//! check, transform, sign, receipt: this module is the check (what may cross, by which transform, under which label) and the
//! receipt's canonical text. Classifying a datum is the caller's (for a Nest entry, [`crate::nest::label_of`]); applying the
//! transform to the bytes, hashing them and signing the receipt are the caller's too.
//!
//! "A declassification action is valid only if: 1. an explicit policy rule exists for `(gate_type, transform, source_label, sink)`
//! 2. the caller lease authorizes that transform verb 3. the decision emits a signed receipt. No inferred or heuristic
//! declassification is allowed."
//!
//! a crossing also names the compartments its datum is in and what the sink holds. Out of a compartment goes the way down a level
//! goes: by a transform the lease authorizes and a rule that names the compartments it releases, and the receipt says which went.

use crate::lattice::{Actor, Compartments, Conf, Holds, Integ, Labels};
use serde_json::{json, Map, Value};

/// "Directional Gate Set".
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Gate {
    /// external -> node
    IngressInspector,
    /// node -> external
    EgressSanitizer,
    /// node -> node, same tier
    LateralProjector,
    /// leader -> follower projection
    DownwardProjector,
    /// child/leader -> mother canonical write
    UpwardPromoter,
}

impl Gate {
    pub const ALL: [Gate; 5] =
        [Gate::IngressInspector, Gate::EgressSanitizer, Gate::LateralProjector, Gate::DownwardProjector, Gate::UpwardPromoter];

    pub fn name(self) -> &'static str {
        match self {
            Gate::IngressInspector => "IngressInspector",
            Gate::EgressSanitizer => "EgressSanitizer",
            Gate::LateralProjector => "LateralProjector",
            Gate::DownwardProjector => "DownwardProjector",
            Gate::UpwardPromoter => "UpwardPromoter",
        }
    }

    pub fn parse(s: &str) -> Option<Gate> {
        Gate::ALL.iter().copied().find(|g| g.name() == s)
    }
}

/// "Transform Vocabulary": the seven, and no other word.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Transform {
    Allow,
    Drop,
    Mask,
    Tokenize,
    Generalize,
    Summarize,
    EncryptForSink,
}

impl Transform {
    pub const ALL: [Transform; 7] = [
        Transform::Allow,
        Transform::Drop,
        Transform::Mask,
        Transform::Tokenize,
        Transform::Generalize,
        Transform::Summarize,
        Transform::EncryptForSink,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Transform::Allow => "allow",
            Transform::Drop => "drop",
            Transform::Mask => "mask",
            Transform::Tokenize => "tokenize",
            Transform::Generalize => "generalize",
            Transform::Summarize => "summarize",
            Transform::EncryptForSink => "encrypt_for_sink",
        }
    }

    pub fn parse(s: &str) -> Option<Transform> {
        Transform::ALL.iter().copied().find(|t| t.name() == s)
    }
}

/// One explicit declassification rule: "(gate_type, transform, source_label, sink)".
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rule {
    pub id: String,
    pub gate: Gate,
    pub transform: Transform,
    pub source: Conf,
    pub sink_class: String,
    /// The compartments this rule lets a datum out of. Empty: none (the rule moves a level only).
    pub releases: Compartments,
}

/// What is asked to cross ("Policy Input Contract": the gate, the source labels, the sink and its class, the lease).
#[derive(Clone, Debug)]
pub struct Crossing<'a> {
    pub gate: Gate,
    pub source: Labels,
    /// The compartments the datum is in.
    pub source_compartments: Compartments,
    /// What the sink's seat or grant names as its clearance.
    pub sink_granted: Conf,
    pub sink_actor: Actor,
    pub sink_class: &'a str,
    /// The compartments the sink holds. `Holds::All` stands only for a verified human at `C3_PRIVATE` ([`Holds::bounded`]).
    pub sink_holds: Holds,
    /// The least trust the sink takes in. `T0Untrusted` takes anything.
    pub sink_min_integrity: Integ,
    /// The transforms the caller can apply to this datum, in its own order of preference.
    pub offered: &'a [Transform],
    /// The transform verbs the caller's lease authorizes.
    pub lease: &'a [Transform],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Crosses as it is, under its own label.
    Allow,
    /// Crosses only as the transform's output (nothing at all, for `drop`), under the output label.
    Transform,
    /// Does not cross.
    Deny,
}

impl Verdict {
    pub fn name(self) -> &'static str {
        match self {
            Verdict::Allow => "allow",
            Verdict::Transform => "transform",
            Verdict::Deny => "deny",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Decision {
    pub gate: Gate,
    pub verdict: Verdict,
    /// `allow` for an allow, the chosen transform for a transform, nothing for a deny.
    pub transform: Option<Transform>,
    /// The label of what leaves. Nothing leaves on a deny or a `drop`.
    pub out: Option<Labels>,
    /// The sink's clearance the decision was taken against: the lower of its grant and its actor class's ceiling.
    pub clearance: Conf,
    /// The rule a declassification rested on.
    pub rule: Option<String>,
    pub reason_codes: Vec<&'static str>,
    /// The compartments the datum was in.
    pub compartments: Compartments,
    /// The compartments of what leaves (the datum's, less the released). Nothing leaves on a deny or a `drop`.
    pub compartments_out: Option<Compartments>,
    /// The compartments the datum went out of: those the sink does not hold, each named by the rule. Empty on an allow and a deny.
    pub released: Compartments,
}

/// The check. Deterministic: the same crossing and the same rules give the same decision.
///
/// 1. A datum trusted less than the sink takes in is denied: no transform raises trust.
/// 2. A datum at or under the sink's clearance, and in no compartment the sink does not hold, crosses as it is, under its own label.
/// 3. Otherwise it crosses only by the first transform the caller offers that its lease authorizes AND an explicit rule names for this
///    gate, this source level and this sink class AND whose released compartments cover every compartment the sink lacks. What leaves
///    carries the clearance as its confidentiality when the level was the excess, its own level when only a compartment was; it is in
///    the datum's compartments less the released ones (those the sink lacks: no more go than must). `summarize` leaves at most
///    `T1_OBSERVED` ("can launder taint ... output integrity label MUST be downgraded"). `drop` leaves nothing and releases nothing,
///    so its rule needs no compartment named. `allow` is never a declassification and never a release.
/// 4. Otherwise it is denied, and the reasons say what was missing: `above_clearance` only when the level is the excess,
///    `outside_compartment` when a compartment is, `rule_releases_too_little` when a rule matched but named too few compartments.
pub fn decide(x: &Crossing<'_>, rules: &[Rule]) -> Decision {
    let clearance = x.sink_actor.clearance(x.sink_granted);
    let holds = x.sink_holds.bounded(x.sink_actor, clearance);
    let deny = |reason_codes: Vec<&'static str>| Decision {
        gate: x.gate,
        verdict: Verdict::Deny,
        transform: None,
        out: None,
        clearance,
        rule: None,
        reason_codes,
        compartments: x.source_compartments.clone(),
        compartments_out: None,
        released: Compartments::new(),
    };
    if x.source.t < x.sink_min_integrity {
        return deny(vec!["integrity_below_sink"]);
    }
    let above = x.source.c > clearance;
    let lacking = holds.lacking(&x.source_compartments);
    if !above && lacking.is_empty() {
        let mut reason_codes = vec!["within_clearance"];
        if !x.source_compartments.is_empty() {
            reason_codes.push("within_compartments");
        }
        return Decision {
            gate: x.gate,
            verdict: Verdict::Allow,
            transform: Some(Transform::Allow),
            out: Some(x.source),
            clearance,
            rule: None,
            reason_codes,
            compartments: x.source_compartments.clone(),
            compartments_out: Some(x.source_compartments.clone()),
            released: Compartments::new(),
        };
    }
    let mut excess = Vec::new();
    if above {
        excess.push("above_clearance");
    }
    if !lacking.is_empty() {
        excess.push("outside_compartment");
    }
    let mut reasons = excess.clone();
    let add = |r: &'static str, reasons: &mut Vec<&'static str>| {
        if !reasons.contains(&r) {
            reasons.push(r)
        }
    };
    let offered: Vec<Transform> = x.offered.iter().copied().filter(|t| *t != Transform::Allow).collect();
    if offered.is_empty() {
        add("no_transform_offered", &mut reasons);
        return deny(reasons);
    }
    for t in offered {
        if !x.lease.contains(&t) {
            add("lease_lacks_verb", &mut reasons);
            continue;
        }
        let mut matching =
            rules.iter().filter(|r| r.gate == x.gate && r.transform == t && r.source == x.source.c && r.sink_class == x.sink_class).peekable();
        if matching.peek().is_none() {
            add("no_policy_rule", &mut reasons);
            continue;
        }
        let Some(rule) = matching.find(|r| t == Transform::Drop || lacking.is_subset(&r.releases)) else {
            add("rule_releases_too_little", &mut reasons);
            continue;
        };
        let level = if above { clearance } else { x.source.c };
        let (out, compartments_out, released) = match t {
            Transform::Drop => (None, None, Compartments::new()),
            Transform::Summarize => {
                (Some(Labels::new(level, x.source.t.join(Integ::T1Observed))), Some(x.source_compartments.minus(&lacking)), lacking.clone())
            }
            _ => (Some(Labels::new(level, x.source.t)), Some(x.source_compartments.minus(&lacking)), lacking.clone()),
        };
        let mut reason_codes = excess.clone();
        if above {
            reason_codes.push("declassified_by_rule");
        }
        if !released.is_empty() {
            reason_codes.push("released_by_rule");
        }
        if t == Transform::Drop && !above {
            reason_codes.push("dropped_by_rule");
        }
        return Decision {
            gate: x.gate,
            verdict: Verdict::Transform,
            transform: Some(t),
            out,
            clearance,
            rule: Some(rule.id.clone()),
            reason_codes,
            compartments: x.source_compartments.clone(),
            compartments_out,
            released,
        };
    }
    deny(reasons)
}

/// "Receipt Contract": what each gate decision's signed receipt contains. The caller brings what this crate does not make: the
/// id, the hashes, the time, the signer. `integrity_label` and `confidentiality_label` are in it because they "are signed protocol
/// fields. They MUST be inside canonical envelope hash preimage."
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Receipt {
    pub receipt_id: String,
    pub policy_ref: String,
    pub input_hash: String,
    /// "(if transformed)"
    pub output_hash: Option<String>,
    pub ts: u64,
    pub signer: String,
    /// "(if control-tower rule applied)"
    pub policy_epoch: Option<u64>,
    /// "(if seat-scoped actor)"
    pub seat_assignment_uuid: Option<String>,
    pub source: Labels,
    pub decision: Decision,
}

impl Receipt {
    /// The receipt as a JSON object, in the spec's field names.
    pub fn to_value(&self) -> Value {
        let d = &self.decision;
        let mut m = Map::new();
        m.insert("receipt_id".into(), json!(self.receipt_id));
        m.insert("gate_type".into(), json!(d.gate.name()));
        m.insert("decision".into(), json!(d.verdict.name()));
        m.insert("transform".into(), json!(d.transform.map(Transform::name)));
        m.insert("policy_ref".into(), json!(self.policy_ref));
        m.insert("input_hash".into(), json!(self.input_hash));
        if let Some(h) = &self.output_hash {
            m.insert("output_hash".into(), json!(h));
        }
        m.insert("reason_codes".into(), json!(d.reason_codes));
        m.insert("ts".into(), json!(self.ts));
        m.insert("signer".into(), json!(self.signer));
        if let Some(e) = self.policy_epoch {
            m.insert("policy_epoch".into(), json!(e));
        }
        if let Some(s) = &self.seat_assignment_uuid {
            m.insert("seat_assignment_uuid".into(), json!(s));
        }
        if let Some(r) = &d.rule {
            m.insert("matched_rule_id".into(), json!(r));
        }
        m.insert("integrity_label".into(), json!(self.source.t.name()));
        m.insert("confidentiality_label".into(), json!(self.source.c.name()));
        if let Some(out) = d.out {
            m.insert("integrity_label_out".into(), json!(out.t.name()));
            m.insert("confidentiality_label_out".into(), json!(out.c.name()));
        }
        m.insert("clearance".into(), json!(d.clearance.name()));
        // A datum in no compartment writes none of the three: a receipt of the levels alone keeps the text it had before compartments.
        if !d.compartments.is_empty() {
            m.insert("compartments".into(), json!(d.compartments.names()));
            if let Some(out) = &d.compartments_out {
                m.insert("compartments_out".into(), json!(out.names()));
            }
            m.insert("compartments_released".into(), json!(d.released.names()));
        }
        Value::Object(m)
    }

    /// The bytes a receipt is signed over: its JSON with every object's keys sorted and no space, the same text
    /// `tools/canvas-wire/gate.mjs` `canonical()` writes for the same value (`serde_json`'s map is ordered by key).
    pub fn canonical(&self) -> String {
        self.to_value().to_string()
    }
}
