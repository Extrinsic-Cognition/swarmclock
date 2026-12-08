//! Mandatory FIDES / Membrane boundary enforcement for SwarmClock crossings.
//!
//! Every SwarmClock envelope entering or leaving a peer is evaluated through
//! `swarmclock-membrane` (`lattice`, `gate::decide`, `Compartments`, `Holds`)
//! BEFORE entering PoH ordering, the Merkle book, or consensus.
//!
//! Fail-closed: missing/invalid labels collapse to `C3_PRIVATE` / `T0_UNTRUSTED`.
//! Every decision emits an ML-DSA-87 signed `SignedMembraneReceipt`; denied
//! envelopes are recorded in the bounded quarantine journal.

use crate::envelope::Envelope;
use crate::poh::hex_encode;
use swarmclock_membrane::gate::{decide, Crossing, Decision, Gate, Receipt, Rule, Transform, Verdict};
use swarmclock_membrane::lattice::{Actor, Conf, Holds, Integ};
use swarmclock_sign::{verify as pq_verify, Signer};
use serde::{Deserialize, Serialize};

pub const MEMBRANE_RECEIPT_DOMAIN: &str = "swarmclock:membrane:receipt:v1";

#[derive(Clone, Debug)]
pub struct SinkPolicy {
    pub sink_class: String,
    pub sink_actor: Actor,
    pub sink_granted: Conf,
    pub sink_holds: Holds,
    pub sink_min_integrity: Integ,
    pub offered: Vec<Transform>,
    pub lease: Vec<Transform>,
    pub rules: Vec<Rule>,
    pub policy_ref: String,
    pub policy_epoch: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedMembraneReceipt {
    pub canonical_json: String,
    pub verdict: String,
    pub reason_codes: Vec<String>,
    pub signer_pk: Vec<u8>,
    pub signature: Vec<u8>,
}

impl SignedMembraneReceipt {
    pub fn verify(&self) -> bool {
        pq_verify(
            &self.signer_pk,
            MEMBRANE_RECEIPT_DOMAIN,
            self.canonical_json.as_bytes(),
            &self.signature,
        )
    }
}

#[derive(Clone, Debug)]
pub struct MembraneOutcome {
    pub decision: Decision,
    pub receipt: SignedMembraneReceipt,
}

/// Fail-closed Membrane inspector guarding a SwarmClock peer boundary.
#[derive(Debug)]
pub struct SwarmMembrane {
    policy: SinkPolicy,
    quarantine: Vec<SignedMembraneReceipt>,
    quarantine_cap: usize,
    seq: u64,
}

impl SwarmMembrane {
    pub fn new(policy: SinkPolicy, quarantine_cap: usize) -> Self {
        Self {
            policy,
            quarantine: Vec::new(),
            quarantine_cap: quarantine_cap.max(1),
            seq: 0,
        }
    }

    pub fn quarantine(&self) -> &[SignedMembraneReceipt] {
        &self.quarantine
    }

    /// Evaluate an already-verified SwarmClock envelope against the directional gate,
    /// emit a post-quantum signed receipt, and record denials in the quarantine journal.
    pub fn inspect(
        &mut self,
        gate: Gate,
        env: &Envelope,
        gate_signer: &Signer,
    ) -> Result<MembraneOutcome, String> {
        let (source_labels, source_compartments) = env.membrane_labels();
        let crossing = Crossing {
            gate,
            source: source_labels,
            source_compartments,
            sink_granted: self.policy.sink_granted,
            sink_actor: self.policy.sink_actor,
            sink_class: &self.policy.sink_class,
            sink_holds: self.policy.sink_holds.clone(),
            sink_min_integrity: self.policy.sink_min_integrity,
            offered: &self.policy.offered,
            lease: &self.policy.lease,
        };
        let decision = decide(&crossing, &self.policy.rules);
        self.seq += 1;
        let receipt_obj = Receipt {
            receipt_id: format!("sc-mbr-{}", self.seq),
            policy_ref: self.policy.policy_ref.clone(),
            input_hash: hex_encode(&env.digest()),
            output_hash: if decision.verdict == Verdict::Transform {
                Some(hex_encode(&env.digest()))
            } else {
                None
            },
            ts: env.poh_count,
            signer: hex_encode(&gate_signer.key_name()),
            policy_epoch: Some(self.policy.policy_epoch),
            seat_assignment_uuid: None,
            source: source_labels,
            decision: decision.clone(),
        };
        let canonical_json = receipt_obj.canonical();
        let signature = gate_signer
            .sign(MEMBRANE_RECEIPT_DOMAIN, canonical_json.as_bytes())
            .map_err(|e| e.to_string())?;
        let signed = SignedMembraneReceipt {
            canonical_json,
            verdict: decision.verdict.name().to_string(),
            reason_codes: decision.reason_codes.iter().map(|s| (*s).to_string()).collect(),
            signer_pk: gate_signer.public_key().to_vec(),
            signature,
        };
        if decision.verdict == Verdict::Deny {
            if self.quarantine.len() >= self.quarantine_cap {
                self.quarantine.remove(0);
            }
            self.quarantine.push(signed.clone());
        }
        Ok(MembraneOutcome { decision, receipt: signed })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::envelope::{Envelope, EnvelopeKind};
    use crate::poh::PohClock;
    use swarmclock_membrane::lattice::{Compartments, Labels};

    #[test]
    fn membrane_enforces_clearance_compartments_and_signs_quarantine_receipts() {
        let sender = Signer::from_seed(&[0x01; 32]).unwrap();
        let gate_signer = Signer::from_seed(&[0x02; 32]).unwrap();
        let clock = PohClock::from_genesis("mbr");

        let mut membrane = SwarmMembrane::new(
            SinkPolicy {
                sink_class: "agent_peer".into(),
                sink_actor: Actor::Agent, // ceiling C2_BRANCH
                sink_granted: Conf::C2Branch,
                sink_holds: Holds::Named(Compartments::of(["swarm-alpha"])),
                sink_min_integrity: Integ::T1Observed,
                offered: vec![Transform::Summarize],
                lease: vec![Transform::Summarize],
                rules: vec![],
                policy_ref: "swarmclock/policy/v1".into(),
                policy_epoch: 1,
            },
            64,
        );

        // 1. Allowed: C1_HIVE, T2_VERIFIED, compartment swarm-alpha
        let ok_env = Envelope::seal(
            &sender,
            EnvelopeKind::Cause,
            1,
            clock.head(),
            Labels::new(Conf::C1Hive, Integ::T2Verified),
            &Compartments::of(["swarm-alpha"]),
            false,
            b"ok".to_vec(),
        )
        .unwrap();
        let res_ok = membrane.inspect(Gate::LateralProjector, &ok_env, &gate_signer).unwrap();
        assert_eq!(res_ok.decision.verdict, Verdict::Allow);
        assert!(res_ok.receipt.verify());
        assert!(membrane.quarantine().is_empty());

        // 2. Denied: C3_PRIVATE exceeds Agent C2 ceiling
        let priv_env = Envelope::seal(
            &sender,
            EnvelopeKind::Cause,
            1,
            clock.head(),
            Labels::new(Conf::C3Private, Integ::T3Core),
            &Compartments::of(["swarm-alpha"]),
            false,
            b"secret".to_vec(),
        )
        .unwrap();
        let res_priv = membrane.inspect(Gate::LateralProjector, &priv_env, &gate_signer).unwrap();
        assert_eq!(res_priv.decision.verdict, Verdict::Deny);
        assert!(res_priv.receipt.verify());
        assert_eq!(membrane.quarantine().len(), 1);

        // 3. Denied: cross-compartment leak ("vault-beta" not held by sink)
        let leak_env = Envelope::seal(
            &sender,
            EnvelopeKind::Cause,
            1,
            clock.head(),
            Labels::new(Conf::C1Hive, Integ::T2Verified),
            &Compartments::of(["swarm-alpha", "vault-beta"]),
            false,
            b"cross-compartment".to_vec(),
        )
        .unwrap();
        let res_leak = membrane.inspect(Gate::LateralProjector, &leak_env, &gate_signer).unwrap();
        assert_eq!(res_leak.decision.verdict, Verdict::Deny);
        assert!(res_leak.decision.reason_codes.contains(&"outside_compartment"));
        assert_eq!(membrane.quarantine().len(), 2);
    }
}
