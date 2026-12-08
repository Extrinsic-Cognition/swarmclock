//! Claw Ecology, Physical-Distance Isolation, and Anti-Prompt-Injection Cross-Claw Authorization.
//!
//! Grounded in the Nov 20 & Jul 18 rulings:
//!   - Four explicit claw tiers: `MasterClaw`, `OwnClaw`, `TeammateClaw`, `ForeignClaw`.
//!   - Isolation guaranteed by BOTH `swarmclock-membrane` (clearance + compartments) AND
//!     physical/network zone separation (`zone`: e.g. `"home-master"`, `"teammate-eu"`, `"third-place-cloud"`).
//!   - Anti-prompt-injection authorization (`ClawAuthSession`): a high-stakes action requested by
//!     one claw requires ML-DSA-87 co-signatures from independent claws across distinct zones
//!     (default: 2 of 3 in a 3-claw branch, matching the house law).

use crate::membrane::SinkPolicy;
use crate::poh::Hash32;
use swarmclock_membrane::gate::Gate;
use swarmclock_membrane::lattice::{Actor, Compartments, Conf, Holds, Integ};
use swarmclock_sign::{verify as pq_verify, Signer};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const CLAW_AUTH_DOMAIN: &str = "swarmclock:claw:auth:v1";

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClawTier {
    /// Owner's primary machine (verified human-backed root claw).
    MasterClaw,
    /// Owner's secondary devices/agents inside the house.
    OwnClaw,
    /// Collaborator's enrolled claw (branch-scoped).
    TeammateClaw,
    /// External / foreign claw (isolated via Membrane + physically disjoint host).
    ForeignClaw,
}

impl ClawTier {
    /// Actor class and confidentiality ceiling enforced by `swarmclock-membrane`.
    pub fn membrane_actor(self) -> (Actor, Conf) {
        match self {
            ClawTier::MasterClaw => (Actor::VerifiedHuman, Conf::C3Private),
            ClawTier::OwnClaw => (Actor::Agent, Conf::C2Branch),
            ClawTier::TeammateClaw => (Actor::Agent, Conf::C2Branch),
            ClawTier::ForeignClaw => (Actor::DeclaredHuman, Conf::C1Hive),
        }
    }

    /// Directional Membrane gate selected for traffic from `self` -> `dst`.
    pub fn gate_to(self, dst: ClawTier) -> Gate {
        match (self, dst) {
            (ClawTier::ForeignClaw, _) => Gate::IngressInspector,
            (_, ClawTier::ForeignClaw) => Gate::EgressSanitizer,
            (_, ClawTier::MasterClaw) if self != ClawTier::MasterClaw => Gate::UpwardPromoter,
            (ClawTier::MasterClaw, _) if dst != ClawTier::MasterClaw => Gate::DownwardProjector,
            _ => Gate::LateralProjector,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClawDescriptor {
    pub name: String,
    pub tier: ClawTier,
    /// Physical / fault-isolation zone (distinct machines / locations).
    pub zone: String,
    pub pq_name: Hash32,
    pub pq_pk: Vec<u8>,
    pub compartments: Vec<String>,
}

impl ClawDescriptor {
    /// Derive the mandatory Membrane `SinkPolicy` for messages entering this claw.
    pub fn sink_policy(&self, policy_epoch: u64) -> SinkPolicy {
        let (sink_actor, sink_granted) = self.tier.membrane_actor();
        let sink_holds = match self.tier {
            ClawTier::MasterClaw => Holds::All,
            _ => Holds::Named(Compartments::of(self.compartments.iter().cloned())),
        };
        let sink_min_integrity = match self.tier {
            ClawTier::MasterClaw | ClawTier::OwnClaw => Integ::T2Verified,
            ClawTier::TeammateClaw => Integ::T1Observed,
            ClawTier::ForeignClaw => Integ::T0Untrusted,
        };
        SinkPolicy {
            sink_class: format!("{:?}", self.tier).to_lowercase(),
            sink_actor,
            sink_granted,
            sink_holds,
            sink_min_integrity,
            offered: vec![],
            lease: vec![],
            rules: vec![],
            policy_ref: "swarmclock/claw-ecology/v1".into(),
            policy_epoch,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClawApproval {
    pub action_hash: Hash32,
    pub poh_count: u64,
    pub approver_pq_name: Hash32,
    pub approver_zone: String,
    pub pq_sig: Vec<u8>,
}

impl ClawApproval {
    fn preimage(action_hash: &Hash32, poh_count: u64, approver_pq_name: &Hash32, zone: &str) -> Vec<u8> {
        let mut out = Vec::with_capacity(32 + 8 + 32 + zone.len());
        out.extend_from_slice(action_hash);
        out.extend_from_slice(&poh_count.to_be_bytes());
        out.extend_from_slice(approver_pq_name);
        out.extend_from_slice(zone.as_bytes());
        out
    }

    pub fn sign(action_hash: Hash32, poh_count: u64, claw: &ClawDescriptor, signer: &Signer) -> Result<Self, String> {
        if signer.key_name() != claw.pq_name {
            return Err("signer key does not match claw descriptor".into());
        }
        let pre = Self::preimage(&action_hash, poh_count, &claw.pq_name, &claw.zone);
        let pq_sig = signer.sign(CLAW_AUTH_DOMAIN, &pre).map_err(|e| e.to_string())?;
        Ok(Self {
            action_hash,
            poh_count,
            approver_pq_name: claw.pq_name,
            approver_zone: claw.zone.clone(),
            pq_sig,
        })
    }

    pub fn verify(&self, claw: &ClawDescriptor) -> bool {
        if claw.pq_name != self.approver_pq_name || claw.zone != self.approver_zone {
            return false;
        }
        let pre = Self::preimage(&self.action_hash, self.poh_count, &self.approver_pq_name, &self.approver_zone);
        pq_verify(&claw.pq_pk, CLAW_AUTH_DOMAIN, &pre, &self.pq_sig)
    }
}

/// Multi-claw anti-prompt-injection authorization session.
/// Requires `required_approvals` distinct claws across at least `min_distinct_zones` physical zones.
pub struct ClawAuthSession {
    pub action_hash: Hash32,
    pub required_approvals: usize,
    pub min_distinct_zones: usize,
    roster: BTreeMap<Hash32, ClawDescriptor>,
    approved_claws: BTreeSet<Hash32>,
    approved_zones: BTreeSet<String>,
}

impl ClawAuthSession {
    pub fn new(
        action_hash: Hash32,
        roster: Vec<ClawDescriptor>,
        required_approvals: usize,
        min_distinct_zones: usize,
    ) -> Self {
        let map = roster.into_iter().map(|c| (c.pq_name, c)).collect();
        Self {
            action_hash,
            required_approvals,
            min_distinct_zones,
            roster: map,
            approved_claws: BTreeSet::new(),
            approved_zones: BTreeSet::new(),
        }
    }

    /// Standard 3-claw branch policy: 2 of 3 independent claws across at least 2 distinct zones.
    pub fn branch_two_of_three(action_hash: Hash32, roster: Vec<ClawDescriptor>) -> Self {
        Self::new(action_hash, roster, 2, 2)
    }

    pub fn add_approval(&mut self, approval: &ClawApproval) -> Result<bool, String> {
        if approval.action_hash != self.action_hash {
            return Err("approval is for a different action".into());
        }
        let Some(claw) = self.roster.get(&approval.approver_pq_name) else {
            return Err("unknown claw".into());
        };
        if !approval.verify(claw) {
            return Err("invalid ML-DSA-87 approval signature".into());
        }
        self.approved_claws.insert(claw.pq_name);
        self.approved_zones.insert(claw.zone.clone());
        Ok(self.is_authorized())
    }

    pub fn is_authorized(&self) -> bool {
        self.approved_claws.len() >= self.required_approvals
            && self.approved_zones.len() >= self.min_distinct_zones
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::poh::sha256_bytes;

    #[test]
    fn claw_ecology_enforces_tier_ceilings_and_cross_zone_2_of_3_auth() {
        let s1 = Signer::from_seed(&[0x11; 32]).unwrap();
        let s2 = Signer::from_seed(&[0x22; 32]).unwrap();
        let s3 = Signer::from_seed(&[0x33; 32]).unwrap();

        let master = ClawDescriptor {
            name: "master-claw".into(),
            tier: ClawTier::MasterClaw,
            zone: "zone-home-a".into(),
            pq_name: s1.key_name(),
            pq_pk: s1.public_key().to_vec(),
            compartments: vec!["house".into()],
        };
        let own = ClawDescriptor {
            name: "own-claw".into(),
            tier: ClawTier::OwnClaw,
            zone: "zone-home-a".into(), // same zone as master
            pq_name: s2.key_name(),
            pq_pk: s2.public_key().to_vec(),
            compartments: vec!["branch".into()],
        };
        let teammate = ClawDescriptor {
            name: "teammate-claw".into(),
            tier: ClawTier::TeammateClaw,
            zone: "zone-remote-b".into(), // distinct physical zone
            pq_name: s3.key_name(),
            pq_pk: s3.public_key().to_vec(),
            compartments: vec!["branch".into()],
        };

        assert_eq!(ClawTier::ForeignClaw.gate_to(ClawTier::MasterClaw), Gate::IngressInspector);
        assert_eq!(ClawTier::MasterClaw.gate_to(ClawTier::ForeignClaw), Gate::EgressSanitizer);
        assert_eq!(ClawTier::OwnClaw.gate_to(ClawTier::MasterClaw), Gate::UpwardPromoter);
        assert_eq!(master.sink_policy(1).sink_granted, Conf::C3Private);
        assert_eq!(teammate.sink_policy(1).sink_granted, Conf::C2Branch);

        let action = sha256_bytes(b"execute-treasury-action");
        let mut session = ClawAuthSession::branch_two_of_three(action, vec![master.clone(), own.clone(), teammate.clone()]);

        // 2 claws in the SAME physical zone do NOT satisfy cross-zone requirement
        let a1 = ClawApproval::sign(action, 10, &master, &s1).unwrap();
        let a2 = ClawApproval::sign(action, 11, &own, &s2).unwrap();
        assert!(!session.add_approval(&a1).unwrap());
        assert!(!session.add_approval(&a2).unwrap(), "two claws in same zone must not suffice");

        // Adding independent remote teammate claw satisfies 2-of-3 across >= 2 physical zones
        let a3 = ClawApproval::sign(action, 12, &teammate, &s3).unwrap();
        assert!(session.add_approval(&a3).unwrap());
        assert!(session.is_authorized());
    }
}
