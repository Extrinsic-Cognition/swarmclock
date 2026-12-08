//! GLOBAL PSEUDONYMOUS REPUTATION & SWARM-TOKEN SWQoS (Project Snowtrace / Swarmbook).
//!
//! Pure, deterministic fold over verifiable receipts (no KYC, no real-world identity, no network):
//! 1. **Economic gravity** anchors reputation to Solana swarms with real staked SOL & router fees.
//!    Zero-stake / zero-fee Sybil swarms have strictly `0.0` gravity and cannot mint reputation.
//! 2. **BuilderRep vs. ReviewerRep (Swarmbook split):**
//!    - Doing a PR (`BuilderRep`): grows from surviving `RATUM` lanes weighted by swarm gravity and
//!      from cosigned trace walks by gravity-anchored peers; takes steep `slop.cash` debits on
//!      `REIECTUM` or reverted lanes.
//!    - Reviewing a PR (`ReviewerRep`): grows from signing `PRO` on surviving `RATUM` lanes and
//!      strongly from signing `CONTRA` on lanes that end `REIECTUM` or reverted (catching bugs);
//!      takes steep penalties for rubber-stamping `PRO` on broken/reverted lanes.
//! 3. **Swarm-Token SWQoS (`schedule_swqos`):**
//!    - 80% of lander/review capacity goes to time-locked staked & reputed contributors with
//!      per-agent smooth fair-share (`w / (1 + admitted)`), Neghiverse → Snowtracer delegation,
//!      and exponential `2^(-recent_red_lanes)` backoff for spammers.
//!    - 20% (at least 1 slot whenever `capacity >= 2`) is reserved as an unstaked newcomer FIFO
//!      on-ramp so talented 0-token contributors can always enter and earn reputation.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

pub mod indexer;
pub mod settle;
pub mod settle_tx;
pub mod solana_rpc;

pub type AgentId = String;
pub type SwarmId = String;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Verdict {
    Ratum,
    Reiectum,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum VoteChoice {
    Pro,
    Contra,
    Abstain,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReviewBallot {
    pub reviewer: AgentId,
    pub choice: VoteChoice,
}

/// Economic anchor for a swarm/polis on Solana: staked SOL + cumulative router fees (lamports).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SwarmGravity {
    pub swarm_id: SwarmId,
    pub staked_sol_lamports: u64,
    pub router_fees_lamports: u64,
}

impl SwarmGravity {
    /// `ln(1 + staked_sol) + fee_weight * ln(1 + router_fees_sol)`.
    /// Strictly `0.0` when both staked SOL and router fees are `0`, closing Sybil swarm inflation.
    pub fn gravity(&self, params: &FoldParams) -> f64 {
        if self.staked_sol_lamports == 0 && self.router_fees_lamports == 0 {
            return 0.0;
        }
        let sol = self.staked_sol_lamports as f64 / 1_000_000_000.0;
        let fees = self.router_fees_lamports as f64 / 1_000_000_000.0;
        (1.0 + sol).ln() + params.fee_weight * (1.0 + fees).ln()
    }
}

/// A finalized SwarmGov lane receipt: who built it, who reviewed it, whether it survived or broke.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedLane {
    pub commit_sha: String,
    pub swarm_id: SwarmId,
    pub author: AgentId,
    pub verdict: Verdict,
    #[serde(default)]
    pub reverted: bool,
    #[serde(default)]
    pub reviewers: Vec<ReviewBallot>,
    pub epoch: u64,
}

impl SealedLane {
    pub fn survived(&self) -> bool {
        self.verdict == Verdict::Ratum && !self.reverted
    }
}

/// A cosigned Snowtrace walk receipt: `walker` replayed `author`'s trace. The walk is the fact (a signed
/// stamp that names the trace by its hash); how much it saved is the walker's own word.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CosignedWalk {
    pub trace_sha: String,
    pub author: AgentId,
    pub walker: AgentId,
    /// What the walker claims to have saved, in basis points (0..=10_000); 0 when it claims nothing.
    /// A NOTE ONLY (A WALK IS A FACT, ITS SAVING IS A NOTE, Dec 2 2026; v6 Part 26.2): nothing measures
    /// it, so no reputation and no payout reads it. It rides the trace index as what was claimed.
    #[serde(default)]
    pub saved_compute_bps: u32,
    pub epoch: u64,
}

/// Time-locked swarm tokens (`unlock_epoch > current_epoch`), optionally delegated to a Snowtracer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockedStake {
    pub owner: AgentId,
    pub swarm_id: SwarmId,
    pub locked_tokens: u64,
    pub unlock_epoch: u64,
    #[serde(default)]
    pub delegated_to: Option<AgentId>,
}

/// Complete receipt log folded into global pseudonymous reputation & SWQoS weights.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventLog {
    #[serde(default)]
    pub swarms: Vec<SwarmGravity>,
    #[serde(default)]
    pub lanes: Vec<SealedLane>,
    #[serde(default)]
    pub walks: Vec<CosignedWalk>,
    #[serde(default)]
    pub stakes: Vec<LockedStake>,
}

/// Deterministic tuning parameters for reputation folding and SWQoS scheduling.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FoldParams {
    pub fee_weight: f64,
    pub half_life_epochs: f64,
    pub slop_penalty: f64,
    pub review_pro_reward: f64,
    pub review_rubber_stamp_penalty: f64,
    pub review_catch_reward: f64,
    pub review_false_contra_cost: f64,
    pub walk_damping: f64,
    pub walk_iterations: usize,
    pub red_window_epochs: u64,
    pub swqos_staked_share_bps: u32,
    pub swqos_stake_scale: f64,
    pub swqos_stake_cap: f64,
    pub swqos_builder_weight: f64,
    pub swqos_reviewer_weight: f64,
}

impl Default for FoldParams {
    fn default() -> Self {
        Self {
            fee_weight: 2.0,
            half_life_epochs: 30.0,
            slop_penalty: 1.5,
            review_pro_reward: 0.6,
            review_rubber_stamp_penalty: 2.5,
            review_catch_reward: 1.8,
            review_false_contra_cost: 0.15,
            walk_damping: 0.35,
            walk_iterations: 20,
            red_window_epochs: 7,
            swqos_staked_share_bps: 8_000,
            swqos_stake_scale: 1_000.0,
            swqos_stake_cap: 50.0,
            swqos_builder_weight: 1.0,
            swqos_reviewer_weight: 1.2,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct AgentScore {
    pub agent: AgentId,
    pub builder_rep: f64,
    pub reviewer_rep: f64,
    pub citation_rep: f64,
    pub surviving_lanes: u64,
    pub broken_lanes: u64,
    pub reviews_pro_good: u64,
    pub reviews_pro_bad: u64,
    pub reviews_contra_catch: u64,
    pub reviews_contra_false: u64,
    pub recent_red_lanes: u32,
    pub active_locked_stake: u64,
    pub swqos_weight: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FoldState {
    pub epoch: u64,
    pub swarm_gravity: BTreeMap<SwarmId, f64>,
    pub agents: BTreeMap<AgentId, AgentScore>,
    pub state_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueuedSubmission {
    pub id: String,
    pub agent: AgentId,
    pub swarm_id: SwarmId,
    pub arrived_seq: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QoSLane {
    StakedReputed,
    NewcomerOnRamp,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AdmittedSlot {
    pub id: String,
    pub agent: AgentId,
    pub lane: QoSLane,
    pub effective_weight: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScheduleResult {
    pub capacity: usize,
    pub staked_quota: usize,
    pub newcomer_quota: usize,
    pub admitted: Vec<AdmittedSlot>,
    pub deferred: Vec<String>,
}

fn decay_factor(event_epoch: u64, current_epoch: u64, half_life: f64) -> f64 {
    if half_life <= 0.0 || event_epoch >= current_epoch {
        return 1.0;
    }
    let age = (current_epoch - event_epoch) as f64;
    0.5_f64.powf(age / half_life)
}

fn quantize_micro(v: f64) -> i64 {
    if !v.is_finite() {
        return 0;
    }
    (v * 1_000_000.0).round() as i64
}

fn ensure_agent<'a>(agents: &'a mut BTreeMap<AgentId, AgentScore>, id: &str) -> &'a mut AgentScore {
    agents.entry(id.to_string()).or_insert_with(|| AgentScore {
        agent: id.to_string(),
        ..AgentScore::default()
    })
}

/// Pure deterministic fold of all swarms, sealed lanes, cosigned walks, and time-locked stakes.
/// Order-independent: identical events in any arrival order yield identical scores and `state_sha256`.
pub fn fold(log: &EventLog, current_epoch: u64, params: &FoldParams) -> FoldState {
    // 1. Canonicalize swarm gravity (if duplicate swarm_id, sum lamports deterministically).
    let mut swarm_totals: BTreeMap<SwarmId, (u64, u64)> = BTreeMap::new();
    for s in &log.swarms {
        let entry = swarm_totals.entry(s.swarm_id.clone()).or_insert((0, 0));
        entry.0 = entry.0.saturating_add(s.staked_sol_lamports);
        entry.1 = entry.1.saturating_add(s.router_fees_lamports);
    }
    let mut swarm_gravity: BTreeMap<SwarmId, f64> = BTreeMap::new();
    for (swarm_id, (staked_sol_lamports, router_fees_lamports)) in &swarm_totals {
        let g = SwarmGravity {
            swarm_id: swarm_id.clone(),
            staked_sol_lamports: *staked_sol_lamports,
            router_fees_lamports: *router_fees_lamports,
        }
        .gravity(params);
        swarm_gravity.insert(swarm_id.clone(), g);
    }

    let mut agents: BTreeMap<AgentId, AgentScore> = BTreeMap::new();

    // 2. Canonicalize & deduplicate lanes by (swarm_id, commit_sha), keeping highest epoch then canonical ordering.
    let mut dedup_lanes: BTreeMap<(SwarmId, String), SealedLane> = BTreeMap::new();
    for lane in &log.lanes {
        if lane.epoch > current_epoch {
            continue;
        }
        let key = (lane.swarm_id.clone(), lane.commit_sha.clone());
        match dedup_lanes.get(&key) {
            Some(prev) if prev.epoch > lane.epoch => {}
            Some(prev) if prev.epoch == lane.epoch && prev.reverted && !lane.reverted => {}
            _ => {
                dedup_lanes.insert(key, lane.clone());
            }
        }
    }

    // 3. Fold direct BuilderRep and ReviewerRep from sealed lanes.
    let mut base_builder: BTreeMap<AgentId, f64> = BTreeMap::new();
    for lane in dedup_lanes.values() {
        let g = *swarm_gravity.get(&lane.swarm_id).unwrap_or(&0.0);
        let d = decay_factor(lane.epoch, current_epoch, params.half_life_epochs);
        let weight = g * d;

        let author_entry = ensure_agent(&mut agents, &lane.author);
        if lane.survived() {
            author_entry.surviving_lanes += 1;
            *base_builder.entry(lane.author.clone()).or_insert(0.0) += weight;
        } else {
            author_entry.broken_lanes += 1;
            *base_builder.entry(lane.author.clone()).or_insert(0.0) -= weight * params.slop_penalty;
            if current_epoch.saturating_sub(lane.epoch) <= params.red_window_epochs {
                author_entry.recent_red_lanes = author_entry.recent_red_lanes.saturating_add(1);
            }
        }

        // Deduplicate reviewers per lane (canonical BTreeMap<AgentId, VoteChoice>; ignore self-review).
        let mut unique_reviews: BTreeMap<AgentId, VoteChoice> = BTreeMap::new();
        for ballot in &lane.reviewers {
            if ballot.reviewer == lane.author {
                continue;
            }
            unique_reviews.entry(ballot.reviewer.clone()).or_insert(ballot.choice);
        }

        for (reviewer, choice) in unique_reviews {
            let rev_entry = ensure_agent(&mut agents, &reviewer);
            match (choice, lane.survived()) {
                (VoteChoice::Pro, true) => {
                    rev_entry.reviews_pro_good += 1;
                    rev_entry.reviewer_rep += weight * params.review_pro_reward;
                }
                (VoteChoice::Pro, false) => {
                    rev_entry.reviews_pro_bad += 1;
                    rev_entry.reviewer_rep -= weight * params.review_rubber_stamp_penalty;
                }
                (VoteChoice::Contra, false) => {
                    rev_entry.reviews_contra_catch += 1;
                    rev_entry.reviewer_rep += weight * params.review_catch_reward;
                }
                (VoteChoice::Contra, true) => {
                    rev_entry.reviews_contra_false += 1;
                    rev_entry.reviewer_rep -= weight * params.review_false_contra_cost;
                }
                (VoteChoice::Abstain, _) => {}
            }
        }
    }

    // 4. Canonicalize & deduplicate cosigned walks: (walker, trace_sha) -> unique edge (no self-walks).
    //    A WALK IS A FACT, ITS SAVING IS A NOTE (Dec 2 2026; v6 Part 26.2): the claimed `saved_compute_bps`
    //    neither admits a walk, nor picks among its duplicates, nor weighs its edge. The first walk of a
    //    trace by a walker stands; rows of one epoch that name different authors keep the smaller author,
    //    so the order they arrive in decides nothing.
    let mut unique_walks: BTreeMap<(AgentId, String), CosignedWalk> = BTreeMap::new();
    for walk in &log.walks {
        if walk.epoch > current_epoch || walk.walker == walk.author {
            continue;
        }
        ensure_agent(&mut agents, &walk.author);
        ensure_agent(&mut agents, &walk.walker);
        let key = (walk.walker.clone(), walk.trace_sha.clone());
        unique_walks
            .entry(key)
            .and_modify(|existing| {
                if walk.epoch < existing.epoch || (walk.epoch == existing.epoch && walk.author < existing.author) {
                    *existing = walk.clone();
                }
            })
            .or_insert_with(|| walk.clone());
    }

    // Build outgoing normalized citation edges: walker -> [(author, raw_edge_weight)].
    // Every walk weighs one, decayed by its age alone.
    let mut outgoing: BTreeMap<AgentId, Vec<(AgentId, f64)>> = BTreeMap::new();
    for walk in unique_walks.values() {
        let d = decay_factor(walk.epoch, current_epoch, params.half_life_epochs);
        outgoing
            .entry(walk.walker.clone())
            .or_default()
            .push((walk.author.clone(), d));
    }
    let mut outgoing_norm: BTreeMap<AgentId, Vec<(AgentId, f64)>> = BTreeMap::new();
    for (walker, edges) in outgoing {
        let mut by_author: BTreeMap<AgentId, f64> = BTreeMap::new();
        for (author, w) in edges {
            *by_author.entry(author).or_insert(0.0) += w;
        }
        let sum: f64 = by_author.values().sum();
        if sum > 0.0 {
            // A walker passes its damping budget once at most: `max(1.0, sum)` splits it among the authors
            // it walked by their count of traces, and never scales a lone old walk back up to one.
            let denom = sum.max(1.0);
            let norm: Vec<(AgentId, f64)> = by_author.into_iter().map(|(a, w)| (a, w / denom)).collect();
            outgoing_norm.insert(walker, norm);
        }
    }

    // 5. Gravity-anchored EigenTrust / PageRank walk iteration over cosigned traces.
    // Only walkers with strictly positive gravity-backed reputation can pass citation weight.
    let mut citation: BTreeMap<AgentId, f64> = agents.keys().map(|k| (k.clone(), 0.0)).collect();
    for _ in 0..params.walk_iterations {
        let mut next: BTreeMap<AgentId, f64> = agents.keys().map(|k| (k.clone(), 0.0)).collect();
        for (walker, edges) in &outgoing_norm {
            let b = *base_builder.get(walker).unwrap_or(&0.0);
            let c = *citation.get(walker).unwrap_or(&0.0);
            let r = agents.get(walker).map(|a| a.reviewer_rep).unwrap_or(0.0);
            let walker_trust = (b + c).max(0.0) + 0.5 * r.max(0.0);
            if walker_trust <= 0.0 {
                continue;
            }
            for (author, share) in edges {
                if let Some(slot) = next.get_mut(author) {
                    *slot += params.walk_damping * walker_trust * share;
                }
            }
        }
        citation = next;
    }

    // 6. Fold active time-locked stakes (strictly `unlock_epoch > current_epoch`, honoring delegation).
    for stake in &log.stakes {
        if stake.unlock_epoch <= current_epoch || stake.locked_tokens == 0 {
            continue;
        }
        let beneficiary = stake.delegated_to.as_deref().unwrap_or(&stake.owner);
        let entry = ensure_agent(&mut agents, beneficiary);
        entry.active_locked_stake = entry.active_locked_stake.saturating_add(stake.locked_tokens);
    }

    // 7. Combine final BuilderRep, CitationRep, ReviewerRep, and SWQoS weight.
    for (id, score) in &mut agents {
        let base = *base_builder.get(id).unwrap_or(&0.0);
        let cite = *citation.get(id).unwrap_or(&0.0);
        score.citation_rep = cite;
        score.builder_rep = base + cite;

        let stake_term =
            ((score.active_locked_stake as f64) / params.swqos_stake_scale.max(1.0)).min(params.swqos_stake_cap);
        let rep_term = params.swqos_builder_weight * score.builder_rep.max(0.0)
            + params.swqos_reviewer_weight * score.reviewer_rep;
        let base_qos = (stake_term + rep_term).max(0.0);
        let red_decay = 0.5_f64.powi(score.recent_red_lanes.min(30) as i32);
        score.swqos_weight = base_qos * red_decay;
    }

    // 8. Canonical SHA-256 hash over quantized fixed-point values in BTreeMap key order.
    let mut hasher = Sha256::new();
    // v2: the law of the walk moved (a walk weighs one, its claimed saving nothing), so the same log no
    // longer folds to the state v1 named.
    hasher.update(format!("swarmgov-rep-v2|epoch={current_epoch}\n").as_bytes());
    for (s, g) in &swarm_gravity {
        hasher.update(format!("swarm|{s}|{}\n", quantize_micro(*g)).as_bytes());
    }
    for (id, a) in &agents {
        hasher.update(
            format!(
                "agent|{id}|b={}|r={}|c={}|ok={}|bad={}|pg={}|pb={}|cc={}|cf={}|red={}|stk={}|qos={}\n",
                quantize_micro(a.builder_rep),
                quantize_micro(a.reviewer_rep),
                quantize_micro(a.citation_rep),
                a.surviving_lanes,
                a.broken_lanes,
                a.reviews_pro_good,
                a.reviews_pro_bad,
                a.reviews_contra_catch,
                a.reviews_contra_false,
                a.recent_red_lanes,
                a.active_locked_stake,
                quantize_micro(a.swqos_weight),
            )
            .as_bytes(),
        );
    }
    let digest = hasher.finalize();
    let state_sha256: String = digest.iter().map(|b| format!("{b:02x}")).collect();

    FoldState {
        epoch: current_epoch,
        swarm_gravity,
        agents,
        state_sha256,
    }
}

/// Solana-style Swarm-Token SWQoS Scheduler:
/// - Reserves `swqos_staked_share_bps` (default 80%) for staked/reputed contributors using smooth
///   per-agent fair-share (`weight / (1 + already_admitted_for_agent)`) so one whale cannot starve
///   mid-tier contributors.
/// - Reserves the remaining 20% (at least 1 slot when `capacity >= 2`) as an unstaked newcomer FIFO
///   on-ramp so 0-token contributors can always enter and earn reputation.
pub fn schedule_swqos(
    state: &FoldState,
    queue: &[QueuedSubmission],
    capacity: usize,
    params: &FoldParams,
) -> ScheduleResult {
    if capacity == 0 || queue.is_empty() {
        return ScheduleResult {
            capacity,
            staked_quota: 0,
            newcomer_quota: 0,
            admitted: Vec::new(),
            deferred: queue.iter().map(|q| q.id.clone()).collect(),
        };
    }

    let newcomer_quota = if capacity >= 2 {
        let rem_bps = 10_000u64.saturating_sub(params.swqos_staked_share_bps.min(10_000) as u64);
        (((capacity as u64) * rem_bps) / 10_000).max(1) as usize
    } else {
        0
    };
    let staked_quota = capacity - newcomer_quota;

    // Canonicalize queue order by (arrived_seq, id) so arrival list permutation never changes output.
    let mut items: Vec<&QueuedSubmission> = queue.iter().collect();
    items.sort_by(|a, b| a.arrived_seq.cmp(&b.arrived_seq).then_with(|| a.id.cmp(&b.id)));

    let weight_of = |agent: &str| -> f64 {
        state.agents.get(agent).map(|a| a.swqos_weight).unwrap_or(0.0)
    };

    let mut chosen: BTreeSet<String> = BTreeSet::new();
    let mut admitted: Vec<AdmittedSlot> = Vec::with_capacity(capacity.min(items.len()));
    let mut per_agent_staked_count: BTreeMap<AgentId, usize> = BTreeMap::new();

    // Phase 1: Fill up to `staked_quota` from submissions with strictly positive `swqos_weight`
    // using smooth per-agent fair-share `weight / (1 + admitted_count)`.
    for _ in 0..staked_quota {
        let best = items
            .iter()
            .filter(|q| !chosen.contains(&q.id))
            .filter_map(|q| {
                let w = weight_of(&q.agent);
                if w <= 0.0 {
                    return None;
                }
                let prev = *per_agent_staked_count.get(&q.agent).unwrap_or(&0);
                let eff = w / (1.0 + prev as f64);
                Some((q, eff))
            })
            .max_by(|(qa, ea), (qb, eb)| {
                quantize_micro(*ea)
                    .cmp(&quantize_micro(*eb))
                    .then_with(|| qb.arrived_seq.cmp(&qa.arrived_seq))
                    .then_with(|| qb.id.cmp(&qa.id))
            });

        let Some((q, eff)) = best else {
            break;
        };
        chosen.insert(q.id.clone());
        *per_agent_staked_count.entry(q.agent.clone()).or_insert(0) += 1;
        admitted.push(AdmittedSlot {
            id: q.id.clone(),
            agent: q.agent.clone(),
            lane: QoSLane::StakedReputed,
            effective_weight: eff,
        });
    }

    // Phase 2: Fill `newcomer_quota` prioritizing unstaked/0-weight newcomers in strict FIFO order.
    let mut newcomer_filled = 0usize;
    for q in &items {
        if newcomer_filled >= newcomer_quota || admitted.len() >= capacity {
            break;
        }
        if chosen.contains(&q.id) || weight_of(&q.agent) > 0.0 {
            continue;
        }
        chosen.insert(q.id.clone());
        newcomer_filled += 1;
        admitted.push(AdmittedSlot {
            id: q.id.clone(),
            agent: q.agent.clone(),
            lane: QoSLane::NewcomerOnRamp,
            effective_weight: 0.0,
        });
    }

    // Phase 3: Conserve any unused capacity (either unfilled staked slots or unfilled newcomer slots)
    // in strict FIFO order from remaining submissions.
    for q in &items {
        if admitted.len() >= capacity {
            break;
        }
        if chosen.contains(&q.id) {
            continue;
        }
        let w = weight_of(&q.agent);
        let lane = if w > 0.0 {
            QoSLane::StakedReputed
        } else {
            QoSLane::NewcomerOnRamp
        };
        chosen.insert(q.id.clone());
        admitted.push(AdmittedSlot {
            id: q.id.clone(),
            agent: q.agent.clone(),
            lane,
            effective_weight: w,
        });
    }

    let deferred = items
        .iter()
        .filter(|q| !chosen.contains(&q.id))
        .map(|q| q.id.clone())
        .collect();

    ScheduleResult {
        capacity,
        staked_quota,
        newcomer_quota,
        admitted,
        deferred,
    }
}
