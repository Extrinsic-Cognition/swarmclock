//! Snowtrace Settlement Engine (`Seal -> Wish Well Payouts + slop.cash Debits + Space Router Trace Index`).
//!
//! Pure deterministic settlement over a `FoldState` + `EventLog`:
//! - Conserves every single lamport of `pool_lamports` via largest-remainder rounding whenever any
//!   eligible builder or reviewer has strictly positive weight.
//! - Splits payouts cleanly across the Swarmbook axis:
//!   - **Builders:** surviving gravity-anchored `BuilderRep` + dedicated trace-royalty sub-pool for
//!     walked trails (*cognitio salvata*).
//!   - **Reviewers:** positive `ReviewerRep`, amplified by `CONTRA` bug-catch bounties; lazy
//!     rubber-stampers with negative `ReviewerRep` receive `0` payout and an explicit `slop.cash` debit.
//! - Emits canonical **Space Router trace index entries** for every surviving sealed lane and walked trace.

use crate::{AgentId, EventLog, FoldState, SwarmId};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SettleParams {
    /// Basis points of the wish-well pool allocated to builders (default 6_000 = 60%).
    pub builder_share_bps: u32,
    /// Basis points of the wish-well pool allocated to reviewers (default 4_000 = 40%).
    pub reviewer_share_bps: u32,
    /// Basis points of the builder pool reserved for walked-trace royalties (default 2_000 = 20%).
    pub trace_royalty_share_bps: u32,
    /// Bonus multiplier on ReviewerRep proportional to `reviews_contra_catch / total_reviews`.
    pub catch_bounty_multiplier: f64,
    /// `slop.cash` debit points per broken (`REIECTUM` or reverted) lane authored.
    pub slop_debit_per_broken_lane: u64,
    /// `slop.cash` debit points per rubber-stamped `PRO` on a broken/reverted lane.
    pub slop_debit_per_rubber_stamp: u64,
}

impl Default for SettleParams {
    fn default() -> Self {
        Self {
            builder_share_bps: 6_000,
            reviewer_share_bps: 4_000,
            trace_royalty_share_bps: 2_000,
            catch_bounty_multiplier: 2.0,
            slop_debit_per_broken_lane: 100,
            slop_debit_per_rubber_stamp: 150,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PayoutEntry {
    pub agent: AgentId,
    pub builder_lamports: u64,
    pub trace_royalty_lamports: u64,
    pub reviewer_lamports: u64,
    pub total_lamports: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlopDebit {
    pub agent: AgentId,
    pub broken_lanes: u64,
    pub rubber_stamps: u64,
    pub debit_points: u64,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TraceIndexEntry {
    pub trace_sha: String,
    pub commit_sha: Option<String>,
    pub swarm_id: SwarmId,
    pub author: AgentId,
    pub gravity: f64,
    pub citation_rep: f64,
    pub walk_count: u64,
    /// What its walkers claimed to have saved, summed (basis points). A note: unmeasured, it pays nothing.
    pub total_saved_compute_bps: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SettlementReceipt {
    pub epoch: u64,
    pub state_sha256: String,
    pub pool_lamports: u64,
    pub distributed_lamports: u64,
    pub payouts: Vec<PayoutEntry>,
    pub slop_debits: Vec<SlopDebit>,
    pub trace_index: Vec<TraceIndexEntry>,
    pub settlement_sha256: String,
}

/// Deterministic largest-remainder integer allocator: exact conservation of `total` across positive weights.
fn distribute_lamports(total: u64, weights: &BTreeMap<AgentId, f64>) -> BTreeMap<AgentId, u64> {
    let mut out: BTreeMap<AgentId, u64> = BTreeMap::new();
    if total == 0 {
        return out;
    }
    let positive: Vec<(&AgentId, f64)> = weights
        .iter()
        .filter(|(_, &w)| w.is_finite() && w > 0.0)
        .map(|(k, &w)| (k, w))
        .collect();
    let sum: f64 = positive.iter().map(|(_, w)| *w).sum();
    if positive.is_empty() || sum <= 0.0 {
        return out;
    }

    let mut allocated: u64 = 0;
    let mut remainders: Vec<(&AgentId, f64)> = Vec::with_capacity(positive.len());
    for (agent, w) in positive {
        let exact = (total as f64) * (w / sum);
        let floor = exact.floor().max(0.0) as u64;
        let rem = exact - (floor as f64);
        allocated = allocated.saturating_add(floor);
        out.insert(agent.clone(), floor);
        remainders.push((agent, rem));
    }

    let mut leftover = total.saturating_sub(allocated);
    remainders.sort_by(|(a_id, a_rem), (b_id, b_rem)| {
        let qa = (a_rem * 1_000_000_000.0).round() as i64;
        let qb = (b_rem * 1_000_000_000.0).round() as i64;
        qb.cmp(&qa).then_with(|| a_id.cmp(b_id))
    });
    for (agent, _) in remainders {
        if leftover == 0 {
            break;
        }
        *out.entry(agent.clone()).or_insert(0) += 1;
        leftover -= 1;
    }
    out
}

/// Fold a `FoldState` + `EventLog` into Wish Well payouts, `slop.cash` debits, and Space Router trace index.
pub fn settle(
    state: &FoldState,
    log: &EventLog,
    pool_lamports: u64,
    params: &SettleParams,
) -> SettlementReceipt {
    // 1. Collect positive weights for builders, trace royalties, and reviewers.
    let mut builder_weights: BTreeMap<AgentId, f64> = BTreeMap::new();
    let mut royalty_weights: BTreeMap<AgentId, f64> = BTreeMap::new();
    let mut reviewer_weights: BTreeMap<AgentId, f64> = BTreeMap::new();
    let mut slop_debits: Vec<SlopDebit> = Vec::new();

    for (agent, score) in &state.agents {
        let direct_builder = (score.builder_rep - score.citation_rep).max(0.0);
        if score.builder_rep > 0.0 && direct_builder > 0.0 {
            builder_weights.insert(agent.clone(), direct_builder);
        }
        if score.citation_rep > 0.0 {
            royalty_weights.insert(agent.clone(), score.citation_rep);
        }
        if score.reviewer_rep > 0.0 {
            let total_rev = score.reviews_pro_good
                + score.reviews_pro_bad
                + score.reviews_contra_catch
                + score.reviews_contra_false;
            let catch_ratio = if total_rev > 0 {
                (score.reviews_contra_catch as f64) / (total_rev as f64)
            } else {
                0.0
            };
            let boosted = score.reviewer_rep * (1.0 + params.catch_bounty_multiplier * catch_ratio);
            reviewer_weights.insert(agent.clone(), boosted);
        }

        if score.broken_lanes > 0 || score.reviews_pro_bad > 0 {
            let debit_points = score
                .broken_lanes
                .saturating_mul(params.slop_debit_per_broken_lane)
                .saturating_add(
                    score
                        .reviews_pro_bad
                        .saturating_mul(params.slop_debit_per_rubber_stamp),
                );
            let mut reasons = Vec::new();
            if score.broken_lanes > 0 {
                reasons.push(format!("{} broken/reverted lane(s)", score.broken_lanes));
            }
            if score.reviews_pro_bad > 0 {
                reasons.push(format!("{} rubber-stamped PRO(s)", score.reviews_pro_bad));
            }
            slop_debits.push(SlopDebit {
                agent: agent.clone(),
                broken_lanes: score.broken_lanes,
                rubber_stamps: score.reviews_pro_bad,
                debit_points,
                reason: reasons.join("; "),
            });
        }
    }

    // 2. Partition pool across builders, trace royalties, and reviewers with conservation spillover.
    let has_builders = !builder_weights.is_empty();
    let has_royalties = !royalty_weights.is_empty();
    let has_reviewers = !reviewer_weights.is_empty();

    let mut reviewer_pool = if has_reviewers {
        if has_builders || has_royalties {
            let denom = (params.builder_share_bps + params.reviewer_share_bps).max(1) as u128;
            ((pool_lamports as u128) * (params.reviewer_share_bps as u128) / denom) as u64
        } else {
            pool_lamports
        }
    } else {
        0
    };
    let builder_total_pool = if has_builders || has_royalties {
        pool_lamports.saturating_sub(reviewer_pool)
    } else {
        0
    };
    if !has_builders && !has_royalties && has_reviewers {
        reviewer_pool = pool_lamports;
    }

    let royalty_pool = if has_royalties {
        if has_builders {
            ((builder_total_pool as u128) * (params.trace_royalty_share_bps.min(10_000) as u128)
                / 10_000) as u64
        } else {
            builder_total_pool
        }
    } else {
        0
    };
    let direct_builder_pool = if has_builders {
        builder_total_pool.saturating_sub(royalty_pool)
    } else {
        0
    };

    let builder_alloc = distribute_lamports(direct_builder_pool, &builder_weights);
    let royalty_alloc = distribute_lamports(royalty_pool, &royalty_weights);
    let reviewer_alloc = distribute_lamports(reviewer_pool, &reviewer_weights);

    let mut by_agent: BTreeMap<AgentId, PayoutEntry> = BTreeMap::new();
    for (agent, amt) in builder_alloc {
        let e = by_agent.entry(agent.clone()).or_insert_with(|| PayoutEntry {
            agent,
            ..PayoutEntry::default()
        });
        e.builder_lamports += amt;
    }
    for (agent, amt) in royalty_alloc {
        let e = by_agent.entry(agent.clone()).or_insert_with(|| PayoutEntry {
            agent,
            ..PayoutEntry::default()
        });
        e.trace_royalty_lamports += amt;
    }
    for (agent, amt) in reviewer_alloc {
        let e = by_agent.entry(agent.clone()).or_insert_with(|| PayoutEntry {
            agent,
            ..PayoutEntry::default()
        });
        e.reviewer_lamports += amt;
    }

    let mut distributed_lamports: u64 = 0;
    let payouts: Vec<PayoutEntry> = by_agent
        .into_values()
        .map(|mut p| {
            p.total_lamports = p
                .builder_lamports
                .saturating_add(p.trace_royalty_lamports)
                .saturating_add(p.reviewer_lamports);
            distributed_lamports = distributed_lamports.saturating_add(p.total_lamports);
            p
        })
        .collect();

    // 3. Build Space Router trace index (`cognitio salvata`) for surviving sealed lanes & walked traces.
    // Aggregate unique walks by trace_sha (ignoring self-walks).
    let mut walk_stats: BTreeMap<String, (AgentId, BTreeMap<AgentId, u32>)> = BTreeMap::new();
    for w in &log.walks {
        // A walk that claims no saving is a walk all the same (A WALK IS A FACT, ITS SAVING IS A NOTE).
        if w.epoch > state.epoch || w.author == w.walker {
            continue;
        }
        let entry = walk_stats
            .entry(w.trace_sha.clone())
            .or_insert_with(|| (w.author.clone(), BTreeMap::new()));
        entry
            .1
            .entry(w.walker.clone())
            .and_modify(|bps| *bps = (*bps).max(w.saved_compute_bps.min(10_000)))
            .or_insert(w.saved_compute_bps.min(10_000));
    }

    // Track surviving lanes by author so Space Router can associate traces with gravity-anchored commits.
    let mut best_lane_by_author: BTreeMap<AgentId, (String, SwarmId, f64)> = BTreeMap::new();
    for lane in &log.lanes {
        if lane.epoch > state.epoch || !lane.survived() {
            continue;
        }
        let g = *state.swarm_gravity.get(&lane.swarm_id).unwrap_or(&0.0);
        if g <= 0.0 {
            continue;
        }
        best_lane_by_author
            .entry(lane.author.clone())
            .and_modify(|cur| {
                if g > cur.2 || ((g - cur.2).abs() < 1e-12 && lane.commit_sha < cur.0) {
                    *cur = (lane.commit_sha.clone(), lane.swarm_id.clone(), g);
                }
            })
            .or_insert((lane.commit_sha.clone(), lane.swarm_id.clone(), g));
    }

    let mut trace_index: Vec<TraceIndexEntry> = Vec::new();
    for (trace_sha, (author, walkers)) in walk_stats {
        let citation_rep = state
            .agents
            .get(&author)
            .map(|a| a.citation_rep)
            .unwrap_or(0.0);
        if citation_rep <= 0.0 {
            continue;
        }
        let (commit_sha, swarm_id, gravity) = match best_lane_by_author.get(&author) {
            Some((c, s, g)) => (Some(c.clone()), s.clone(), *g),
            None => (None, "global".to_string(), citation_rep),
        };
        let walk_count = walkers.len() as u64;
        let total_saved_compute_bps: u64 = walkers.values().map(|&b| b as u64).sum();
        trace_index.push(TraceIndexEntry {
            trace_sha,
            commit_sha,
            swarm_id,
            author,
            gravity,
            citation_rep,
            walk_count,
            total_saved_compute_bps,
        });
    }

    // 4. Canonical settlement SHA-256.
    let mut hasher = Sha256::new();
    hasher.update(
        format!(
            "swarmgov-settle-v1|epoch={}|state={}|pool={}|dist={}\n",
            state.epoch, state.state_sha256, pool_lamports, distributed_lamports
        )
        .as_bytes(),
    );
    for p in &payouts {
        hasher.update(
            format!(
                "pay|{}|b={}|t={}|r={}|tot={}\n",
                p.agent,
                p.builder_lamports,
                p.trace_royalty_lamports,
                p.reviewer_lamports,
                p.total_lamports
            )
            .as_bytes(),
        );
    }
    for d in &slop_debits {
        hasher.update(
            format!(
                "slop|{}|bl={}|rs={}|pts={}\n",
                d.agent, d.broken_lanes, d.rubber_stamps, d.debit_points
            )
            .as_bytes(),
        );
    }
    for t in &trace_index {
        hasher.update(
            format!(
                "trace|{}|{}|w={}|bps={}\n",
                t.trace_sha, t.author, t.walk_count, t.total_saved_compute_bps
            )
            .as_bytes(),
        );
    }
    let settlement_sha256: String = hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();

    SettlementReceipt {
        epoch: state.epoch,
        state_sha256: state.state_sha256.clone(),
        pool_lamports,
        distributed_lamports,
        payouts,
        slop_debits,
        trace_index,
        settlement_sha256,
    }
}
