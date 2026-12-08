//! Receipt Indexer for `swarmgov-rep`: ingests real lander `ledger.jsonl`, `press chair --releases`
//! ballot files (`*.releases.json`), `swarmtrace-stamp` cosigned walk logs (`optimism.swarmtrace/stamp/1`),
//! and swarm gravity / time-locked stake snapshots (plus optional live Solana RPC balance reads)
//! into a canonical `EventLog`.

use crate::{
    CosignedWalk, EventLog, LockedStake, ReviewBallot, SealedLane, SwarmGravity, Verdict,
    VoteChoice,
};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone, Default)]
pub struct IndexInputs {
    pub default_swarm: String,
    pub current_epoch: u64,
    pub ledger_jsonl: Option<String>,
    pub queue_jsonl: Option<String>,
    pub ballot_jsons: Vec<String>,
    pub walks_jsonl: Option<String>,
    pub swarms_json: Option<String>,
    pub stakes_json: Option<String>,
}

/// Pure civil date (`YYYY-MM-DD`) to days since 1970-01-01 (Howard Hinnant's algorithm).
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = y - if m <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = m as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + (d as u64) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

/// Extract deterministic day-epoch from ISO-8601 timestamp (`YYYY-MM-DD...`), falling back to `fallback`.
pub fn epoch_from_iso(iso: Option<&str>, fallback: u64) -> u64 {
    let Some(s) = iso else {
        return fallback;
    };
    let bytes = s.as_bytes();
    if bytes.len() < 10 || bytes[4] != b'-' || bytes[7] != b'-' {
        return fallback;
    }
    let Ok(y) = s[0..4].parse::<i64>() else {
        return fallback;
    };
    let Ok(m) = s[5..7].parse::<u32>() else {
        return fallback;
    };
    let Ok(d) = s[8..10].parse::<u32>() else {
        return fallback;
    };
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return fallback;
    }
    days_from_civil(y, m, d).max(0) as u64
}

fn parse_choice(word: &str) -> Option<VoteChoice> {
    match word.trim().to_ascii_uppercase().as_str() {
        "PRO" => Some(VoteChoice::Pro),
        "CONTRA" => Some(VoteChoice::Contra),
        "ABSTAIN" | "ABSTENTIO" => Some(VoteChoice::Abstain),
        _ => None,
    }
}

/// Ingest lander ledger, chair release ballots, cosigned walks, swarms, and locked stakes into `EventLog`.
pub fn index_receipts(inputs: &IndexInputs) -> Result<EventLog, String> {
    let default_swarm = if inputs.default_swarm.is_empty() {
        "harmony".to_string()
    } else {
        inputs.default_swarm.clone()
    };

    let swarms: Vec<SwarmGravity> = match &inputs.swarms_json {
        Some(raw) if !raw.trim().is_empty() => {
            serde_json::from_str(raw).map_err(|e| format!("parse swarms json: {e}"))?
        }
        _ => Vec::new(),
    };

    let stakes: Vec<LockedStake> = match &inputs.stakes_json {
        Some(raw) if !raw.trim().is_empty() => {
            serde_json::from_str(raw).map_err(|e| format!("parse stakes json: {e}"))?
        }
        _ => Vec::new(),
    };

    // 0. Parse lander queue.jsonl (`by` seat/pubkey attribution by commit & branch) so ledger rows
    // that omit `by` accumulate BuilderRep on real pseudonymous seats rather than branch names.
    let mut by_commit: BTreeMap<String, String> = BTreeMap::new();
    let mut by_branch: BTreeMap<String, String> = BTreeMap::new();
    if let Some(raw) = &inputs.queue_jsonl {
        for line in raw.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Ok(row) = serde_json::from_str::<Value>(trimmed) else {
                continue;
            };
            let Some(seat) = row
                .get("by")
                .or_else(|| row.get("author"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                continue;
            };
            if let Some(commit) = row.get("commit").and_then(Value::as_str) {
                by_commit.insert(commit.to_string(), seat.to_string());
            }
            if let Some(branch) = row.get("branch").and_then(Value::as_str) {
                by_branch.insert(branch.to_string(), seat.to_string());
            }
        }
    }

    // 1. Parse ballots first into commit_sha -> BTreeMap<voter, VoteChoice>.
    let mut ballots_by_commit: BTreeMap<String, BTreeMap<String, VoteChoice>> = BTreeMap::new();
    for (idx, raw) in inputs.ballot_jsons.iter().enumerate() {
        if raw.trim().is_empty() {
            continue;
        }
        let val: Value =
            serde_json::from_str(raw).map_err(|e| format!("parse ballot file #{idx}: {e}"))?;
        let rows: Vec<&Value> = if let Some(arr) = val.as_array() {
            arr.iter().collect()
        } else if let Some(arr) = val.get("signatures").and_then(Value::as_array) {
            arr.iter().collect()
        } else if val.is_object() {
            vec![&val]
        } else {
            Vec::new()
        };
        for row in rows {
            let Some(commit) = row.get("commit").and_then(Value::as_str) else {
                continue;
            };
            let Some(voter) = row
                .get("voter")
                .or_else(|| row.get("reviewer"))
                .or_else(|| row.get("voter_key_id"))
                .and_then(Value::as_str)
            else {
                continue;
            };
            let Some(choice_str) = row.get("choice").and_then(Value::as_str) else {
                continue;
            };
            let Some(choice) = parse_choice(choice_str) else {
                continue;
            };
            ballots_by_commit
                .entry(commit.to_string())
                .or_default()
                .insert(voter.to_string(), choice);
        }
    }

    // 2. Parse lander ledger JSONL rows (`landed`, `refused`, `reverted`).
    let mut lanes_by_commit: BTreeMap<String, SealedLane> = BTreeMap::new();
    let mut reverted_commits: Vec<String> = Vec::new();
    if let Some(raw) = &inputs.ledger_jsonl {
        for (line_no, line) in raw.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let row: Value = serde_json::from_str(trimmed)
                .map_err(|e| format!("parse ledger line {}: {e}", line_no + 1))?;
            let Some(outcome) = row.get("outcome").and_then(Value::as_str) else {
                continue;
            };
            let swarm_id = row
                .get("swarm_id")
                .or_else(|| row.get("swarm"))
                .and_then(Value::as_str)
                .unwrap_or(&default_swarm)
                .to_string();
            let epoch = row
                .get("epoch")
                .and_then(Value::as_u64)
                .unwrap_or_else(|| epoch_from_iso(row.get("at").and_then(Value::as_str), inputs.current_epoch));

            match outcome {
                "landed" => {
                    let Some(commit_sha) = row
                        .get("merge")
                        .or_else(|| row.get("commit"))
                        .and_then(Value::as_str)
                    else {
                        continue;
                    };
                    let tip_sha = row.get("commit").and_then(Value::as_str);
                    let branch_name = row.get("branch").and_then(Value::as_str);
                    let author = row
                        .get("by")
                        .or_else(|| row.get("author"))
                        .and_then(Value::as_str)
                        .or_else(|| tip_sha.and_then(|c| by_commit.get(c).map(String::as_str)))
                        .or_else(|| by_commit.get(commit_sha).map(String::as_str))
                        .or_else(|| branch_name.and_then(|b| by_branch.get(b).map(String::as_str)))
                        .or(branch_name)
                        .unwrap_or("unknown")
                        .to_string();
                    let mut reviewers_map: BTreeMap<String, VoteChoice> = BTreeMap::new();
                    if let Some(m) = ballots_by_commit.get(commit_sha) {
                        for (v, c) in m {
                            reviewers_map.insert(v.clone(), *c);
                        }
                    }
                    if let Some(tip) = tip_sha {
                        if let Some(m) = ballots_by_commit.get(tip) {
                            for (v, c) in m {
                                reviewers_map.entry(v.clone()).or_insert(*c);
                            }
                        }
                    }
                    let reviewers = reviewers_map
                        .into_iter()
                        .map(|(reviewer, choice)| ReviewBallot { reviewer, choice })
                        .collect();
                    lanes_by_commit.insert(
                        commit_sha.to_string(),
                        SealedLane {
                            commit_sha: commit_sha.to_string(),
                            swarm_id,
                            author,
                            verdict: Verdict::Ratum,
                            reverted: false,
                            reviewers,
                            epoch,
                        },
                    );
                }
                "refused" => {
                    let Some(commit_sha) = row.get("commit").and_then(Value::as_str) else {
                        continue;
                    };
                    let branch_name = row.get("branch").and_then(Value::as_str);
                    let author = row
                        .get("by")
                        .or_else(|| row.get("author"))
                        .and_then(Value::as_str)
                        .or_else(|| by_commit.get(commit_sha).map(String::as_str))
                        .or_else(|| branch_name.and_then(|b| by_branch.get(b).map(String::as_str)))
                        .or(branch_name)
                        .unwrap_or("unknown")
                        .to_string();
                    let reviewers = ballots_by_commit
                        .get(commit_sha)
                        .map(|m| {
                            m.iter()
                                .map(|(r, c)| ReviewBallot {
                                    reviewer: r.clone(),
                                    choice: *c,
                                })
                                .collect()
                        })
                        .unwrap_or_default();
                    lanes_by_commit
                        .entry(commit_sha.to_string())
                        .or_insert(SealedLane {
                            commit_sha: commit_sha.to_string(),
                            swarm_id,
                            author,
                            verdict: Verdict::Reiectum,
                            reverted: false,
                            reviewers,
                            epoch,
                        });
                }
                "reverted" => {
                    if let Some(target) = row.get("reverts").and_then(Value::as_str) {
                        reverted_commits.push(target.to_string());
                    }
                }
                _ => {}
            }
        }
    }

    for rev_target in reverted_commits {
        if let Some(lane) = lanes_by_commit.get_mut(&rev_target) {
            lane.reverted = true;
        }
    }

    // 3. Parse cosigned walks JSONL (`optimism.swarmtrace/stamp/1` or native `CosignedWalk`).
    let mut walks: Vec<CosignedWalk> = Vec::new();
    if let Some(raw) = &inputs.walks_jsonl {
        for (line_no, line) in raw.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let row: Value = serde_json::from_str(trimmed)
                .map_err(|e| format!("parse walks line {}: {e}", line_no + 1))?;
            let Some(trace_sha) = row
                .get("trace_sha")
                .or_else(|| row.get("trace"))
                .or_else(|| row.get("sha256"))
                .and_then(Value::as_str)
            else {
                continue;
            };
            let Some(author) = row
                .get("author")
                .or_else(|| row.get("by"))
                .and_then(Value::as_str)
            else {
                continue;
            };
            let Some(walker) = row
                .get("walker")
                .or_else(|| row.get("stamper"))
                .and_then(Value::as_str)
            else {
                continue;
            };
            if author == walker {
                continue;
            }
            // A row that claims no saving claims none: the indexer invents no number (it assumed 5,000,
            // half the compute, for every stamp until Dec 2 2026, and no stamp of the house carries one).
            let saved_compute_bps = row
                .get("saved_compute_bps")
                .and_then(Value::as_u64)
                .unwrap_or(0)
                .min(10_000) as u32;
            let epoch = row
                .get("epoch")
                .and_then(Value::as_u64)
                .unwrap_or_else(|| epoch_from_iso(row.get("at").and_then(Value::as_str), inputs.current_epoch));
            walks.push(CosignedWalk {
                trace_sha: trace_sha.to_string(),
                author: author.to_string(),
                walker: walker.to_string(),
                saved_compute_bps,
                epoch,
            });
        }
    }

    Ok(EventLog {
        swarms,
        lanes: lanes_by_commit.into_values().collect(),
        walks,
        stakes,
    })
}

/// Read all `*.json` files inside a ballots directory (sorted canonically).
pub fn read_ballot_dir(dir: &Path) -> Result<Vec<String>, String> {
    let mut files: Vec<PathBuf> = fs::read_dir(dir)
        .map_err(|e| format!("read ballots dir {}: {e}", dir.display()))?
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|ext| ext == "json"))
        .collect();
    files.sort();
    let mut out = Vec::with_capacity(files.len());
    for p in files {
        out.push(fs::read_to_string(&p).map_err(|e| format!("read {}: {e}", p.display()))?);
    }
    Ok(out)
}

/// Optional live Solana JSON-RPC `getBalance` read (using `curl`, zero HTTP crate bloat, matching `swarmgov/seal`).
pub fn fetch_solana_lamports(rpc_url: &str, pubkey: &str) -> Result<u64, String> {
    let body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "getBalance",
        "params": [pubkey, { "commitment": "finalized" }]
    })
    .to_string();
    let out = Command::new("curl")
        .args([
            "-sS",
            "--max-time",
            "15",
            "-H",
            "Content-Type: application/json",
            "-d",
            &body,
            rpc_url,
        ])
        .output()
        .map_err(|e| format!("curl {rpc_url}: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "curl {rpc_url} failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let parsed: Value =
        serde_json::from_slice(&out.stdout).map_err(|e| format!("rpc json from {rpc_url}: {e}"))?;
    parsed
        .get("result")
        .and_then(|r| r.get("value"))
        .and_then(Value::as_u64)
        .ok_or_else(|| format!("rpc {rpc_url} returned no lamport value for {pubkey}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{fold, FoldParams};

    #[test]
    fn queue_jsonl_join_attributes_landings_to_real_seats_and_ingests_pq_ballots() {
        let day = format!("{}-{:02}-{:02}", 2026, 11, 28);
        let queue_jsonl = [
            format!("{{\"v\":1,\"branch\":\"lane/alpha\",\"commit\":\"aa11\",\"by\":\"rider-1\",\"at\":\"{day}T20:00:00Z\"}}\n"),
            format!("{{\"v\":1,\"branch\":\"lane/beta\",\"commit\":\"bb22\",\"by\":\"rider-1\",\"at\":\"{day}T21:00:00Z\"}}\n"),
            format!("{{\"v\":1,\"branch\":\"lane/bad\",\"commit\":\"cc33\",\"by\":\"spam-seat\",\"at\":\"{day}T22:00:00Z\"}}\n"),
        ]
        .concat();
        let ledger_jsonl = [
            format!("{{\"outcome\":\"landed\",\"branch\":\"lane/alpha\",\"commit\":\"aa11\",\"merge\":\"m111\",\"at\":\"{day}T20:05:00Z\"}}\n"),
            format!("{{\"outcome\":\"landed\",\"branch\":\"lane/beta\",\"commit\":\"bb22\",\"merge\":\"m222\",\"at\":\"{day}T21:05:00Z\"}}\n"),
            format!("{{\"outcome\":\"refused\",\"branch\":\"lane/bad\",\"commit\":\"cc33\",\"at\":\"{day}T22:05:00Z\"}}\n"),
        ]
        .concat();
        let ballot = serde_json::json!({
            "release": "lane-bad",
            "commit": "cc33",
            "voter": "reviewer-seat-7",
            "voter_key_id": "deadbeef",
            "choice": "CONTRA",
            "proof_sha256": "11".repeat(32)
        })
        .to_string();
        let swarms = serde_json::json!([{
            "swarm_id": "harmony",
            "staked_sol_lamports": 50_000_000_000u64,
            "router_fees_lamports": 5_000_000_000u64
        }])
        .to_string();

        let log = index_receipts(&IndexInputs {
            default_swarm: "harmony".to_string(),
            current_epoch: 20785,
            ledger_jsonl: Some(ledger_jsonl.to_string()),
            queue_jsonl: Some(queue_jsonl.to_string()),
            ballot_jsons: vec![ballot],
            walks_jsonl: None,
            swarms_json: Some(swarms),
            stakes_json: None,
        })
        .expect("index receipts");

        assert_eq!(log.lanes.len(), 3);
        let state = fold(&log, 20785, &FoldParams::default());
        let builder = state.agents.get("rider-1").expect("rider-1 accumulated");
        assert_eq!(builder.surviving_lanes, 2, "both alpha & beta credit rider-1");
        assert!(state.agents.get("lane/alpha").is_none(), "branch name must not be credited when queue.jsonl maps seat");
        let reviewer = state.agents.get("reviewer-seat-7").expect("reviewer credited");
        assert_eq!(reviewer.reviews_contra_catch, 1);
        assert!(reviewer.reviewer_rep > 0.0);
    }
}
