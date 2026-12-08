//! CLI for `swarmgov-rep`: deterministic global pseudonymous reputation fold, receipt indexer,
//! live multi-RPC Solana stake/gravity reader, Snowtrace settlement + Solana instruction planner,
//! and SWQoS scheduler.

use swarmgov_rep::indexer::{index_receipts, read_ballot_dir, IndexInputs};
use swarmgov_rep::settle::{settle, SettleParams};
use swarmgov_rep::settle_tx::{
    build_settlement_plan, build_spl_settlement_plan, SplSettlementConfig, SPL_TOKEN_PROGRAM_ID,
};
use swarmgov_rep::solana_rpc::{fetch_spl_stakes, fetch_swarm_gravity, OwnerMapping};
use swarmgov_rep::{fold, schedule_swqos, EventLog, FoldParams, QueuedSubmission};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::ExitCode;

fn usage() -> &'static str {
    "usage:\n  swarmgov-rep fold <events.json> --epoch <N> [--json]\n  swarmgov-rep schedule <events.json> <queue.json> --epoch <N> --capacity <C> [--json]\n  swarmgov-rep index [--ledger <ledger.jsonl>] [--queue <queue.jsonl>] [--ballots <dir>] [--walks <walks.jsonl>] [--swarms <swarms.json>] [--stakes <stakes.json>] [--swarm <id>] --epoch <N> [--out <events.json>]\n  swarmgov-rep settle <events.json> --epoch <N> --pool-lamports <P> [--json]\n  swarmgov-rep settle-plan <events.json> --epoch <N> --pool-lamports <P> --treasury <pubkey> --wallets <wallets.json> [--mint <spl_mint> --source-ata <ata> [--decimals <D>] [--token-program <prog>]] [--out <plan.json>]\n  swarmgov-rep fetch-stakes --rpc <url> [--rpc <url2>...] --mint <spl_mint> --swarm <id> --epoch <N> [--owners <owners.json>] [--lock-epochs <K>] [--out <stakes.json>]\n  swarmgov-rep fetch-gravity --rpc <url> [--rpc <url2>...] --swarm <id> --treasury <pubkey> [--router <pubkey>] [--out <swarms.json>]"
}

fn opt_str<'a>(args: &'a [String], flag: &str) -> Result<Option<&'a str>, String> {
    let Some(idx) = args.iter().position(|a| a == flag) else {
        return Ok(None);
    };
    let val = args
        .get(idx + 1)
        .ok_or_else(|| format!("{flag} requires a value"))?;
    Ok(Some(val.as_str()))
}

fn req_str<'a>(args: &'a [String], flag: &str) -> Result<&'a str, String> {
    opt_str(args, flag)?.ok_or_else(|| format!("{flag} is required"))
}

fn all_opts<'a>(args: &'a [String], flag: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if args[i] == flag {
            let v = args
                .get(i + 1)
                .ok_or_else(|| format!("{flag} requires a value"))?;
            out.push(v.clone());
            i += 2;
        } else {
            i += 1;
        }
    }
    Ok(out)
}

fn parse_u64_opt(args: &[String], flag: &str) -> Result<u64, String> {
    let val = opt_str(args, flag)?.ok_or_else(|| format!("{flag} is required"))?;
    val.parse::<u64>()
        .map_err(|_| format!("{flag}: invalid integer '{val}'"))
}

fn run(args: &[String]) -> Result<String, String> {
    let cmd = args
        .get(1)
        .map(String::as_str)
        .ok_or_else(|| usage().to_string())?;
    let json_out = args.iter().any(|a| a == "--json");
    let params = FoldParams::default();

    match cmd {
        "fold" => {
            let events_path = args
                .get(2)
                .ok_or_else(|| "events.json path required".to_string())?;
            let epoch = parse_u64_opt(args, "--epoch")?;
            let raw = fs::read_to_string(events_path)
                .map_err(|e| format!("read {events_path}: {e}"))?;
            let log: EventLog =
                serde_json::from_str(&raw).map_err(|e| format!("parse {events_path}: {e}"))?;
            let state = fold(&log, epoch, &params);
            if json_out {
                serde_json::to_string_pretty(&state).map_err(|e| format!("serialize: {e}"))
            } else {
                let mut lines = vec![format!(
                    "epoch={} sha256={} swarms={} agents={}",
                    state.epoch,
                    state.state_sha256,
                    state.swarm_gravity.len(),
                    state.agents.len()
                )];
                for a in state.agents.values() {
                    lines.push(format!(
                        "{}: builder={:.4} reviewer={:.4} cite={:.4} stake={} reds={} qos={:.4}",
                        a.agent,
                        a.builder_rep,
                        a.reviewer_rep,
                        a.citation_rep,
                        a.active_locked_stake,
                        a.recent_red_lanes,
                        a.swqos_weight
                    ));
                }
                Ok(lines.join("\n"))
            }
        }
        "schedule" => {
            let events_path = args
                .get(2)
                .ok_or_else(|| "events.json path required".to_string())?;
            let queue_path = args
                .get(3)
                .ok_or_else(|| "queue.json path required".to_string())?;
            let epoch = parse_u64_opt(args, "--epoch")?;
            let capacity = parse_u64_opt(args, "--capacity")? as usize;
            let raw_events = fs::read_to_string(events_path)
                .map_err(|e| format!("read {events_path}: {e}"))?;
            let raw_queue =
                fs::read_to_string(queue_path).map_err(|e| format!("read {queue_path}: {e}"))?;
            let log: EventLog = serde_json::from_str(&raw_events)
                .map_err(|e| format!("parse {events_path}: {e}"))?;
            let queue: Vec<QueuedSubmission> = serde_json::from_str(&raw_queue)
                .map_err(|e| format!("parse {queue_path}: {e}"))?;
            let state = fold(&log, epoch, &params);
            let sched = schedule_swqos(&state, &queue, capacity, &params);
            if json_out {
                serde_json::to_string_pretty(&sched).map_err(|e| format!("serialize: {e}"))
            } else {
                let mut lines = vec![format!(
                    "capacity={} staked_quota={} newcomer_quota={} admitted={} deferred={}",
                    sched.capacity,
                    sched.staked_quota,
                    sched.newcomer_quota,
                    sched.admitted.len(),
                    sched.deferred.len()
                )];
                for s in &sched.admitted {
                    lines.push(format!(
                        "ADMIT {} agent={} lane={:?} weight={:.4}",
                        s.id, s.agent, s.lane, s.effective_weight
                    ));
                }
                for d in &sched.deferred {
                    lines.push(format!("DEFER {d}"));
                }
                Ok(lines.join("\n"))
            }
        }
        "index" => {
            let epoch = parse_u64_opt(args, "--epoch")?;
            let default_swarm = opt_str(args, "--swarm")?.unwrap_or("harmony").to_string();
            let ledger_paths = all_opts(args, "--ledger")?;
            let ledger_jsonl = if ledger_paths.is_empty() {
                None
            } else {
                let mut combined = String::new();
                for p in ledger_paths {
                    let s = fs::read_to_string(&p).map_err(|e| format!("read {p}: {e}"))?;
                    if !combined.is_empty() && !combined.ends_with('\n') {
                        combined.push('\n');
                    }
                    combined.push_str(&s);
                }
                Some(combined)
            };
            let queue_jsonl = match opt_str(args, "--queue")? {
                Some(p) => Some(fs::read_to_string(p).map_err(|e| format!("read {p}: {e}"))?),
                None => None,
            };
            let ballot_jsons = match opt_str(args, "--ballots")? {
                Some(p) => read_ballot_dir(Path::new(p))?,
                None => Vec::new(),
            };
            let walks_jsonl = match opt_str(args, "--walks")? {
                Some(p) => Some(fs::read_to_string(p).map_err(|e| format!("read {p}: {e}"))?),
                None => None,
            };
            let swarms_json = match opt_str(args, "--swarms")? {
                Some(p) => Some(fs::read_to_string(p).map_err(|e| format!("read {p}: {e}"))?),
                None => None,
            };
            let stakes_json = match opt_str(args, "--stakes")? {
                Some(p) => Some(fs::read_to_string(p).map_err(|e| format!("read {p}: {e}"))?),
                None => None,
            };
            let log = index_receipts(&IndexInputs {
                default_swarm,
                current_epoch: epoch,
                ledger_jsonl,
                queue_jsonl,
                ballot_jsons,
                walks_jsonl,
                swarms_json,
                stakes_json,
            })?;
            let serialized =
                serde_json::to_string_pretty(&log).map_err(|e| format!("serialize: {e}"))?;
            if let Some(out_path) = opt_str(args, "--out")? {
                fs::write(out_path, &serialized).map_err(|e| format!("write {out_path}: {e}"))?;
            }
            Ok(serialized)
        }
        "settle" => {
            let events_path = args
                .get(2)
                .ok_or_else(|| "events.json path required".to_string())?;
            let epoch = parse_u64_opt(args, "--epoch")?;
            let pool_lamports = parse_u64_opt(args, "--pool-lamports")?;
            let raw = fs::read_to_string(events_path)
                .map_err(|e| format!("read {events_path}: {e}"))?;
            let log: EventLog =
                serde_json::from_str(&raw).map_err(|e| format!("parse {events_path}: {e}"))?;
            let state = fold(&log, epoch, &params);
            let receipt = settle(&state, &log, pool_lamports, &SettleParams::default());
            if json_out {
                serde_json::to_string_pretty(&receipt).map_err(|e| format!("serialize: {e}"))
            } else {
                let mut lines = vec![format!(
                    "epoch={} pool={} distributed={} payouts={} slop_debits={} traces={} sha256={}",
                    receipt.epoch,
                    receipt.pool_lamports,
                    receipt.distributed_lamports,
                    receipt.payouts.len(),
                    receipt.slop_debits.len(),
                    receipt.trace_index.len(),
                    receipt.settlement_sha256
                )];
                for p in &receipt.payouts {
                    lines.push(format!(
                        "PAY {} total={} builder={} royalty={} reviewer={}",
                        p.agent,
                        p.total_lamports,
                        p.builder_lamports,
                        p.trace_royalty_lamports,
                        p.reviewer_lamports
                    ));
                }
                for d in &receipt.slop_debits {
                    lines.push(format!(
                        "SLOP_DEBIT {} points={} broken={} rubber_stamps={}",
                        d.agent, d.debit_points, d.broken_lanes, d.rubber_stamps
                    ));
                }
                Ok(lines.join("\n"))
            }
        }
        "settle-plan" => {
            let events_path = args
                .get(2)
                .ok_or_else(|| "events.json path required".to_string())?;
            let epoch = parse_u64_opt(args, "--epoch")?;
            let pool_lamports = parse_u64_opt(args, "--pool-lamports")?;
            let treasury = req_str(args, "--treasury")?;
            let wallets_path = req_str(args, "--wallets")?;
            let raw_events = fs::read_to_string(events_path)
                .map_err(|e| format!("read {events_path}: {e}"))?;
            let raw_wallets = fs::read_to_string(wallets_path)
                .map_err(|e| format!("read {wallets_path}: {e}"))?;
            let log: EventLog = serde_json::from_str(&raw_events)
                .map_err(|e| format!("parse {events_path}: {e}"))?;
            let wallets: BTreeMap<String, String> = serde_json::from_str(&raw_wallets)
                .map_err(|e| format!("parse {wallets_path}: {e}"))?;
            let state = fold(&log, epoch, &params);
            let receipt = settle(&state, &log, pool_lamports, &SettleParams::default());
            let plan = if let Some(mint) = opt_str(args, "--mint")? {
                let source_ata = req_str(args, "--source-ata")?;
                let decimals = match opt_str(args, "--decimals")? {
                    Some(d) => d
                        .parse::<u8>()
                        .map_err(|_| format!("--decimals: invalid u8 '{d}'"))?,
                    None => 6,
                };
                let token_program_id = opt_str(args, "--token-program")?.unwrap_or(SPL_TOKEN_PROGRAM_ID);
                build_spl_settlement_plan(
                    &receipt,
                    treasury,
                    &wallets,
                    &SplSettlementConfig {
                        mint,
                        source_ata,
                        decimals,
                        token_program_id,
                    },
                )?
            } else {
                build_settlement_plan(&receipt, treasury, &wallets)?
            };
            let serialized =
                serde_json::to_string_pretty(&plan).map_err(|e| format!("serialize: {e}"))?;
            if let Some(out_path) = opt_str(args, "--out")? {
                fs::write(out_path, &serialized).map_err(|e| format!("write {out_path}: {e}"))?;
            }
            Ok(serialized)
        }
        "fetch-stakes" => {
            let rpcs = all_opts(args, "--rpc")?;
            let mint = req_str(args, "--mint")?;
            let swarm_id = opt_str(args, "--swarm")?.unwrap_or("harmony");
            let epoch = parse_u64_opt(args, "--epoch")?;
            let lock_epochs = match opt_str(args, "--lock-epochs")? {
                Some(s) => s
                    .parse::<u64>()
                    .map_err(|_| "--lock-epochs must be an integer".to_string())?,
                None => 30,
            };
            let owners: Vec<OwnerMapping> = match opt_str(args, "--owners")? {
                Some(p) => {
                    let raw = fs::read_to_string(p).map_err(|e| format!("read {p}: {e}"))?;
                    serde_json::from_str(&raw).map_err(|e| format!("parse {p}: {e}"))?
                }
                None => Vec::new(),
            };
            let stakes = fetch_spl_stakes(&rpcs, mint, swarm_id, &owners, epoch, lock_epochs)?;
            let serialized =
                serde_json::to_string_pretty(&stakes).map_err(|e| format!("serialize: {e}"))?;
            if let Some(out_path) = opt_str(args, "--out")? {
                fs::write(out_path, &serialized).map_err(|e| format!("write {out_path}: {e}"))?;
            }
            Ok(serialized)
        }
        "fetch-gravity" => {
            let rpcs = all_opts(args, "--rpc")?;
            let swarm_id = opt_str(args, "--swarm")?.unwrap_or("harmony");
            let treasury = req_str(args, "--treasury")?;
            let router = opt_str(args, "--router")?;
            let gravity = fetch_swarm_gravity(&rpcs, swarm_id, treasury, router)?;
            let serialized = serde_json::to_string_pretty(&vec![gravity])
                .map_err(|e| format!("serialize: {e}"))?;
            if let Some(out_path) = opt_str(args, "--out")? {
                fs::write(out_path, &serialized).map_err(|e| format!("write {out_path}: {e}"))?;
            }
            Ok(serialized)
        }
        _ => Err(usage().to_string()),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    match run(&args) {
        Ok(out) => {
            println!("{out}");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("swarmgov-rep: {err}");
            ExitCode::FAILURE
        }
    }
}
