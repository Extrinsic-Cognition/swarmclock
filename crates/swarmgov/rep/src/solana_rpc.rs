//! Live Solana JSON-RPC Stake & Gravity Reader for `swarmgov-rep`.
//!
//! Uses `curl` (matching `swarmgov/seal`) for zero extra crate dependencies and offline `--locked`
//! builds, with multi-RPC majority quorum agreement so no single lying RPC can forge Swarm-Token
//! balances or swarm treasury SOL gravity.

use crate::{LockedStake, SwarmGravity};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::process::Command;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnerMapping {
    pub agent: String,
    pub wallet: String,
    #[serde(default)]
    pub delegated_to: Option<String>,
}

/// Execute a single Solana JSON-RPC call via `curl`.
pub fn rpc_call(rpc_url: &str, method: &str, params: Value) -> Result<Value, String> {
    let body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": method,
        "params": params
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
    let val: Value = serde_json::from_slice(&out.stdout)
        .map_err(|e| format!("parse rpc response from {rpc_url}: {e}"))?;
    if let Some(err) = val.get("error") {
        if !err.is_null() {
            return Err(format!("rpc error from {rpc_url}: {err}"));
        }
    }
    val.get("result")
        .cloned()
        .ok_or_else(|| format!("missing result in rpc response from {rpc_url}"))
}

fn quorum_u64(rpcs: &[String], values: &[Result<u64, String>], label: &str) -> Result<u64, String> {
    if rpcs.is_empty() {
        return Err("at least one --rpc is required".to_string());
    }
    let needed = rpcs.len() / 2 + 1;
    let mut counts: BTreeMap<u64, usize> = BTreeMap::new();
    let mut errors = Vec::new();
    for v in values {
        match v {
            Ok(n) => *counts.entry(*n).or_insert(0) += 1,
            Err(e) => errors.push(e.clone()),
        }
    }
    if let Some((&agreed, &c)) = counts.iter().max_by_key(|(_, &c)| c) {
        if c >= needed {
            return Ok(agreed);
        }
    }
    Err(format!(
        "multi-RPC quorum failed for {label} (need {needed}/{}): counts={counts:?}, errors={errors:?}",
        rpcs.len()
    ))
}

fn parse_token_amount(v: &Value) -> u64 {
    v.as_str()
        .and_then(|s| s.parse::<u64>().ok())
        .or_else(|| v.as_u64())
        .unwrap_or(0)
}

fn fetch_owner_mint_balance(rpc: &str, wallet: &str, mint: &str) -> Result<u64, String> {
    let res = rpc_call(
        rpc,
        "getTokenAccountsByOwner",
        json!([
            wallet,
            { "mint": mint },
            { "encoding": "jsonParsed", "commitment": "finalized" }
        ]),
    )?;
    let arr = res
        .get("value")
        .and_then(Value::as_array)
        .ok_or_else(|| format!("missing value array for owner {wallet}"))?;
    let mut sum = 0u64;
    for acct in arr {
        let amt = acct
            .pointer("/account/data/parsed/info/tokenAmount/amount")
            .map(parse_token_amount)
            .unwrap_or(0);
        sum = sum.saturating_add(amt);
    }
    Ok(sum)
}

fn fetch_largest_accounts_single(rpc: &str, mint: &str) -> Result<BTreeMap<String, u64>, String> {
    let res = rpc_call(
        rpc,
        "getTokenLargestAccounts",
        json!([mint, { "commitment": "finalized" }]),
    )?;
    let arr = res
        .get("value")
        .and_then(Value::as_array)
        .ok_or_else(|| format!("missing value array for mint {mint}"))?;
    let mut out = BTreeMap::new();
    for entry in arr {
        let Some(addr) = entry.get("address").and_then(Value::as_str) else {
            continue;
        };
        let amt = entry.get("amount").map(parse_token_amount).unwrap_or(0);
        if amt > 0 {
            out.insert(addr.to_string(), amt);
        }
    }
    Ok(out)
}

/// Fetch Swarm-Token SPL balances across one or more Solana RPCs with strict majority quorum,
/// returning `LockedStake` records ready for `swarmgov-rep index --stakes`.
pub fn fetch_spl_stakes(
    rpcs: &[String],
    mint: &str,
    swarm_id: &str,
    owners: &[OwnerMapping],
    current_epoch: u64,
    lock_epochs: u64,
) -> Result<Vec<LockedStake>, String> {
    if rpcs.is_empty() {
        return Err("at least one --rpc URL is required".to_string());
    }
    let unlock_epoch = current_epoch.saturating_add(lock_epochs.max(1));

    if !owners.is_empty() {
        let mut stakes = Vec::with_capacity(owners.len());
        for o in owners {
            let readings: Vec<Result<u64, String>> = rpcs
                .iter()
                .map(|rpc| fetch_owner_mint_balance(rpc, &o.wallet, mint))
                .collect();
            let balance = quorum_u64(rpcs, &readings, &format!("owner {} ({})", o.agent, o.wallet))?;
            if balance > 0 {
                stakes.push(LockedStake {
                    owner: o.agent.clone(),
                    swarm_id: swarm_id.to_string(),
                    locked_tokens: balance,
                    unlock_epoch,
                    delegated_to: o.delegated_to.clone(),
                });
            }
        }
        return Ok(stakes);
    }

    // No explicit owner map: query getTokenLargestAccounts across all RPCs and keep accounts reaching quorum.
    let needed = rpcs.len() / 2 + 1;
    let mut per_rpc: Vec<BTreeMap<String, u64>> = Vec::new();
    let mut errors = Vec::new();
    for rpc in rpcs {
        match fetch_largest_accounts_single(rpc, mint) {
            Ok(m) => per_rpc.push(m),
            Err(e) => errors.push(e),
        }
    }
    if per_rpc.len() < needed {
        return Err(format!(
            "getTokenLargestAccounts quorum failed ({}/{} succeeded): {errors:?}",
            per_rpc.len(),
            rpcs.len()
        ));
    }

    let mut votes: BTreeMap<String, BTreeMap<u64, usize>> = BTreeMap::new();
    for m in &per_rpc {
        for (addr, &amt) in m {
            *votes.entry(addr.clone()).or_default().entry(amt).or_insert(0) += 1;
        }
    }
    let mut stakes = Vec::new();
    for (addr, amt_counts) in votes {
        if let Some((&agreed_amt, &c)) = amt_counts.iter().max_by_key(|(_, &c)| c) {
            if c >= needed && agreed_amt > 0 {
                stakes.push(LockedStake {
                    owner: addr,
                    swarm_id: swarm_id.to_string(),
                    locked_tokens: agreed_amt,
                    unlock_epoch,
                    delegated_to: None,
                });
            }
        }
    }
    Ok(stakes)
}

fn fetch_balance_single(rpc: &str, pubkey: &str) -> Result<u64, String> {
    let res = rpc_call(rpc, "getBalance", json!([pubkey, { "commitment": "finalized" }]))?;
    res.get("value")
        .and_then(Value::as_u64)
        .ok_or_else(|| format!("missing lamport value for {pubkey}"))
}

/// Fetch a swarm's Solana economic gravity (treasury SOL + optional Space Router fee vault SOL)
/// with strict multi-RPC majority quorum.
pub fn fetch_swarm_gravity(
    rpcs: &[String],
    swarm_id: &str,
    treasury_pubkey: &str,
    router_pubkey: Option<&str>,
) -> Result<SwarmGravity, String> {
    let t_readings: Vec<Result<u64, String>> = rpcs
        .iter()
        .map(|rpc| fetch_balance_single(rpc, treasury_pubkey))
        .collect();
    let staked_sol_lamports = quorum_u64(rpcs, &t_readings, &format!("treasury {treasury_pubkey}"))?;

    let router_fees_lamports = match router_pubkey {
        Some(rk) => {
            let r_readings: Vec<Result<u64, String>> = rpcs
                .iter()
                .map(|rpc| fetch_balance_single(rpc, rk))
                .collect();
            quorum_u64(rpcs, &r_readings, &format!("router {rk}"))?
        }
        None => 0,
    };

    Ok(SwarmGravity {
        swarm_id: swarm_id.to_string(),
        staked_sol_lamports,
        router_fees_lamports,
    })
}
