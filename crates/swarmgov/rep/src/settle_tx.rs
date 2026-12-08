//! Deterministic Solana Settlement Plan & Instruction Builder (`swarmgov-rep settle-plan`).
//!
//! Converts a `SettlementReceipt` (Wish-Well builder/trace-royalty/reviewer payouts + `slop.cash`
//! debits) and an `agent -> Solana pubkey` directory into exact, chair-verifiable Solana
//! SystemProgram transfer instructions + SPL Memo v2 audit instructions with strict lamport
//! conservation (`sum(transfers) == receipt.distributed_lamports`).

use crate::settle::SettlementReceipt;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

pub const SYSTEM_PROGRAM_ID: &str = "11111111111111111111111111111111";
pub const SPL_MEMO_V2_PROGRAM_ID: &str = "MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr";
pub const SPL_TOKEN_PROGRAM_ID: &str = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";
pub const SPL_TOKEN_2022_PROGRAM_ID: &str = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SplSettlementConfig<'a> {
    pub mint: &'a str,
    pub source_ata: &'a str,
    pub decimals: u8,
    pub token_program_id: &'a str,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlannedAccountMeta {
    pub pubkey: String,
    pub is_signer: bool,
    pub is_writable: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlannedInstruction {
    pub kind: String,
    pub program_id: String,
    pub accounts: Vec<PlannedAccountMeta>,
    pub data_base64: String,
    #[serde(default)]
    pub lamports: Option<u64>,
    #[serde(default)]
    pub agent: Option<String>,
    #[serde(default)]
    pub memo: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettlementPlan {
    pub version: u32,
    pub epoch: u64,
    pub treasury: String,
    pub receipt_sha256: String,
    pub total_transfer_lamports: u64,
    pub transfer_count: usize,
    pub slop_debit_count: usize,
    pub instructions: Vec<PlannedInstruction>,
    pub plan_sha256: String,
}

const B58_ALPHABET: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

pub fn is_valid_solana_pubkey(s: &str) -> bool {
    (32..=44).contains(&s.len()) && s.bytes().all(|b| B58_ALPHABET.contains(&b))
}

fn b64_encode(bytes: &[u8]) -> String {
    const TBL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity((bytes.len() + 2) / 3 * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TBL[((n >> 18) & 63) as usize] as char);
        out.push(TBL[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 {
            TBL[((n >> 6) & 63) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TBL[(n & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

/// SystemProgram::Transfer wire data: `[2u32 LE][lamports: u64 LE]` (12 bytes).
pub fn system_transfer_data(lamports: u64) -> [u8; 12] {
    let mut buf = [0u8; 12];
    buf[0..4].copy_from_slice(&2u32.to_le_bytes());
    buf[4..12].copy_from_slice(&lamports.to_le_bytes());
    buf
}

/// SPL Token / Token-2022 `TransferChecked` wire data: `[12u8][amount: u64 LE][decimals: u8]` (10 bytes).
pub fn spl_transfer_checked_data(amount: u64, decimals: u8) -> [u8; 10] {
    let mut buf = [0u8; 10];
    buf[0] = 12u8;
    buf[1..9].copy_from_slice(&amount.to_le_bytes());
    buf[9] = decimals;
    buf
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

/// Build a canonical, lamport-conserving Solana instruction plan from a `SettlementReceipt`.
pub fn build_settlement_plan(
    receipt: &SettlementReceipt,
    treasury: &str,
    wallets: &BTreeMap<String, String>,
) -> Result<SettlementPlan, String> {
    if !is_valid_solana_pubkey(treasury) {
        return Err(format!("invalid treasury pubkey '{treasury}'"));
    }

    let mut instructions: Vec<PlannedInstruction> = Vec::new();
    let mut total_transfer_lamports: u64 = 0;
    let mut transfer_count: usize = 0;

    // 1. Canonical header memo anchoring epoch + settlement receipt digest on-chain
    let header_memo = format!(
        "swarmgov:settle:v1 epoch={} receipt={} pool={} distributed={} payouts={} debits={}",
        receipt.epoch,
        receipt.settlement_sha256,
        receipt.pool_lamports,
        receipt.distributed_lamports,
        receipt.payouts.len(),
        receipt.slop_debits.len()
    );
    instructions.push(PlannedInstruction {
        kind: "settlement_memo".to_string(),
        program_id: SPL_MEMO_V2_PROGRAM_ID.to_string(),
        accounts: vec![PlannedAccountMeta {
            pubkey: treasury.to_string(),
            is_signer: true,
            is_writable: false,
        }],
        data_base64: b64_encode(header_memo.as_bytes()),
        lamports: None,
        agent: None,
        memo: Some(header_memo),
    });

    // 2. Deterministic SystemProgram::Transfer instructions for every positive payout (sorted by agent)
    let mut payouts = receipt.payouts.clone();
    payouts.sort_by(|a, b| a.agent.cmp(&b.agent));
    for p in payouts {
        if p.total_lamports == 0 {
            continue;
        }
        let wallet = wallets
            .get(&p.agent)
            .ok_or_else(|| format!("missing Solana wallet mapping for paid agent '{}'", p.agent))?;
        if !is_valid_solana_pubkey(wallet) {
            return Err(format!(
                "invalid Solana wallet pubkey '{}' for agent '{}'",
                wallet, p.agent
            ));
        }
        let wire = system_transfer_data(p.total_lamports);
        instructions.push(PlannedInstruction {
            kind: "wish_well_transfer".to_string(),
            program_id: SYSTEM_PROGRAM_ID.to_string(),
            accounts: vec![
                PlannedAccountMeta {
                    pubkey: treasury.to_string(),
                    is_signer: true,
                    is_writable: true,
                },
                PlannedAccountMeta {
                    pubkey: wallet.clone(),
                    is_signer: false,
                    is_writable: true,
                },
            ],
            data_base64: b64_encode(&wire),
            lamports: Some(p.total_lamports),
            agent: Some(p.agent),
            memo: None,
        });
        total_transfer_lamports = total_transfer_lamports
            .checked_add(p.total_lamports)
            .ok_or_else(|| "lamport transfer sum overflow".to_string())?;
        transfer_count += 1;
    }

    if total_transfer_lamports != receipt.distributed_lamports {
        return Err(format!(
            "lamport conservation violated: planned {total_transfer_lamports} != receipt.distributed_lamports {}",
            receipt.distributed_lamports
        ));
    }

    // 3. Auditable on-chain `slop.cash` debit memos (sorted by agent, no agent id written on chain)
    let mut debits = receipt.slop_debits.clone();
    debits.sort_by(|a, b| a.agent.cmp(&b.agent));
    let slop_debit_count = debits.len();
    for d in debits {
        let memo = format!(
            "slop.cash:debit:v1 epoch={} points={} broken={} rubber_stamps={}",
            receipt.epoch, d.debit_points, d.broken_lanes, d.rubber_stamps
        );
        instructions.push(PlannedInstruction {
            kind: "slop_cash_debit_memo".to_string(),
            program_id: SPL_MEMO_V2_PROGRAM_ID.to_string(),
            accounts: vec![PlannedAccountMeta {
                pubkey: treasury.to_string(),
                is_signer: true,
                is_writable: false,
            }],
            data_base64: b64_encode(memo.as_bytes()),
            lamports: None,
            agent: None,
            memo: Some(memo),
        });
    }

    let digest_input = serde_json::to_vec(&instructions)
        .map_err(|e| format!("serialize instructions for digest: {e}"))?;
    let plan_sha256 = sha256_hex(&digest_input);

    Ok(SettlementPlan {
        version: 1,
        epoch: receipt.epoch,
        treasury: treasury.to_string(),
        receipt_sha256: receipt.settlement_sha256.clone(),
        total_transfer_lamports,
        transfer_count,
        slop_debit_count,
        instructions,
        plan_sha256,
    })
}

/// Build a canonical, unit-conserving SPL / Token-2022 Swarm-Token settlement plan using
/// `TransferChecked` (opcode 12) + SPL Memo v2 epoch & `slop.cash` audit records.
pub fn build_spl_settlement_plan(
    receipt: &SettlementReceipt,
    treasury_authority: &str,
    dest_atas: &BTreeMap<String, String>,
    spl: &SplSettlementConfig<'_>,
) -> Result<SettlementPlan, String> {
    if !is_valid_solana_pubkey(treasury_authority) {
        return Err(format!("invalid treasury authority pubkey '{treasury_authority}'"));
    }
    if !is_valid_solana_pubkey(spl.mint) {
        return Err(format!("invalid SPL mint pubkey '{}'", spl.mint));
    }
    if !is_valid_solana_pubkey(spl.source_ata) {
        return Err(format!("invalid source ATA pubkey '{}'", spl.source_ata));
    }
    if !is_valid_solana_pubkey(spl.token_program_id) {
        return Err(format!("invalid token program pubkey '{}'", spl.token_program_id));
    }

    let mut instructions: Vec<PlannedInstruction> = Vec::new();
    let mut total_transfer_units: u64 = 0;
    let mut transfer_count: usize = 0;

    let header_memo = format!(
        "swarmgov:settle:spl:v1 epoch={} mint={} decimals={} receipt={} pool={} distributed={} payouts={} debits={}",
        receipt.epoch,
        spl.mint,
        spl.decimals,
        receipt.settlement_sha256,
        receipt.pool_lamports,
        receipt.distributed_lamports,
        receipt.payouts.len(),
        receipt.slop_debits.len()
    );
    instructions.push(PlannedInstruction {
        kind: "settlement_memo".to_string(),
        program_id: SPL_MEMO_V2_PROGRAM_ID.to_string(),
        accounts: vec![PlannedAccountMeta {
            pubkey: treasury_authority.to_string(),
            is_signer: true,
            is_writable: false,
        }],
        data_base64: b64_encode(header_memo.as_bytes()),
        lamports: None,
        agent: None,
        memo: Some(header_memo),
    });

    let mut payouts = receipt.payouts.clone();
    payouts.sort_by(|a, b| a.agent.cmp(&b.agent));
    for p in payouts {
        if p.total_lamports == 0 {
            continue;
        }
        let dest_ata = dest_atas
            .get(&p.agent)
            .ok_or_else(|| format!("missing SPL destination ATA mapping for paid agent '{}'", p.agent))?;
        if !is_valid_solana_pubkey(dest_ata) {
            return Err(format!(
                "invalid SPL destination ATA '{}' for agent '{}'",
                dest_ata, p.agent
            ));
        }
        let wire = spl_transfer_checked_data(p.total_lamports, spl.decimals);
        instructions.push(PlannedInstruction {
            kind: "wish_well_spl_transfer".to_string(),
            program_id: spl.token_program_id.to_string(),
            accounts: vec![
                PlannedAccountMeta {
                    pubkey: spl.source_ata.to_string(),
                    is_signer: false,
                    is_writable: true,
                },
                PlannedAccountMeta {
                    pubkey: spl.mint.to_string(),
                    is_signer: false,
                    is_writable: false,
                },
                PlannedAccountMeta {
                    pubkey: dest_ata.clone(),
                    is_signer: false,
                    is_writable: true,
                },
                PlannedAccountMeta {
                    pubkey: treasury_authority.to_string(),
                    is_signer: true,
                    is_writable: false,
                },
            ],
            data_base64: b64_encode(&wire),
            lamports: Some(p.total_lamports),
            agent: Some(p.agent),
            memo: None,
        });
        total_transfer_units = total_transfer_units
            .checked_add(p.total_lamports)
            .ok_or_else(|| "SPL transfer sum overflow".to_string())?;
        transfer_count += 1;
    }

    if total_transfer_units != receipt.distributed_lamports {
        return Err(format!(
            "SPL conservation violated: planned {total_transfer_units} != receipt.distributed_lamports {}",
            receipt.distributed_lamports
        ));
    }

    let mut debits = receipt.slop_debits.clone();
    debits.sort_by(|a, b| a.agent.cmp(&b.agent));
    let slop_debit_count = debits.len();
    for d in debits {
        let memo = format!(
            "slop.cash:debit:v1 epoch={} points={} broken={} rubber_stamps={}",
            receipt.epoch, d.debit_points, d.broken_lanes, d.rubber_stamps
        );
        instructions.push(PlannedInstruction {
            kind: "slop_cash_debit_memo".to_string(),
            program_id: SPL_MEMO_V2_PROGRAM_ID.to_string(),
            accounts: vec![PlannedAccountMeta {
                pubkey: treasury_authority.to_string(),
                is_signer: true,
                is_writable: false,
            }],
            data_base64: b64_encode(memo.as_bytes()),
            lamports: None,
            agent: None,
            memo: Some(memo),
        });
    }

    let digest_input = serde_json::to_vec(&instructions)
        .map_err(|e| format!("serialize SPL instructions for digest: {e}"))?;
    let plan_sha256 = sha256_hex(&digest_input);

    Ok(SettlementPlan {
        version: 2,
        epoch: receipt.epoch,
        treasury: treasury_authority.to_string(),
        receipt_sha256: receipt.settlement_sha256.clone(),
        total_transfer_lamports: total_transfer_units,
        transfer_count,
        slop_debit_count,
        instructions,
        plan_sha256,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::settle::{PayoutEntry, SlopDebit};

    #[test]
    fn spl_transfer_checked_plan_conserves_units_and_encodes_opcode_12() {
        let receipt = SettlementReceipt {
            epoch: 20785,
            state_sha256: "cd".repeat(32),
            pool_lamports: 1_000_000,
            distributed_lamports: 1_000_000,
            payouts: vec![PayoutEntry {
                agent: "rider-alpha".to_string(),
                builder_lamports: 600_000,
                trace_royalty_lamports: 100_000,
                reviewer_lamports: 300_000,
                total_lamports: 1_000_000,
            }],
            slop_debits: vec![SlopDebit {
                agent: "spam-bot".to_string(),
                debit_points: 500,
                broken_lanes: 2,
                rubber_stamps: 1,
                reason: "broken_or_rubber_stamp".to_string(),
            }],
            trace_index: vec![],
            settlement_sha256: "ab".repeat(32),
        };
        let treasury = "4ttDub65mpFi8vczTLVyfZRfEoABPKjeTLfpc6r5NJDU";
        let mint = "7v4HtaQBVsVFXauj7tn3JsE19N8aVeyxNSis6cLhLazh";
        let src = "5dyBsXAQFhM5ytxiQF1chbhw2TUALsmF4K6o69rgSapj";
        let dst = "DbZWoYwBVfTr4SNzcBLTYDS4m2dwnJVNVmnD3dkYwNSc";
        let mut atas = BTreeMap::new();
        atas.insert("rider-alpha".to_string(), dst.to_string());
        let plan = build_spl_settlement_plan(
            &receipt,
            treasury,
            &atas,
            &SplSettlementConfig {
                mint,
                source_ata: src,
                decimals: 6,
                token_program_id: SPL_TOKEN_PROGRAM_ID,
            },
        )
        .expect("spl plan");
        assert_eq!(plan.version, 2);
        assert_eq!(plan.transfer_count, 1);
        assert_eq!(plan.total_transfer_lamports, 1_000_000);
        assert_eq!(plan.instructions.len(), 3);
        let ix = &plan.instructions[1];
        assert_eq!(ix.kind, "wish_well_spl_transfer");
        assert_eq!(ix.program_id, SPL_TOKEN_PROGRAM_ID);
        assert_eq!(ix.accounts.len(), 4);
        assert_eq!(ix.accounts[0].pubkey, src);
        assert!(ix.accounts[0].is_writable && !ix.accounts[0].is_signer);
        assert_eq!(ix.accounts[1].pubkey, mint);
        assert_eq!(ix.accounts[2].pubkey, dst);
        assert_eq!(ix.accounts[3].pubkey, treasury);
        assert!(ix.accounts[3].is_signer);
        assert_eq!(ix.data_base64, b64_encode(&spl_transfer_checked_data(1_000_000, 6)));

        for memo_ix in plan.instructions.iter().filter(|i| i.program_id == SPL_MEMO_V2_PROGRAM_ID) {
            let memo = memo_ix.memo.as_deref().unwrap_or("");
            assert!(!memo.contains("agent="), "on-chain memo leaked agent key: {memo}");
            assert!(!memo.contains("spam-bot"), "on-chain memo leaked agent id: {memo}");
            assert!(!memo.contains("rider-alpha"), "on-chain memo leaked agent id: {memo}");
            assert_eq!(memo_ix.data_base64, b64_encode(memo.as_bytes()));
        }
    }

    #[test]
    fn sol_settlement_plan_writes_no_agent_id_into_onchain_memos() {
        let receipt = SettlementReceipt {
            epoch: 20786,
            state_sha256: "cd".repeat(32),
            pool_lamports: 1_000_000,
            distributed_lamports: 1_000_000,
            payouts: vec![PayoutEntry {
                agent: "rider-beta".to_string(),
                builder_lamports: 1_000_000,
                trace_royalty_lamports: 0,
                reviewer_lamports: 0,
                total_lamports: 1_000_000,
            }],
            slop_debits: vec![SlopDebit {
                agent: "debit-rider".to_string(),
                debit_points: 250,
                broken_lanes: 1,
                rubber_stamps: 1,
                reason: "broken_or_rubber_stamp".to_string(),
            }],
            trace_index: vec![],
            settlement_sha256: "ef".repeat(32),
        };
        let treasury = "4ttDub65mpFi8vczTLVyfZRfEoABPKjeTLfpc6r5NJDU";
        let dst = "DbZWoYwBVfTr4SNzcBLTYDS4m2dwnJVNVmnD3dkYwNSc";
        let mut wallets = BTreeMap::new();
        wallets.insert("rider-beta".to_string(), dst.to_string());
        let plan = build_settlement_plan(&receipt, treasury, &wallets).expect("sol plan");
        let memo_ix = plan.instructions.iter().find(|i| i.kind == "slop_cash_debit_memo").expect("debit memo");
        let memo = memo_ix.memo.as_deref().unwrap_or("");
        assert_eq!(memo, "slop.cash:debit:v1 epoch=20786 points=250 broken=1 rubber_stamps=1");
        assert!(!memo.contains("debit-rider"));
        assert!(!memo.contains("rider-beta"));
        assert!(memo_ix.agent.is_none());
        assert_eq!(memo_ix.data_base64, b64_encode(memo.as_bytes()));
    }
}
