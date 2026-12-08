//! A LATE JOINER (CONTRACT.md "A late joiner: the tables as they stand and the snapshot"). At T, the end of any batch a pack's decode was
//! fed, the decode answers the join: every part of its own that still stands (the manifest's start parts are the host's), then the
//! snapshot, rows that bring a fresh law to the state at T. A snapshot is rows, so the law's doors do not change: a host hands them to
//! `law_rows` as batches from seq 0 ([`batches`]) and the live batches after T continue the seq.
//!
//! The manifest says a pack answers a join by `join.look_back_us` ([`JOIN_FORM`], [`encode`], [`look_back_us`]); a manifest without it is
//! a pack/0.1 manifest as before, and its joiner is fed the chain from the first row.
use crate::pack::Manifest;
use crate::{Error, PACK_FORM};
use serde_json::{json, Value};

/// the form of a manifest that names its look back: pack/0.1 plus `join`. A pack/0.1 reader loads it as a newer minor (the field passed
/// over), so a host that knows no join feeds the chain from the first row as it always did
pub const JOIN_FORM: &str = "pack/0.2";

/// a decode as a process (the kit's `"decode":"command:<path>"`) is asked for the join at T by this length in place of a batch's
pub const JOIN_ASK: u32 = u32::MAX;

/// the longest look back a manifest may name: ten minutes. A law that reads further back than this keeps state of the stream's age,
/// and its snapshot is no longer bounded by the scene
pub const MAX_LOOK_BACK_US: u64 = 600_000_000;

/// the manifest of a pack that answers a join, its law reading at most `look_back_us` behind the newest row: form pack/0.2, `join`
/// added, every other byte as pack/0.1 writes it
pub fn encode(m: &Manifest, look_back_us: u64) -> Result<Vec<u8>, Error> {
    if look_back_us == 0 || look_back_us > MAX_LOOK_BACK_US {
        return Err(Error::Manifest("join.look_back_us: 1 µs to ten minutes".into()));
    }
    m.encode()?;
    let mut v = m.value();
    v["form"] = json!(JOIN_FORM);
    v["join"] = json!({ "look_back_us": look_back_us });
    serde_json::to_vec(&v).map_err(|e| Error::Manifest(e.to_string()))
}

/// the manifest and its look back: None for a pack/0.1 manifest (no snapshot: its joiner is fed from the first row); a pack/0.2 one must
/// be the one encoding [`encode`] writes
pub fn decode(b: &[u8]) -> Result<(Manifest, Option<u64>), Error> {
    let m = Manifest::decode(b)?;
    let v: Value = serde_json::from_slice(b).map_err(|e| Error::Manifest(e.to_string()))?;
    match v.pointer("/form").and_then(Value::as_str) {
        Some(PACK_FORM) => Ok((m, None)),
        Some(JOIN_FORM) => {
            let l = v.pointer("/join/look_back_us").and_then(Value::as_u64).ok_or_else(|| Error::Manifest("join.look_back_us".into()))?;
            if encode(&m, l)? != b {
                return Err(Error::Manifest("not the manifest's one encoding (keys sorted, no space, no field beyond the form's)".into()));
            }
            Ok((m, Some(l)))
        }
        Some(PRESENT_FORM) => {
            let l = v.pointer("/join/look_back_us").and_then(Value::as_u64);
            let p = v.pointer("/present/bound_us").and_then(Value::as_u64).ok_or_else(|| Error::Manifest("present.bound_us".into()))?;
            if encode_present(&m, l, p)? != b {
                return Err(Error::Manifest("not the manifest's one encoding (keys sorted, no space, no field beyond the form's)".into()));
            }
            Ok((m, l))
        }
        // a later minor: its join, if it says one
        _ => Ok((m, v.pointer("/join/look_back_us").and_then(Value::as_u64))),
    }
}

/// the form of a manifest that names how far past its rows' reach its law predicts (CONTRACT.md "A frame past the reach"): pack/0.2 (its
/// join optional) plus `present.bound_us`. A pack/0.1 or pack/0.2 reader loads it as a newer minor, the field passed over: such a host
/// asks frames only at full reach, as it always did
pub const PRESENT_FORM: &str = "pack/0.3";
/// the longest a manifest may let its law predict past its reach: ten seconds
pub const MAX_PRESENT_BOUND_US: u64 = 10_000_000;

/// the manifest of a pack whose law predicts the present: form pack/0.3, `join` when it answers one, `present.bound_us`, every other byte
/// as pack/0.1 writes it
pub fn encode_present(m: &Manifest, look_back_us: Option<u64>, bound_us: u64) -> Result<Vec<u8>, Error> {
    if bound_us == 0 || bound_us > MAX_PRESENT_BOUND_US {
        return Err(Error::Manifest("present.bound_us: 1 µs to ten seconds".into()));
    }
    let mut v: Value = match look_back_us {
        Some(l) => serde_json::from_slice(&encode(m, l)?).map_err(|e| Error::Manifest(e.to_string()))?,
        None => {
            m.encode()?;
            m.value()
        }
    };
    v["form"] = json!(PRESENT_FORM);
    v["present"] = json!({ "bound_us": bound_us });
    serde_json::to_vec(&v).map_err(|e| Error::Manifest(e.to_string()))
}

/// how far past its reach the manifest's law draws (a host draws at most that far, then holds); None: it names none, so a host asks a
/// frame only once the rows reach t + the lookahead
pub fn present_bound_us(b: &[u8]) -> Result<Option<u64>, Error> {
    let _ = decode(b)?;
    let v: Value = serde_json::from_slice(b).map_err(|e| Error::Manifest(e.to_string()))?;
    Ok(v.pointer("/present/bound_us").and_then(Value::as_u64))
}

/// the look back a manifest names, None when it names none (the host reads this to know whether to ask a decode for a join)
pub fn look_back_us(b: &[u8]) -> Result<Option<u64>, Error> {
    decode(b).map(|(_, l)| l)
}

/// a snapshot a host may hand on: UTF-8, whole lines each newline-ended, no line as long as a batch, the first the rows' header
/// (rows/0.1 `mccr.header`)
pub fn check_snapshot(rows: &[u8]) -> Result<(), Error> {
    if !rows.ends_with(b"\n") {
        return Err(Error::Range("a snapshot is whole rows, the last newline-ended, the header first"));
    }
    std::str::from_utf8(rows).map_err(|_| Error::Range("a snapshot is UTF-8"))?;
    let mut lines = rows[..rows.len() - 1].split(|&b| b == b'\n');
    if lines.clone().any(|l| l.len() >= crate::law::MAX_BATCH) {
        return Err(Error::Range("a snapshot's row as long as a batch"));
    }
    let first: Value = serde_json::from_slice(lines.next().unwrap_or(&[])).map_err(|_| Error::Range("a snapshot's first row is not JSON"))?;
    if first.get("type").and_then(Value::as_str) != Some(crate::rows::HEADER) {
        return Err(Error::Range("a snapshot opens with the rows' header (mccr.header)"));
    }
    Ok(())
}

/// the snapshot's rows as a host hands them to `law_rows`: batches of fewer than law::MAX_BATCH bytes, each cut at a line's end, in order
/// (seq 0, 1, ...). Rows of a snapshot that passed [`check_snapshot`] are never cut inside a line
pub fn batches(rows: &[u8]) -> Vec<&[u8]> {
    let max = crate::law::MAX_BATCH - 1;
    let mut out = Vec::new();
    let mut at = 0;
    while at < rows.len() {
        let mut end = (at + max).min(rows.len());
        if end < rows.len() {
            if let Some(p) = rows[at..end].iter().rposition(|&b| b == b'\n') {
                end = at + p + 1;
            }
        }
        out.push(&rows[at..end]);
        at = end;
    }
    out
}

/// a join's answer as a decode process writes it after [`JOIN_ASK`]: `parts`, each `table, length, bytes` (every part of its own that
/// stands at T, in the order the law takes them), then `length, bytes` (the snapshot). Little-endian u32s
pub fn answer(parts: &[(u32, &[u8])], snapshot: &[u8]) -> Vec<u8> {
    let mut w = Vec::new();
    w.extend_from_slice(&(parts.len() as u32).to_le_bytes());
    for (t, p) in parts {
        w.extend_from_slice(&t.to_le_bytes());
        w.extend_from_slice(&(p.len() as u32).to_le_bytes());
        w.extend_from_slice(p);
    }
    w.extend_from_slice(&(snapshot.len() as u32).to_le_bytes());
    w.extend_from_slice(snapshot);
    w
}

/// a join's answer read back (what a host reads off the decode's stdout): the parts by table, the snapshot; refused when the bytes end
/// early or run past it
pub fn read_answer(b: &[u8]) -> Result<(Vec<(u32, Vec<u8>)>, Vec<u8>), Error> {
    let mut at = 0usize;
    let u = |at: &mut usize| -> Result<u32, Error> {
        let x = b.get(*at..*at + 4).ok_or(Error::Short)?;
        *at += 4;
        Ok(u32::from_le_bytes(x.try_into().unwrap()))
    };
    let n = u(&mut at)?;
    let mut parts = Vec::new();
    for _ in 0..n {
        let t = u(&mut at)?;
        let l = u(&mut at)? as usize;
        parts.push((t, b.get(at..at + l).ok_or(Error::Short)?.to_vec()));
        at += l;
    }
    let l = u(&mut at)? as usize;
    let snap = b.get(at..at + l).ok_or(Error::Short)?.to_vec();
    if at + l != b.len() {
        return Err(Error::Trailing);
    }
    Ok((parts, snap))
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEAD: &[u8] = b"{\"payload\":{},\"type\":\"mccr.header\",\"user_id\":\"a\"}\n";

    #[test]
    fn a_snapshot_opens_with_the_header_and_is_whole_rows() {
        let mut s = HEAD.to_vec();
        s.extend_from_slice(b"{\"elapsed_s\":1,\"payload\":{},\"type\":\"box-game.x\",\"user_id\":\"a\"}\n");
        assert_eq!(check_snapshot(&s), Ok(()));
        assert!(check_snapshot(&s[..s.len() - 1]).is_err());
        assert!(check_snapshot(&s[HEAD.len()..]).is_err());
        assert!(check_snapshot(b"").is_err());
        assert!(check_snapshot(b"\xff\n").is_err());
    }

    #[test]
    fn the_batches_cut_at_rows_ends_and_give_back_every_byte() {
        let row = format!("{{\"elapsed_s\":1,\"payload\":{{\"pad\":\"{}\"}},\"type\":\"box-game.x\",\"user_id\":\"a\"}}\n", "x".repeat(300_000));
        let mut s = HEAD.to_vec();
        for _ in 0..10 {
            s.extend_from_slice(row.as_bytes());
        }
        let b = batches(&s);
        assert!(b.len() >= 3);
        assert!(b.iter().all(|x| x.len() < crate::law::MAX_BATCH && x.ends_with(b"\n")));
        assert_eq!(b.concat(), s);
        assert!(batches(b"").is_empty());
    }

    #[test]
    fn an_answer_reads_back() {
        let a = answer(&[(0, b"one"), (1, b"")], HEAD);
        let (p, s) = read_answer(&a).unwrap();
        assert_eq!(p, vec![(0, b"one".to_vec()), (1, Vec::new())]);
        assert_eq!(s, HEAD);
        assert_eq!(read_answer(&a[..a.len() - 1]), Err(Error::Short));
        let mut long = a.clone();
        long.push(0);
        assert_eq!(read_answer(&long), Err(Error::Trailing));
        assert_eq!(read_answer(&answer(&[], b"")).unwrap(), (vec![], vec![]));
    }
}
