//! THE YES LAW, ITS PURE HALF: everything of a yes that needs no signer — the Nest's canonical text and an entry's body (`canonical`, `bodyOf`), a key's
//! name and its SPKI, the frame a signature covers, the strong keys' list as the law reads it, the two closed lists (what takes the house, K yeses; the
//! acts of the owner alone, one yes), an act's hash, the ask a writer posts and the words a prompt shows for it. ONE SOURCE, compiled into the
//! signer (`swarmclock-sign`, sha256 by aws-lc) and, by path, into the mobile module (`harmony-yes`, sha256 by sha2), so all devices read an ask by
//! the same law. It asks of the crate that holds it one function, `crate::sha256(&[&[u8]]) -> [u8; 32]`, and nothing else.

use crate::sha256;
use serde_json::{json, Value};
use std::collections::BTreeSet;

/// A sha256, as every name of the house is.
pub type Hash = [u8; 32];
/// FIPS 204's size of an ML-DSA-87 public key, in bytes.
pub const PUBLIC_KEY_LEN: usize = 2592;
/// How every signed message begins (version 1 of the framing), then a NUL.
pub const FRAME: &[u8] = b"harmony-sign/1\0";
/// Backward-compatibility read of pre-rename signatures and asks: older clients and existing strong-key lists on the chain still carry the
/// legacy frame/domain/schema constants, so old words are accepted on read (and an old-schema ask is answered in its dialect) while new writes
/// always emit the current `FRAME` / `YES_DOMAIN` / `ASK_SCHEMA`. Removed once every enrolled device runs a build with current constants.
pub const OLD_FRAME: &[u8] = b"embertide-sign/1\0";   // brand:keep (the frame a signature made before the rename covers)
/// The SPKI bytes before an ML-DSA-87 public key, in hex: the key names its own algorithm, as the Nest's other keys do.
pub const SPKI_PREFIX: &str = "30820a32300b060960864801650304031303820a2100";
/// How a key is named: `ml-dsa-87:<sha256 of its public key>`.
pub const KEY_REF: &str = "ml-dsa-87:";
/// The largest whole number JavaScript holds exactly.
const SAFE: u64 = 9_007_199_254_740_991;

/// A hash as the Nest writes it: 64 hex digits, lower case.
pub fn hex(bytes: &[u8]) -> String {
    const D: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(D[(b >> 4) as usize] as char);
        s.push(D[(b & 15) as usize] as char);
    }
    s
}

/// The bytes of a hex string; None when it is not hex of an even length.
pub fn unhex(s: &str) -> Option<Vec<u8>> {
    let b = s.as_bytes();
    if b.len() % 2 != 0 {
        return None;
    }
    let v = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    };
    let mut out = Vec::with_capacity(b.len() / 2);
    for p in b.chunks(2) {
        out.push(v(p[0])? << 4 | v(p[1])?);
    }
    Some(out)
}

/// The name of a key: the sha256 of its public key's 2,592 bytes.
pub fn key_name(public_key: &[u8]) -> Hash {
    sha256(&[public_key])
}

/// What is signed: the frame, the domain's length (two bytes, big end first), the domain, the body; None when the domain is empty or past 65,535 bytes.
pub fn frame(domain: &str, body: &[u8]) -> Option<Vec<u8>> {
    framed(FRAME, domain, body)
}

/// THE YES LAW READS THE OLD NAMES: `frame` under the frame of before the rename, for a signature made then (read, and an old ask's answer).
pub fn old_frame(domain: &str, body: &[u8]) -> Option<Vec<u8>> {
    framed(OLD_FRAME, domain, body)
}

fn framed(head: &[u8], domain: &str, body: &[u8]) -> Option<Vec<u8>> {
    let d = domain.as_bytes();
    if d.is_empty() || d.len() > u16::MAX as usize {
        return None;
    }
    let mut m = Vec::with_capacity(head.len() + 2 + d.len() + body.len());
    m.extend_from_slice(head);
    m.extend_from_slice(&(d.len() as u16).to_be_bytes());
    m.extend_from_slice(d);
    m.extend_from_slice(body);
    Some(m)
}

/// A public key as the Nest keeps keys: its SPKI in hex, 5,228 digits.
pub fn spki_hex(public_key: &[u8]) -> String {
    format!("{SPKI_PREFIX}{}", hex(public_key))
}

/// The public key of an SPKI in hex; None when it is not an ML-DSA-87 key.
pub fn public_of(key: &str) -> Option<Vec<u8>> {
    let raw = unhex(key.strip_prefix(SPKI_PREFIX)?)?;
    (raw.len() == PUBLIC_KEY_LEN).then_some(raw)
}

/// A number as JavaScript prints it.
pub fn number(n: &serde_json::Number) -> String {
    match (n.as_u64(), n.as_i64()) {
        (Some(u), _) if u <= SAFE => u.to_string(),
        (None, Some(i)) if i.unsigned_abs() <= SAFE => i.to_string(),
        _ => ryu_js::Buffer::new().format(n.as_f64().unwrap_or(0.0)).to_string(),
    }
}

/// The Nest's canonical text of a value (nest.mjs `canonical`: every object's keys sorted as JavaScript sorts them, no space).
pub fn canonical(v: &Value) -> String {
    match v {
        Value::Null | Value::Bool(_) | Value::String(_) => v.to_string(),
        Value::Number(n) => number(n),
        Value::Array(a) => format!("[{}]", a.iter().map(canonical).collect::<Vec<_>>().join(",")),
        Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().filter(|k| k.as_str() != "__proto__").collect();
            keys.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
            format!("{{{}}}", keys.iter().map(|k| format!("{}:{}", Value::String((*k).clone()), canonical(&m[*k]))).collect::<Vec<_>>().join(","))
        }
    }
}

/// The bytes an entry's signature covers (nest.mjs `bodyOf`): the entry without what the Nest assigns.
pub fn body_of(e: &Value) -> String {
    let or = |k: &str, d: Value| e.get(k).filter(|v| !v.is_null()).cloned().unwrap_or(d);
    canonical(&json!({
        "seat": or("seat", Value::Null), "type": or("type", Value::Null), "payload": or("payload", Value::Null),
        "cause": or("cause", json!([])), "blobs": or("blobs", json!([])), "key": or("key", Value::Null), "t": or("t", Value::Null),
    }))
}

/// The ref that holds his strong keys.
pub const STRONG_REF: &str = "house/strong";
/// Its schema.
pub const STRONG_SCHEMA: &str = "harmony.strong/1";
/// The domain a yes is signed under: a yes never verifies as anything else.
pub const YES_DOMAIN: &str = "harmony:two";
/// THE YES LAW READS THE OLD NAMES: the strong list's schema and a yes's domain before the rename (read, never written).
pub const OLD_STRONG_SCHEMA: &str = "embertide.strong/1";
pub const OLD_YES_DOMAIN: &str = "embertide:two";   // brand:keep (the domain of a yes made before the rename)
/// How long a yes stands: ten minutes either side of the write's instant.
pub const WINDOW_MS: u64 = 600_000;
/// His press of Let it in.
pub const HIS_LET_TYPE: &str = "his.let";
/// The refs whose write takes the house, beside every `away/grant/<node>`.
pub const REFS: [&str; 5] = ["mirror.config", "house/switch", "his/keeper", "seal/sealers", STRONG_REF];
/// The prefix of an away grant's ref.
pub const AWAY_GRANT: &str = "away/grant/";
/// The gates a strong key may stand behind: his finger, his face, the device's screen lock.
pub const GATES: [&str; 3] = ["finger", "face", "lock"];

/// One strong key of his: its name, its public key, the device it lives in and the gate it opens behind.
#[derive(Debug, Clone, PartialEq)]
pub struct StrongKey {
    pub name: Hash,
    pub public: Vec<u8>,
    pub device: String,
    pub gate: String,
}

/// His strong keys and how many of them it takes.
#[derive(Debug, Clone, PartialEq)]
pub struct Strong {
    pub k: usize,
    pub keys: Vec<StrongKey>,
}

impl Strong {
    pub fn by_name(&self, name: &Hash) -> Option<&StrongKey> {
        self.keys.iter().find(|s| &s.name == name)
    }

    /// The devices that hold his keys, each once, in order.
    pub fn devices(&self) -> Vec<String> {
        self.keys.iter().map(|s| s.device.clone()).collect::<BTreeSet<_>>().into_iter().collect()
    }
}

/// `house/strong`'s value read by the law: its schema, K of at least 2, every key an ML-DSA-87 key on a named device behind a named gate, and at least
/// K devices among them (a law no K devices can satisfy would lock him out).
pub fn strong_of(value: &Value) -> Result<Strong, String> {
    if !matches!(value.get("schema").and_then(Value::as_str), Some(STRONG_SCHEMA) | Some(OLD_STRONG_SCHEMA)) {
        return Err(format!("{STRONG_REF} names no schema {STRONG_SCHEMA}"));
    }
    let k = value.get("k").and_then(Value::as_u64).filter(|k| (2..=16).contains(k)).ok_or("k is a whole number from 2 to 16")? as usize;
    let rows = value.get("keys").and_then(Value::as_array).filter(|a| a.len() <= 64).ok_or("keys is a list of at most 64")?;
    let mut keys = Vec::new();
    for (i, row) in rows.iter().enumerate() {
        let public = row.get("key").and_then(Value::as_str).and_then(public_of).ok_or(format!("key {i} is not an ML-DSA-87 public key"))?;
        let device = row.get("device").and_then(Value::as_str).filter(|d| !d.is_empty() && d.len() <= 64).ok_or(format!("key {i} names no device"))?;
        let gate = row.get("gate").and_then(Value::as_str).filter(|g| GATES.contains(g)).ok_or(format!("key {i}'s gate is none of {}", GATES.join(", ")))?;
        let name = key_name(&public);
        if keys.iter().any(|s: &StrongKey| s.name == name) {
            return Err(format!("key {i} is named twice"));
        }
        keys.push(StrongKey { name, public, device: device.to_string(), gate: gate.to_string() });
    }
    let devices: BTreeSet<&str> = keys.iter().map(|s| s.device.as_str()).collect();
    if devices.len() < k {
        return Err(format!("{} devices hold its keys, fewer than k = {k}: it could never be satisfied", devices.len()));
    }
    Ok(Strong { k, keys })
}

/// Does this write take the house? The closed list, and nothing else.
pub fn takes_the_house(e: &Value) -> bool {
    match e.get("type").and_then(Value::as_str) {
        Some(HIS_LET_TYPE) => true,
        Some("ref") => e.get("payload").and_then(|p| p.get("name")).and_then(Value::as_str).is_some_and(|n| REFS.contains(&n) || n.starts_with(AWAY_GRANT)),
        _ => false,
    }
}

/// closed list beside the one that takes the house. Such an act is his own word to the world, never the house's: it takes ONE yes, by ONE of his strong
/// keys (`house/strong`), never K. Its one member: a line he sends from his own Telegram account, `comms.say`, whose act the ear that sends it writes
/// (harmony-comms-telegram): `{ say_id, room: { id, kind, name }, text, at }`, the room named as that session knows it. The say's id is what a replay
/// cannot reuse (the ear keeps every id it said); a yes stands ten minutes, as every yes does.
pub const SAY_TYPE: &str = "comms.say";
/// The acts of his alone.
pub const ALONE: [&str; 1] = [SAY_TYPE];

/// Is this an act of his alone? The closed list, and nothing else.
pub fn his_alone(e: &Value) -> bool {
    e.get("type").and_then(Value::as_str).is_some_and(|t| ALONE.contains(&t))
}

/// A character that hides or turns text: a soft hyphen, the bidirectional marks and overrides, the zero-width joiners and spaces, the invisible fillers,
/// the variation selectors, the tags (a whole sentence can ride invisible in them).
fn hidden(c: char) -> bool {
    matches!(c, '\u{ad}' | '\u{34f}' | '\u{61c}' | '\u{115f}' | '\u{1160}' | '\u{17b4}' | '\u{17b5}' | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}'
        | '\u{2060}'..='\u{206f}' | '\u{3164}' | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}' | '\u{fff0}'..='\u{fffb}' | '\u{e0000}'..='\u{e0fff}')
}

/// Free words as a prompt may show them (a person's name, a line he wrote): on one line (every run of spaces, tabs and newlines one space), none of the
/// characters that hide or turn text, the angle brackets as their look-alikes, at most `most` characters, and an ellipsis where it was cut.
pub fn quoted(s: &str, most: usize) -> String {
    let (mut out, mut n, mut space) = (String::new(), 0usize, false);
    for c in s.chars() {
        if c.is_whitespace() || c.is_control() {
            space = n > 0;
            continue;
        }
        if hidden(c) {
            continue;
        }
        if n + usize::from(space) >= most {
            out.push('\u{2026}');
            return out;
        }
        if space {
            out.push(' ');
            n += 1;
            space = false;
        }
        out.push(match c {
            '<' => '\u{2039}',
            '>' => '\u{203a}',
            c => c,
        });
        n += 1;
    }
    out
}

/// What a log may say of an act: its line, but for an act of his alone, whose room and words are his and never a log's.
pub fn logged_of(e: &Value) -> String {
    if his_alone(e) {
        "send a line of yours (its room and its words stay off this log)".into()
    } else {
        line_of(e)
    }
}

/// The act's hash: the sha256 of the entry's body (the Nest's `bodyOf`) with `payload.yes` taken out, so a yes names exactly what the Nest commits.
pub fn act_hash(e: &Value) -> Hash {
    let mut bare = e.clone();
    if let Some(p) = bare.get_mut("payload").and_then(Value::as_object_mut) {
        p.remove("yes");
    }
    sha256(&[body_of(&bare).as_bytes()])
}

/// The bytes a yes signs: the act's hash, then the instant, eight bytes, big end first.
pub fn yes_body(act: &Hash, at: u64) -> Vec<u8> {
    let mut b = act.to_vec();
    b.extend_from_slice(&at.to_be_bytes());
    b
}

/// The bytes a device's key signs for a yes (its Enclave frames nothing): the house's frame and the domain over `yes_body`.
pub fn yes_message(act: &Hash, at: u64) -> Vec<u8> {
    frame(YES_DOMAIN, &yes_body(act, at)).expect("the domain is short and the body is 40 bytes")
}

/// THE YES LAW READS THE OLD NAMES: the bytes a device built before the rename signs for a yes, and what a prompt signs to answer such a device's ask.
pub fn old_yes_message(act: &Hash, at: u64) -> Vec<u8> {
    old_frame(OLD_YES_DOMAIN, &yes_body(act, at)).expect("the domain is short and the body is 40 bytes")
}

/// travels, on the Nest itself. The writer of an act posts its draft as an ask, `two/ask/<act>`; each strong device's prompt (`yes::watch`) reads
/// it, says what it does in its own words (`line_of`, from the draft alone, never from the asker's text), and under his finger posts its yes,
/// `two/yes/<act>/<the first 16 hex of its key's name>`; the writer takes the yeses into `payload.yes` and writes the act. A rehearsal is an ask of
/// no act (`two.rehearse`): each prompt answers it, so his press reads each device's public key from his own yes before it names his keys.
pub const ASK_PREFIX: &str = "two/ask/";
pub const YES_PREFIX: &str = "two/yes/";
pub const ASK_SCHEMA: &str = "harmony.two-ask/1";
/// THE YES LAW READS THE OLD NAMES: an ask as a device built before the rename posts it (read; its yes is given in the old dialect).
pub const OLD_ASK_SCHEMA: &str = "embertide.two-ask/1";   // brand:keep (an ask of a device built before the rename)
pub const REHEARSE_TYPE: &str = "two.rehearse";

/// THE YES LAW READS THE OLD NAMES: whether an ask was posted by a device built before the rename, so its yes is given in that device's dialect.
pub fn ask_is_old(value: &Value) -> bool {
    value.get("schema").and_then(Value::as_str) == Some(OLD_ASK_SCHEMA)
}

pub fn ask_name(act: &Hash) -> String {
    format!("{ASK_PREFIX}{}", hex(act))
}

pub fn yes_name(act: &Hash, key: &Hash) -> String {
    format!("{YES_PREFIX}{}/{}", hex(act), &hex(key)[..16])
}

pub fn ask_value(entry: &Value, from: &str, at: u64) -> Value {
    json!({ "schema": ASK_SCHEMA, "entry": entry, "from": shown(from), "at": at })
}

/// A name as a prompt may show it: letters, digits and `-_.:/@`, 48 at most; anything else is dropped.
pub fn shown(s: &str) -> String {
    s.chars().filter(|c| c.is_ascii_alphanumeric() || "-_.:/@".contains(*c)).take(48).collect()
}

/// An ask as a prompt reads it: the draft, its act (held to the ask's own name), who asked and when. Only an act on the closed list or a rehearsal.
pub fn ask_of(name: &str, value: &Value) -> Result<(Value, Hash, String, u64), String> {
    let act_hex = name.strip_prefix(ASK_PREFIX).ok_or("not an ask")?;
    if !matches!(value.get("schema").and_then(Value::as_str), Some(ASK_SCHEMA) | Some(OLD_ASK_SCHEMA)) {
        return Err("an ask of another schema".into());
    }
    let entry = value.get("entry").filter(|e| e.is_object()).cloned().ok_or("an ask with no draft")?;
    let act = act_hash(&entry);
    if hex(&act) != act_hex {
        return Err("the ask's name is not its draft's act".into());
    }
    if !takes_the_house(&entry) && !his_alone(&entry) && entry.get("type").and_then(Value::as_str) != Some(REHEARSE_TYPE) {
        return Err("the draft takes nothing of the house: no yes is asked for it".into());
    }
    let at = value.get("at").and_then(Value::as_u64).ok_or("an ask with no instant")?;
    Ok((entry, act, value.get("from").and_then(Value::as_str).map(shown).unwrap_or_default(), at))
}

/// The day an instant falls on, as a prompt says it (UTC): 2026-11-21.
fn day_of(ms: u64) -> String {
    let z = (ms / 86_400_000) as i64 + 719_468;
    let (era, doe) = (z.div_euclid(146_097), z.rem_euclid(146_097));
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let (d, m) = (doy - (153 * mp + 2) / 5 + 1, if mp < 10 { mp + 3 } else { mp - 9 });
    format!("{:04}-{m:02}-{d:02}", yoe + era * 400 + if m <= 2 { 1 } else { 0 })
}

/// What a prompt says an act does, read from the draft alone (the asker's own words are never shown): one line.
pub fn line_of(e: &Value) -> String {
    let p = e.get("payload");
    let said = |k: &str| p.and_then(|p| p.get(k)).and_then(Value::as_str).map(shown).filter(|s| !s.is_empty()).unwrap_or_else(|| "(unnamed)".into());
    match e.get("type").and_then(Value::as_str) {
        Some(REHEARSE_TYPE) => "a test of your yes on this device: nothing of the house changes".into(),
        Some(HIS_LET_TYPE) => format!("let the device {} in as {}", said("seat"), said("role")),
        // THE SPOOL ANSWERS: the room as the sending session names it and the first 60 characters of the very words that go
        Some(SAY_TYPE) => {
            let room = p.and_then(|p| p.get("room")).and_then(|r| r.get("name")).and_then(Value::as_str).map(|n| quoted(n, 40)).filter(|n| !n.is_empty()).unwrap_or_else(|| "(unnamed)".into());
            format!("send to {room}: {}", p.and_then(|p| p.get("text")).and_then(Value::as_str).map(|t| quoted(t, 60)).unwrap_or_default())
        }
        Some("ref") => {
            let name = p.and_then(|p| p.get("name")).and_then(Value::as_str).unwrap_or("");
            let v = p.and_then(|p| p.get("value")).unwrap_or(&Value::Null);
            if let Some(node) = name.strip_prefix(AWAY_GRANT) {
                let g = v.get("payload");
                let who = g.and_then(|g| g.get("seat")).and_then(Value::as_str).map(shown).filter(|s| !s.is_empty()).unwrap_or_else(|| shown(node));
                return match g.and_then(|g| g.get("until_ms")).and_then(Value::as_u64) {
                    Some(until) => format!("open the house from away to {who} until {}", day_of(until)),
                    None => format!("open the house from away to {who}"),
                };
            }
            match name {
                "house/switch" => match v.get("lapse_ms").and_then(Value::as_u64) {
                    Some(l) if matches!(v.get("schema").and_then(Value::as_str), Some("harmony.switch/1") | Some("embertide.switch/1")) && l > 0 => {   // brand:keep (THE YES LAW READS THE OLD NAMES: the switch as it was armed before the rename)
                        format!("arm the dead man switch: the house closes after {} days without your touch", l / 86_400_000)
                    }
                    _ => "disarm the dead man switch".into(),
                },
                "his/keeper" => "name the house's keeper: the key that lets devices in in your name".into(),
                "seal/sealers" => {
                    let places: Vec<String> = v.get("sealers").and_then(Value::as_object).map(|m| m.keys().map(|k| shown(k)).collect()).unwrap_or_default();
                    format!("name the keys that seal {}", if places.is_empty() { "(none)".into() } else { places.join(" and ") })
                }
                "mirror.config" => "change the mirror's config".into(),
                STRONG_REF => match strong_of(v) {
                    Ok(s) => format!("set your strong keys: {} of {} keys on {}", s.k, s.keys.len(), s.devices().iter().map(|d| shown(d)).collect::<Vec<_>>().join(", ")),
                    Err(_) => "set your strong keys (the new list does not read: refuse it)".into(),
                },
                _ => format!("write {}", shown(name)),
            }
        }
        _ => "an act this prompt does not know: refuse it".into(),
    }
}
