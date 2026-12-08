//! The Nest's label table, `nest.ceiling/1`, ported row for row from `tools/harmony-mesh/lib/nest-ceiling.mjs` (golem 8, THE
//! NEST, Sept 25 2026; THE KEPT LAYER AWAY, Nov 1 2026; THE READ IS A ROLE, Nov 7 2026).
//!
//! "every entry's label is a pure function of the entry under a named map (MAP), the same on every reader; an unknown type or ref
//! name is C3; a reader off this Mac gets C1, plus the C2 of its own branch ... never C3".
//!
//! The JavaScript text stands where it is and is the Nest's law while the Nest is JavaScript: this module is its port, held to it by
//! `tests/nest_parity.rs` (the same entries and readers through both, the text's own answers kept as data). Not ported: `verifyIntent`
//! (`nest.intent/1`), which checks a signature of the kind the house has left and has no caller in the house; the house signs by `swarmclock-sign` alone.

use crate::lattice::{Compartments, Conf, Holds};
use serde_json::{json, Map, Value};

pub const MAP: &str = "nest.ceiling/1";

/// Whose branch a C2 (or the one C3) row belongs to: read off this Mac only by that owner's own test, never by a level.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Own {
    /// to the device whose key the payload names
    Key,
    /// to the seat the payload names (or every seat, for `*`)
    Seat,
    /// to the key that signed it, when the front proved that key
    Signer,
    /// the Nest's identity: every reader
    Identity,
    /// what a screen shows: at C1 its phase and revision only
    C1View,
    /// a TV's own plane: to that TV, known by the tunnel front
    SeatFront,
}

impl Own {
    pub fn name(self) -> &'static str {
        match self {
            Own::Key => "own-key",
            Own::Seat => "own-seat",
            Own::Signer => "own-signer",
            Own::Identity => "identity",
            Own::C1View => "c1-view",
            Own::SeatFront => "own-seat-front",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Label {
    pub c: Conf,
    pub own: Option<Own>,
}

const C1: Conf = Conf::C1Hive;
const C2: Conf = Conf::C2Branch;
const C3: Conf = Conf::C3Private;

/// The count of rows in the text's `TYPES` and `REFS` this port carries. `tests/nest_parity.rs` reads the text and is red when the
/// text holds another count: a row added there is a row owed here.
pub const TYPE_ROWS: usize = 20;
pub const REF_ROWS: usize = 9;

fn one_of(s: &str, head: &str, tails: &[&str]) -> bool {
    s.strip_prefix(head).is_some_and(|t| tails.contains(&t))
}

/// `TYPES`: entry types below C3 (and the two C3 rows that say why), first match wins.
fn type_row(t: &str) -> Option<Label> {
    let l = |c, own| Some(Label { c, own });
    if t == "enroll.mark" {
        // A DEVICE IS ITS HARDWARE ADDRESS: the mark of the hardware address the door saw an ask from, the owner's and the hand's alone
        return l(C3, None);
    }
    if one_of(t, "enroll.", &["request", "grant", "deny", "revoke", "pqkey"]) {
        return l(C2, Some(Own::Key));
    }
    if t == "seat.command" || t == "seat.ack" {
        return l(C2, Some(Own::Seat));
    }
    if t == "station.genesis" {
        return l(C2, Some(Own::Identity));
    }
    if one_of(t, "take.", &["start", "end", "open", "close", "stop", "clip"]) {
        return l(C2, None);
    }
    if t == "screen.rendered" || t == "display.status" {
        return l(C2, Some(Own::C1View));
    }
    if t == "view.kick" || one_of(t, "chain.", &["mend", "ok", "cry"]) || t == "rotom.birth" {
        return l(C2, None);
    }
    if t == "mirror.pose" {
        return l(C3, Some(Own::SeatFront));
    }
    if t == "hq.cause.c2" {
        return l(C2, None);
    }
    if t == "orb.tick" {
        return l(C1, None);
    }
    if t.starts_with("antimirror.") {
        return l(C2, Some(Own::Signer));
    }
    if t == "wind.body" || t == "him.cause" {
        return l(C1, None);
    }
    if t == "record" || one_of(t, "record.", &["end", "ack", "refused"]) {
        return l(C1, None);
    }
    if t == "record.track" {
        return l(C2, None);
    }
    if t == "record.kept" {
        return l(C2, Some(Own::Seat));
    }
    if t.starts_with("comms.") {
        return l(C3, None);
    }
    None
}

/// `REFS`: ref names below C3 ("a ref's value is whatever the writer put: the name decides").
fn ref_row(name: &str) -> Option<Label> {
    let l = |c, own| Some(Label { c, own });
    if let Some(rest) = name.strip_prefix("screen-witness/") {
        // /^screen-witness\/[\w.-]+$/
        if !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.' || b == b'-') {
            return l(C2, Some(Own::C1View));
        }
    }
    match name {
        "screens" | "stage" | "companions" | "hq.c2" => return l(C2, None),
        "roster" | "mirror.config" => return l(C1, None),
        _ => {}
    }
    if name.starts_with("two/yes/") {
        // /^two\/yes\// THE SECOND YES IS READ (Nov 28 2026, the text's row): a yes is a signature over an act's hash and its instant; the asks stay C3
        return l(C1, None);
    }
    if name.starts_with("comms/") {
        return l(C3, None);
    }
    None
}

/// JavaScript's `String(v || '')` for the values a Nest entry can hold in `type` or a ref's `name`.
fn js_string_or_empty(v: Option<&Value>) -> String {
    match v {
        Some(v) if truthy(v) => js_string(v),
        _ => String::new(),
    }
}

fn js_string(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Null => "null".into(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => match n.as_f64() {
            Some(f) if f.fract() == 0.0 && f.abs() < 1e21 => format!("{}", f as i128),
            _ => n.to_string(),
        },
        // Array.prototype.toString: the elements joined by a comma, null as the empty string
        Value::Array(a) => a.iter().map(|x| if x.is_null() { String::new() } else { js_string(x) }).collect::<Vec<_>>().join(","),
        Value::Object(_) => "[object Object]".into(),
    }
}

/// JavaScript truthiness of a JSON value.
fn truthy(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().is_some_and(|f| f != 0.0 && !f.is_nan()),
        Value::String(s) => !s.is_empty(),
        Value::Array(_) | Value::Object(_) => true,
    }
}

/// `labelOf(e)`: one entry's label; unknown is C3.
pub fn label_of(e: &Value) -> Label {
    let closed = Label { c: C3, own: None };
    let ty = js_string_or_empty(e.get("type"));
    let payload = e.get("payload");
    if ty == "ref" {
        let name = js_string_or_empty(payload.filter(|p| truthy(p)).and_then(|p| p.get("name")));
        return ref_row(&name).unwrap_or(closed);
    }
    if ty == "place.index" {
        // "a commitment, C1, only while it carries nothing but {digest, schema}; anything more is C3"
        let ok = match payload {
            Some(Value::Object(p)) => p.keys().all(|k| k == "digest" || k == "schema") && p.get("digest").is_some_and(Value::is_string),
            _ => false,
        };
        return Label { c: if ok { C1 } else { C3 }, own: None };
    }
    // "the public roster of authority (D14): a permanent grant and a key's revoke are C1"
    if ty == "enroll.grant" && payload.and_then(|p| p.get("permanent")) == Some(&Value::Bool(true)) {
        return Label { c: C1, own: None };
    }
    if ty == "enroll.revoke" && payload.and_then(|p| p.get("key")).is_some_and(Value::is_string) {
        return Label { c: C1, own: None };
    }
    type_row(&ty).unwrap_or(closed)
}

/// `refLabel(name)`.
pub fn ref_label(name: &str) -> Label {
    ref_row(name).unwrap_or(Label { c: C3, own: None })
}

/// `rank(c)`: a DATUM's level as the text reads it, failing closed to C3. Looser than [`Conf::of_datum`] on one point, kept for
/// parity: a string is read by its first two characters ("C2 and more" is C2).
pub fn rank(c: &Value) -> Conf {
    let closed = C3;
    match c {
        Value::Number(n) => match n.as_f64() {
            Some(f) if f.fract() == 0.0 && (0.0..=3.0).contains(&f) => Conf::from_rank(f as u8).unwrap_or(closed),
            _ => closed,
        },
        v => {
            let s = js_string_or_empty(Some(v));
            let head: String = s.chars().take(2).collect();
            match head.as_str() {
                "C0" | "C1" | "C2" | "C3" => Conf::parse(&head).unwrap_or(closed),
                _ => closed,
            }
        }
    }
}

/// `readerRank(x)`: a READER's level, failing the other way: "missing or unreadable is C0 (a route that forgot to say who reads
/// gets nothing private)". An integer 0 to 3, a full name or a two-character head, and nothing else.
pub fn reader_rank(x: Option<&Value>) -> Conf {
    match x {
        Some(Value::Number(n)) => match n.as_f64() {
            Some(f) if f.fract() == 0.0 && (0.0..=3.0).contains(&f) => Conf::from_rank(f as u8).unwrap_or(Conf::C0Public),
            _ => Conf::C0Public,
        },
        Some(Value::String(s)) => Conf::of_reader(s),
        _ => Conf::C0Public,
    }
}

/// Who reads. `level` 3 is this Mac (L0) or a lifted human's device.
#[derive(Clone, Debug, Default)]
pub struct Reader {
    pub level: Option<Conf>,
    /// the key the reader named as its own (SPKI hex)
    pub key: Option<String>,
    /// whether the front PROVED that key
    pub key_proven: bool,
    pub seat: Option<String>,
    /// whether the seat is known by the tunnel front's labelled listener and secret
    pub front_seat: bool,
    /// THE KEPT LAYER AWAY: the reader came from away
    pub away: bool,
    /// THE READ IS A ROLE: the ref prefixes the reader's role names
    pub refs: Vec<String>,
}

impl Reader {
    /// A reader as the text takes it: `{level, key, keyProven, seat, frontSeat, away, refs}`.
    pub fn from_json(r: &Value) -> Reader {
        let s = |k: &str| r.get(k).filter(|v| truthy(v)).map(js_string);
        Reader {
            level: Some(reader_rank(r.get("level"))),
            key: s("key"),
            key_proven: r.get("keyProven") == Some(&Value::Bool(true)),
            seat: s("seat"),
            front_seat: r.get("frontSeat").is_some_and(truthy),
            away: r.get("away").is_some_and(truthy),
            refs: match r.get("refs") {
                Some(Value::Array(a)) => a.iter().map(js_string).collect(),
                _ => Vec::new(),
            },
        }
    }

    fn lv(&self) -> Conf {
        self.level.unwrap_or(Conf::C0Public)
    }

    fn names(&self, name: &str) -> bool {
        self.refs.iter().any(|x| name.starts_with(x.as_str()))
    }
}

/// `AWAY_TYPES` and `AWAY_REFS`: what a reader from away reads at all. "A type or a ref name joins these lists by his word, never
/// by a lane's."
pub fn away_allows(e: &Value) -> bool {
    let ty = js_string_or_empty(e.get("type"));
    if ty == "ref" {
        return false; // AWAY_REFS is empty
    }
    ty == "enroll.grant" || ty == "enroll.revoke"
}

/// What one reader gets of one entry.
#[derive(Clone, Debug, PartialEq)]
pub enum Projection {
    /// the entry as it is
    Whole,
    /// a projection of it (the C1 view of what a screen shows)
    View(Value),
    Withheld,
}

fn eq_lower(a: &str, b: &str) -> bool {
    a.to_lowercase() == b.to_lowercase()
}

/// `C1_VIEW(e)`: the entry with its payload cut to `{seat, phase, revision, showing}`.
fn c1_view(e: &Value) -> Value {
    let p = e.get("payload").filter(|p| truthy(p));
    let pick = |k: &str| p.and_then(|p| p.get(k));
    let mut payload = Map::new();
    // seat: e.payload && e.payload.seat || e.seat   (an undefined is left out, as JSON leaves it out)
    match pick("seat").filter(|v| truthy(v)).or_else(|| e.get("seat")) {
        Some(v) => {
            payload.insert("seat".into(), v.clone());
        }
        None => {}
    }
    payload.insert("phase".into(), pick("phase").filter(|v| truthy(v)).cloned().unwrap_or(Value::Null));
    // revision: e.payload && (e.payload.revision ?? e.payload.rev) || null
    let revision = pick("revision").filter(|v| !v.is_null()).or_else(|| pick("rev")).filter(|v| truthy(v));
    payload.insert("revision".into(), revision.cloned().unwrap_or(Value::Null));
    // showing: !!(e.payload && (e.payload.showing ?? e.payload.shows))
    let showing = pick("showing").filter(|v| !v.is_null()).or_else(|| pick("shows")).is_some_and(truthy);
    payload.insert("showing".into(), Value::Bool(showing));
    let mut out = match e {
        Value::Object(m) => m.clone(),
        _ => Map::new(),
    };
    out.insert("payload".into(), Value::Object(payload));
    out.insert("projected".into(), json!(format!("{MAP}:c1-view")));
    Value::Object(out)
}

/// `project(e, reader)`: one entry for one reader.
pub fn project(e: &Value, reader: &Reader) -> Projection {
    if !e.is_object() && !e.is_array() {
        return Projection::Withheld;
    }
    if reader.away && !away_allows(e) {
        return Projection::Withheld;
    }
    let lv = reader.lv();
    let payload = e.get("payload");
    let is_ref = e.get("type") == Some(&Value::String("ref".into()));
    if lv >= C3 {
        return Projection::Whole;
    }
    if is_ref && reader.names(&js_string_or_empty(payload.filter(|p| truthy(p)).and_then(|p| p.get("name")))) {
        return Projection::Whole;
    }
    let l = label_of(e);
    // "below C3 a branch is read only by its own test, never by a level"
    if l.c <= lv && !matches!(l.own, Some(Own::Key | Own::Seat | Own::Signer)) {
        return Projection::Whole;
    }
    let payload_str = |k: &str| payload.and_then(|p| p.get(k)).and_then(Value::as_str);
    if l.own == Some(Own::SeatFront) {
        let own = reader.front_seat
            && payload.is_some_and(truthy)
            && reader.seat.as_deref().is_some_and(|s| payload_str("seat") == Some(s));
        return if own { Projection::Whole } else { Projection::Withheld };
    }
    if l.c == C2 {
        match l.own {
            Some(Own::Key) => {
                if let (Some(rk), Some(pk)) = (reader.key.as_deref(), payload_str("key")) {
                    if eq_lower(rk, pk) {
                        return Projection::Whole;
                    }
                }
            }
            Some(Own::Seat) => {
                if let Some(seat) = reader.seat.as_deref() {
                    let own = if e.get("type").and_then(Value::as_str) == Some("seat.ack") {
                        e.get("seat").and_then(Value::as_str) == Some(seat)
                    } else {
                        matches!(payload_str("seat"), Some(s) if s == seat || s == "*")
                    };
                    if own {
                        return Projection::Whole;
                    }
                }
            }
            Some(Own::Signer) => {
                if reader.key_proven {
                    if let (Some(rk), Some(ek)) = (reader.key.as_deref(), e.get("key").and_then(Value::as_str)) {
                        if eq_lower(rk, ek) {
                            return Projection::Whole;
                        }
                    }
                }
            }
            Some(Own::Identity) => return Projection::Whole,
            Some(Own::C1View) if lv >= C1 => return Projection::View(c1_view(e)),
            _ => {}
        }
    }
    Projection::Withheld
}

/// `projectRefs(refs, reader)`: the refs map for one reader, "only names at or under its level (a c1-view name by its C1 shape:
/// revision only)".
pub fn project_refs(refs: &Map<String, Value>, reader: &Reader) -> Map<String, Value> {
    let lv = reader.lv();
    if reader.away {
        return Map::new(); // AWAY_REFS is empty
    }
    if lv >= C3 {
        return refs.clone();
    }
    let mut out = Map::new();
    for (name, r) in refs {
        let l = ref_label(name);
        if l.c <= lv || reader.names(name) {
            out.insert(name.clone(), r.clone());
        } else if l.own == Some(Own::C1View) && lv >= C1 {
            // { rev: r && r.rev, seq: r && r.seq, ts: r && r.ts }: a falsy r is itself the value, a missing field is left out
            let mut v = Map::new();
            for k in ["rev", "seq", "ts"] {
                if !truthy(r) {
                    v.insert(k.into(), r.clone());
                } else if let Some(x) = r.get(k) {
                    v.insert(k.into(), x.clone());
                }
            }
            v.insert("projected".into(), json!(format!("{MAP}:c1-view")));
            out.insert(name.clone(), Value::Object(v));
        }
    }
    out
}

//
// The Nest's own-branch rows (`own-key`, `own-seat`, `own-signer`: "below C3 a branch is read only by its own test, never by a level")
// read as compartments. Each name is what `project` compares for that row, so a reader holds a row's compartment exactly when
// `project`'s own test for that row passes. Nothing above is changed: `project` still judges by its special case.
//
// The names: `key:<the payload's key, lowercased>` (an own-key row; `project` compares the key the reader NAMED, proven or not),
// `signer:<the entry's key, lowercased>` (an own-signer row; only a key the front proved holds it), `seat:<the seat>` (an own-seat row
// naming one seat; a `seat.ack` by its entry's seat), `seats:all` (an own-seat row whose payload names `*`: every seat holds it). A row
// whose owner cannot be read (no string where `project` reads one) is in `nobody:key`, `nobody:seat` or `nobody:signer`, which no
// named reader holds. The Identity, C1View and SeatFront rows are not compartments here: identity is read by every reader, the C1
// view is a projection by level, and a seat-front row is C3 read by a test on the tunnel front's listener (see the lane's receipt).

/// The compartment an entry with no readable owner is in, for each own-branch row: held by no named reader.
pub const NOBODY_KEY: &str = "nobody:key";
pub const NOBODY_SEAT: &str = "nobody:seat";
pub const NOBODY_SIGNER: &str = "nobody:signer";
/// An own-seat row addressed to every seat.
pub const EVERY_SEAT: &str = "seats:all";

/// The compartments one entry is in, read off its `Own` row. Every other row is in none.
pub fn compartments_of(e: &Value) -> Compartments {
    let payload_str = |k: &str| e.get("payload").and_then(|p| p.get(k)).and_then(Value::as_str);
    let one = |name: String| Compartments::of([name]);
    match label_of(e).own {
        Some(Own::Key) => match payload_str("key") {
            Some(k) => one(format!("key:{}", k.to_lowercase())),
            None => one(NOBODY_KEY.into()),
        },
        Some(Own::Seat) => {
            let seat = if e.get("type").and_then(Value::as_str) == Some("seat.ack") {
                e.get("seat").and_then(Value::as_str)
            } else {
                payload_str("seat")
            };
            match seat {
                Some("*") if e.get("type").and_then(Value::as_str) != Some("seat.ack") => one(EVERY_SEAT.into()),
                Some(s) => one(format!("seat:{s}")),
                None => one(NOBODY_SEAT.into()),
            }
        }
        Some(Own::Signer) => match e.get("key").and_then(Value::as_str) {
            Some(k) => one(format!("signer:{}", k.to_lowercase())),
            None => one(NOBODY_SIGNER.into()),
        },
        _ => Compartments::new(),
    }
}

/// What a reader holds: at C3 (this Mac, a lifted human's device) every compartment; below it, the key it names, its signer when the
/// front proved that key, and its seat with every-seat.
pub fn holds_of(reader: &Reader) -> Holds {
    if reader.lv() >= C3 {
        return Holds::All;
    }
    let mut held = Compartments::new();
    if let Some(k) = reader.key.as_deref() {
        held.insert(format!("key:{}", k.to_lowercase()));
        if reader.key_proven {
            held.insert(format!("signer:{}", k.to_lowercase()));
        }
    }
    if let Some(s) = reader.seat.as_deref() {
        held.insert(format!("seat:{s}"));
        held.insert(EVERY_SEAT);
    }
    Holds::Named(held)
}
