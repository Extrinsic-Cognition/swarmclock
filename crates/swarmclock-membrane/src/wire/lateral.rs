//! `tools/canvas-wire/lateral.mjs`, the pure half: ROOMS AT ONE TABLE, the gate `LateralProjector` both ways. OUT, the door serving a
//! pull; IN, the follower before it appends. Not here: the answer's signature and its check (`signPull`, `verifyPull`), the older kind
//! of signature the house has left.

use super::fold::{check_canvas_op, CANVAS_OP, CANVAS_OP_SCHEMA};
use super::gate::canonical;
use super::js::{cmp_utf16, ge, gt, includes, is_safe_integer, le, stringify, strict_eq, to_string, utf16_len, Js, Obj, Throw};

pub const TABLE_TOOL: &str = "table_pull";
pub const TABLE_POLICY: &str = "canvas-wire/table/v1";
pub const LATERAL: &str = "LateralProjector";
pub const PULL_SCHEMA: &str = "canvas-wire.table-pull/v1";
/// The domain the text's door signs a pull's answer under. The signature is not ported; the constant is, so a port of the signing by
/// the house's own road signs the same statement under the same domain.
pub const PULL_SIGN_DOMAIN: &str = "canvas-wire/table/v1\n";
pub const MAX_PULL: f64 = 200.0;
pub const MAX_PULL_BYTES: f64 = 256.0 * 1024.0;
pub const SCAN: f64 = 500.0;
pub const PULLS_PER_MINUTE: f64 = 12.0;
pub const OPS_PER_MINUTE: f64 = 600.0;
/// A seat as the Nest keeps one.
pub const SEAT_MAX: usize = 32;
/// The fold's bound on an item id, which a prefixed id may not pass.
pub const ID_MAX: usize = 80;
/// grant.mjs ROOM_BOARDS: the room's boards (Home and the Spool Board). No table names one, and this gate sends none of their ops.
pub const ROOM_BOARDS: [&str; 2] = ["harmony-golem-home", "spool"];
/// The kinds that cross.
pub const CARRIED: [&str; 9] = ["ink", "text", "pin", "shape", "arrow", "table", "chart", "move", "erase"];
const COMMON: [&str; 6] = ["schema", "canvas", "page", "id", "kind", "color"];

/// The fields each carried kind may hold (the common six, then the kind's own).
pub fn fields(kind: &str) -> Option<Vec<&'static str>> {
    let own: &[&'static str] = match kind {
        "ink" => &["pts", "width", "hand"],
        "text" => &["pos", "text", "w", "role", "lang"],
        "pin" => &["pos", "text"],
        "shape" => &["pos", "w", "h", "shape", "text"],
        "arrow" => &["pos", "d", "text", "width"],
        "table" => &["pos", "rows", "w"],
        "chart" => &["pos", "w", "h", "spec"],
        "move" => &["pos"],
        "erase" => &[],
        _ => return None,
    };
    Some(COMMON.iter().chain(own).copied().collect())
}

/// The reason words, one a refusal, and their words.
pub const WHY: [(&str, &str); 18] = [
    ("not_a_canvas_op", "not a canvas.op"),
    ("not_a_table_board", "an op of a board the table does not name"),
    ("room_board", "an op of the room's boards (Home, the Spool Board)"),
    ("picture", "a picture stays home"),
    ("widget", "a widget runs a page the Nest holds: it stays home"),
    ("clear", "a clear is never the other house's to make"),
    ("not_an_op", "not an op the fold takes"),
    ("unknown_field", "a field the table does not carry"),
    ("points_away", "a chart whose spec names a blob, a page or a place"),
    ("not_this_house", "not this house's item: it stays on this board only"),
    ("echo", "a line this house's follower took from the puller: no echo"),
    ("another_house", "a line this house took from a third house"),
    ("not_the_seats_own", "an op on an item its seat did not make"),
    ("malformed_seat", "an author seat missing or malformed"),
    ("third_house", "an item or a seat of a table: a third house's"),
    ("id_over_80", "the prefixed id would pass the fold's 80 characters"),
    ("malformed_entry", "an entry out of the cursor's order or malformed"),
    ("over_bound", "past the pull's bound"),
];

/// The counts the puller is never told: what his other boards hold, and that a third house sits at the table.
pub const UNTOLD: [&str; 2] = ["not_a_table_board", "another_house"];

pub fn is_room_board(doc: &Js) -> bool {
    matches!(doc, Js::Str(s) if ROOM_BOARDS.contains(&s.as_str()))
}

/// `/^[\w.:-]{1,32}$/`, never a prototype's name.
pub fn valid_seat(seat: &Js) -> bool {
    matches!(seat, Js::Str(s) if super::fold::is_name(s, SEAT_MAX) && !matches!(s.as_str(), "__proto__" | "constructor" | "prototype"))
}

/// A seat of a table (another house's on this board): the prefix `t.`.
pub fn is_table_seat(seat: &Js) -> bool {
    matches!(seat, Js::Str(s) if s.starts_with("t."))
}

pub fn is_table_item(id: &Js) -> bool {
    is_table_seat(id)
}

/// The item is its seat's own: `<seat>:<n>`.
pub fn own_item(seat: &Js, id: &Js) -> bool {
    match (seat, id) {
        (Js::Str(s), Js::Str(i)) => utf16_len(i) > utf16_len(s) + 1 && i.starts_with(&format!("{s}:")),
        _ => false,
    }
}

fn table_id(s: &str) -> bool {
    let b = s.as_bytes();
    (1..=64).contains(&b.len())
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b[1..].iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

fn mcid(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

fn or_empty(v: &Js) -> Js {
    if v.truthy() {
        v.clone()
    } else {
        Js::str("")
    }
}

/// `tableSeatOf({table, mcid})`: `t.<table>.<the first twelve of the member's credential id>`, within the Nest's 32, or the text's error.
pub fn table_seat_of(table: &Js, member: &Js) -> Result<String, Throw> {
    let bad = || Throw::Error("a table seat is a table id and a member credential id (64 hex)".into());
    if !table_id(&to_string(&or_empty(table))?) || !mcid(&to_string(&or_empty(member))?) {
        return Err(bad());
    }
    let head = match member {
        Js::Str(s) => s.chars().take(12).collect::<String>(),
        Js::Arr(a) => to_string(&Js::Arr(a.iter().take(12).cloned().collect()))?,
        _ => return Err(Throw::Type),
    };
    let seat = format!("t.{}.{head}", to_string(table)?);
    let n = utf16_len(&seat);
    if n > SEAT_MAX {
        return Err(Throw::Error(format!(
            "the table id is too long: the seat that marks the other house would be {n} characters, past the Nest's {SEAT_MAX}"
        )));
    }
    Ok(seat)
}

/// `prefixOf(seat)`: every item of the other house lands under it.
pub fn prefix_of(seat: &Js) -> Result<String, Throw> {
    Ok(format!("{}:", to_string(seat)?))
}

const AWAY_KEYS: [&str; 20] = [
    "blob", "blobs", "hash", "sha256", "src", "srcset", "url", "uri", "href", "link", "image", "images", "img", "ref", "refs", "scene", "room",
    "projector", "file", "path",
];

/// A key that names a blob, a page, a place or the room (case-insensitive in ASCII alone, as the text's regex is).
pub fn is_away_key(k: &str) -> bool {
    AWAY_KEYS.contains(&k.to_ascii_lowercase().as_str())
}

fn points_away_text(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() == 64 && b.iter().all(u8::is_ascii_hexdigit) {
        return true;
    }
    if !b.is_empty() && b[0].is_ascii_alphabetic() {
        let mut j = 1;
        while j < b.len() && (b[j].is_ascii_alphanumeric() || matches!(b[j], b'+' | b'.' | b'-')) {
            j += 1;
        }
        if b[j..].starts_with(b"://") {
            return true;
        }
    }
    b.len() >= 5 && b[..5].eq_ignore_ascii_case(b"data:")
}

/// The depth past which a chart's spec is taken to point away.
pub const AWAY_DEPTH: usize = 16;

/// `pointsAway(v, depth)`.
pub fn points_away(v: &Js, depth: usize) -> bool {
    if depth > AWAY_DEPTH {
        return true;
    }
    match v {
        Js::Str(s) => points_away_text(s),
        Js::Arr(a) => a.iter().any(|x| points_away(x, depth + 1)),
        Js::Obj(o) => o.iter().any(|(k, x)| is_away_key(k) || points_away(x, depth + 1)),
        _ => false,
    }
}

/// The side a refusal is read from: an item under a table prefix is `not_this_house` going out and `third_house` coming in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dir {
    Out,
    In,
}

/// `opWhy(seat, p, dir)`: why one canvas.op of a table's board does not cross, or `None`.
pub fn op_why(seat: &Js, p: &Obj, dir: Dir) -> Option<&'static str> {
    let kind = p.at("kind");
    let is = |k: &str| strict_eq(kind, &Js::str(k));
    if is_room_board(p.at("canvas")) {
        return Some("room_board");
    }
    if !strict_eq(p.at("schema"), &Js::str(CANVAS_OP_SCHEMA)) {
        return Some("not_an_op");
    }
    if is("image") {
        return Some("picture");
    }
    if is("clear") {
        return Some("clear");
    }
    if is("shape") && (p.has_def("blob") || p.has_def("mime") || p.has_def("size")) {
        return Some("widget");
    }
    let Some(allowed) = kind.as_str().filter(|k| CARRIED.contains(k)).and_then(fields) else { return Some("not_an_op") };
    if p.keys().any(|k| !allowed.contains(&k.as_str())) {
        return Some("unknown_field");
    }
    if is("chart") && points_away(p.at("spec"), 0) {
        return Some("points_away");
    }
    if check_canvas_op(seat, &Js::Obj(p.clone())).is_none() {
        return Some("not_an_op");
    }
    if is_table_item(p.at("id")) {
        return Some(if dir == Dir::Out { "not_this_house" } else { "third_house" });
    }
    if !own_item(seat, p.at("id")) {
        return Some("not_the_seats_own");
    }
    None
}

fn on_boards(p: &Js, docs: &[Js]) -> bool {
    matches!(p, Js::Obj(o) if matches!(o.at("canvas"), Js::Str(_)) && includes(docs, o.at("canvas")))
}

/// `outboundWhy(e, {docs, echoSeat})`: why the door does not send one entry of its Nest's log, or `None`.
pub fn outbound_why(e: &Js, docs: &[Js], echo_seat: &Js) -> Option<&'static str> {
    let Js::Obj(o) = e else { return Some("not_a_canvas_op") };
    if !strict_eq(o.at("type"), &Js::str(CANVAS_OP)) {
        return Some("not_a_canvas_op");
    }
    if !on_boards(o.at("payload"), docs) {
        return Some("not_a_table_board");
    }
    let seat = o.at("seat");
    if is_table_seat(seat) {
        return Some(if echo_seat.truthy() && strict_eq(seat, echo_seat) { "echo" } else { "another_house" });
    }
    if !valid_seat(seat) {
        return Some("malformed_seat");
    }
    op_why(seat, o.at("payload").as_obj().expect("on_boards held an object"), Dir::Out)
}

fn entries_of(v: &Js) -> Vec<(String, Js)> {
    match v {
        Js::Obj(o) => o.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
        Js::Arr(a) => a.iter().enumerate().map(|(i, v)| (i.to_string(), v.clone())).collect(),
        // a string's entries are its code units; one outside the plane (a pair) the port cannot split, and no caller hands one
        Js::Str(s) => s.chars().enumerate().map(|(i, c)| (i.to_string(), Js::Str(c.to_string()))).collect(),
        _ => Vec::new(),
    }
}

/// `told(dropped)`: the counts the puller is told, every reason but the untold two.
pub fn told(dropped: &Js) -> Js {
    let mut out = Obj::new();
    let src = if dropped.truthy() { dropped.clone() } else { Js::Obj(Obj::new()) };
    for (w, n) in entries_of(&src) {
        if !UNTOLD.contains(&w.as_str()) {
            out.set(w, n);
        }
    }
    Js::Obj(out)
}

fn count(m: &mut Obj, w: &str) {
    let n = match m.at(w) {
        v if v.truthy() => match v {
            Js::Num(n) => *n,
            _ => f64::NAN,
        },
        _ => 0.0,
    };
    m.set(w, Js::Num(n + 1.0));
}

fn or_default(v: &Js, d: Js) -> Js {
    if matches!(v, Js::Undefined) {
        d
    } else {
        v.clone()
    }
}

/// The door's answer to a pull: the entries it sends, the last line read, every line not sent counted by its reason, the bytes.
#[derive(Clone, Debug, PartialEq)]
pub struct Outbound {
    pub entries: Vec<Js>,
    pub next: Js,
    pub dropped: Obj,
    pub bytes: f64,
}

impl Outbound {
    pub fn to_js(&self) -> Js {
        Js::Obj(
            Obj::new()
                .with("entries", Js::Arr(self.entries.clone()))
                .with("next", self.next.clone())
                .with("dropped", Js::Obj(self.dropped.clone()))
                .with("bytes", Js::Num(self.bytes)),
        )
    }
}

/// `outbound(entries, {docs, echoSeat, after, limit, maxBytes})`; `undefined` takes the text's default.
pub fn outbound(entries: &Js, docs: &[Js], echo_seat: &Js, after: &Js, limit: &Js, max_bytes: &Js) -> Result<Outbound, Throw> {
    let echo_seat = or_default(echo_seat, Js::Null);
    let limit = or_default(limit, Js::Num(MAX_PULL));
    let max_bytes = or_default(max_bytes, Js::Num(MAX_PULL_BYTES));
    let mut o = Outbound { entries: Vec::new(), next: or_default(after, Js::Num(0.0)), dropped: Obj::new(), bytes: 0.0 };
    let list: &[Js] = entries.as_arr().unwrap_or(&[]);
    for e in list {
        let seq = e.opt("seq");
        if !is_safe_integer(seq) || le(seq, &o.next)? {
            continue;
        }
        if ge(&Js::Num(o.entries.len() as f64), &limit)? {
            break;
        }
        if let Some(why) = outbound_why(e, docs, &echo_seat) {
            count(&mut o.dropped, why);
            o.next = seq.clone();
            continue;
        }
        let line = Js::Obj(
            Obj::new()
                .with("seq", seq.clone())
                .with("seat", e.opt("seat").clone())
                .with("type", Js::str(CANVAS_OP))
                .with("payload", e.opt("payload").clone()),
        );
        let size = stringify(&line).map(|s| s.len()).unwrap_or(0) as f64 + 1.0;
        if gt(&Js::Num(o.bytes + size), &max_bytes)? {
            if !o.entries.is_empty() {
                break;
            }
            count(&mut o.dropped, "over_bound");
            o.next = seq.clone();
            continue;
        }
        o.entries.push(line);
        o.bytes += size;
        o.next = seq.clone();
    }
    Ok(o)
}

/// `inboundWhy(e, {docs})`: why the follower does not take one entry of a verified answer, or `None`.
pub fn inbound_why(e: &Js, docs: &[Js]) -> Option<&'static str> {
    let Js::Obj(o) = e else { return Some("malformed_entry") };
    let seat = o.at("seat");
    if !valid_seat(seat) {
        return Some("malformed_seat");
    }
    if is_table_seat(seat) {
        return Some("third_house");
    }
    if !strict_eq(o.at("type"), &Js::str(CANVAS_OP)) {
        return Some("not_a_canvas_op");
    }
    if !on_boards(o.at("payload"), docs) {
        return Some("not_a_table_board");
    }
    op_why(seat, o.at("payload").as_obj().expect("on_boards held an object"), Dir::In)
}

/// What the follower appends: each taken op whole but its id, re-namespaced under the seat's prefix; the refusals by reason; the other
/// house's seats that authored what was taken (names, never proofs), sorted.
#[derive(Clone, Debug, PartialEq)]
pub struct Inbound {
    pub take: Vec<Js>,
    pub refused: Obj,
    pub seats: Vec<String>,
}

impl Inbound {
    pub fn to_js(&self) -> Js {
        Js::Obj(
            Obj::new()
                .with("take", Js::Arr(self.take.clone()))
                .with("refused", Js::Obj(self.refused.clone()))
                .with("seats", Js::Arr(self.seats.iter().map(|s| Js::str(s.clone())).collect())),
        )
    }
}

/// `inbound(answer, {docs, seat, after, limit})`; `undefined` takes the text's default.
pub fn inbound(answer: &Js, docs: &[Js], seat: &Js, after: &Js, limit: &Js) -> Result<Inbound, Throw> {
    let prefix = prefix_of(seat)?;
    let limit = or_default(limit, Js::Num(MAX_PULL));
    let mut last = or_default(after, Js::Num(0.0));
    let mut i = Inbound { take: Vec::new(), refused: Obj::new(), seats: Vec::new() };
    let list: &[Js] = answer.opt("entries").as_arr().unwrap_or(&[]);
    for e in list {
        let seq = e.opt("seq");
        if !matches!(e, Js::Obj(_)) || !is_safe_integer(seq) || le(seq, &last)? || gt(seq, answer.opt("next"))? {
            count(&mut i.refused, "malformed_entry");
            continue;
        }
        last = seq.clone();
        if ge(&Js::Num(i.take.len() as f64), &limit)? {
            count(&mut i.refused, "over_bound");
            continue;
        }
        if let Some(why) = inbound_why(e, docs) {
            count(&mut i.refused, why);
            continue;
        }
        let was = e.opt("payload").as_obj().expect("inbound_why held an object");
        let id = format!("{prefix}{}", was.at("id").as_str().expect("the fold's check held a string id"));
        if utf16_len(&id) > ID_MAX {
            count(&mut i.refused, "id_over_80");
            continue;
        }
        let payload = was.clone().with("id", Js::Str(id));
        if check_canvas_op(seat, &Js::Obj(payload.clone())).is_none() {
            count(&mut i.refused, "not_an_op");
            continue;
        }
        let from = e.opt("seat").clone();
        let entry = Obj::new().with("seat", seat.clone()).with("type", Js::str(CANVAS_OP)).with("payload", Js::Obj(payload));
        i.take.push(Js::Obj(Obj::new().with("seq", seq.clone()).with("from", from.clone()).with("entry", Js::Obj(entry))));
        let from = from.as_str().expect("a valid seat is a string").to_string();
        if !i.seats.contains(&from) {
            i.seats.push(from);
        }
    }
    i.seats.sort_by(|a, b| cmp_utf16(a, b));
    Ok(i)
}

/// `pullStatement({table, grant, after, next, entries, dropped})`: what a door signs for one answer. The caller brings the hash
/// (sha256, hex) of the canonical entries.
pub fn pull_statement(st: &Obj, sha256: &dyn Fn(&[u8]) -> String) -> Result<Js, Throw> {
    let entries = st.at("entries");
    let count = match entries {
        Js::Arr(a) => Js::Num(a.len() as f64),
        Js::Str(s) => Js::Num(utf16_len(s) as f64),
        Js::Obj(o) => o.at("length").clone(),
        Js::Null | Js::Undefined => return Err(Throw::Type),
        _ => Js::Undefined,
    };
    let text = canonical(entries).ok_or(Throw::Type)?;
    Ok(Js::Obj(
        Obj::new()
            .with("schema", Js::str(PULL_SCHEMA))
            .with("table", st.at("table").clone())
            .with("grant", st.at("grant").clone())
            .with("after", st.at("after").clone())
            .with("next", st.at("next").clone())
            .with("count", count)
            .with("entries_hash", Js::str(sha256(text.as_bytes())))
            .with("dropped", st.at("dropped").clone()),
    ))
}

/// A pull's arguments, checked.
#[derive(Clone, Debug, PartialEq)]
pub struct PullArgs {
    pub table: Js,
    pub after: Js,
    pub limit: Js,
}

/// A refusal of a pull's arguments: the words and the one word.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PullRefused {
    pub why: String,
    pub word: &'static str,
}

/// `pullArgs(args, grant)`: `{table: the grant's own branch, after: the cursor (0 or more), limit: 1 to MAX_PULL}`; taskID ignored.
pub fn pull_args(args: &Js, grant: &Obj) -> Result<PullArgs, PullRefused> {
    let bad = |why: String| PullRefused { why, word: "bad_arguments" };
    let Js::Obj(a) = args else { return Err(bad("the arguments are an object {table, after, limit}".into())) };
    let extra: Vec<&str> = a.keys().map(String::as_str).filter(|k| !["table", "after", "limit", "taskID"].contains(k)).collect();
    if !extra.is_empty() {
        return Err(bad(format!("a pull takes table, after and limit, not {}", extra[..extra.len().min(3)].join(", "))));
    }
    if !strict_eq(a.at("table"), grant.at("branch")) {
        return Err(PullRefused { why: "the pull names a table its grant is not of".into(), word: "not_this_table" });
    }
    let nullish = |v: &Js, d: f64| if v.is_nullish() { Js::Num(d) } else { v.clone() };
    let (after, limit) = (nullish(a.at("after"), 0.0), nullish(a.at("limit"), MAX_PULL));
    let n = |v: &Js| if let Js::Num(n) = v { *n } else { f64::NAN };
    if !is_safe_integer(&after) || n(&after) < 0.0 {
        return Err(bad("after is the cursor: a whole number, 0 or more".into()));
    }
    if !is_safe_integer(&limit) || n(&limit) < 1.0 || n(&limit) > MAX_PULL {
        return Err(bad(format!("limit is 1 to {MAX_PULL}")));
    }
    Ok(PullArgs { table: a.at("table").clone(), after, limit })
}

/// `perMinute(n)`: at most `n` in any sliding minute per key, held in memory. The instant is the caller's; nothing here reads a clock.
#[derive(Clone, Debug)]
pub struct PerMinute {
    pub n: f64,
    seen: Vec<(String, Vec<(f64, f64)>)>,
}

/// The keys a [`PerMinute`] holds before it lets the oldest go.
pub const PER_MINUTE_KEYS: usize = 1024;

impl PerMinute {
    pub fn new(n: f64) -> PerMinute {
        PerMinute { n, seen: Vec::new() }
    }

    fn live(&mut self, key: &str, now: f64) -> f64 {
        let w: Vec<(f64, f64)> =
            self.seen.iter().find(|(k, _)| k == key).map(|(_, w)| w.iter().copied().filter(|(t, _)| now - t < 60_000.0).collect()).unwrap_or_default();
        let used = w.iter().map(|(_, k)| k).sum();
        match self.seen.iter_mut().find(|(k, _)| k == key) {
            Some(slot) => slot.1 = w,
            None => self.seen.push((key.to_string(), w)),
        }
        used
    }

    /// How many fit now.
    pub fn left(&mut self, key: &str, now: f64) -> f64 {
        let x = self.n - self.live(key, now);
        if x.is_nan() {
            x
        } else {
            x.max(0.0)
        }
    }

    /// Counts `k` when they fit, and says whether they did.
    pub fn take(&mut self, key: &str, now: f64, k: f64) -> bool {
        if self.live(key, now) + k > self.n {
            return false;
        }
        self.seen.iter_mut().find(|(x, _)| x == key).expect("live() holds the key").1.push((now, k));
        if self.seen.len() > PER_MINUTE_KEYS {
            if let Some(i) = self.seen.iter().position(|(x, _)| x != key) {
                self.seen.remove(i);
            }
        }
        true
    }
}
