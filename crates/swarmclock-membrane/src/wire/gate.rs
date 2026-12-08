//! `tools/canvas-wire/gate.mjs`, the pure half: the membrane around the Canvas door for a cloud seat, the gates `IngressInspector` (in)
//! and `EgressSanitizer` (out). The money policy (`moneyComment`, `moneyAnswer`, `keepMoneyHome`, the sheet) is another caller's lane and
//! is not here: a grant whose tabs name his Money tab is not judged by this port. The signature of a receipt and its check are not here
//! either. The parent module says which word of the law each piece is.

use super::js::{self, includes, is_safe_integer, lookup, stringify, strict_eq, to_string, utf16_len, utf16_prefix, Js, Lookup, Obj, Throw};
use crate::lattice::{Actor, Conf, Integ, Labels};

pub const WIRE: &str = "ec/canvas/v1";
pub const POLICY: &str = "canvas-wire/v1";
pub const RECEIPT_TYPE: &str = "membrane.receipt";
pub const RECEIPT_SCHEMA: &str = "harmony.membrane-receipt/v1";
pub const MAX_ARGS_BYTES: usize = 128 * 1024;
pub const MAX_ANSWER_BYTES: usize = 256 * 1024;
/// The MCP's own bound on a canvas text, in UTF-16 code units.
pub const MAX_BODY: usize = 8000;
/// The hello line's bound, in UTF-16 code units.
pub const MAX_HELLO: usize = 64 * 1024;
/// Keys that never leave (matched on the key's lowercase): the Nest's signing material, paths and doors.
pub const STRIP_KEYS: [&str; 14] =
    ["key", "sig", "signature", "keypath", "privatekey", "secret", "token", "nesturl", "authoritylease", "trustedsigners", "file", "path", "spki", "der"];
/// The key whose name alone (exactly) drops it: an image's pixels stay home.
pub const IMAGE_KEY: &str = "imageContent";
/// Keys whose string is an opaque pointer the seat hands back unchanged: never masked.
pub const POINTER_KEYS: [&str; 1] = ["nextCursor"];
/// A run of hex at least this long, a whole word, is masked (`HEX_LONG`, `/\b[0-9a-f]{48,}\b/gi`).
pub const HEX_MASK_MIN: usize = 48;
/// A run of base64 at least this long is masked (`BLOB_LONG`, `/[A-Za-z0-9+/_=-]{60,}/g`).
pub const BLOB_MASK_MIN: usize = 60;
/// Deeper than this, a value is dropped whole (`sanitize`'s `depth > 24`).
pub const SANITIZE_DEPTH: usize = 24;
/// The mark before a cloud seat's words on his canvas, for a grant without a level.
pub const CLOUD: &str = "\u{2601}";
/// The drawn kinds that carry words of their own, and the field.
pub const LABELLED_ELEMENT_TEXT: [(&str, &str); 4] = [("title", "text"), ("text", "text"), ("sticky", "text"), ("panel", "title")];
/// What a comment is to a seat his tap let in.
pub const CLOUD_COMMENT_KEYS: [&str; 8] = ["id", "docID", "threadID", "replyTo", "body", "mentions", "createdAt", "revision"];
/// The transforms the money policy never takes (house-sheet.mjs `NEVER`): read by the egress's last check, which no transform of this
/// port reaches.
pub const NEVER_TRANSFORMS: [&str; 1] = ["summarize"];

/// A level of `tools/canvas-wire/grant.mjs` LEVELS: the lattice's ceiling, the integrity of words through a verified member on a
/// verified client, the proof the door asks at the hello, the mark before every word.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Level {
    pub ceiling: &'static str,
    pub integrity: &'static str,
    pub client: &'static str,
    pub mark: &'static str,
}

pub const LEVELS: [(&str, Level); 4] = [
    ("agent", Level { ceiling: "C1_HIVE", integrity: "T1_OBSERVED", client: "owner", mark: "\u{2601}" }),
    ("colleague", Level { ceiling: "C2_BRANCH", integrity: "T2_VERIFIED", client: "attested", mark: "\u{2302}" }),
    ("friend", Level { ceiling: "C2_BRANCH", integrity: "T2_VERIFIED", client: "attested", mark: "\u{2606}" }),
    ("public", Level { ceiling: "C0_PUBLIC", integrity: "T0_UNTRUSTED", client: "none", mark: "\u{25cb}" }),
];

/// grant.mjs TOOLS: a grant's short name and the tool it opens. `canvas_open` is never on it.
pub const TOOLS: [(&str, &str); 10] = [
    ("read", "canvas_read"),
    ("inbox", "canvas_inbox"),
    ("status", "canvas_write_status"),
    ("write", "canvas_write"),
    ("reply", "canvas_reply"),
    ("steering", "canvas_steering_read"),
    ("draw", "canvas_draw"),
    ("erase", "canvas_erase"),
    ("point", "canvas_point_at"),
    ("pull", "table_pull"),
];

/// A grant's labels as the text writes them: `None` where the text's own lookup reads `undefined`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WireLabels {
    pub integrity: Option<&'static str>,
    pub confidentiality: Option<&'static str>,
}

/// A grant without a level (versions 1 to 4, a cloud seat his act admitted): C1_HIVE, its words T1_OBSERVED.
pub const LABELS: WireLabels = WireLabels { integrity: Some("T1_OBSERVED"), confidentiality: Some("C1_HIVE") };

impl WireLabels {
    pub fn to_js(self) -> Js {
        let s = |v: Option<&str>| v.map(Js::str).unwrap_or(Js::Undefined);
        Js::Obj(Obj::new().with("integrity", s(self.integrity)).with("confidentiality", s(self.confidentiality)))
    }

    /// The same labels in the law's words, or `None` where the text's lookup gave no label.
    pub fn in_law(self) -> Option<Labels> {
        Some(Labels::new(Conf::parse(self.confidentiality?)?, Integ::parse(self.integrity?)?))
    }
}

/// The actor class of the law each level stands for: an agent is `Agent` (C2 in the law, capped C1 at this door by canon C-10); a
/// colleague and a friend are members on a client the house verified (`VerifiedHuman`, granted C2); the public is `Unknown`.
pub fn actor_of_level(level: &str) -> Option<Actor> {
    match level {
        "agent" => Some(Actor::Agent),
        "colleague" | "friend" => Some(Actor::VerifiedHuman),
        "public" => Some(Actor::Unknown),
        _ => None,
    }
}

fn level_of(grant: &Js) -> Result<Lookup<Level>, Throw> {
    Ok(lookup(&LEVELS, &to_string(grant.opt("level"))?))
}

/// `labelsFor(grant)`.
pub fn labels_for(grant: &Js) -> Result<WireLabels, Throw> {
    Ok(match level_of(grant)? {
        Lookup::Own(l) => WireLabels { integrity: Some(l.integrity), confidentiality: Some(l.ceiling) },
        Lookup::Proto(_) => WireLabels { integrity: None, confidentiality: None },
        Lookup::Miss => LABELS,
    })
}

/// What [`mask_text`] did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Masked {
    pub text: String,
    pub masked: usize,
}

fn is_word(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn is_blob(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'_' | b'=' | b'-')
}

/// The two masks over a string's bytes (every class is ASCII, so a run never cuts a character).
pub fn mask_str(text: &str) -> Masked {
    let mut masked = 0;
    // a whole word of hex, 48 or more
    let b = text.as_bytes();
    let mut once = String::with_capacity(text.len());
    let (mut i, mut from) = (0, 0);
    while i < b.len() {
        if !b[i].is_ascii_hexdigit() {
            i += 1;
            continue;
        }
        let mut j = i;
        while j < b.len() && b[j].is_ascii_hexdigit() {
            j += 1;
        }
        if j - i >= HEX_MASK_MIN && (i == 0 || !is_word(b[i - 1])) && (j == b.len() || !is_word(b[j])) {
            once.push_str(&text[from..i]);
            once.push_str(&format!("\u{ab}hex:{}\u{bb}", j - i));
            from = j;
            masked += 1;
        }
        i = j;
    }
    once.push_str(&text[from..]);
    // a run of base64, 60 or more
    let b = once.as_bytes();
    let mut out = String::with_capacity(once.len());
    let (mut i, mut from) = (0, 0);
    while i < b.len() {
        if !is_blob(b[i]) {
            i += 1;
            continue;
        }
        let mut j = i;
        while j < b.len() && is_blob(b[j]) {
            j += 1;
        }
        if j - i >= BLOB_MASK_MIN {
            out.push_str(&once[from..i]);
            out.push_str(&format!("\u{ab}blob:{}\u{bb}", j - i));
            from = j;
            masked += 1;
        }
        i = j;
    }
    out.push_str(&once[from..]);
    Masked { text: out, masked }
}

/// `maskText(text)`: `String(text)`, then the masks.
pub fn mask_text(text: &Js) -> Result<Masked, Throw> {
    Ok(mask_str(&to_string(text)?))
}

/// `sanitize`'s report: how many were dropped, how many masked.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Report {
    pub dropped: usize,
    pub masked: usize,
}

pub fn is_stripped(key: &str) -> bool {
    key == IMAGE_KEY || STRIP_KEYS.contains(&key.to_lowercase().as_str())
}

/// `sanitize(value, report, depth)`.
pub fn sanitize_at(value: &Js, report: &mut Report, depth: usize) -> Js {
    if depth > SANITIZE_DEPTH {
        report.dropped += 1;
        return Js::Null;
    }
    match value {
        Js::Str(s) => {
            let m = mask_str(s);
            report.masked += m.masked;
            Js::Str(m.text)
        }
        Js::Arr(a) => Js::Arr(a.iter().map(|v| sanitize_at(v, report, depth + 1)).collect()),
        Js::Obj(o) => {
            let mut out = Obj::new();
            for (k, v) in o.iter() {
                if is_stripped(k) {
                    report.dropped += 1;
                    continue;
                }
                let v = if POINTER_KEYS.contains(&k.as_str()) && matches!(v, Js::Str(_)) { v.clone() } else { sanitize_at(v, report, depth + 1) };
                out.assign(k, v);
            }
            Js::Obj(out)
        }
        other => other.clone(),
    }
}

/// `sanitize(value)` with a fresh report.
pub fn sanitize(value: &Js) -> (Js, Report) {
    let mut r = Report::default();
    let v = sanitize_at(value, &mut r, 0);
    (v, r)
}

/// What he pinned or drew, as its kind and its words (`wordsOf`).
pub fn words_of(list: &Js) -> Vec<Js> {
    let Js::Arr(a) = list else { return Vec::new() };
    a.iter()
        .filter_map(|e| {
            let o = e.as_obj()?;
            let text = ["text", "title", "textContent"].iter().map(|k| o.at(k)).find(|v| matches!(v, Js::Str(s) if !js::js_trim(s).is_empty()))?;
            let k = if o.at("kind").is_nullish() { o.at("type") } else { o.at("kind") };
            let kind = if matches!(k, Js::Str(_)) { k.clone() } else { Js::Null };
            Some(Js::Obj(Obj::new().with("kind", kind).with("text", text.clone())))
        })
        .collect()
}

/// `cloudComment(c)`: its words, who said them and when, never where it stands.
pub fn cloud_comment(c: &Js) -> Js {
    let Js::Obj(o) = c else { return c.clone() };
    let mut out = Obj::new();
    for k in CLOUD_COMMENT_KEYS {
        if o.has_def(k) {
            out.set(k, o.at(k).clone());
        }
    }
    if let Js::Obj(a) = o.at("author") {
        out.set("author", Js::Obj(Obj::new().with("label", a.at("label").clone()).with("kind", a.at("kind").clone())));
    }
    let pinned = words_of(o.at("context").opt("elements"));
    if !pinned.is_empty() {
        out.set("pinned", Js::Arr(pinned));
    }
    Js::Obj(out)
}

/// `projectForCloud(answer)`: an answer of the collaboration service as a seat his tap let in, a colleague, a friend or the public sees it.
pub fn project_for_cloud(answer: &Js) -> Js {
    let Js::Obj(o) = answer else { return answer.clone() };
    let mut out = Obj::new();
    for (k, v) in o.iter() {
        match (k.as_str(), v) {
            ("receipt", _) => {}
            ("comment", _) => out.set("comment", cloud_comment(v)),
            ("comments", Js::Arr(a)) => out.set("comments", Js::Arr(a.iter().map(cloud_comment).collect())),
            ("board", Js::Obj(b)) => {
                let mut board = Obj::new();
                if is_safe_integer(b.at("revision")) {
                    board.set("revision", b.at("revision").clone());
                }
                board.set("elements", Js::Arr(words_of(b.at("elements"))));
                out.set("board", Js::Obj(board));
            }
            _ => out.assign(k, v.clone()),
        }
    }
    Js::Obj(out)
}

/// `openedTools(grantTools)`: the tools a grant opens, in order, and the names of `Object.prototype` its list hit (the text's set holds
/// one of those as a function; no tool name ever equals it).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Opened {
    pub tools: Vec<&'static str>,
    pub others: Vec<&'static str>,
}

impl Opened {
    pub fn has(&self, name: &str) -> bool {
        self.tools.contains(&name)
    }
}

pub fn opened_tools(grant_tools: &Js) -> Result<Opened, Throw> {
    let mut out = Opened::default();
    if !grant_tools.truthy() {
        return Ok(out);
    }
    let Js::Arr(a) = grant_tools else { return Err(Throw::Type) };
    for t in a {
        match lookup(&TOOLS, &to_string(t)?) {
            Lookup::Own(tool) if !out.tools.contains(&tool) => out.tools.push(tool),
            Lookup::Proto(name) if !out.others.contains(&name) => out.others.push(name),
            _ => {}
        }
    }
    Ok(out)
}

fn sort_keys(v: &Js) -> Js {
    match v {
        Js::Arr(a) => Js::Arr(a.iter().map(sort_keys).collect()),
        Js::Obj(o) => {
            let mut keys: Vec<&String> = o.keys().collect();
            keys.sort_by(|a, b| js::cmp_utf16(a, b));
            let mut out = Obj::new();
            for k in keys {
                out.set(k.clone(), sort_keys(o.at(k)));
            }
            Js::Obj(out)
        }
        other => other.clone(),
    }
}

/// `canonical(value)`: the bytes a receipt and a table pull's answer are signed over, its JSON with every object's keys sorted. An
/// index-like key still comes first in numeric order, as the engine writes it.
pub fn canonical(value: &Js) -> Option<String> {
    stringify(&sort_keys(value))
}

/// The body of `receiptOf({grant, node, client, now}, r)`: every field but the signer and the signature, which the house makes by its
/// own road. `ts` is the instant the caller read.
pub fn receipt_body(grant: &Obj, node: &Js, client: &Js, ts: &Js, r: &Obj) -> Result<Js, Throw> {
    let mut p = Obj::new().with("schema", Js::str(RECEIPT_SCHEMA));
    for (k, v) in r.iter() {
        p.set(k.clone(), v.clone());
    }
    let policy = if r.at("policy_ref").truthy() { r.at("policy_ref").clone() } else { Js::str(POLICY) };
    p.set("policy_ref", policy);
    p.set("ts", ts.clone());
    let labels = if r.at("labels").truthy() { r.at("labels").clone() } else { labels_for(&Js::Obj(grant.clone()))?.to_js() };
    p.set("labels", labels);
    let mut g = Obj::new().with("id", grant.at("id").clone()).with("label", grant.at("label").clone());
    for k in ["docs", "as"] {
        if grant.at(k).truthy() {
            g.set(k, grant.at(k).clone());
        }
    }
    if grant.at("level").truthy() {
        g.set("level", grant.at("level").clone());
        if grant.at("branch").truthy() {
            g.set("branch", grant.at("branch").clone());
        }
        if grant.at("member").truthy() {
            g.set("member", grant.at("member").opt("pub").clone());
        }
    }
    p.set("grant", Js::Obj(g));
    p.set("node", node.clone());
    if client.truthy() {
        p.set("client", client.clone());
    }
    Ok(Js::Obj(Obj::new().with("seat", Js::str("canvas-wire")).with("type", Js::str(RECEIPT_TYPE)).with("payload", Js::Obj(p))))
}

/// The deepest a hello the port takes is nested (the text has no bound; the port keeps its stack).
pub const HELLO_DEPTH: usize = 512;

/// `parseHello(line)`: `{"hello":"ec/canvas/v1","grant":"cw1..."}`, bounded, never trusted for identity.
pub fn parse_hello(line: &Js) -> Option<Js> {
    let Js::Str(s) = line else { return None };
    if utf16_len(s) > MAX_HELLO {
        return None;
    }
    let h = js::parse(s, js::Surrogates::Refuse, HELLO_DEPTH)?;
    let o = h.as_obj()?;
    (strict_eq(o.at("hello"), &Js::str(WIRE)) && matches!(o.at("grant"), Js::Str(_))).then_some(h)
}

// ---- createGate's pure judgments ----------------------------------------------------------------------------------------------------

/// The mark before every word a hand writes on his canvas: `${LEVELS[grant.level]?.mark || CLOUD} ${grant.label}: `.
pub fn mark_of(grant: &Obj) -> Result<String, Throw> {
    let mark = match level_of(&Js::Obj(grant.clone()))? {
        Lookup::Own(l) => l.mark,
        _ => CLOUD,
    };
    Ok(format!("{mark} {}: ", to_string(grant.at("label"))?))
}

/// Does the grant see the far projection (a seat that answers under a name, or a level other than the agent's)?
pub fn is_far(grant: &Obj) -> bool {
    grant.at("as").truthy() || (grant.at("level").truthy() && !strict_eq(grant.at("level"), &Js::str("agent")))
}

/// `service.canDraw === true && opened.has('canvas_draw')`.
pub fn can_draw(service_can_draw: bool, opened: &Opened) -> bool {
    service_can_draw && opened.has("canvas_draw")
}

/// The bytes the gate hashes on the way in: `JSON.stringify({name, args})`.
pub fn inbound_text(name: &Js, args: &Js) -> String {
    stringify(&Js::Obj(Obj::new().with("name", name.clone()).with("args", args.clone()))).unwrap_or_default()
}

/// The IngressInspector's refusal of a call, in the text's words, or `None`. The first that holds is the one said.
pub fn ingress_why(name: &Js, args: &Js, opened: &Opened) -> Option<&'static str> {
    let named = |s: &str| strict_eq(name, &Js::str(s));
    if named("table_pull") {
        return Some("table_pull is the door's own tool (door.mjs), never the collaboration service's");
    }
    if !matches!(name, Js::Str(n) if opened.has(n)) {
        return Some(if named("canvas_open") { "canvas_open is never opened to a cloud seat" } else { "the grant does not name this tool" });
    }
    if !matches!(args, Js::Obj(_)) {
        return Some("arguments must be an object");
    }
    if inbound_text(name, args).len() > MAX_ARGS_BYTES {
        return Some("arguments over the bound");
    }
    None
}

/// What the IngressInspector sends on: the arguments with the mark before every written word.
#[derive(Clone, Debug, PartialEq)]
pub struct Labelled {
    pub sent: Obj,
    pub labelled: usize,
    /// The body was cut at [`MAX_BODY`] (reason `body_truncated`).
    pub truncated: bool,
    /// The cut fell inside a pair: the text keeps the lone first half, the port cuts before the pair (one unit shorter).
    pub cut_a_pair: bool,
}

/// The mark on a written text and on a drawing's own words (a title, a text, a sticky, a panel's title); code, cells and chart
/// labels stay as written.
pub fn label_args(name: &str, args: &Obj, mark: &str) -> Result<Labelled, Throw> {
    let mut l = Labelled { sent: args.clone(), labelled: 0, truncated: false, cut_a_pair: false };
    if matches!(name, "canvas_write" | "canvas_reply" | "canvas_draw") {
        if let Js::Str(body) = args.at("body") {
            let mut b = format!("{mark}{body}");
            if utf16_len(&b) > MAX_BODY {
                let (cut, pair) = utf16_prefix(&b, MAX_BODY);
                b = cut;
                l.truncated = true;
                l.cut_a_pair = pair;
            }
            l.sent.set("body", Js::Str(b));
            l.labelled += 1;
        }
    }
    if name == "canvas_draw" {
        if let Js::Arr(elements) = args.at("elements") {
            let mut out = Vec::with_capacity(elements.len());
            for e in elements {
                let Js::Obj(o) = e else {
                    out.push(e.clone());
                    continue;
                };
                let field = match lookup(&LABELLED_ELEMENT_TEXT, &to_string(o.at("type"))?) {
                    Lookup::Own(f) => f.to_string(),
                    Lookup::Proto(n) => js::proto_text(n),
                    Lookup::Miss => {
                        out.push(e.clone());
                        continue;
                    }
                };
                match o.at(&field) {
                    Js::Str(s) => {
                        l.labelled += 1;
                        let s = format!("{mark}{s}");
                        out.push(Js::Obj(o.clone().with(&field, Js::Str(s))));
                    }
                    _ => out.push(e.clone()),
                }
            }
            l.sent.set("elements", Js::Arr(out));
        }
    }
    Ok(l)
}

fn gate_row(gate: &str, decision: &str, transform: &[&str]) -> Js {
    Js::Obj(
        Obj::new()
            .with("gate_type", Js::str(gate))
            .with("decision", Js::str(decision))
            .with("transform", Js::Arr(transform.iter().map(|t| Js::str(*t)).collect())),
    )
}

/// The EgressSanitizer on one answer of the service (not the money policy): the far projection, the sanitizer, the bound.
#[derive(Clone, Debug, PartialEq)]
pub struct Egress {
    /// The gate's row of the receipt.
    pub gate: Js,
    /// What leaves; `None` when the bound refused it.
    pub answer: Option<Js>,
    pub reasons: Vec<String>,
    /// The bytes the gate hashes on the way out, when the answer leaves.
    pub output: Option<String>,
}

pub fn egress(grant: &Obj, out: &Js) -> Egress {
    let far = is_far(grant);
    let shaped = if far { project_for_cloud(out) } else { out.clone() };
    let (answer, report) = sanitize(&shaped);
    let bytes = stringify(if matches!(answer, Js::Undefined) { &Js::Null } else { &answer }).unwrap_or_default();
    let mut transform: Vec<&str> = if far { vec!["project"] } else { vec![] };
    if report.dropped > 0 {
        transform.push("drop");
    }
    if report.masked > 0 {
        transform.push("mask");
    }
    let deny = |why: &str| Egress { gate: gate_row("EgressSanitizer", "deny", &["drop"]), answer: None, reasons: vec![why.into()], output: None };
    if transform.iter().any(|t| NEVER_TRANSFORMS.contains(t)) {
        return deny("transform_not_of_the_policy");
    }
    if bytes.len() > MAX_ANSWER_BYTES {
        return deny("answer_over_bound");
    }
    let mut reasons = Vec::new();
    if report.dropped > 0 {
        reasons.push(format!("dropped:{}", report.dropped));
    }
    if report.masked > 0 {
        reasons.push(format!("masked:{}", report.masked));
    }
    let shown: &[&str] = if transform.is_empty() { &["allow"] } else { &transform };
    Egress { gate: gate_row("EgressSanitizer", "allow", shown), answer: Some(answer), reasons, output: Some(bytes) }
}

/// What a service call gave: an answer, or a refusal with its status (`undefined` where it carried none) and its message.
#[derive(Clone, Debug, PartialEq)]
pub enum Service {
    Answer(Js),
    Failed { status: Js, message: String },
}

/// What the gate throws back to the seat: a status and the words.
#[derive(Clone, Debug, PartialEq)]
pub struct Refusal {
    pub status: Js,
    pub message: String,
}

/// One crossing, as `createGate(...).call(name, args)` makes it without the money policy: the receipt's own fields (`r`, the crossing's
/// `ms` left to the caller, who appends it last), what was sent to the service, and what goes back.
#[derive(Clone, Debug, PartialEq)]
pub struct Cross {
    pub receipt: Obj,
    pub sent: Option<Js>,
    pub result: Result<Js, Refusal>,
    pub cut_a_pair: bool,
}

/// The crossing. The caller brings what the port does not make: the receipt's id, the hash (sha256, hex), the service's call. It then
/// appends `receipt_body(grant, node, client, ts, r + ms)` to the Nest BEFORE the answer leaves, and when the Nest refuses it, the
/// answer does not leave (503): that I/O is the caller's, as is the signature.
pub fn cross(
    grant: &Obj,
    receipt_id: &str,
    name: &Js,
    args: &Js,
    hash: &dyn Fn(&[u8]) -> String,
    service: &mut dyn FnMut(&Js, &Js) -> Service,
) -> Result<Cross, Throw> {
    if !grant.at("id").truthy() || !grant.at("label").truthy() {
        return Err(Throw::Type);
    }
    let opened = opened_tools(grant.at("tools"))?;
    let mark = mark_of(grant)?;
    let args = if matches!(args, Js::Undefined) { Js::Obj(Obj::new()) } else { args.clone() };
    let inbound = inbound_text(name, &args);
    let head = |r: Obj| r.with("receipt_id", Js::str(receipt_id)).with("tool", name.clone()).with("policy_ref", Js::str(POLICY));
    if let Some(why) = ingress_why(name, &args, &opened) {
        let r = head(Obj::new())
            .with("gates", Js::Arr(vec![gate_row("IngressInspector", "deny", &["drop"])]))
            .with("input_hash", Js::str(hash(inbound.as_bytes())))
            .with("reason_codes", Js::Arr(vec![Js::str(why)]))
            .with("bytes_in", Js::Num(inbound.len() as f64));
        let message = format!("refused at the gate: {why}");
        return Ok(Cross { receipt: r, sent: None, result: Err(Refusal { status: Js::Num(403.0), message }), cut_a_pair: false });
    }
    let n = name.as_str().unwrap_or_default();
    let l = label_args(n, args.as_obj().expect("ingress_why let only an object through"), &mark)?;
    let mut reasons: Vec<String> = if l.truncated { vec!["body_truncated".into()] } else { vec![] };
    let transform_in: &[&str] = if l.labelled > 0 { &["label"] } else { &["allow"] };
    let sent = Js::Obj(l.sent);
    let mut gates = vec![gate_row("IngressInspector", "allow", transform_in)];
    let (answer, output, error) = match service(name, &sent) {
        Service::Failed { status, message } => {
            gates.push(gate_row("EgressSanitizer", "deny", &["drop"]));
            let s = if status.truthy() { to_string(&status)? } else { "failed".into() };
            reasons.push(format!("service: {s}"));
            (None, None, Some((status, message)))
        }
        Service::Answer(out) => {
            let e = egress(grant, &out);
            gates.push(e.gate);
            reasons.extend(e.reasons);
            (e.answer, e.output, None)
        }
    };
    let mut r = head(Obj::new()).with("gates", Js::Arr(gates)).with("input_hash", Js::str(hash(inbound.as_bytes())));
    if let Some(o) = &output {
        r.set("output_hash", Js::str(hash(o.as_bytes())));
    }
    let bytes_out = match &answer {
        None | Some(Js::Null) => 0,
        Some(a) => stringify(a).map(|s| s.len()).unwrap_or(0),
    };
    r.set("reason_codes", Js::Arr(reasons.into_iter().map(Js::Str).collect()));
    r.set("bytes_in", Js::Num(inbound.len() as f64));
    r.set("bytes_out", Js::Num(bytes_out as f64));
    let result = match (error, answer) {
        (Some((status, message)), _) => {
            let (status, message) = if status.truthy() {
                (status, message)
            } else {
                (Js::Num(503.0), "The collaboration operation could not be completed.".into())
            };
            Err(Refusal { status, message })
        }
        (None, None) | (None, Some(Js::Null)) => Err(Refusal { status: Js::Num(413.0), message: "the answer is over the wire's bound".into() }),
        (None, Some(a)) => Ok(a),
    };
    Ok(Cross { receipt: r, sent: Some(sent), result, cut_a_pair: l.cut_a_pair })
}

/// A string list in the text's `includes` sense.
pub fn includes_str(list: &[Js], s: &str) -> bool {
    includes(list, &Js::str(s))
}
