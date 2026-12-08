//! A SEAT'S LAST WORD CROSSES THE MEMBRANE.
//!
//! Guards lines written to shared agent rows (`cua/agents/<seat>`, `said.text`) and alert summaries (`cua/alerts/<seat>`), preventing
//! silent confidentiality downgrades and model-mediated taint laundering (Part 21.4, 21.6, 21.8).
//!
//! Two writers put a line where every seat and every glass reads it: a seat's own hook (`cua/agents/<seat>`, `said.text`) and the
//! warden's judge (`cua/alerts/<seat>`, the knot on a house's line). Each write is a crossing judged here, by the one law
//! ([`crate::gate::decide`]): classify, check, transform. Signing and the receipt are the hand's (`src/main.rs`, the `cross` verb).
//!
//! classify. A seat's answer is `C3_PRIVATE` unless its caller declares lower, and `T1_OBSERVED` at most: a model's output is never
//! authoritative (21.10). A line that carries a money amount, a wallet address or a key-like string is `C3_PRIVATE` whatever was
//! declared ([`marks_of`]). A summary (the judge's line) is made from what it read: its label is the join of its own and its inputs'
//! (21.2), `T1_OBSERVED` at most (21.6, rule 2), so it never carries a label lower than its input's.
//!
//! check. The sink is a row seats and glasses read: an agent seat reads at most `C2_BRANCH` (gis-v1's actor-class ceiling). A line at
//! or under it crosses as it is. A line above it crosses only by a transform the policy names for this gate and this sink.
//!
//! transform. `mask` when that makes it fit: every marked run is put out as [`MASK`], the masked line is read again and must carry no
//! mark, and enough of it must be left to be a line. `drop` otherwise. A summary whose input carried a mark is dropped, never masked:
//! the model may have said the same thing in other words, and a mask can only put out what it can find (21.6: "can launder taint").
//!
//! What this cannot do (21.11): a figure written in words ("about two hundred thousand"), a count of accounts, the topic itself. The
//! mask puts out the named shapes and nothing else.
//!
//! Pure: no clock, no key, no network, no file.

use crate::gate::{decide, Crossing, Decision, Gate, Rule, Transform, Verdict};
use crate::lattice::{derive, Actor, Compartments, Conf, Holds, Integ, Labels};

/// The policy a receipt of this module names.
pub const POLICY_REF: &str = "said.crossing/1";
pub const POLICY_EPOCH: u64 = 1;

/// What a masked run is put out as: the mark the seat's status line already used for a key or a hash (`saidOf`, cua-spatial.mjs).
pub const MASK: &str = "…";

/// The least a masked line must still hold (letters and digits) to be a line at all.
pub const MIN_LEFT: usize = 8;

/// What a seat's answer is when nothing says lower.
pub const ANSWER: Labels = Labels::new(Conf::C3Private, Integ::T1Observed);

/// What the sink reads at most: an agent seat's ceiling.
pub const SINK_GRANTED: Conf = Conf::C2Branch;

/// The shape a marked run has.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Shape {
    Amount,
    Address,
    Key,
}

impl Shape {
    pub fn name(self) -> &'static str {
        match self {
            Shape::Amount => "amount",
            Shape::Address => "address",
            Shape::Key => "key",
        }
    }
}

/// One marked run of a line, by byte offsets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mark {
    pub shape: Shape,
    pub start: usize,
    pub end: usize,
}

/// Which write is crossing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// a seat's own line onto its row (`cua/agents/<seat>`): private to a higher-visibility sink
    Said,
    /// a model's line made from rows it read, onto a row seats and glasses read (`cua/alerts/<seat>`, a house's line)
    Summary,
    /// is made from) bound for a remote model provider when her road on `house/companion` is cloud. 21: a remote provider is an external sink; it
    /// reads at most what an agent seat reads (the provider is the one every seat of his subscription already thinks on), every crossing receipted
    Provider,
}

impl Kind {
    pub fn parse(s: &str) -> Option<Kind> {
        match s {
            "said" => Some(Kind::Said),
            "summary" => Some(Kind::Summary),
            "provider" => Some(Kind::Provider),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Kind::Said => "said",
            Kind::Summary => "summary",
            Kind::Provider => "provider",
        }
    }

    /// 21.8: private to a higher-visibility sink is the upward promoter's (a seat's row, a provider outside the Mac); the warden's word to a seat is a
    /// leader's projection.
    pub fn gate(self) -> Gate {
        match self {
            Kind::Said | Kind::Provider => Gate::UpwardPromoter,
            Kind::Summary => Gate::DownwardProjector,
        }
    }

    pub fn sink_class(self) -> &'static str {
        match self {
            Kind::Said => "nest:seat-row",
            Kind::Summary => "nest:seat-alert",
            Kind::Provider => "external:model-provider",
        }
    }

    /// 21.8's receipt type for this boundary, and 21.6 rule 6 for a summary: a `DISCLOSURE` of subkind `summarize`; what leaves for a provider is
    /// disclosed to a party outside the house.
    pub fn receipt_type(self, verdict: Verdict, transform: Option<Transform>) -> &'static str {
        if verdict == Verdict::Deny || transform == Some(Transform::Drop) {
            return "BLOCK";
        }
        match self {
            Kind::Said => "PUBLICATION",
            Kind::Summary | Kind::Provider => "DISCLOSURE",
        }
    }

    /// The explicit rules of [`POLICY_REF`] for this write: `mask` and `drop` of a `C3_PRIVATE` line, and nothing else.
    pub fn rules(self) -> Vec<Rule> {
        [Transform::Mask, Transform::Drop]
            .into_iter()
            .map(|transform| Rule {
                id: format!("{}.{}", self.name(), transform.name()),
                gate: self.gate(),
                transform,
                source: Conf::C3Private,
                sink_class: self.sink_class().to_string(),
                releases: Compartments::new(),
            })
            .collect()
    }
}

// ---- classify: the shapes ------------------------------------------------------------------------------------------------------

const CURRENCY_SIGNS: &[char] = &['$', '€', '£', '¥', '₿', '◎', '₽', '₹'];

/// Currency codes and nouns a number stands beside, lowercase.
const UNITS: &[&str] = &[
    "usd", "usdc", "usdt", "pyusd", "dai", "eur", "gbp", "chf", "jpy", "cad", "aud", "brl", "sol", "wsol", "msol", "jitosol", "btc", "wbtc",
    "eth", "weth", "lamport", "lamports", "sat", "sats", "satoshi", "satoshis", "dollar", "dollars", "euro", "euros", "pound", "pounds",
    "buck", "bucks", "bitcoin", "bitcoins", "ether",
];

/// A magnitude glued to a number ("210k") or standing after it ("1.2 million").
const GLUED_MAGNITUDES: &[&str] = &["mln", "bln", "bn", "mm", "mn", "k", "m", "b"];
const MAGNITUDE_WORDS: &[&str] = &["thousand", "million", "billion", "trillion", "k", "m", "mln", "bn", "bln"];

/// The heads of the secrets that say what they are.
const KEY_HEADS: &[&str] = &[
    "sk-", "sk_live_", "sk_test_", "pk_live_", "rk_live_", "ghp_", "gho_", "ghs_", "ghu_", "github_pat_", "xoxb-", "xoxp-", "xoxa-", "xoxs-", "AKIA",
    "eyJ",
];

const BASE58: &str = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

fn is_unit(word: &str) -> bool {
    let w = word.to_lowercase();
    UNITS.contains(&w.as_str()) || is_ticker(word)
}

/// `$WARM`, `$POOL`: a sign and a few letters.
fn is_ticker(word: &str) -> bool {
    word.strip_prefix('$').is_some_and(|t| (2..=10).contains(&t.len()) && t.chars().all(|c| c.is_ascii_alphabetic()))
}

/// A number as a line writes one, with what is glued to it.
struct Number {
    /// a currency sign before or after it
    signed: bool,
    /// a currency code or a ticker glued after it ("12.5SOL")
    unit: bool,
}

/// `core` read as a number: signs, digits with their separators, then nothing, a magnitude, a currency, or both. Anything else is a
/// word that holds digits ("19b675", "v2", "240p"), not a number.
fn number_of(core: &str) -> Option<Number> {
    let mut signed = false;
    let mut rest = core;
    loop {
        let Some(c) = rest.chars().next() else { return None };
        if CURRENCY_SIGNS.contains(&c) {
            signed = true;
        } else if c != '+' && c != '-' && c != '~' && c != '≈' {
            break;
        }
        rest = &rest[c.len_utf8()..];
    }
    let mut digits = 0usize;
    let mut end = 0usize;
    let bytes = rest.as_bytes();
    while end < bytes.len() {
        let b = bytes[end];
        if b.is_ascii_digit() {
            digits += 1;
            end += 1;
        } else if matches!(b, b',' | b'.' | b'_' | b'\'') && digits > 0 && bytes.get(end + 1).is_some_and(u8::is_ascii_digit) {
            end += 1;
        } else {
            break;
        }
    }
    if digits == 0 {
        return None;
    }
    let tail = &rest[end..];
    if tail.is_empty() {
        return Some(Number { signed, unit: false });
    }
    let tail_is = |t: &str| -> Option<Number> {
        if t.is_empty() {
            return Some(Number { signed, unit: false });
        }
        let mut cs = t.chars();
        let first = cs.next()?;
        if CURRENCY_SIGNS.contains(&first) && cs.as_str().is_empty() {
            return Some(Number { signed: true, unit: false });
        }
        is_unit(t).then_some(Number { signed, unit: true })
    };
    if let Some(n) = tail_is(tail) {
        return Some(n);
    }
    let lower = tail.to_lowercase();
    GLUED_MAGNITUDES.iter().filter(|m| lower.starts_with(**m)).find_map(|m| tail_is(&tail[m.len()..]))
}

/// A run of a word between its separators reads as an address.
fn is_address(piece: &str) -> bool {
    let n = piece.chars().count();
    let all = |f: fn(char) -> bool| piece.chars().all(f);
    let any = |f: fn(char) -> bool| piece.chars().any(f);
    // a Solana address: 32 to 44 base58 characters, digits and both cases among them
    if (32..=44).contains(&n) && piece.chars().all(|c| BASE58.contains(c)) && any(|c| c.is_ascii_digit()) && any(|c| c.is_ascii_uppercase()) && any(|c| c.is_ascii_lowercase()) {
        return true;
    }
    // an EVM address
    if let Some(h) = piece.strip_prefix("0x").or_else(|| piece.strip_prefix("0X")) {
        if h.len() == 40 && h.chars().all(|c| c.is_ascii_hexdigit()) {
            return true;
        }
    }
    // a bech32 Bitcoin address
    if let Some(t) = piece.strip_prefix("bc1") {
        if t.len() >= 20 && all(|c| c.is_ascii_lowercase() || c.is_ascii_digit()) {
            return true;
        }
    }
    // an address cut short: a head and a tail round an ellipsis ("7xKX…9fQ2", "7xKX...9fQ2")
    for dots in ["…", "..."] {
        if let Some((head, tail)) = piece.split_once(dots) {
            let side = |s: &str| (3..=8).contains(&s.len()) && s.chars().all(|c| c.is_ascii_alphanumeric());
            let both = format!("{head}{tail}");
            if side(head) && side(tail) && both.chars().any(|c| c.is_ascii_digit()) && both.chars().any(|c| c.is_ascii_alphabetic()) {
                return true;
            }
        }
    }
    false
}

/// A run of a word reads as a key, a hash or a token. The first rule is the one the seat's status line already kept (`saidOf`'s
/// KEYLIKE, cua-spatial.mjs): twenty or more of `[A-Za-z0-9_+=-]` with a digit, and either all hex and dashes or both cases.
fn is_key(piece: &str) -> bool {
    let n = piece.chars().count();
    let any = |f: fn(char) -> bool| piece.chars().any(f);
    if n >= 20 && piece.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '+' | '=' | '-')) && any(|c| c.is_ascii_digit()) {
        let hexish = piece.chars().all(|c| c.is_ascii_hexdigit() || c == '-');
        if hexish || (any(|c| c.is_ascii_lowercase()) && any(|c| c.is_ascii_uppercase())) {
            return true;
        }
    }
    // a hash or a private key written with its head
    if let Some(h) = piece.strip_prefix("0x").or_else(|| piece.strip_prefix("0X")) {
        if h.len() >= 32 && h.chars().all(|c| c.is_ascii_hexdigit()) {
            return true;
        }
    }
    // a Solana secret key or signature: 64 to 88 base58 characters
    if (64..=88).contains(&n) && piece.chars().all(|c| BASE58.contains(c)) {
        return true;
    }
    n >= 16 && KEY_HEADS.iter().any(|h| piece.starts_with(h))
}

/// The punctuation a word wears round its core.
fn trim_core(word: &str) -> (usize, usize) {
    let lead = |c: char| matches!(c, '(' | '[' | '{' | '<' | '"' | '\'' | '`' | '*' | '_' | '“' | '‘' | '«');
    let trail = |c: char| matches!(c, ')' | ']' | '}' | '>' | '"' | '\'' | '`' | '*' | '_' | '.' | ',' | ';' | ':' | '!' | '?' | '”' | '’' | '»');
    let mut start = 0;
    for c in word.chars() {
        if !lead(c) {
            break;
        }
        start += c.len_utf8();
    }
    let mut end = word.len();
    for c in word[start..].chars().rev() {
        if !trail(c) {
            break;
        }
        end -= c.len_utf8();
    }
    (start, end.max(start))
}

/// Every marked run of a line, in order, none overlapping.
pub fn marks_of(text: &str) -> Vec<Mark> {
    // the words: maximal runs of what is not white space, each with its core
    let mut words: Vec<(usize, usize)> = Vec::new();
    let mut at = None;
    for (i, c) in text.char_indices() {
        match (c.is_whitespace(), at) {
            (false, None) => at = Some(i),
            (true, Some(s)) => {
                words.push((s, i));
                at = None;
            }
            _ => {}
        }
    }
    if let Some(s) = at {
        words.push((s, text.len()));
    }
    let cores: Vec<(usize, usize)> = words
        .iter()
        .map(|&(s, e)| {
            let (a, b) = trim_core(&text[s..e]);
            (s + a, s + b)
        })
        .collect();
    let core = |j: usize| cores.get(j).map(|&(s, e)| &text[s..e]).unwrap_or("");
    let mut marks: Vec<Mark> = Vec::new();
    for (j, &(s, e)) in cores.iter().enumerate() {
        let word = &text[s..e];
        if word.is_empty() {
            continue;
        }
        if word.contains("-----BEGIN") || word.contains("BEGIN-----") {
            marks.push(Mark { shape: Shape::Key, start: s, end: e });
            continue;
        }
        // an amount: the number, and a magnitude word that stands between it and its unit
        if let Some(n) = number_of(word) {
            let next = core(j + 1);
            let magnitude = MAGNITUDE_WORDS.contains(&next.to_lowercase().as_str());
            let before = j.checked_sub(1).map(&core).unwrap_or("");
            let after_sign = before.chars().count() == 1 && before.chars().all(|c| CURRENCY_SIGNS.contains(&c));
            let after_code = !before.is_empty() && before.len() <= 8 && before.chars().all(|c| c.is_ascii_uppercase() || c == '$') && is_unit(before);
            if n.signed || n.unit || is_unit(next) || after_sign || after_code {
                marks.push(Mark { shape: Shape::Amount, start: s, end: e });
                continue;
            }
            if magnitude && is_unit(core(j + 2)) {
                marks.push(Mark { shape: Shape::Amount, start: s, end: cores[j + 1].1 });
                continue;
            }
        }
        // an address or a key: the word whole (an address cut short holds its dots), then each run between its separators
        if is_address(word) {
            marks.push(Mark { shape: Shape::Address, start: s, end: e });
            continue;
        }
        let mut from = s;
        let mut pieces: Vec<(usize, usize)> = Vec::new();
        for (i, c) in word.char_indices() {
            if matches!(c, '=' | ':' | '/' | ',' | '@' | '?' | '&' | '#' | '(' | ')' | '"' | '\'' | '|') {
                pieces.push((from, s + i));
                from = s + i + c.len_utf8();
            }
        }
        pieces.push((from, e));
        for (a, b) in pieces {
            let piece = &text[a..b];
            if piece.is_empty() {
                continue;
            }
            if number_of(piece).is_some_and(|n| n.signed || n.unit) {
                marks.push(Mark { shape: Shape::Amount, start: a, end: b });
            } else if is_address(piece) {
                marks.push(Mark { shape: Shape::Address, start: a, end: b });
            } else if is_key(piece) || is_key_run(piece) {
                marks.push(Mark { shape: Shape::Key, start: a, end: b });
            }
        }
    }
    // a magnitude word taken into one amount may be the next word's start: keep them in order and apart
    marks.sort_by_key(|m| (m.start, m.end));
    let mut out: Vec<Mark> = Vec::new();
    for m in marks {
        match out.last() {
            Some(last) if m.start < last.end => {}
            _ => out.push(m),
        }
    }
    out
}

/// A key inside a longer run that holds other signs ("abc.def" of a token, a key with dots): any stretch of twenty or more of the
/// key's own characters that reads as one.
fn is_key_run(piece: &str) -> bool {
    piece.split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '+' | '=' | '-'))).any(|run| run.len() >= 20 && is_key(run))
}

/// The marks counted by shape: amounts, addresses, keys.
pub fn counts(marks: &[Mark]) -> [usize; 3] {
    let n = |s: Shape| marks.iter().filter(|m| m.shape == s).count();
    [n(Shape::Amount), n(Shape::Address), n(Shape::Key)]
}

/// `mask`: "deterministically replace specified subsequences with redaction markers" (21.5). Every marked run is put out as [`MASK`].
pub fn mask(text: &str, marks: &[Mark]) -> String {
    let mut out = String::with_capacity(text.len());
    let mut at = 0;
    for m in marks {
        if m.start < at || m.end > text.len() {
            continue;
        }
        out.push_str(&text[at..m.start]);
        if !out.ends_with(MASK) {
            out.push_str(MASK);
        }
        at = m.end;
    }
    out.push_str(&text[at..]);
    out
}

/// What is left of a line to read: its letters and digits.
fn left(text: &str) -> usize {
    text.chars().filter(|c| c.is_alphanumeric()).count()
}

// ---- the crossing ----------------------------------------------------------------------------------------------------------------

/// What crossed, and how.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Crossed {
    pub kind: Kind,
    /// The label the datum was classified under: what the receipt signs as its source.
    pub source: Labels,
    pub decision: Decision,
    /// What leaves, field by field in the order given: `None` when nothing does (a deny, a `drop`).
    pub out: Option<Vec<String>>,
    /// The marks of every field together, by shape: amounts, addresses, keys.
    pub marks: [usize; 3],
    /// How many of the inputs a summary was made from carried a mark.
    pub tainted_inputs: usize,
    /// Why a `mask` was not offered, in the receipt's reason codes: `tainted_input`, `mask_not_clean`, `mask_leaves_nothing`.
    pub because: Vec<&'static str>,
}

/// One crossing: the fields of one datum (a seat's line; an alert's texts) for one sink.
///
/// `declared`: what the caller says the datum is, when it says lower than [`ANSWER`]; a mark overrides it. `inputs`: the texts a
/// summary was made from, each at `input_label` (the label of the row it was read from) or `C3_PRIVATE` when it carries a mark.
pub fn cross(kind: Kind, fields: &[&str], declared: Option<Labels>, inputs: &[&str], input_label: Labels) -> Crossed {
    let found: Vec<Vec<Mark>> = fields.iter().map(|f| marks_of(f)).collect();
    let all: Vec<Mark> = found.iter().flatten().copied().collect();
    let marks = counts(&all);
    // classify
    let own = if all.is_empty() { declared.unwrap_or(ANSWER) } else { Labels::new(Conf::C3Private, declared.unwrap_or(ANSWER).t) };
    // 21.6: a model can say again, in words no mask sees, a figure it read ("a bit under a hundred thousand"). An address or a key has no other
    // words: a copy of it in the summary is a mark of the summary's own, and the mask takes it. So an amount in an input taints; a commit's hash,
    // a UUID or an address in it does not (THE QUIET NAMES ITS CAUSE, Dec 4 2026: 2 of 141 live lines held a hash, none an amount).
    let tainted_inputs = inputs.iter().filter(|i| marks_of(i).iter().any(|m| m.shape == Shape::Amount)).count();
    let mut labels = vec![own];
    for i in inputs {
        labels.push(if marks_of(i).is_empty() { input_label } else { Labels::new(Conf::C3Private, input_label.t) });
    }
    let joined = derive(&labels);
    // a model's words are observed, never verified (21.6 rule 2, 21.10)
    let source = Labels::new(joined.c, joined.t.join(Integ::T1Observed));
    // transform: does a mask make it fit?
    let masked: Vec<String> = fields.iter().zip(&found).map(|(f, m)| mask(f, m)).collect();
    let mut because: Vec<&'static str> = Vec::new();
    if kind == Kind::Summary && tainted_inputs > 0 {
        because.push("tainted_input");
    }
    if masked.iter().any(|m| !marks_of(m).is_empty()) {
        because.push("mask_not_clean");
    }
    if masked.iter().zip(&found).any(|(m, marks)| !marks.is_empty() && left(m) < MIN_LEFT) {   // a field the mask emptied (a field with no mark is as it came, however short)
        because.push("mask_leaves_nothing");
    }
    let offered: &[Transform] = if because.is_empty() { &[Transform::Mask, Transform::Drop] } else { &[Transform::Drop] };
    // check
    let decision = decide(
        &Crossing {
            gate: kind.gate(),
            source,
            source_compartments: Compartments::new(),
            sink_granted: SINK_GRANTED,
            sink_actor: Actor::Agent,
            sink_class: kind.sink_class(),
            sink_holds: Holds::none(),
            sink_min_integrity: Integ::T0Untrusted,
            offered,
            lease: &[Transform::Mask, Transform::Drop],
        },
        &kind.rules(),
    );
    let out = match (decision.verdict, decision.transform) {
        (Verdict::Allow, _) => Some(fields.iter().map(|f| f.to_string()).collect()),
        (Verdict::Transform, Some(Transform::Mask)) => Some(masked),
        _ => None,
    };
    Crossed { kind, source, decision, out, marks, tainted_inputs, because }
}
