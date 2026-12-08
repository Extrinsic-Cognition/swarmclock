//! `tools/harmony-mesh/lib/canvas-fold.mjs` `checkCanvasOp(seat, p)`, the one piece of the fold the lateral gate asks: is this op one
//! every glass can fold? The port says the kind, or that the op is refused; it does not carry the text's words for each refusal (the
//! lateral gate reads only yes or no: `not_an_op`).

use super::js::{self, is_safe_integer, stringify, utf16_len, Js, Obj, OBJECT_PROTOTYPE_NAMES};

pub const CANVAS_OP: &str = "canvas.op";
pub const CANVAS_OP_SCHEMA: &str = "harmony.canvas-op/v1";
pub const CANVAS_OP_KINDS: [&str; 12] = ["ink", "text", "pin", "shape", "arrow", "image", "table", "chart", "frame", "move", "erase", "clear"];
pub const CONTENT_KINDS: [&str; 9] = ["ink", "text", "pin", "shape", "arrow", "image", "table", "chart", "frame"];
pub const TEXT_ROLES: [&str; 5] = ["title", "text", "sticky", "code", "panel"];
pub const WIDGET_MIMES: [&str; 1] = ["text/html"];
pub const OP_MAX_WIDGET_BYTES: f64 = 2_000_000.0;
pub const OP_MAX_POINTS: usize = 4096;
pub const OP_MAX_TEXT: usize = 4000;
pub const OP_MAX_PIN_TEXT: usize = 280;
pub const OP_MAX_BYTES: usize = 200_000;
pub const OP_MAX_SPAN: f64 = 4_000_000.0;
pub const OP_MAX_ROWS: usize = 64;
pub const OP_MAX_COLS: usize = 16;
pub const OP_MAX_CELL: usize = 400;
pub const OP_MAX_SPEC: usize = 20000;

/// `[\w.:-]{1,max}`, whole.
pub fn is_name(s: &str, max: usize) -> bool {
    !s.is_empty() && s.len() <= max && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'-'))
}

/// `safeName(s)`: a string that is none of `Object.prototype`'s own names.
pub fn safe_name(s: &Js) -> bool {
    matches!(s, Js::Str(x) if !OBJECT_PROTOTYPE_NAMES.contains(&x.as_str()))
}

fn name_at(v: &Js, max: usize) -> bool {
    matches!(v, Js::Str(s) if is_name(s, max))
}

fn num(v: &Js) -> f64 {
    match v {
        Js::Num(n) => *n,
        _ => f64::NAN,
    }
}

fn int_in(v: &Js, lo: f64, hi: f64) -> bool {
    is_safe_integer(v) && num(v) >= lo && num(v) <= hi
}

fn pos2(v: &Js) -> bool {
    matches!(v, Js::Arr(a) if a.len() == 2 && is_safe_integer(&a[0]) && is_safe_integer(&a[1]))
}

fn short(v: &Js, n: usize) -> bool {
    matches!(v, Js::Str(s) if utf16_len(s) <= n)
}

fn is(v: &Js, s: &str) -> bool {
    matches!(v, Js::Str(x) if x == s)
}

fn one_of(v: &Js, list: &[&str]) -> bool {
    matches!(v, Js::Str(x) if list.contains(&x.as_str()))
}

/// `/^[a-z]{1,16}$/`
fn hand_word(s: &str) -> bool {
    (1..=16).contains(&s.len()) && s.bytes().all(|c| c.is_ascii_lowercase())
}

/// `/^[a-z][a-z0-9-]{0,23}$/`
fn figure_word(s: &str) -> bool {
    let b = s.as_bytes();
    (1..=24).contains(&b.len()) && b[0].is_ascii_lowercase() && b[1..].iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

fn hex64(v: &Js) -> bool {
    matches!(v, Js::Str(s) if s.len() == 64 && s.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)))
}

/// `checkCanvasOp(seat, p)`: the kind, or `None` where the text throws.
pub fn check_canvas_op(seat: &Js, p: &Js) -> Option<&'static str> {
    if !matches!(seat, Js::Str(s) if !s.is_empty()) {
        return None;
    }
    let Js::Obj(p) = p else { return None };
    check(p)
}

fn check(p: &Obj) -> Option<&'static str> {
    let at = |k: &str| p.at(k);
    if !is(at("schema"), CANVAS_OP_SCHEMA) {
        return None;
    }
    for k in ["canvas", "page", "id"] {
        if matches!(at(k), Js::Str(_)) && !safe_name(at(k)) {
            return None;
        }
    }
    if !name_at(at("canvas"), 80) || !name_at(at("page"), 64) || !name_at(at("id"), 80) {
        return None;
    }
    let kind = CANVAS_OP_KINDS.iter().copied().find(|k| is(at("kind"), k))?;
    if p.has_def("in") {
        if !CONTENT_KINDS.contains(&kind) && kind != "move" {
            return None;
        }
        if !(name_at(at("in"), 80) && safe_name(at("in")) && !js::strict_eq(at("in"), at("id"))) {
            return None;
        }
    }
    if kind == "arrow" {
        for end in ["from", "to"] {
            if p.has_def(end) && !(name_at(at(end), 80) && safe_name(at(end)) && !js::strict_eq(at(end), at("id"))) {
                return None;
            }
        }
    }
    if kind == "shape" && p.has_def("act") {
        let ok = matches!(at("act"), Js::Str(s) if (1..=40).contains(&utf16_len(s))
            && !s.chars().any(|c| matches!(c as u32, 0x00..=0x1f | 0x7f..=0x9f))
            && js::js_trim(s) == s);
        if !ok {
            return None;
        }
    }
    if p.has_def("color") && !short(at("color"), 32) {
        return None;
    }
    let span = |v: &Js| int_in(v, 1.0, OP_MAX_SPAN);
    if !["ink", "arrow", "erase", "clear"].contains(&kind) && !pos2(at("pos")) {
        return None;
    }
    if ["shape", "image", "frame"].contains(&kind) && !(span(at("w")) && span(at("h"))) {
        return None;
    }
    let width_ok = !p.has_def("width") || int_in(at("width"), 1.0, 100.0);
    let ok = match kind {
        "ink" => {
            let pts = match at("pts") {
                Js::Arr(a) => a.len() >= 1 && a.len() <= OP_MAX_POINTS && a.iter().all(|r| matches!(r, Js::Arr(r) if r.len() == 3
                    && is_safe_integer(&r[0]) && is_safe_integer(&r[1]) && int_in(&r[2], 0.0, 1000.0))),
                _ => false,
            };
            let hand = !p.has_def("hand") || matches!(at("hand"), Js::Str(s) if hand_word(s));
            pts && width_ok && hand
        }
        "text" => {
            matches!(at("text"), Js::Str(s) if (1..=OP_MAX_TEXT).contains(&utf16_len(s)))
                && (!p.has_def("w") || int_in(at("w"), 40.0, 4000.0))
                && (!p.has_def("role") || one_of(at("role"), &TEXT_ROLES))
                && (!p.has_def("lang") || short(at("lang"), 24))
        }
        "pin" => !p.has_def("text") || short(at("text"), OP_MAX_PIN_TEXT),
        "shape" => {
            let figure = matches!(at("shape"), Js::Str(s) if figure_word(s));
            let widget = !(p.has_def("blob") || p.has_def("mime") || p.has_def("size"))
                || (hex64(at("blob")) && one_of(at("mime"), &WIDGET_MIMES) && int_in(at("size"), 1.0, OP_MAX_WIDGET_BYTES));
            figure && (!p.has_def("text") || short(at("text"), OP_MAX_PIN_TEXT)) && widget
        }
        "arrow" => pos2(at("pos")) && pos2(at("d")) && (!p.has_def("text") || short(at("text"), OP_MAX_PIN_TEXT)) && width_ok,
        "frame" => (!p.has_def("name") || short(at("name"), 80)) && (!p.has_def("closed") || matches!(at("closed"), Js::Bool(_))),
        "image" => hex64(at("blob")),
        "table" => {
            let rows = matches!(at("rows"), Js::Arr(rows) if (1..=OP_MAX_ROWS).contains(&rows.len())
                && rows.iter().all(|r| matches!(r, Js::Arr(c) if (1..=OP_MAX_COLS).contains(&c.len()) && c.iter().all(|c| short(c, OP_MAX_CELL)))));
            rows && (!p.has_def("w") || span(at("w")))
        }
        "chart" => {
            (!p.has_def("w") || span(at("w")))
                && (!p.has_def("h") || span(at("h")))
                && matches!(at("spec"), Js::Obj(_))
                && stringify(at("spec")).map(|s| utf16_len(&s)).unwrap_or(0) <= OP_MAX_SPEC
        }
        _ => true,
    };
    if !ok {
        return None;
    }
    if stringify(&Js::Obj(p.clone())).map(|s| utf16_len(&s)).unwrap_or(0) > OP_MAX_BYTES {
        return None;
    }
    Some(kind)
}
