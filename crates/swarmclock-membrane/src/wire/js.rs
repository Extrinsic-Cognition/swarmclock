//! The values the wire's text reads and writes, as its engine sees them.
//!
//! The text is JavaScript, and its answers depend on the engine's own rules: an object's keys in the engine's order (an index-like key
//! such as `"7"` before every other, in numeric order; the rest as they came), a string's length in UTF-16 code units, `JSON.stringify`'s
//! number text and escapes, `JSON.parse`'s grammar, the coercions a comparison or a property lookup makes. [`Js`] is that value, and the
//! functions here are those rules, written once so the port can match the text answer for answer. `serde_json` is not used here: its
//! map keeps no order (or another order) and its parser refuses a lone surrogate the engine takes.
//!
//! What the port cannot hold: a string with a lone surrogate (a Rust `String` is UTF-8). [`parse`] refuses one by default; a reader of
//! the text's own answers asks for [`Surrogates::Replace`].

use std::cmp::Ordering;
use std::fmt::Write as _;

/// One JavaScript value, as JSON can carry it, and `undefined`.
#[derive(Clone, Debug, PartialEq)]
pub enum Js {
    Undefined,
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Arr(Vec<Js>),
    Obj(Obj),
}

/// A plain object: its own properties in the engine's order (index-like keys first, ascending; then the rest as they came).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Obj(Vec<(String, Js)>);

/// What the text throws. `Type` is the engine's own `TypeError`; `Error` one the text writes, with its words.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Throw {
    Type,
    Error(String),
}

pub static UNDEFINED: Js = Js::Undefined;

/// The names `Object.prototype` holds: a lookup by one of them in a plain table finds the prototype's, never a miss.
pub const OBJECT_PROTOTYPE_NAMES: [&str; 12] = [
    "constructor",
    "__defineGetter__",
    "__defineSetter__",
    "hasOwnProperty",
    "__lookupGetter__",
    "__lookupSetter__",
    "isPrototypeOf",
    "propertyIsEnumerable",
    "toString",
    "valueOf",
    "__proto__",
    "toLocaleString",
];

/// A lookup in a plain table of the text (`TABLE[key]`): the table's own row, one of `Object.prototype`'s, or nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lookup<T> {
    Own(T),
    Proto(&'static str),
    Miss,
}

/// `TABLE[key]` over a table of rows, the key already a property key.
pub fn lookup<T: Copy>(rows: &[(&str, T)], key: &str) -> Lookup<T> {
    if let Some((_, v)) = rows.iter().find(|(k, _)| *k == key) {
        return Lookup::Own(*v);
    }
    match OBJECT_PROTOTYPE_NAMES.iter().find(|n| **n == key) {
        Some(n) => Lookup::Proto(n),
        None => Lookup::Miss,
    }
}

/// `String(Object.prototype[name])`: what such a row reads as when the text uses it as a key.
pub fn proto_text(name: &str) -> String {
    match name {
        "__proto__" => "[object Object]".into(),
        "constructor" => "function Object() { [native code] }".into(),
        n => format!("function {n}() {{ [native code] }}"),
    }
}

fn is_array_index(k: &str) -> bool {
    let b = k.as_bytes();
    if b.is_empty() || b.len() > 10 || !b.iter().all(u8::is_ascii_digit) || (b[0] == b'0' && b.len() > 1) {
        return false;
    }
    k.parse::<u64>().map(|n| n < 4_294_967_295).unwrap_or(false)
}

impl Obj {
    pub fn new() -> Obj {
        Obj(Vec::new())
    }

    pub fn get(&self, k: &str) -> Option<&Js> {
        self.0.iter().find(|(x, _)| x == k).map(|(_, v)| v)
    }

    /// `o.k` on a plain object: its own value, or `undefined`.
    pub fn at(&self, k: &str) -> &Js {
        self.get(k).unwrap_or(&UNDEFINED)
    }

    /// `o.k !== undefined`.
    pub fn has_def(&self, k: &str) -> bool {
        !matches!(self.at(k), Js::Undefined)
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = (&String, &Js)> {
        self.0.iter().map(|(k, v)| (k, v))
    }

    pub fn keys(&self) -> impl Iterator<Item = &String> {
        self.0.iter().map(|(k, _)| k)
    }

    /// A data property defined (`CreateDataProperty`, a spread, `JSON.parse`, `Object.fromEntries`): an own key keeps its place.
    pub fn set(&mut self, k: impl Into<String>, v: Js) {
        let k = k.into();
        if let Some(slot) = self.0.iter_mut().find(|(x, _)| *x == k) {
            slot.1 = v;
            return;
        }
        if is_array_index(&k) {
            let n: u64 = k.parse().unwrap();
            let at = self.0.iter().position(|(x, _)| !is_array_index(x) || x.parse::<u64>().unwrap() > n).unwrap_or(self.0.len());
            self.0.insert(at, (k, v));
        } else {
            self.0.push((k, v));
        }
    }

    /// An assignment `o[k] = v` on a fresh plain object: as [`Obj::set`], except that `__proto__` sets the prototype and makes no own
    /// property (so nothing of it is ever written out).
    pub fn assign(&mut self, k: &str, v: Js) {
        if k != "__proto__" {
            self.set(k, v);
        }
    }

    pub fn with(mut self, k: &str, v: Js) -> Obj {
        self.set(k, v);
        self
    }
}

impl Js {
    pub fn str(s: impl Into<String>) -> Js {
        Js::Str(s.into())
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Js::Str(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_obj(&self) -> Option<&Obj> {
        match self {
            Js::Obj(o) => Some(o),
            _ => None,
        }
    }

    pub fn as_arr(&self) -> Option<&[Js]> {
        match self {
            Js::Arr(a) => Some(a),
            _ => None,
        }
    }

    /// `v?.k` for a name no prototype holds: an object's own value, `undefined` for anything else.
    pub fn opt(&self, k: &str) -> &Js {
        match self {
            Js::Obj(o) => o.at(k),
            _ => &UNDEFINED,
        }
    }

    /// `v.k`: as [`Js::opt`], but `null` and `undefined` throw.
    pub fn prop(&self, k: &str) -> Result<&Js, Throw> {
        match self {
            Js::Null | Js::Undefined => Err(Throw::Type),
            v => Ok(v.opt(k)),
        }
    }

    pub fn is_nullish(&self) -> bool {
        matches!(self, Js::Null | Js::Undefined)
    }

    pub fn truthy(&self) -> bool {
        match self {
            Js::Undefined | Js::Null => false,
            Js::Bool(b) => *b,
            Js::Num(n) => *n != 0.0 && !n.is_nan(),
            Js::Str(s) => !s.is_empty(),
            Js::Arr(_) | Js::Obj(_) => true,
        }
    }
}

/// `a === b`. Two objects are never the same object here: no value the port is handed shares an identity with another.
pub fn strict_eq(a: &Js, b: &Js) -> bool {
    match (a, b) {
        (Js::Undefined, Js::Undefined) | (Js::Null, Js::Null) => true,
        (Js::Bool(x), Js::Bool(y)) => x == y,
        (Js::Num(x), Js::Num(y)) => x == y,
        (Js::Str(x), Js::Str(y)) => x == y,
        _ => false,
    }
}

/// `list.includes(v)` (SameValueZero: as `===`, and NaN finds NaN).
pub fn includes(list: &[Js], v: &Js) -> bool {
    list.iter().any(|x| strict_eq(x, v) || matches!((x, v), (Js::Num(a), Js::Num(b)) if a.is_nan() && b.is_nan()))
}

pub fn is_safe_integer(v: &Js) -> bool {
    matches!(v, Js::Num(n) if n.fract() == 0.0 && n.abs() <= 9_007_199_254_740_991.0)
}

/// A string's `.length`: UTF-16 code units.
pub fn utf16_len(s: &str) -> usize {
    s.chars().map(char::len_utf16).sum()
}

/// `s.slice(0, n)` in UTF-16 code units. When the cut falls inside a pair, the text keeps the lone first half; a Rust string cannot,
/// so the cut goes before the pair and the second value says so.
pub fn utf16_prefix(s: &str, n: usize) -> (String, bool) {
    let mut units = 0;
    for (i, c) in s.char_indices() {
        let w = c.len_utf16();
        if units + w > n {
            return (s[..i].to_string(), units < n);
        }
        units += w;
    }
    (s.to_string(), false)
}

/// Strings compared as the engine's default sort and `<` do: by UTF-16 code units.
pub fn cmp_utf16(a: &str, b: &str) -> Ordering {
    a.encode_utf16().cmp(b.encode_utf16())
}

/// The engine's white space and line terminators (what `trim` takes away).
pub fn is_js_space(c: char) -> bool {
    matches!(
        c,
        '\u{9}' | '\u{a}' | '\u{b}' | '\u{c}' | '\u{d}' | ' ' | '\u{a0}' | '\u{1680}' | '\u{2000}'..='\u{200a}' | '\u{2028}' | '\u{2029}'
            | '\u{202f}' | '\u{205f}' | '\u{3000}' | '\u{feff}'
    )
}

/// `s.trim()`.
pub fn js_trim(s: &str) -> &str {
    s.trim_matches(is_js_space)
}

/// `Number.prototype.toString()`: the shortest digits that read back, written by the engine's rules.
pub fn num_text(x: f64) -> String {
    if x.is_nan() {
        return "NaN".into();
    }
    if x == 0.0 {
        return "0".into();
    }
    if x.is_infinite() {
        return if x > 0.0 { "Infinity".into() } else { "-Infinity".into() };
    }
    let sign = if x < 0.0 { "-" } else { "" };
    let e = format!("{:e}", x.abs());
    let (mant, exp) = e.split_once('e').unwrap();
    let digits: String = mant.chars().filter(|c| *c != '.').collect();
    let k = digits.len() as i64;
    let n = exp.parse::<i64>().unwrap() + 1;
    let body = if k <= n && n <= 21 {
        format!("{digits}{}", "0".repeat((n - k) as usize))
    } else if 0 < n && n <= 21 {
        format!("{}.{}", &digits[..n as usize], &digits[n as usize..])
    } else if -6 < n && n <= 0 {
        format!("0.{}{digits}", "0".repeat((-n) as usize))
    } else {
        let e = n - 1;
        let es = if e >= 0 { format!("+{e}") } else { format!("-{}", -e) };
        if k == 1 {
            format!("{digits}e{es}")
        } else {
            format!("{}.{}e{es}", &digits[..1], &digits[1..])
        }
    };
    format!("{sign}{body}")
}

/// `String(v)`, and a property key (`TABLE[v]`, `` `${v}` ``): an object with its own `toString` throws, as the engine does (the
/// text's data never carries a callable one).
pub fn to_string(v: &Js) -> Result<String, Throw> {
    Ok(match v {
        Js::Undefined => "undefined".into(),
        Js::Null => "null".into(),
        Js::Bool(b) => b.to_string(),
        Js::Num(n) => num_text(*n),
        Js::Str(s) => s.clone(),
        Js::Arr(a) => {
            let mut parts = Vec::with_capacity(a.len());
            for x in a {
                parts.push(if x.is_nullish() { String::new() } else { to_string(x)? });
            }
            parts.join(",")
        }
        Js::Obj(o) => {
            if o.get("toString").is_some() {
                return Err(Throw::Type);
            }
            "[object Object]".into()
        }
    })
}

fn string_to_number(s: &str) -> f64 {
    let t = js_trim(s);
    if t.is_empty() {
        return 0.0;
    }
    match t {
        "Infinity" | "+Infinity" => return f64::INFINITY,
        "-Infinity" => return f64::NEG_INFINITY,
        _ => {}
    }
    let b = t.as_bytes();
    if b.len() > 2 && b[0] == b'0' {
        let radix = match b[1] {
            b'x' | b'X' => 16,
            b'o' | b'O' => 8,
            b'b' | b'B' => 2,
            _ => 0,
        };
        if radix != 0 {
            let mut n = 0f64;
            for c in t[2..].chars() {
                match c.to_digit(radix) {
                    Some(d) => n = n * radix as f64 + d as f64,
                    None => return f64::NAN,
                }
            }
            return n;
        }
    }
    // StrDecimalLiteral: [+-]? (digits [. digits?] | . digits) ([eE] [+-]? digits)?
    let mut i = 0;
    if i < b.len() && (b[i] == b'+' || b[i] == b'-') {
        i += 1;
    }
    let int_start = i;
    while i < b.len() && b[i].is_ascii_digit() {
        i += 1;
    }
    let mut digits = i - int_start;
    if i < b.len() && b[i] == b'.' {
        i += 1;
        let f = i;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
        digits += i - f;
    }
    if digits == 0 {
        return f64::NAN;
    }
    if i < b.len() && (b[i] == b'e' || b[i] == b'E') {
        i += 1;
        if i < b.len() && (b[i] == b'+' || b[i] == b'-') {
            i += 1;
        }
        let e = i;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
        if i == e {
            return f64::NAN;
        }
    }
    if i != b.len() {
        return f64::NAN;
    }
    t.parse::<f64>().unwrap_or(f64::NAN)
}

enum Prim {
    Num(f64),
    Str(String),
}

fn to_primitive(v: &Js) -> Result<Prim, Throw> {
    Ok(match v {
        Js::Undefined => Prim::Num(f64::NAN),
        Js::Null => Prim::Num(0.0),
        Js::Bool(b) => Prim::Num(if *b { 1.0 } else { 0.0 }),
        Js::Num(n) => Prim::Num(*n),
        Js::Str(s) => Prim::Str(s.clone()),
        other => Prim::Str(to_string(other)?),
    })
}

/// `Number(v)`.
pub fn to_number(v: &Js) -> Result<f64, Throw> {
    Ok(match to_primitive(v)? {
        Prim::Num(n) => n,
        Prim::Str(s) => string_to_number(&s),
    })
}

/// The engine's `a < b`: `None` where a NaN makes it undefined.
fn less(a: &Js, b: &Js) -> Result<Option<bool>, Throw> {
    let (pa, pb) = (to_primitive(a)?, to_primitive(b)?);
    if let (Prim::Str(x), Prim::Str(y)) = (&pa, &pb) {
        return Ok(Some(cmp_utf16(x, y) == Ordering::Less));
    }
    let n = |p: Prim| match p {
        Prim::Num(n) => n,
        Prim::Str(s) => string_to_number(&s),
    };
    let (x, y) = (n(pa), n(pb));
    Ok(if x.is_nan() || y.is_nan() { None } else { Some(x < y) })
}

/// `a < b`
pub fn lt(a: &Js, b: &Js) -> Result<bool, Throw> {
    Ok(less(a, b)? == Some(true))
}

/// `a > b`
pub fn gt(a: &Js, b: &Js) -> Result<bool, Throw> {
    Ok(less(b, a)? == Some(true))
}

/// `a <= b`
pub fn le(a: &Js, b: &Js) -> Result<bool, Throw> {
    Ok(less(b, a)? == Some(false))
}

/// `a >= b`
pub fn ge(a: &Js, b: &Js) -> Result<bool, Throw> {
    Ok(less(a, b)? == Some(false))
}

fn quote(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn write_value(v: &Js, out: &mut String) {
    match v {
        Js::Undefined | Js::Null => out.push_str("null"),
        Js::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Js::Num(n) => out.push_str(&if n.is_finite() { num_text(*n) } else { "null".into() }),
        Js::Str(s) => quote(s, out),
        Js::Arr(a) => {
            out.push('[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_value(x, out);
            }
            out.push(']');
        }
        Js::Obj(o) => {
            out.push('{');
            let mut first = true;
            for (k, x) in o.iter() {
                if matches!(x, Js::Undefined) {
                    continue;
                }
                if !first {
                    out.push(',');
                }
                first = false;
                quote(k, out);
                out.push(':');
                write_value(x, out);
            }
            out.push('}');
        }
    }
}

/// `JSON.stringify(v)`: `None` for `undefined`, as the engine gives no string.
pub fn stringify(v: &Js) -> Option<String> {
    if matches!(v, Js::Undefined) {
        return None;
    }
    let mut out = String::new();
    write_value(v, &mut out);
    Some(out)
}

/// What [`parse`] does with a `\u` escape that is half a pair.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Surrogates {
    /// The text is refused (the port's default: it cannot hold the half, so it takes nothing).
    Refuse,
    /// The half reads as U+FFFD (for reading the text's own answers back).
    Replace,
}

struct Parser<'a> {
    s: &'a str,
    b: &'a [u8],
    i: usize,
    lone: Surrogates,
    max_depth: usize,
}

impl Parser<'_> {
    fn ws(&mut self) {
        while self.i < self.b.len() && matches!(self.b[self.i], b' ' | b'\t' | b'\n' | b'\r') {
            self.i += 1;
        }
    }

    fn eat(&mut self, c: u8) -> Result<(), ()> {
        if self.b.get(self.i) == Some(&c) {
            self.i += 1;
            Ok(())
        } else {
            Err(())
        }
    }

    fn lit(&mut self, w: &str, v: Js) -> Result<Js, ()> {
        if self.b[self.i..].starts_with(w.as_bytes()) {
            self.i += w.len();
            Ok(v)
        } else {
            Err(())
        }
    }

    fn value(&mut self, depth: usize) -> Result<Js, ()> {
        self.ws();
        match self.b.get(self.i).ok_or(())? {
            b'{' => {
                if depth >= self.max_depth {
                    return Err(());
                }
                self.i += 1;
                let mut o = Obj::new();
                self.ws();
                if self.eat(b'}').is_ok() {
                    return Ok(Js::Obj(o));
                }
                loop {
                    self.ws();
                    let k = self.string()?;
                    self.ws();
                    self.eat(b':')?;
                    let v = self.value(depth + 1)?;
                    o.set(k, v);
                    self.ws();
                    if self.eat(b',').is_ok() {
                        continue;
                    }
                    self.eat(b'}')?;
                    return Ok(Js::Obj(o));
                }
            }
            b'[' => {
                if depth >= self.max_depth {
                    return Err(());
                }
                self.i += 1;
                let mut a = Vec::new();
                self.ws();
                if self.eat(b']').is_ok() {
                    return Ok(Js::Arr(a));
                }
                loop {
                    a.push(self.value(depth + 1)?);
                    self.ws();
                    if self.eat(b',').is_ok() {
                        continue;
                    }
                    self.eat(b']')?;
                    return Ok(Js::Arr(a));
                }
            }
            b'"' => Ok(Js::Str(self.string()?)),
            b't' => self.lit("true", Js::Bool(true)),
            b'f' => self.lit("false", Js::Bool(false)),
            b'n' => self.lit("null", Js::Null),
            _ => self.number(),
        }
    }

    fn number(&mut self) -> Result<Js, ()> {
        let s = self.i;
        let digits = |p: &mut Self| {
            let d = p.i;
            while p.i < p.b.len() && p.b[p.i].is_ascii_digit() {
                p.i += 1;
            }
            p.i - d
        };
        let _ = self.eat(b'-');
        if self.eat(b'0').is_err() && digits(self) == 0 {
            return Err(());
        }
        if self.eat(b'.').is_ok() && digits(self) == 0 {
            return Err(());
        }
        if matches!(self.b.get(self.i), Some(b'e' | b'E')) {
            self.i += 1;
            if matches!(self.b.get(self.i), Some(b'+' | b'-')) {
                self.i += 1;
            }
            if digits(self) == 0 {
                return Err(());
            }
        }
        let t = std::str::from_utf8(&self.b[s..self.i]).map_err(|_| ())?;
        t.parse::<f64>().map(Js::Num).map_err(|_| ())
    }

    fn hex4(&mut self) -> Result<u32, ()> {
        let h = self.b.get(self.i..self.i + 4).ok_or(())?;
        let s = std::str::from_utf8(h).map_err(|_| ())?;
        if !s.bytes().all(|c| c.is_ascii_hexdigit()) {
            return Err(());
        }
        self.i += 4;
        u32::from_str_radix(s, 16).map_err(|_| ())
    }

    fn half(&self) -> Result<char, ()> {
        match self.lone {
            Surrogates::Refuse => Err(()),
            Surrogates::Replace => Ok('\u{fffd}'),
        }
    }

    fn string(&mut self) -> Result<String, ()> {
        self.eat(b'"')?;
        let mut out = String::new();
        loop {
            let c = *self.b.get(self.i).ok_or(())?;
            match c {
                b'"' => {
                    self.i += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.i += 1;
                    let e = *self.b.get(self.i).ok_or(())?;
                    self.i += 1;
                    match e {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{8}'),
                        b'f' => out.push('\u{c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let u = self.hex4()?;
                            if (0xd800..0xdc00).contains(&u) {
                                if self.b[self.i..].starts_with(b"\\u") {
                                    let save = self.i;
                                    self.i += 2;
                                    let l = self.hex4()?;
                                    if (0xdc00..0xe000).contains(&l) {
                                        out.push(char::from_u32(0x10000 + ((u - 0xd800) << 10) + (l - 0xdc00)).ok_or(())?);
                                        continue;
                                    }
                                    self.i = save;
                                }
                                out.push(self.half()?);
                            } else if (0xdc00..0xe000).contains(&u) {
                                out.push(self.half()?);
                            } else {
                                out.push(char::from_u32(u).ok_or(())?);
                            }
                        }
                        _ => return Err(()),
                    }
                }
                c if c < 0x20 => return Err(()),
                _ => {
                    let ch = self.s[self.i..].chars().next().ok_or(())?;
                    out.push(ch);
                    self.i += ch.len_utf8();
                }
            }
        }
    }
}

/// `JSON.parse(text)`, with a bound on nesting: deeper than `max_depth` objects and arrays is refused (the engine has none; the port
/// keeps its stack).
pub fn parse(text: &str, lone: Surrogates, max_depth: usize) -> Option<Js> {
    let mut p = Parser { s: text, b: text.as_bytes(), i: 0, lone, max_depth };
    let v = p.value(0).ok()?;
    p.ws();
    (p.i == p.b.len()).then_some(v)
}
