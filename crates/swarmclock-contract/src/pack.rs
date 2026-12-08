//! `pack/0.1`: a game's manifest. JSON in one encoding (keys sorted, no space, as serde_json writes a value), named by the sha256 of
//! those bytes. CONTRACT.md says each field.
use crate::{hex, unhex, Error, Name, LAW_FORM, PACK_FORM, SCENE_FORM};
use serde_json::{json, Value};

/// where a viewer's look of the game comes from
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Look {
    /// the rows every recorder writes, drawn as blocks: always there, the first of every manifest's list
    Blocks,
    /// the viewer's own install of the game (its decode run on the viewer's own files)
    Install,
    /// what the player's own clip carries (assets the player's machine baked and published with it)
    Clip,
    /// the publisher's grant (assets the game's publisher lets the network carry)
    Grant,
}

impl Look {
    pub fn word(self) -> &'static str {
        match self {
            Look::Blocks => "blocks",
            Look::Install => "install",
            Look::Clip => "clip",
            Look::Grant => "grant",
        }
    }
    pub fn of(s: &str) -> Option<Look> {
        Some(match s {
            "blocks" => Look::Blocks,
            "install" => Look::Install,
            "clip" => Look::Clip,
            "grant" => Look::Grant,
            _ => return None,
        })
    }
}

/// one part of a table: an object named by its hash
#[derive(Clone, Debug, PartialEq)]
pub struct Part {
    pub sha256: Name,
    pub bytes: u64,
}

/// a table: a list of PARTS, handed to the law in their order (law_table, once a part). The manifest names the parts that stand when the
/// moment or the stream starts; a live stream's further parts come in the transport's `needs`, never in a new manifest.
#[derive(Clone, Debug, PartialEq)]
pub struct Table {
    /// the pack's own word for it (a-z 0-9 - . _)
    pub name: String,
    pub parts: Vec<Part>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Manifest {
    /// the game's label (a-z 0-9 -), the one word every path and row prefix of the game uses
    pub game: String,
    /// the game's name as people say it
    pub name: String,
    /// the prefix of the game's own rows ("<game>."); empty for a universal pack that reads only the shared rows
    pub row_prefix: String,
    /// the shared prefixes the law also reads (rows every recorder writes)
    pub row_shared: Vec<String>,
    /// the rows' form as the recorder writes them
    pub row_format: String,
    /// the law's module
    pub law: Name,
    /// the law's memory, at most, in WebAssembly pages
    pub memory_pages: u32,
    /// the law's budget for one law_frame, in the host meter's units (law/0.1: wasmi 1.x fuel)
    pub fuel_per_frame: u64,
    /// the law's budget for one law_rows (a batch) and for one law_table (a part); absent, CALL_FUEL_FRAMES frames' (fuel_per_frame x 64).
    /// A pack whose frames are cheap and whose batches are heavy names it, so its frame budget stays a frame's
    pub fuel_per_batch: Option<u64>,
    /// how far past t a frame at t may read rows (microseconds): a host asks for t only once its rows reach t + this
    pub lookahead_us: u64,
    /// the pack's tables (law_table's index is a table's place here), each with the parts that stand at the start
    pub tables: Vec<Table>,
    /// where the look comes from, Blocks first
    pub look: Vec<Look>,
    /// true: the recorder's rows can be read while the game is played (a live stream); false: only after play
    pub live: bool,
}

fn word_ok(s: &str, extra: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-' || extra.as_bytes().contains(&c))
}

impl Manifest {
    fn check(&self) -> Result<(), Error> {
        let bad = |w: &str| Err(Error::Manifest(w.to_string()));
        if !word_ok(&self.game, "") {
            return bad("game");
        }
        // a universal pack (one that reads only the rows every game shares, rows/0.1) has no prefix of its own: ""
        if !self.row_prefix.is_empty() && self.row_prefix != format!("{}.", self.game) {
            return bad("rows.prefix is the game's label and a dot, or empty for a pack that reads only the shared rows");
        }
        if self.row_prefix.is_empty() && self.row_shared.is_empty() {
            return bad("a pack with no prefix of its own reads the shared rows");
        }
        if self.row_shared.iter().any(|p| !word_ok(p, ".") || !p.ends_with('.') || *p == self.row_prefix) {
            return bad("rows.shared");
        }
        if self.memory_pages == 0 || self.memory_pages > crate::law::MAX_MEMORY_PAGES {
            return bad("law.memory_pages");
        }
        if self.fuel_per_frame == 0 {
            return bad("law.fuel_per_frame");
        }
        if self.fuel_per_batch == Some(0) {
            return bad("law.fuel_per_batch");
        }
        for (k, t) in self.tables.iter().enumerate() {
            if !word_ok(&t.name, "._") || self.tables[..k].iter().any(|o| o.name == t.name) {
                return bad("tables: a name, once");
            }
        }
        if self.look.first() != Some(&Look::Blocks) {
            return bad("look: blocks first");
        }
        for (k, l) in self.look.iter().enumerate() {
            if self.look[..k].contains(l) {
                return bad("look: each once");
            }
        }
        Ok(())
    }

    /// the budget of one law_rows or law_table: fuel_per_batch, else CALL_FUEL_FRAMES frames'
    pub fn batch_fuel(&self) -> u64 {
        self.fuel_per_batch.unwrap_or(self.fuel_per_frame.saturating_mul(crate::law::CALL_FUEL_FRAMES))
    }

    pub fn value(&self) -> Value {
        let mut v = self.value_without_batch();
        if let Some(b) = self.fuel_per_batch {
            v["law"]["fuel_per_batch"] = json!(b);
        }
        v
    }

    fn value_without_batch(&self) -> Value {
        json!({
            "form": PACK_FORM,
            "game": { "label": self.game, "name": self.name },
            "rows": { "prefix": self.row_prefix, "shared": self.row_shared, "format": self.row_format },
            "law": { "abi": LAW_FORM, "sha256": hex(&self.law), "memory_pages": self.memory_pages,
                     "fuel_per_frame": self.fuel_per_frame, "lookahead_us": self.lookahead_us },
            "tables": self.tables.iter().map(|t| json!({ "name": t.name,
                "parts": t.parts.iter().map(|p| json!({ "sha256": hex(&p.sha256), "bytes": p.bytes })).collect::<Vec<_>>() })).collect::<Vec<_>>(),
            "scene": SCENE_FORM,
            "look": self.look.iter().map(|l| l.word()).collect::<Vec<_>>(),
            "live": if self.live { "live" } else { "after-play" },
        })
    }

    /// the manifest's one encoding
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        self.check()?;
        serde_json::to_vec(&self.value()).map_err(|e| Error::Manifest(e.to_string()))
    }

    /// the manifest of these bytes, refused unless they are its one encoding; a form of another major is refused by name
    pub fn decode(b: &[u8]) -> Result<Manifest, Error> {
        let v: Value = serde_json::from_slice(b).map_err(|e| Error::Manifest(e.to_string()))?;
        let bad = |w: &str| Error::Manifest(w.to_string());
        let s = |p: &str| v.pointer(p).and_then(Value::as_str).ok_or_else(|| bad(p));
        let n = |p: &str| v.pointer(p).and_then(Value::as_u64).ok_or_else(|| bad(p));
        // MCCR's rule: a newer minor of major 0 loads (its new fields passed over), another major is refused by name
        let form = s("/form")?;
        let minor = form.strip_prefix("pack/0.").and_then(|m| m.parse::<u32>().ok());
        let newer = match minor {
            Some(1) => false,
            Some(m) if m > 1 => true,
            _ => return Err(bad(&format!("form {form}: this host reads {PACK_FORM}"))),
        };
        if s("/law/abi")? != LAW_FORM || s("/scene")? != SCENE_FORM {
            return Err(bad("law.abi or scene of another form"));
        }
        let strings = |p: &str| -> Result<Vec<String>, Error> {
            v.pointer(p).and_then(Value::as_array).ok_or_else(|| bad(p))?.iter().map(|x| x.as_str().map(String::from).ok_or_else(|| bad(p))).collect()
        };
        let tables = v
            .pointer("/tables")
            .and_then(Value::as_array)
            .ok_or_else(|| bad("/tables"))?
            .iter()
            .map(|t| {
                Ok(Table {
                    name: t.get("name").and_then(Value::as_str).ok_or_else(|| bad("table name"))?.to_string(),
                    parts: t
                        .get("parts")
                        .and_then(Value::as_array)
                        .ok_or_else(|| bad("table parts"))?
                        .iter()
                        .map(|p| {
                            Ok(Part {
                                sha256: p.get("sha256").and_then(Value::as_str).and_then(unhex).ok_or_else(|| bad("part sha256"))?,
                                bytes: p.get("bytes").and_then(Value::as_u64).ok_or_else(|| bad("part bytes"))?,
                            })
                        })
                        .collect::<Result<_, Error>>()?,
                })
            })
            .collect::<Result<_, Error>>()?;
        let m = Manifest {
            game: s("/game/label")?.to_string(),
            name: s("/game/name")?.to_string(),
            row_prefix: s("/rows/prefix")?.to_string(),
            row_shared: strings("/rows/shared")?,
            row_format: s("/rows/format")?.to_string(),
            law: unhex(s("/law/sha256")?).ok_or_else(|| bad("law sha256"))?,
            memory_pages: u32::try_from(n("/law/memory_pages")?).map_err(|_| bad("law.memory_pages"))?,
            fuel_per_frame: n("/law/fuel_per_frame")?,
            fuel_per_batch: match v.pointer("/law/fuel_per_batch") {
                None => None,
                Some(x) => Some(x.as_u64().ok_or_else(|| bad("law.fuel_per_batch"))?),
            },
            lookahead_us: n("/law/lookahead_us")?,
            tables,
            look: strings("/look")?.iter().map(|w| Look::of(w).ok_or_else(|| bad("look"))).collect::<Result<_, _>>()?,
            live: match s("/live")? {
                "live" => true,
                "after-play" => false,
                _ => return Err(bad("live")),
            },
        };
        if !newer && m.encode()? != b {
            return Err(bad("not the manifest's one encoding (keys sorted, no space, no field beyond the form's)"));
        }
        Ok(m)
    }
}
