//! A PACK FOLDER (CONTRACT.md "pack-folder/0.1: what a streamer's machine is given for a game"): everything a host needs to cast a game,
//! and nothing of the game's own files. `pack.json` (the manifest), `objects/<hex>` (the law and the start parts by name) and `folder.json`
//! (this form: the pack's programs, when the host opens a stream, the game's files the programs need by name). A host spawns each program
//! with the folder as its working directory, reads every answer within a bound, and ends a program that dies, hangs or answers nonsense
//! with words a streamer reads ([`Fault`]).
use crate::pack::Manifest;
use crate::{hex, name, Error, Name};
use serde_json::{json, Value};

pub const FOLDER_FORM: &str = "pack-folder/0.1";
/// the folder's files
pub const MANIFEST_FILE: &str = "pack.json";
pub const OBJECTS_DIR: &str = "objects";
pub const FOLDER_FILE: &str = "folder.json";

/// the most bytes one length a program says may carry: past it, the answer is nonsense (never a reason to wait)
pub const MAX_ANSWER: u32 = 1 << 28;
/// the most parts one answer (a batch's or a join's) or units one units answer may count
pub const MAX_COUNT: u32 = 1 << 16;
/// the assembly's end, written in place of a batch's length: the capture ended, the assembly answers what the end owes
pub const ASSEMBLE_END: u32 = 0xFFFF_FFFE;
/// a host's bound on one read of a program's answer, unless the streamer gives another (a decode's first batch may build a place)
pub const READ_S: u64 = 30;
/// after its stdin closes, a program has this long to end before the host ends it
pub const END_GRACE_MS: u64 = 1000;

/// when a host opens a stream to followers
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Open {
    /// at once, the first batch fed
    AtOnce,
    /// once the decode has said its first part (the law draws nothing before its place)
    FirstPart,
}

/// one of the game's own files a program needs: an environment variable the streamer sets to where it is on their machine, and what it
/// is in words a streamer reads (never where it is)
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Need {
    pub env: String,
    pub says: String,
}

/// the folder's `folder.json`: each program a path in the folder (`None`: the pack has none of that stage)
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Folder {
    /// the decode (KIT.md "A decode as a process", the join ask of CONTRACT.md "A late joiner"); `None`: the tables stand whole in the
    /// manifest
    pub decode: Option<String>,
    /// the assembly of the shared rows (decision 0015's Assemble stage); `None`: the recorder's rows are the causes as they are
    pub assemble: Option<String>,
    /// the files of the units a part names (the scene's units, laid where the game's files are); `None`: the frames name no unit
    pub units: Option<String>,
    pub open: Open,
    /// the game's own files the programs need, by name
    pub needs: Vec<Need>,
}

/// why a host ended a program (and the cast or job it served): the words a streamer reads
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Fault {
    /// it would not start (the folder's path, its permission)
    NotStarted { program: String, why: String },
    /// its output closed before the answer was whole
    Ended { program: String, status: String },
    /// no answer within the bound
    Hung { program: String, seconds: u64 },
    /// a length past MAX_ANSWER, a count past MAX_COUNT, a part of a table the manifest does not name
    Nonsense { program: String, what: String },
}

impl Fault {
    pub fn words(&self) -> String {
        match self {
            Fault::NotStarted { program, why } => format!("the pack's {program} did not start ({why}): the cast ends"),
            Fault::Ended { program, status } => format!("the pack's {program} ended mid-answer ({status}): the cast ends"),
            Fault::Hung { program, seconds } => format!("the pack's {program} gave no answer within {seconds} s: the cast ends (its program hangs)"),
            Fault::Nonsense { program, what } => format!("the pack's {program} answered nonsense ({what}): the cast ends"),
        }
    }
}

/// a length a program said, refused past MAX_ANSWER
pub fn length(program: &str, n: u32) -> Result<usize, Fault> {
    if n > MAX_ANSWER {
        return Err(Fault::Nonsense { program: program.into(), what: format!("a length of {n} bytes") });
    }
    Ok(n as usize)
}

/// a count a program said, refused past MAX_COUNT
pub fn count(program: &str, n: u32) -> Result<usize, Fault> {
    if n > MAX_COUNT {
        return Err(Fault::Nonsense { program: program.into(), what: format!("a count of {n}") });
    }
    Ok(n as usize)
}

fn bad(w: &str) -> Error {
    Error::Manifest(format!("folder.json: {w}"))
}

/// a program's path: relative, inside the folder (no `..`, no root), a-z A-Z 0-9 - _ . /
fn path_ok(p: &str) -> bool {
    !p.is_empty()
        && !p.starts_with('/')
        && p.split('/').all(|s| !s.is_empty() && s != ".." && s != ".")
        && p.bytes().all(|c| c.is_ascii_alphanumeric() || b"-_./".contains(&c))
}

fn env_ok(e: &str) -> bool {
    !e.is_empty() && e.len() <= 64 && e.bytes().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == b'_') && !e.as_bytes()[0].is_ascii_digit()
}

impl Folder {
    fn value(&self) -> Value {
        let cmd = |p: &Option<String>| p.as_ref().map(|p| json!(format!("command:{p}")));
        let mut v = json!({
            "form": FOLDER_FORM,
            "decode": cmd(&self.decode).unwrap_or(json!("none")),
            "open": match self.open { Open::AtOnce => "at-once", Open::FirstPart => "first-part" },
            "needs": self.needs.iter().map(|n| json!({ "env": n.env, "says": n.says })).collect::<Vec<_>>(),
        });
        if let Some(a) = cmd(&self.assemble) {
            v["assemble"] = a;
        }
        if let Some(u) = cmd(&self.units) {
            v["units"] = u;
        }
        v
    }

    fn check(&self) -> Result<(), Error> {
        for p in [&self.decode, &self.assemble, &self.units].into_iter().flatten() {
            if !path_ok(p) {
                return Err(bad("a program is a path inside the folder"));
            }
        }
        for (k, n) in self.needs.iter().enumerate() {
            if !env_ok(&n.env) || self.needs[..k].iter().any(|o| o.env == n.env) {
                return Err(bad("needs: an environment variable's name (A-Z 0-9 _), once"));
            }
            if n.says.trim().is_empty() || n.says.contains('/') || n.says.contains('\\') {
                return Err(bad("needs: what the file is, in words, never where"));
            }
        }
        Ok(())
    }

    /// the one encoding (keys sorted, no space)
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        self.check()?;
        serde_json::to_vec(&self.value()).map_err(|e| bad(&e.to_string()))
    }

    /// refused unless the one encoding; a newer minor of major 0 loads with what it adds passed over
    pub fn decode(b: &[u8]) -> Result<Folder, Error> {
        let v: Value = serde_json::from_slice(b).map_err(|e| bad(&e.to_string()))?;
        let form = v["form"].as_str().ok_or_else(|| bad("form"))?;
        let newer = match form.strip_prefix("pack-folder/0.").and_then(|m| m.parse::<u32>().ok()) {
            Some(1) => false,
            Some(m) if m > 1 => true,
            _ => return Err(bad(&format!("form {form}: this host reads {FOLDER_FORM}"))),
        };
        let cmd = |k: &str| -> Result<Option<String>, Error> {
            match &v[k] {
                Value::Null => Ok(None),
                Value::String(s) if k == "decode" && s == "none" => Ok(None),
                Value::String(s) => s.strip_prefix("command:").map(|p| Some(p.to_owned())).ok_or_else(|| bad(&format!("{k}: \"command:<path>\""))),
                _ => Err(bad(k)),
            }
        };
        let f = Folder {
            decode: cmd("decode")?,
            assemble: cmd("assemble")?,
            units: cmd("units")?,
            open: match v["open"].as_str() {
                Some("at-once") => Open::AtOnce,
                Some("first-part") => Open::FirstPart,
                _ => return Err(bad("open: at-once or first-part")),
            },
            needs: v["needs"]
                .as_array()
                .ok_or_else(|| bad("needs"))?
                .iter()
                .map(|n| Ok(Need { env: n["env"].as_str().ok_or_else(|| bad("needs env"))?.into(), says: n["says"].as_str().ok_or_else(|| bad("needs says"))?.into() }))
                .collect::<Result<_, Error>>()?,
        };
        if !newer && f.encode()? != b {
            return Err(bad("not the one encoding (keys sorted, no space, no field beyond the form's)"));
        }
        f.check()?;
        Ok(f)
    }
}

/// THE FOLDER CHECKED, as a host reads it before it spawns anything: the manifest (pack/0.1, or pack/0.2 with its join), `folder.json`,
/// the law and every start part present under its own name; a manifest naming a join has a decode to ask. `object` gives an object's
/// bytes by name (None: absent). Returns the folder, the manifest, the look back and the law's bytes
pub fn check(manifest: &[u8], folder: &[u8], object: &dyn Fn(&Name) -> Option<Vec<u8>>) -> Result<(Folder, Manifest, Option<u64>, Vec<u8>), Error> {
    let (m, look_back) = crate::join::decode(manifest)?;
    let f = Folder::decode(folder)?;
    let get = |n: &Name, what: &str| -> Result<Vec<u8>, Error> {
        let b = object(n).ok_or_else(|| bad(&format!("{what} {} is not in {OBJECTS_DIR}/", hex(n))))?;
        if name(&b) != *n {
            return Err(bad(&format!("{OBJECTS_DIR}/{} is not the bytes of that name", hex(n))));
        }
        Ok(b)
    };
    let law = get(&m.law, "the law")?;
    for t in &m.tables {
        for p in &t.parts {
            let b = get(&p.sha256, "a start part")?;
            if b.len() as u64 != p.bytes {
                return Err(bad("a start part's length is not the manifest's"));
            }
        }
    }
    if look_back.is_some() && f.decode.is_none() {
        return Err(bad("the manifest names a join and the folder no decode to ask it"));
    }
    Ok((f, m, look_back, law))
}

fn path_byte(c: u8) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-' | b'/' | b'+' | b'@' | b'~')
}

/// the public compiler's own folders, the only absolute paths a law may carry: its standard library's sources by its commit
/// (`/rustc/<40 hex>/`) and the vendored crates of its prebuilt standard library (`/rust/deps/`), the same on every machine with that
/// compiler, naming no one
pub fn public_compiler_path(p: &[u8]) -> bool {
    let s = String::from_utf8_lossy(p);
    let mut f = s.split('/').skip(1);
    match (f.next(), f.next()) {
        (Some("rustc"), Some(c)) => c.len() == 40 && c.bytes().all(|x| x.is_ascii_hexdigit()) && s.matches('/').count() >= 3,
        (Some("rust"), Some("deps")) => s.matches('/').count() >= 3,
        _ => false,
    }
}

/// THE PATHS OF A MACHINE an object carries: EVERY absolute path in it but the public compiler's ([`public_compiler_path`]). A path is a
/// run of path characters that starts with `/` after a byte that is none, a letter next, with at least two `/` (a folder and a name), or a
/// drive's (`C:\`, a letter next). A list of homes (`/Users/`, `/home/`) is met again by the next place it lacks (a build place under
/// `/private/tmp/`, Nov 17 2026), so the rule names what may stay, not what may not. Each found is cut at its first 16 bytes, so a host
/// can say how many and of what kind without printing a person's folder. A host refuses a law that carries any: the law is published to
/// every viewer by its name and must be named the same from any machine
pub fn machine_paths(b: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        let after_none = i == 0 || !path_byte(b[i - 1]);
        if b[i] == b'/' && after_none && b.get(i + 1).is_some_and(|c| c.is_ascii_alphabetic()) {
            let mut j = i;
            while j < b.len() && path_byte(b[j]) {
                j += 1;
            }
            let run = &b[i..j];
            if run.iter().filter(|c| **c == b'/').count() >= 2 && !public_compiler_path(run) {
                out.push(String::from_utf8_lossy(&run[..run.len().min(16)]).into_owned());
            }
            i = j.max(i + 1);
        } else if b[i].is_ascii_alphabetic() && after_none && b.get(i + 1) == Some(&b':') && b.get(i + 2) == Some(&b'\\') && b.get(i + 3).is_some_and(|c| c.is_ascii_alphabetic()) {
            out.push(String::from_utf8_lossy(&b[i..(i + 16).min(b.len())]).into_owned());
            i += 3;
        } else {
            i += 1;
        }
    }
    out
}

/// a units answer as a program writes it: `u32 units`, each `u32 key, [32] the index's name, u32 files`, each file `u32 length, bytes`
/// (the index first; no files for a unit the program gave before in its run)
pub fn units_answer(units: &[(u32, Name, Vec<&[u8]>)]) -> Vec<u8> {
    let mut w = (units.len() as u32).to_le_bytes().to_vec();
    for (k, ix, files) in units {
        w.extend_from_slice(&k.to_le_bytes());
        w.extend_from_slice(ix);
        w.extend_from_slice(&(files.len() as u32).to_le_bytes());
        for f in files {
            w.extend_from_slice(&(f.len() as u32).to_le_bytes());
            w.extend_from_slice(f);
        }
    }
    w
}

/// a units answer read whole, refused short, long or nonsense; a unit's first file, when given, is its index (named as said)
pub fn read_units(b: &[u8]) -> Result<Vec<(u32, Name, Vec<Vec<u8>>)>, Fault> {
    let nonsense = |w: &str| Fault::Nonsense { program: "units".into(), what: w.into() };
    let mut at = 0usize;
    let mut take = |n: usize| -> Result<&[u8], Fault> {
        let s = b.get(at..at + n).ok_or_else(|| nonsense("an answer cut short"))?;
        at += n;
        Ok(s)
    };
    let u = |s: &[u8]| u32::from_le_bytes(s.try_into().unwrap());
    let n = count("units", u(take(4)?))?;
    let mut out = Vec::new();
    for _ in 0..n {
        let key = u(take(4)?);
        let ix: Name = take(32)?.try_into().unwrap();
        let k = count("units", u(take(4)?))?;
        let mut files = Vec::new();
        for _ in 0..k {
            let l = length("units", u(take(4)?))?;
            files.push(take(l)?.to_vec());
        }
        if files.first().is_some_and(|f| name(f) != ix) {
            return Err(nonsense("a unit whose first file is not its index"));
        }
        out.push((key, ix, files));
    }
    if at != b.len() {
        return Err(nonsense("bytes past the answer"));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn osrs_like() -> Folder {
        Folder {
            decode: Some("box-decode".into()),
            assemble: Some("bin/box-assemble".into()),
            units: None,
            open: Open::FirstPart,
            needs: vec![Need { env: "BOX_FILES".into(), says: "the box game's own files, as its installer keeps them".into() }],
        }
    }

    #[test]
    fn a_folder_has_one_encoding() {
        let f = osrs_like();
        let b = f.encode().unwrap();
        assert_eq!(
            String::from_utf8(b.clone()).unwrap(),
            "{\"assemble\":\"command:bin/box-assemble\",\"decode\":\"command:box-decode\",\"form\":\"pack-folder/0.1\",\"needs\":[{\"env\":\"BOX_FILES\",\"says\":\"the box game's own files, as its installer keeps them\"}],\"open\":\"first-part\"}"
        );
        assert_eq!(Folder::decode(&b).unwrap(), f);
        let bare = Folder { decode: None, assemble: None, units: None, open: Open::AtOnce, needs: vec![] };
        assert_eq!(Folder::decode(&bare.encode().unwrap()).unwrap(), bare);
        // a newer minor loads, its new field passed over; another major is refused by name
        let newer = String::from_utf8(b.clone()).unwrap().replace("pack-folder/0.1", "pack-folder/0.2").replace("\"open\"", "\"later\":1,\"open\"");
        assert_eq!(Folder::decode(newer.as_bytes()).unwrap(), f);
        assert!(Folder::decode(String::from_utf8(b.clone()).unwrap().replace("pack-folder/0.1", "pack-folder/1.0").as_bytes()).is_err());
        assert!(Folder::decode(String::from_utf8(b).unwrap().replace(",\"open\"", ", \"open\"").as_bytes()).is_err());
    }

    #[test]
    fn a_program_stays_in_the_folder_and_a_need_says_no_place() {
        for p in ["../x", "/bin/sh", "a/../b", "", "a b", "./x"] {
            assert!(Folder { decode: Some(p.into()), ..osrs_like() }.encode().is_err(), "{p}");
        }
        assert!(Folder { needs: vec![Need { env: "lower".into(), says: "x".into() }], ..osrs_like() }.encode().is_err());
        assert!(Folder { needs: vec![Need { env: "A".into(), says: "in /some/folder".into() }], ..osrs_like() }.encode().is_err());
        let twice = vec![Need { env: "A".into(), says: "x".into() }, Need { env: "A".into(), says: "y".into() }];
        assert!(Folder { needs: twice, ..osrs_like() }.encode().is_err());
    }

    #[test]
    fn the_folder_is_checked_whole() {
        use crate::pack::{Look, Part, Table};
        let law = b"\0asm-invented".to_vec();
        let part = b"a start part".to_vec();
        let m = Manifest {
            game: "box-game".into(),
            name: "The Box Game".into(),
            row_prefix: "box-game.".into(),
            row_shared: vec!["mccr.".into()],
            row_format: "mccr-ndjson/1".into(),
            law: name(&law),
            memory_pages: 16,
            fuel_per_frame: 1000,
            fuel_per_batch: None,
            lookahead_us: 0,
            tables: vec![Table { name: "t".into(), parts: vec![Part { sha256: name(&part), bytes: part.len() as u64 }] }],
            look: vec![Look::Blocks],
            live: true,
        };
        let objs = [law.clone(), part.clone()];
        let have = |n: &Name| objs.iter().find(|o| name(o) == *n).cloned();
        let f = osrs_like().encode().unwrap();
        let (_, _, lb, l) = check(&m.encode().unwrap(), &f, &have).unwrap();
        assert_eq!((lb, l), (None, law.clone()));
        let joined = crate::join::encode(&m, 1_000_000).unwrap();
        assert_eq!(check(&joined, &f, &have).unwrap().2, Some(1_000_000));
        let no_decode = Folder { decode: None, ..osrs_like() }.encode().unwrap();
        assert!(check(&joined, &no_decode, &have).is_err());
        assert!(check(&m.encode().unwrap(), &f, &|n: &Name| if *n == name(&law) { Some(law.clone()) } else { None }).is_err());
        assert!(check(&m.encode().unwrap(), &f, &|_: &Name| Some(law.clone())).is_err());
    }

    #[test]
    fn a_law_that_names_its_builders_folders_is_seen() {
        // the two faults met: a home's panic path; the build place in the real spelling the compiler wrote (`/tmp` is a link on macOS)
        let home = b"\0/Users/someone/code/x/harmony-osrs/src/law.rs\0".as_slice();
        let place = b"\0/private/tmp/harmony-law/0a1b2c/src/harmony-osrs/src/anim.rs\0".as_slice();
        assert_eq!(machine_paths(home), vec!["/Users/someone/c".to_string()]);
        assert_eq!(machine_paths(place).len(), 1);
        for other in [&b"/tmp/x/a.rs"[..], b"/home/b/y.rs", b"/var/folders/ab/T/a.rs", b"/Volumes/Disk/a.rs", b"/opt/a/b.rs", b"/mnt/c/a.rs",
            b"/root/a.rs", b"C:\\Users\\b\\a.rs", b"\"/srv/build/a.rs\""] {
            assert_eq!(machine_paths(other).len(), 1, "{}", String::from_utf8_lossy(other));
        }
        // what stays: the public compiler's own, relative paths, a single word after a slash, a path inside a word
        let clean = b"\0/rustc/88d9e12ae178fab0fb5cc050a94da85685d449ea/library/core/src/fmt/mod.rs\0/rust/deps/dlmalloc-0.2.7/src/dlmalloc.rs\0src/law.rs\0harmony-osrs/src/take.rs\0/law\0a/b/c\0x86_64/linux/a\0";
        assert!(machine_paths(clean).is_empty(), "{:?}", machine_paths(clean));
        assert!(machine_paths(b"/rustc/notacommit/library/x.rs").len() == 1);
    }

    /// the two laws built by the kit's one recipe (lane/the-law-host cece85ceda, `kit law`), when the scratch folder that holds them is
    /// named by LAWS_DIR: each carries only the public compiler's paths
    #[test]
    fn the_laws_built_by_the_recipe_pass() {
        let Ok(dir) = std::env::var("LAWS_DIR") else { return };
        for f in ["osrs.wasm", "blocks.wasm"] {
            let b = std::fs::read(std::path::Path::new(&dir).join(f)).unwrap();
            assert!(machine_paths(&b).is_empty(), "{f}: {} machine paths", machine_paths(&b).len());
            eprintln!("{f}: {} bytes, {}, no machine path", b.len(), hex(&name(&b)));
        }
    }

    #[test]
    fn a_units_answer_reads_back_and_nonsense_is_named() {
        let ix = b"an index".to_vec();
        let a = units_answer(&[(7, name(&ix), vec![&ix[..], b"a cell"]), (8, [9; 32], vec![])]);
        let u = read_units(&a).unwrap();
        assert_eq!(u[0], (7, name(&ix), vec![ix.clone(), b"a cell".to_vec()]));
        assert_eq!(u[1], (8, [9; 32], vec![]));
        assert!(read_units(&a[..a.len() - 1]).is_err());
        assert!(read_units(&units_answer(&[(7, [0; 32], vec![&ix[..]])])).is_err());
        assert_eq!(length("decode", u32::MAX).unwrap_err().words(), "the pack's decode answered nonsense (a length of 4294967295 bytes): the cast ends");
        assert!(count("units", MAX_COUNT + 1).is_err());
    }
}
