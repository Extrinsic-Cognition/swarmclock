//! THE HOST OF A GAME'S LAW (Nov 16 2026). No game in this crate.
//!
//! Two things cross the wire: the PROGRAM, once, by hash (a pack's manifest, its law, its table parts, its assets) and the CAUSES, live
//! (the recorder's rows in its batches). This crate is what a viewer holds instead of a game: it loads a pack, runs its law in a sandbox,
//! and hands its caller the frames the law makes, already checked by the contract's codec.
//!
//! The calls, in order:
//!   1. [`Pack::open`]`(dir)`: `dir/pack.json` (the manifest, its name the sha256 of its bytes) and `dir/objects/<64 hex>` (the law, the
//!      table parts, the assets); every object read is checked against its name and the length the manifest gives.
//!   2. [`Law::compile`]`(&pack)`: law/0.1 enforced BEFORE any instance exists: a refused feature named, any import refused, the
//!      exports and their types, a declared memory maximum at most the manifest's `memory_pages`.
//!   3. [`Law::host`]`()`: one instance, its `law_abi` checked, its memory capped, fuel metered. A law compiles once and hosts many.
//!   4. [`Host::start`]`(&pack)`: the manifest's table parts in order (or [`Host::table`] part by part).
//!   5. [`Host::rows`]`(seq, batch, needs)`: batches 0, 1, 2 ... with no gap, each batch's further table parts (`needs`) handed first;
//!      answers the reach. [`Host::end`] once the last batch of a finished moment is in.
//!   6. [`Host::frame`]`(t)`: refused until the reach is at least t + `lookahead_us` (or the moment has ended); the law's bytes decoded by
//!      `swarmclock_contract::frame::Frame::decode` (one encoding, no NaN) and its `t` held to the ask; a frame past its fuel is not
//!      returned. [`Host::frame_ahead`] asks without the reach (for asset names to fetch early, never to draw).
//!   After any trap (fuel or otherwise) the instance is POISONED: its memory may stand mid-step, so every later call is refused and the
//!   caller makes a fresh host from the same program and the same causes (the law is deterministic, so it gives the same frames).
use swarmclock_contract::frame::Frame;
use swarmclock_contract::law;
use swarmclock_contract::pack::Manifest;
use swarmclock_contract::{hex, name, Name};
use std::path::{Path, PathBuf};
use wasmi::{Config, Engine, ExternType, Instance, Linker, Memory, Module, Store, StoreLimits, StoreLimitsBuilder, TrapCode, TypedFunc, ValType};
use wasmparser::{Validator, WasmFeatures};

/// the manifest's file in a pack's folder
pub const MANIFEST_FILE: &str = "pack.json";
/// the folder of a pack's objects, each a file named by its 64 lower-case hex digits
pub const OBJECTS_DIR: &str = "objects";

#[derive(Debug)]
pub enum Error {
    /// a file of the pack could not be read
    Io(PathBuf, String),
    /// the manifest refused by the contract
    Manifest(swarmclock_contract::Error),
    /// an object whose bytes are not its name (or not the length the manifest says)
    NotItsName { want: String, got: String, bytes: u64, want_bytes: Option<u64> },
    /// law/0.1: a module with any import is refused (module, field)
    Import { module: String, field: String },
    /// law/0.1: the module uses a refused feature (each one it needs, by the contract's word)
    Feature(Vec<&'static str>),
    /// the module is not valid WebAssembly under law/0.1's features, for a reason that is no refused feature
    Invalid(String),
    /// law/0.1: the memory has no declared maximum, or one past the manifest's `memory_pages`
    Memory { declared_max: Option<u64>, cap: u32 },
    /// law/0.1: an export missing, or of the wrong kind or type
    Export(&'static str),
    /// the module's `law_abi` is not law/0.1's
    Abi(i32),
    /// the law answered an error code to a call (law/0.1: -1 bad bytes, -2 out of order, -3 not ready, -4 a limit)
    Law { call: &'static str, code: i64 },
    /// the call ran past its fuel: nothing it made is returned, and the instance is poisoned
    Fuel { call: &'static str, budget: u64 },
    /// the law trapped for another reason (the instance is poisoned)
    Trap { call: &'static str, what: String },
    /// a trap left this instance's memory mid-step: make a fresh host
    Poisoned,
    /// a batch out of order (law/0.1: seq 0, 1, 2 ... with no gap)
    Order { want: u64, got: u64 },
    /// a table index the manifest does not have
    NoTable(u32),
    /// a frame asked before the rows reach t + lookahead (and the moment has not ended)
    NotReached { t: i64, reach: Option<i64>, lookahead_us: u64 },
    /// the law's frame bytes lie outside its memory
    OutOfMemory { ptr: u32, len: u32 },
    /// the law's frame refused by the contract's codec (or its `t` is not the ask)
    Frame(swarmclock_contract::Error),
    /// the frame's t is not the t asked
    FrameT { asked: i64, got: i64 },
    /// the batch is past law/0.1's MAX_BATCH
    Batch(usize),
    /// wasmi refused something this host did not name first (a bug of the host, or a limit of the interpreter)
    Wasmi(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for Error {}

/// a pack read from a folder: its manifest, the law's bytes and the parts that stand at the start, every one checked against its name
pub struct Pack {
    pub dir: PathBuf,
    pub manifest: Manifest,
    /// the manifest's name (the sha256 of pack.json's bytes, which are its one encoding)
    pub name: Name,
    pub law: Vec<u8>,
    /// (table index, the part's bytes), in the order law_table is handed them
    pub start_parts: Vec<(u32, Vec<u8>)>,
}

/// the parts that stand at the start, by name and length, in the order law_table is handed them: table by table in the manifest's
/// order, each table's parts in theirs (pack/0.1 as amended at 3181189b9f: a table is a list of parts)
pub fn start_part_names(m: &Manifest) -> Vec<(u32, Name, u64)> {
    m.tables.iter().enumerate().flat_map(|(i, t)| t.parts.iter().map(move |p| (i as u32, p.sha256, p.bytes))).collect()
}

/// read one object of a folder and check it is its name (and, when given, its length)
pub fn read_object(dir: &Path, n: &Name, want_bytes: Option<u64>) -> Result<Vec<u8>, Error> {
    let p = dir.join(OBJECTS_DIR).join(hex(n));
    let b = std::fs::read(&p).map_err(|e| Error::Io(p.clone(), e.to_string()))?;
    check_object(n, &b, want_bytes)?;
    Ok(b)
}

/// these bytes are this name (and this length)
pub fn check_object(n: &Name, b: &[u8], want_bytes: Option<u64>) -> Result<(), Error> {
    let got = name(b);
    if &got != n || want_bytes.is_some_and(|w| w != b.len() as u64) {
        return Err(Error::NotItsName { want: hex(n), got: hex(&got), bytes: b.len() as u64, want_bytes });
    }
    Ok(())
}

impl Pack {
    pub fn open(dir: impl AsRef<Path>) -> Result<Pack, Error> {
        let dir = dir.as_ref().to_path_buf();
        let mp = dir.join(MANIFEST_FILE);
        let mb = std::fs::read(&mp).map_err(|e| Error::Io(mp.clone(), e.to_string()))?;
        let manifest = Manifest::decode(&mb).map_err(Error::Manifest)?;
        let law = read_object(&dir, &manifest.law, None)?;
        let start_parts = start_part_names(&manifest)
            .into_iter()
            .map(|(i, n, len)| Ok((i, read_object(&dir, &n, Some(len))?)))
            .collect::<Result<_, Error>>()?;
        Ok(Pack { name: name(&mb), dir, manifest, law, start_parts })
    }

    /// an asset (or any object) of the pack's folder by its name, checked
    pub fn object(&self, n: &Name) -> Result<Vec<u8>, Error> {
        read_object(&self.dir, n, None)
    }
}

/// what law/0.1 lets a module use: the MVP, mutable globals, sign extension, saturating float-to-int, multi-value, bulk memory.
/// Beside them the contract's ALLOWED_ENCODINGS: `call_indirect`'s table index written in five bytes (rustc's wasm32 writes it so), an
/// encoding, not a feature; reference types themselves are not let through.
pub fn law_features() -> WasmFeatures {
    let encodings = law::ALLOWED_ENCODINGS.iter().fold(WasmFeatures::empty(), |f, w| match *w {
        "call-indirect-overlong" => f | WasmFeatures::CALL_INDIRECT_OVERLONG,
        other => panic!("law/0.1 names an encoding this host does not know: {other}"),
    });
    WasmFeatures::WASM1
        | WasmFeatures::SATURATING_FLOAT_TO_INT
        | WasmFeatures::SIGN_EXTENSION
        | WasmFeatures::MULTI_VALUE
        | WasmFeatures::BULK_MEMORY
        | encodings
}

/// law/0.1's refused features, by the contract's words, and the validator's flags for each
fn refused_flags() -> [(&'static str, WasmFeatures); 8] {
    [
        ("threads", WasmFeatures::THREADS),
        ("simd", WasmFeatures::SIMD),
        ("relaxed-simd", WasmFeatures::RELAXED_SIMD),
        ("memory64", WasmFeatures::MEMORY64),
        ("exceptions", WasmFeatures::EXCEPTIONS.union(WasmFeatures::LEGACY_EXCEPTIONS)),
        ("gc", WasmFeatures::GC.union(WasmFeatures::FUNCTION_REFERENCES)),
        ("multi-memory", WasmFeatures::MULTI_MEMORY),
        ("tail-call", WasmFeatures::TAIL_CALL),
    ]
}

fn valid(f: WasmFeatures, wasm: &[u8]) -> Result<(), String> {
    Validator::new_with_features(f).validate_all(wasm).map(|_| ()).map_err(|e| e.to_string())
}

/// the module validated under law/0.1's features; refused, the refused features it needs are named (each one without which the module,
/// given every other refused feature, does not validate)
pub fn check_features(wasm: &[u8]) -> Result<(), Error> {
    let base = law_features();
    let Err(why) = valid(base, wasm) else { return Ok(()) };
    // reference types: neither refused nor allowed by name in law/0.1; let through here only so that a module needing them alone is
    // told by the validator's own words (Invalid), and gc, which stands on them, can be named
    let all = refused_flags().iter().fold(base | WasmFeatures::REFERENCE_TYPES, |a, (_, f)| a | *f);
    if valid(all, wasm).is_err() {
        return Err(Error::Invalid(why));
    }
    let needed: Vec<&'static str> = refused_flags().iter().filter(|(_, f)| valid(all.difference(*f) | base, wasm).is_err()).map(|(w, _)| *w).collect();
    // no refused feature needed (reference types alone, say): the validator's own reason
    if needed.is_empty() {
        return Err(Error::Invalid(why));
    }
    Err(Error::Feature(needed))
}

/// what each instance's store holds: its limits
struct Data {
    limits: StoreLimits,
}

/// a law compiled once, checked against law/0.1 and its manifest; it hosts as many instances as asked
pub struct Law {
    engine: Engine,
    module: Module,
    pub memory_pages: u32,
    pub fuel_per_frame: u64,
    /// the budget of law_alloc, law_abi, law_out and the start (law/0.1's CALL_FUEL_FRAMES frames' fuel; see [`Law::fuel_per_call`])
    pub fuel_per_call: u64,
    /// the budget of one law_rows and of one law_table (pack/0.1's `law.fuel_per_batch`, else CALL_FUEL_FRAMES frames': Manifest::batch_fuel)
    pub fuel_per_batch: u64,
    pub lookahead_us: u64,
    pub tables: u32,
}

/// the interpreter as law/0.1 wants it: fuel on, no proposal law/0.1 refuses
fn engine() -> Engine {
    let mut c = Config::default();
    c.consume_fuel(true)
        .wasm_mutable_global(true)
        .wasm_sign_extension(true)
        .wasm_saturating_float_to_int(true)
        .wasm_multi_value(true)
        .wasm_bulk_memory(true)
        // on only so rustc's long call_indirect table index reads; the validator above refused every reference-typed construct already
        .wasm_reference_types(true)
        .wasm_multi_memory(false)
        .wasm_tail_call(false)
        .wasm_extended_const(false)
        .wasm_custom_page_sizes(false)
        .wasm_memory64(false)
        .wasm_wide_arithmetic(false);
    // simd and relaxed simd: wasmi's `simd` feature is off in this build, so it has neither
    Engine::new(&c)
}

fn func_type(module: &Module, want: &'static str, params: &[ValType], results: &[ValType]) -> Result<(), Error> {
    let e = module.exports().find(|e| e.name() == want).ok_or(Error::Export(want))?;
    match e.ty() {
        ExternType::Func(f) if f.params() == params && f.results() == results => Ok(()),
        _ => Err(Error::Export(want)),
    }
}

impl Law {
    /// a pack's law compiled and checked (nothing instantiated yet)
    pub fn compile(pack: &Pack) -> Result<Law, Error> {
        Law::compile_bytes(&pack.law, &pack.manifest)
    }

    /// these bytes as the law of this manifest: the name, the features, the imports, the exports, the memory, all before any instance
    pub fn compile_bytes(wasm: &[u8], m: &Manifest) -> Result<Law, Error> {
        check_object(&m.law, wasm, None)?;
        check_features(wasm)?;
        let engine = engine();
        let module = Module::new(&engine, wasm).map_err(|e| Error::Invalid(e.to_string()))?;
        if let Some(i) = module.imports().next() {
            return Err(Error::Import { module: i.module().to_string(), field: i.name().to_string() });
        }
        let mem = module.exports().find(|e| e.name() == law::EXPORT_MEMORY).ok_or(Error::Export(law::EXPORT_MEMORY))?;
        let ExternType::Memory(mt) = mem.ty() else { return Err(Error::Export(law::EXPORT_MEMORY)) };
        if mt.maximum().is_none_or(|mx| mx > m.memory_pages as u64) {
            return Err(Error::Memory { declared_max: mt.maximum(), cap: m.memory_pages });
        }
        use ValType::{I32, I64};
        func_type(&module, law::EXPORT_ABI, &[], &[I32])?;
        func_type(&module, law::EXPORT_ALLOC, &[I32], &[I32])?;
        func_type(&module, law::EXPORT_TABLE, &[I32, I32, I32], &[I32])?;
        func_type(&module, law::EXPORT_ROWS, &[I64, I32, I32], &[I64])?;
        func_type(&module, law::EXPORT_FRAME, &[I64], &[I32])?;
        func_type(&module, law::EXPORT_OUT, &[], &[I32])?;
        Ok(Law {
            engine,
            module,
            memory_pages: m.memory_pages,
            fuel_per_frame: m.fuel_per_frame,
            fuel_per_call: Law::fuel_per_call(m),
            fuel_per_batch: m.batch_fuel(),
            lookahead_us: m.lookahead_us,
            tables: m.tables.len() as u32,
        })
    }

    /// law/0.1: a call other than a frame (a table part, a batch, the allocation, the abi) gets CALL_FUEL_FRAMES frames' fuel; a call past
    /// it ends the instance
    pub fn fuel_per_call(m: &Manifest) -> u64 {
        m.fuel_per_frame.saturating_mul(law::CALL_FUEL_FRAMES)
    }

    /// one instance of the law, its abi checked
    pub fn host(&self) -> Result<Host, Error> {
        let limits = StoreLimitsBuilder::new()
            .memory_size(self.memory_pages as usize * law::PAGE)
            .memories(1)
            .instances(1)
            .tables(1)
            .table_elements(1 << 16)
            .build();
        let mut store = Store::new(&self.engine, Data { limits });
        store.limiter(|d| &mut d.limits);
        let w = |e: wasmi::Error| Error::Wasmi(e.to_string());
        store.set_fuel(self.fuel_per_call).map_err(w)?;
        let instance: Instance = Linker::<Data>::new(&self.engine)
            .instantiate_and_start(&mut store, &self.module)
            .map_err(|e| trap("start", self.fuel_per_call, e))?;
        let memory = instance.get_memory(&store, law::EXPORT_MEMORY).ok_or(Error::Export(law::EXPORT_MEMORY))?;
        let abi: TypedFunc<(), i32> = instance.get_typed_func(&store, law::EXPORT_ABI).map_err(|_| Error::Export(law::EXPORT_ABI))?;
        let alloc = instance.get_typed_func(&store, law::EXPORT_ALLOC).map_err(|_| Error::Export(law::EXPORT_ALLOC))?;
        let table = instance.get_typed_func(&store, law::EXPORT_TABLE).map_err(|_| Error::Export(law::EXPORT_TABLE))?;
        let rows = instance.get_typed_func(&store, law::EXPORT_ROWS).map_err(|_| Error::Export(law::EXPORT_ROWS))?;
        let frame = instance.get_typed_func(&store, law::EXPORT_FRAME).map_err(|_| Error::Export(law::EXPORT_FRAME))?;
        let out = instance.get_typed_func(&store, law::EXPORT_OUT).map_err(|_| Error::Export(law::EXPORT_OUT))?;
        let mut h = Host {
            store,
            memory,
            alloc,
            table,
            rows,
            frame,
            out,
            fuel_per_frame: self.fuel_per_frame,
            fuel_per_call: self.fuel_per_call,
            fuel_per_batch: self.fuel_per_batch,
            lookahead_us: self.lookahead_us,
            tables: self.tables,
            next_seq: 0,
            reach: None,
            ended: false,
            poisoned: false,
            last_fuel: 0,
            peak_pages: 0,
        };
        let a = h.call("law_abi", h.fuel_per_call, |h| abi.call(&mut h.store, ()))?;
        if a != law::ABI {
            return Err(Error::Abi(a));
        }
        Ok(h)
    }
}

fn trap(call: &'static str, budget: u64, e: wasmi::Error) -> Error {
    match e.as_trap_code() {
        Some(TrapCode::OutOfFuel) => Error::Fuel { call, budget },
        Some(c) => Error::Trap { call, what: format!("{c:?}") },
        None => Error::Trap { call, what: e.to_string() },
    }
}

/// a table part a live batch needs, handed before the batch's rows: the table's index, the part's name and its bytes
pub struct Need<'a> {
    pub table: u32,
    pub sha256: Name,
    pub bytes: &'a [u8],
}

/// a frame the law made, checked: decoded by the contract (so re-encoded to these very bytes), its t the ask
#[derive(Debug, Clone)]
pub struct Framed {
    pub frame: Frame,
    pub bytes: Vec<u8>,
    /// the fuel the call took (wasmi 1.x units)
    pub fuel: u64,
}

/// one instance of a law
pub struct Host {
    store: Store<Data>,
    memory: Memory,
    alloc: TypedFunc<i32, i32>,
    table: TypedFunc<(i32, i32, i32), i32>,
    rows: TypedFunc<(i64, i32, i32), i64>,
    frame: TypedFunc<i64, i32>,
    out: TypedFunc<(), i32>,
    fuel_per_frame: u64,
    fuel_per_call: u64,
    fuel_per_batch: u64,
    lookahead_us: u64,
    tables: u32,
    next_seq: u64,
    reach: Option<i64>,
    ended: bool,
    poisoned: bool,
    last_fuel: u64,
    peak_pages: u64,
}

impl Host {
    /// one call into the law under a budget; a trap poisons the instance
    fn call<R>(&mut self, name: &'static str, budget: u64, f: impl FnOnce(&mut Self) -> Result<R, wasmi::Error>) -> Result<R, Error> {
        if self.poisoned {
            return Err(Error::Poisoned);
        }
        self.store.set_fuel(budget).map_err(|e| Error::Wasmi(e.to_string()))?;
        let r = f(self);
        self.last_fuel = budget - self.store.get_fuel().unwrap_or(0);
        self.peak_pages = self.peak_pages.max(self.memory.size(&self.store));
        r.map_err(|e| {
            self.poisoned = true;
            trap(name, budget, e)
        })
    }

    /// bytes written where the law said it may take them (one law_alloc, then the write)
    fn put(&mut self, b: &[u8]) -> Result<i32, Error> {
        let alloc = self.alloc;
        let ptr = self.call(law::EXPORT_ALLOC, self.fuel_per_call, |h| alloc.call(&mut h.store, b.len() as i32))?;
        if ptr < 0 {
            return Err(Error::Law { call: law::EXPORT_ALLOC, code: ptr as i64 });
        }
        self.memory.write(&mut self.store, ptr as usize, b).map_err(|_| Error::OutOfMemory { ptr: ptr as u32, len: b.len() as u32 })?;
        Ok(ptr)
    }

    /// one part of the manifest's table `index` (a table's parts in their order; the manifest's before any rows, a stream's further ones
    /// between batches)
    pub fn table(&mut self, index: u32, part: &[u8]) -> Result<(), Error> {
        if index >= self.tables {
            return Err(Error::NoTable(index));
        }
        let ptr = self.put(part)?;
        let f = self.table;
        let r = self.call(law::EXPORT_TABLE, self.fuel_per_batch, |h| f.call(&mut h.store, (index as i32, ptr, part.len() as i32)))?;
        if r != 0 {
            return Err(Error::Law { call: law::EXPORT_TABLE, code: r as i64 });
        }
        Ok(())
    }

    /// the parts of the pack's manifest, in order (before any rows)
    pub fn start(&mut self, pack: &Pack) -> Result<(), Error> {
        for (i, p) in &pack.start_parts {
            self.table(*i, p)?;
        }
        Ok(())
    }

    /// one batch of causes: its needs first (each checked against its name), then its rows; answers the reach
    pub fn rows(&mut self, seq: u64, batch: &[u8], needs: &[Need]) -> Result<i64, Error> {
        if seq != self.next_seq {
            return Err(Error::Order { want: self.next_seq, got: seq });
        }
        if batch.len() > law::MAX_BATCH {
            return Err(Error::Batch(batch.len()));
        }
        for n in needs {
            check_object(&n.sha256, n.bytes, None)?;
            self.table(n.table, n.bytes)?;
        }
        let ptr = self.put(batch)?;
        let f = self.rows;
        let r = self.call(law::EXPORT_ROWS, self.fuel_per_batch, |h| f.call(&mut h.store, (seq as i64, ptr, batch.len() as i32)))?;
        if (-4..=-1).contains(&r) {
            return Err(Error::Law { call: law::EXPORT_ROWS, code: r });
        }
        self.next_seq += 1;
        self.reach = Some(r);
        Ok(r)
    }

    /// the last batch of a finished moment is in: every t may be asked
    pub fn end(&mut self) {
        self.ended = true;
    }

    /// the reach of the rows held (None before the first batch)
    pub fn reach(&self) -> Option<i64> {
        self.reach
    }

    /// the next batch's seq
    pub fn next_seq(&self) -> u64 {
        self.next_seq
    }

    /// the fuel the last call took
    /// the law's memory in WebAssembly pages (64 KiB): (now, the most it has held after any call so far)
    pub fn memory_pages(&self) -> (u64, u64) {
        let now = self.memory.size(&self.store);
        (now, self.peak_pages.max(now))
    }

    pub fn last_fuel(&self) -> u64 {
        self.last_fuel
    }

    /// the frame at t, once the rows reach t + lookahead (or the moment has ended)
    pub fn frame(&mut self, t: i64) -> Result<Framed, Error> {
        let ready = self.ended || self.reach.is_some_and(|r| r >= t.saturating_add(self.lookahead_us as i64));
        if !ready {
            return Err(Error::NotReached { t, reach: self.reach, lookahead_us: self.lookahead_us });
        }
        self.frame_ahead(t)
    }

    /// the frame at t whatever the reach: only to learn the names a coming frame will ask for, never to draw (it may differ from the
    /// frame at t once the rows reach it)
    pub fn frame_ahead(&mut self, t: i64) -> Result<Framed, Error> {
        let f = self.frame;
        let len = self.call(law::EXPORT_FRAME, self.fuel_per_frame, |h| f.call(&mut h.store, t))?;
        let fuel = self.last_fuel;
        if len < 0 {
            return Err(Error::Law { call: law::EXPORT_FRAME, code: len as i64 });
        }
        let o = self.out;
        let ptr = self.call(law::EXPORT_OUT, self.fuel_per_call, |h| o.call(&mut h.store, ()))?;
        let data = self.memory.data(&self.store);
        let (p, l) = (ptr as u32 as usize, len as u32 as usize);
        let bytes = data.get(p..p.saturating_add(l)).ok_or(Error::OutOfMemory { ptr: p as u32, len: l as u32 })?.to_vec();
        let frame = Frame::decode(&bytes).map_err(Error::Frame)?;
        if frame.t != t {
            return Err(Error::FrameT { asked: t, got: frame.t });
        }
        Ok(Framed { frame, bytes, fuel })
    }
}
