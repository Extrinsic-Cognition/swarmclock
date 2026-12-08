//! `law/0.1`: what a game's law is to a host. CONTRACT.md says it in full; these are the names and numbers a host checks.
//!
//! A law is ONE WebAssembly module, named by the sha256 of its bytes, that IMPORTS NOTHING and exports:
//!   memory                                   its one memory (a declared maximum at most the manifest's `memory_pages`)
//!   law_abi() -> i32                         ABI: (major << 8) | minor, 0x0001 for law/0.1
//!   law_alloc(len: i32) -> i32               where the host may write `len` bytes (valid until the host's next call into the law)
//!   law_table(index: i32, ptr: i32, len: i32) -> i32
//!                                            ONE PART of the manifest's table `index`; a table's parts in their order; the manifest's parts
//!                                            before any rows, a stream's further parts between any two batches (the batch's `needs`);
//!                                            the same frames whatever the parts' boundaries; 0 or an error
//!   law_rows(seq: i64, ptr: i32, len: i32) -> i64
//!                                            one batch of causes (the recorder's own rows as it wrote them), seq 0, 1, 2 ... with no gap;
//!                                            the reach of every row held so far (microseconds on the moment's clock), or an error
//!   law_frame(t: i64) -> i32                 the frame at t (microseconds) made; its length, or an error
//!   law_out() -> i32                         where the last frame's bytes stand (until the next call)
//! The frame is a `scene/0.1` frame object ([`crate::frame::Frame`]); the host decodes it and refuses one that does not decode.

/// the module's abi word for law/0.1
pub const ABI: i32 = 0x0001;

pub const EXPORT_MEMORY: &str = "memory";
pub const EXPORT_ABI: &str = "law_abi";
pub const EXPORT_ALLOC: &str = "law_alloc";
pub const EXPORT_TABLE: &str = "law_table";
pub const EXPORT_ROWS: &str = "law_rows";
pub const EXPORT_FRAME: &str = "law_frame";
pub const EXPORT_OUT: &str = "law_out";

/// the errors a law answers (negative)
pub const ERR_BYTES: i32 = -1;
pub const ERR_ORDER: i32 = -2;
pub const ERR_NOT_READY: i32 = -3;
pub const ERR_LIMIT: i32 = -4;

/// a WebAssembly page
pub const PAGE: usize = 65536;
/// no manifest may ask more than this (256 MiB)
pub const MAX_MEMORY_PAGES: u32 = 4096;
/// a batch of rows the host hands at once, at most (a moment's slice is cut at line ends into batches no larger)
pub const MAX_BATCH: usize = 1 << 20;

/// a law_table, law_rows (or law_alloc, law_abi, law_out) call's fuel: this many frames' (`fuel_per_frame` x 64), the same on every host
pub const CALL_FUEL_FRAMES: u64 = 64;

/// the one encoding beside the allowed features a module may carry: call_indirect's table index written in five bytes (rustc's wasm32
/// output writes table 0 so, which a strict MVP reader takes for reference types); every other reference-typed construct is refused
pub const ALLOWED_ENCODINGS: &[&str] = &["call-indirect-overlong"];

/// what a host refuses in a module (the proposals whose results can differ between hosts, or that 0.1 does not need)
pub const REFUSED_FEATURES: &[&str] = &["threads", "simd", "relaxed-simd", "memory64", "exceptions", "gc", "multi-memory", "tail-call"];
/// what a module may use beside the MVP
pub const ALLOWED_FEATURES: &[&str] = &["mutable-global", "sign-extension", "saturating-float-to-int", "multi-value", "bulk-memory"];
