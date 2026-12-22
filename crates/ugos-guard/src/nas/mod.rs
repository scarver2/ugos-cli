//! The NAS side of the guard: what each allowed action does through
//! `ugos-client`.
//!
//! One module per area. Each exposes `exists` and `execute` with the same
//! shape, so the backend that dispatches to them stays a plain `match`.

pub mod backend;
pub mod compose;
pub mod read;
pub mod vm;
