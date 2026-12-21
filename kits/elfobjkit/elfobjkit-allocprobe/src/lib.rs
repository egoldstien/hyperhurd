//! A counting global allocator for testing elfobjkit's hostile-input stance (ROADMAP row `hostile.alloc`, owner
//! decision D7). The elfobjkit crate forbids `unsafe`, and a `GlobalAlloc` impl needs it, so the impl lives here, in a
//! separate non-published crate, in exactly one file.

pub mod counting_alloc;
