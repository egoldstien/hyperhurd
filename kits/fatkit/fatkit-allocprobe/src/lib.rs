//! A counting global allocator for testing fatkit's hostile-input stance (`PLAN.md`; ROADMAP row
//! `fat.hostile.alloc`). The fatkit crate forbids `unsafe`, and a `GlobalAlloc` impl needs it, so the
//! impl lives here, in a separate non-published crate, in exactly one file.

pub mod counting_alloc;
