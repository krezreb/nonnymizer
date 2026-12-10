//! nonnymizer detect and mask in Rust. Shares the pattern catalog, catalog schema, codec definitions and
//! conformance fixtures with the Python package; train mode and S1 backends stay in Python.

pub mod catalog;
pub mod engine;
mod entities;
pub mod layers;
pub mod values;
mod yaml;
