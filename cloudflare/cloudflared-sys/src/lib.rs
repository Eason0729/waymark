//! Raw generated bindings to Waymark's pinned, embedded Go tunnel connector.
//! Callers must keep callback data alive until `wm_tunnel_wait` returns.
#![allow(non_camel_case_types, non_snake_case, non_upper_case_globals)]
include!(concat!(env!("OUT_DIR"), "/bindings.rs"));
