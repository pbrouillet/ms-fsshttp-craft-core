#![forbid(unsafe_code)]
//! Common MS-FSSHTTP client primitives for WordCraft, GridCraft and DeckCraft.

pub mod client;
pub mod delegated;
pub mod session;
pub mod soap;
#[cfg(feature = "transport")]
pub mod transport;
pub mod wire;
