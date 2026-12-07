//! Research prototypes for hybrid post-quantum handshakes and cards.
//!
//! Nothing here is product code. The lab exists to measure sizes and costs
//! and to run controlled "what if this primitive were broken" experiments
//! on candidate constructions. Passing its tests says nothing about the
//! security of a construction: that needs published analysis and review.

pub mod card;
pub mod hybrid;
pub mod noise;
pub mod oracle;
pub mod patterns;
pub mod prims;
pub mod scenario;
pub mod separated;
