pub mod compile;
#[cfg(feature = "internals")]
pub mod core;
#[cfg(not(feature = "internals"))]
mod core;
mod profile_info;
pub mod traits;
mod types;
pub mod utils;

pub use primitives::algebra::elliptic_curve::{curve::Curve, curve25519::Curve25519Ristretto};
pub use types::{ArcisField, ArcisFloatValue, ArcisValue};

pub type AsyncMPCCircuit = core_utils::circuit::Circuit<Curve25519Ristretto>;

pub use core::{expressions::circuit::BaseCircuitId, instruction::*, mxe_input::*};
