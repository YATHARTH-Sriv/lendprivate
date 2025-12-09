//! Arcis implementation of https://github.com/solana-program/zk-elgamal-proof/blob/main/zk-sdk/src/range_proof/generators.rs

use crate::core::global_value::curve_value::CurveValue;
use zk_elgamal_proof::range_proof::generators::RangeProofGens as SolanaRangeProofGens;

/// The maximum number of generators that can be created.
const MAX_GENERATOR_LENGTH: usize = u32::MAX as usize;

/// A container for the precomputed generator points used in a range proof.
#[allow(non_snake_case)]
#[derive(Clone)]
pub struct RangeProofGens {
    /// The number of **G** and **H** generators available.
    #[allow(dead_code)]
    pub gens_capacity: usize,
    /// Precomputed **G** generators for the vector Pedersen commitment.
    G_vec: Vec<CurveValue>,
    /// Precomputed **H** generators for the vector Pedersen commitment.
    H_vec: Vec<CurveValue>,
}

#[allow(non_snake_case)]
impl RangeProofGens {
    /// Creates a new set of generators with the specified capacity.
    pub fn new(gens_capacity: usize) -> Self {
        assert!(gens_capacity <= MAX_GENERATOR_LENGTH);
        let solana_gens = SolanaRangeProofGens::new(gens_capacity).unwrap();
        let mut gens = RangeProofGens {
            gens_capacity,
            G_vec: Vec::with_capacity(gens_capacity),
            H_vec: Vec::with_capacity(gens_capacity),
        };
        solana_gens
            .G(gens_capacity)
            .zip(solana_gens.H(gens_capacity))
            .for_each(|(gen_G, gen_H)| {
                gens.G_vec.push(CurveValue::from(*gen_G));
                gens.H_vec.push(CurveValue::from(*gen_H));
            });
        gens
    }

    /// Returns an iterator over the first `n` **G** generators.
    pub fn G(&self, n: usize) -> impl Iterator<Item = &CurveValue> {
        self.G_vec.iter().take(n)
    }

    /// Returns an iterator over the first `n` **H** generators.
    pub fn H(&self, n: usize) -> impl Iterator<Item = &CurveValue> {
        self.H_vec.iter().take(n)
    }
}
