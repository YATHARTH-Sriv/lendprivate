//! Arcis implementation of https://github.com/solana-program/zk-elgamal-proof/blob/main/zk-sdk/src/range_proof/mod.rs

use crate::{
    core::{
        circuits::boolean::{boolean_value::BooleanValue, byte::Byte},
        global_value::{
            curve_value::{CompressedCurveValue, CurveValue},
            value::FieldValue,
        },
    },
    traits::{GetBit, Invert, Reveal, Select, ToLeBytes},
    utils::{
        field::ScalarField,
        zkp::{
            generators::RangeProofGens,
            inner_product::InnerProductProof,
            pedersen::{Pedersen, PedersenCommitment, PedersenOpening},
            transcript::Transcript,
            util::{self, UNIT_LEN},
        },
    },
};
use std::{iter, sync::LazyLock};
use zk_elgamal_proof::{
    encryption::{pedersen::H, PEDERSEN_COMMITMENT_LEN},
    range_proof::RANGE_PROOF_U128_LEN,
};

// same as zk_elgamal_proof_program::proof_data::batched_range_proof::MAX_COMMITMENTS,
// but currently not public
const MAX_COMMITMENTS: usize = 8;

pub const BATCHED_RANGE_PROOF_CONTEXT_LEN: usize =
    MAX_COMMITMENTS * PEDERSEN_COMMITMENT_LEN + MAX_COMMITMENTS;

pub const BATCHED_RANGE_PROOF_U128_DATA_LEN: usize =
    BATCHED_RANGE_PROOF_CONTEXT_LEN + RANGE_PROOF_U128_LEN;

/// The instruction data that is needed for the
/// `ProofInstruction::VerifyBatchedRangeProofU128` instruction.
///
/// It includes the cryptographic proof as well as the context data information needed to verify
/// the proof.
#[derive(Clone)]
pub struct BatchedRangeProofU128Data {
    /// The context data for a batched range proof
    pub context: BatchedRangeProofContext,
    /// The batched range proof
    pub proof: RangeProofU128,
}

/// The context data needed to verify a range-proof for a Pedersen committed value.
///
/// The context data is shared by all `VerifyBatchedRangeProof{N}` instructions.
#[derive(Clone, Copy)]
pub struct BatchedRangeProofContext {
    pub commitments: [PedersenCommitment; MAX_COMMITMENTS],
    pub bit_lengths: [u8; MAX_COMMITMENTS],
}

impl BatchedRangeProofContext {
    fn new_transcript(&self) -> Transcript<BooleanValue> {
        let mut transcript = Transcript::new(b"batched-range-proof-instruction");
        transcript.append_message(
            b"commitments",
            &self
                .commitments
                .iter()
                .flat_map(|commitment| commitment.get_point().compress().to_bytes().to_vec())
                .collect::<Vec<Byte<BooleanValue>>>(),
        );
        transcript.append_message(
            b"bit-lengths",
            &self
                .bit_lengths
                .iter()
                .copied()
                .map(Byte::from)
                .collect::<Vec<Byte<BooleanValue>>>(),
        );
        transcript
    }

    // TODO: the nodes must check that none of commitments is the identity
    fn new(
        commitments: &[&PedersenCommitment],
        amounts: &[FieldValue<ScalarField>],
        bit_lengths: &[usize],
        openings: &[&PedersenOpening],
    ) -> Self {
        // the number of commitments is capped at 8
        let num_commitments = commitments.len();
        assert!(
            num_commitments <= MAX_COMMITMENTS
                && num_commitments == amounts.len()
                && num_commitments == bit_lengths.len()
                && num_commitments == openings.len()
        );

        let mut all_commitments = [PedersenCommitment::new(CurveValue::default()); MAX_COMMITMENTS];
        all_commitments[0..commitments.len()].copy_from_slice(
            &commitments
                .iter()
                .map(|&commitment| *commitment)
                .collect::<Vec<PedersenCommitment>>(),
        );

        let mut all_bit_lengths = [0; MAX_COMMITMENTS];
        all_bit_lengths[..bit_lengths.len()]
            .copy_from_slice(&bit_lengths.iter().map(|&b| b as u8).collect::<Vec<u8>>());

        BatchedRangeProofContext {
            commitments: all_commitments,
            bit_lengths: all_bit_lengths,
        }
    }

    pub fn to_bytes(&self) -> [Byte<BooleanValue>; BATCHED_RANGE_PROOF_CONTEXT_LEN] {
        let mut bytes = [Byte::<BooleanValue>::from(0); BATCHED_RANGE_PROOF_CONTEXT_LEN];
        bytes[..MAX_COMMITMENTS * PEDERSEN_COMMITMENT_LEN].copy_from_slice(
            &self
                .commitments
                .iter()
                .flat_map(|commitment| commitment.get_point().compress().to_bytes().to_vec())
                .collect::<Vec<Byte<BooleanValue>>>(),
        );
        bytes[MAX_COMMITMENTS * PEDERSEN_COMMITMENT_LEN..].copy_from_slice(
            &self
                .bit_lengths
                .iter()
                .copied()
                .map(Byte::from)
                .collect::<Vec<Byte<BooleanValue>>>(),
        );
        bytes
    }
}

#[derive(Clone)]
pub struct RangeProofU128(RangeProof);

impl RangeProofU128 {
    pub fn new(
        amounts: Vec<FieldValue<ScalarField>>,
        bit_lengths: Vec<usize>,
        openings: Vec<&PedersenOpening>,
        transcript: &mut Transcript<BooleanValue>,
    ) -> Self {
        // the sum of the bit lengths must be 128
        let batched_bit_length: usize = bit_lengths.iter().sum();

        // `u128::BITS` is 128, which fits in a single byte and should not overflow to `usize` for
        // an overwhelming number of platforms. However, to be extra cautious, use `try_from` and
        // `unwrap` here. A simple case `u128::BITS as usize` can silently overflow.
        let expected_bit_length = usize::try_from(u128::BITS).unwrap();
        assert_eq!(batched_bit_length, expected_bit_length);

        RangeProofU128(RangeProof::new(amounts, bit_lengths, openings, transcript))
    }

    #[allow(dead_code)]
    fn inner(&self) -> &RangeProof {
        &self.0
    }
}

impl BatchedRangeProofU128Data {
    pub fn new(
        commitments: Vec<&PedersenCommitment>,
        amounts: Vec<FieldValue<ScalarField>>,
        bit_lengths: Vec<usize>,
        openings: Vec<&PedersenOpening>,
    ) -> Self {
        // the sum of the bit lengths must be 128
        let batched_bit_length: usize = bit_lengths.iter().sum();

        // `u128::BITS` is 128, which fits in a single byte and should not overflow to `usize` for
        // an overwhelming number of platforms. However, to be extra cautious, use `try_from` and
        // `unwrap` here. A simple case `u128::BITS as usize` can silently overflow.
        let expected_bit_length = usize::try_from(u128::BITS).unwrap();
        assert_eq!(batched_bit_length, expected_bit_length);

        let context =
            BatchedRangeProofContext::new(&commitments, &amounts, &bit_lengths, &openings);

        let mut transcript = context.new_transcript();
        let proof = RangeProofU128::new(amounts, bit_lengths, openings, &mut transcript);

        Self { context, proof }
    }

    pub fn to_bytes(&self) -> [Byte<BooleanValue>; BATCHED_RANGE_PROOF_U128_DATA_LEN] {
        let mut bytes = [Byte::<BooleanValue>::from(0); BATCHED_RANGE_PROOF_U128_DATA_LEN];
        bytes[..BATCHED_RANGE_PROOF_CONTEXT_LEN].copy_from_slice(&self.context.to_bytes());
        bytes[BATCHED_RANGE_PROOF_CONTEXT_LEN..].copy_from_slice(&self.proof.0.to_bytes());
        bytes
    }
}

#[allow(non_snake_case, dead_code)]
#[derive(Debug, Clone)]
pub struct RangeProof {
    /// A commitment to the bit-vectors `a_L` and `a_R`.
    pub(crate) A: CompressedCurveValue, // 32 bytes
    /// A commitment to the blinding vectors `s_L` and `s_R`.
    pub(crate) S: CompressedCurveValue, // 32 bytes
    /// A commitment to the `t_1` coefficient of the polynomial `t(x)`.
    pub(crate) T_1: CompressedCurveValue, // 32 bytes
    /// A commitment to the `t_2` coefficient of the polynomial `t(x)`.
    pub(crate) T_2: CompressedCurveValue, // 32 bytes
    /// The evaluation of the polynomial `t(x)` at the challenge point `x`.
    pub(crate) t_x: FieldValue<ScalarField>, // 32 bytes
    /// The blinding factor for the `t_x` value.
    pub(crate) t_x_blinding: FieldValue<ScalarField>, // 32 bytes
    /// The blinding factor for the synthetic commitment to `l(x)` and `r(x)`.
    pub(crate) e_blinding: FieldValue<ScalarField>, // 32 bytes
    /// The inner product proof.
    pub(crate) ipp_proof: InnerProductProof, // 448 bytes for withdraw; 512 for transfer
}

#[allow(non_snake_case)]
impl RangeProof {
    /// Creates an aggregated range proof for a set of values that are committed to a set of
    /// Pedersen commitments.
    ///
    /// This function implements the aggregated proof generation logic from Section 4.3
    /// of the Bulletproofs paper. It allows proving that multiple values are in their
    /// respective ranges, creating one proof that is much smaller than the sum of
    /// individual proofs.
    ///
    /// # Panics
    /// This function will panic if the `openings` vector does not contain the same number
    /// of elements as the `amounts` and `bit_lengths` vectors.
    pub fn new(
        amounts: Vec<FieldValue<ScalarField>>,
        bit_lengths: Vec<usize>,
        openings: Vec<&PedersenOpening>,
        transcript: &mut Transcript<BooleanValue>,
    ) -> Self {
        // 1. Validate inputs
        let m = amounts.len();
        assert!(bit_lengths.len() == m && openings.len() == m);

        // each bit length must be greater than 0 for the proof to make sense
        assert!(bit_lengths
            .iter()
            .all(|bit_length| { *bit_length > 0 && *bit_length <= u64::BITS as usize }));

        // total vector dimension to compute the ultimate inner product proof for
        let nm: usize = bit_lengths.iter().sum();
        assert!(nm.is_power_of_two());

        let bp_gens = RangeProofGens::new(nm);

        transcript.range_proof_domain_separator(nm as u64);

        // 2. Create commitments A and S.
        // A is a commitment to the bit-vectors a_L and a_R
        let a_blinding = FieldValue::<ScalarField>::random();
        let arcis_H = CurveValue::from(*LazyLock::force(&H));
        let mut A = a_blinding * arcis_H;

        let mut gens_iter = bp_gens.G(nm).zip(bp_gens.H(nm));
        for (amount_i, n_i) in amounts.iter().zip(bit_lengths.iter()) {
            for j in 0..(*n_i) {
                let (G_ij, H_ij) = gens_iter.next().unwrap();

                // `j` is guaranteed to be at most `u64::BITS` (a 6-bit number) and therefore,
                // casting is lossless and right shift can be safely unwrapped
                let v_ij = amount_i.get_bit(j, false);
                let mut point = -*H_ij;
                // Add G_ij if bit is 1, else do nothing (since a_R = a_L - 1)
                point = v_ij.select(*G_ij, point);
                A += point;
            }
        }
        let A = A.reveal().compress();

        // generate blinding factors and generate their Pedersen vector commitment
        let s_L = (0..nm)
            .map(|_| FieldValue::<ScalarField>::random())
            .collect::<Vec<FieldValue<ScalarField>>>();
        let s_R = (0..nm)
            .map(|_| FieldValue::<ScalarField>::random())
            .collect::<Vec<FieldValue<ScalarField>>>();

        // generate blinding factor for Pedersen commitment; `s_blinding` should not to be confused
        // with blinding factors for the actual inner product vector
        let s_blinding = FieldValue::<ScalarField>::random();

        let S = CurveValue::multiscalar_mul(
            iter::once(&s_blinding)
                .chain(s_L.iter())
                .chain(s_R.iter())
                .copied()
                .collect::<Vec<FieldValue<ScalarField>>>(),
            iter::once(&arcis_H)
                .chain(bp_gens.G(nm))
                .chain(bp_gens.H(nm))
                .copied()
                .collect::<Vec<CurveValue>>(),
        )
        .reveal()
        .compress();

        // 3. Derive challenges y and z.
        transcript.append_point(b"A", &A);
        transcript.append_point(b"S", &S);

        let y = transcript.challenge_scalar(b"y");
        let z = transcript.challenge_scalar(b"z");

        // 4. Construct the blinded vector polynomials l(x) and r(x). l(x) = (a_L - z*1) + s_L*x
        //    r(x) = y^nm o (a_R + z*1 + s_R*x) + (z^2*2^n_1 || ... || z^{m+1}*2^n_m) where `o` is
        //    the Hadamard product and `||` is vector concatenation.
        let mut l_poly = util::VecPoly1::zero(nm);
        let mut r_poly = util::VecPoly1::zero(nm);

        let mut i = 0;
        let mut exp_z = z * z;
        let mut exp_y = FieldValue::<ScalarField>::from(1);

        for (amount_i, n_i) in amounts.iter().zip(bit_lengths.iter()) {
            let mut exp_2 = FieldValue::<ScalarField>::from(1);

            for j in 0..(*n_i) {
                // `j` is guaranteed to be at most `u64::BITS` (a 6-bit number) and therefore,
                // casting is lossless and right shift can be safely unwrapped
                let a_L_j = FieldValue::<ScalarField>::from(amount_i.get_bit(j, false));
                let a_R_j = a_L_j - FieldValue::<ScalarField>::from(1);

                l_poly.0[i] = a_L_j - z;
                l_poly.1[i] = s_L[i];
                r_poly.0[i] = exp_y * (a_R_j + z) + exp_z * exp_2;
                r_poly.1[i] = exp_y * s_R[i];

                exp_y *= y;
                exp_2 = exp_2 + exp_2;

                // `i` is capped by the sum of vectors in `bit_lengths`
                i = i.checked_add(1).unwrap();
            }
            exp_z *= z;
        }

        // 5. Compute the inner product polynomial t(x) = <l(x), r(x)>.
        let t_poly = l_poly.inner_product(&r_poly).unwrap();

        // 6. Commit to the t_1 and t_2 coefficients of t(x).
        let (T_1, t_1_blinding) = Pedersen::new(t_poly.1);
        let (T_2, t_2_blinding) = Pedersen::new(t_poly.2);

        let T_1 = T_1.get_point().reveal().compress();
        let T_2 = T_2.get_point().reveal().compress();

        transcript.append_point(b"T_1", &T_1);
        transcript.append_point(b"T_2", &T_2);

        // 7. Derive challenge x and compute openings.
        let x = transcript.challenge_scalar(b"x");

        // Compute the aggregated blinding factor for all value commitments.
        let mut agg_opening = FieldValue::<ScalarField>::from(0);
        let mut exp_z = z;
        for opening in openings {
            exp_z *= z;
            agg_opening += exp_z * *opening.get_scalar();
        }

        let t_blinding_poly = util::Poly2(
            agg_opening,
            *t_1_blinding.get_scalar(),
            *t_2_blinding.get_scalar(),
        );

        let t_x = t_poly.eval(x).reveal();
        let t_x_blinding = t_blinding_poly.eval(x).reveal();

        transcript.append_scalar(b"t_x", &t_x);
        transcript.append_scalar(b"t_x_blinding", &t_x_blinding);

        // homomorphically compuate the openings for A + x*S
        let e_blinding = (a_blinding + s_blinding * x).reveal();

        // 8. Finally, create the inner product proof.
        let l_vec = l_poly.eval(x);
        let r_vec = r_poly.eval(x);

        transcript.append_scalar(b"e_blinding", &e_blinding);

        // compute the inner product argument on the commitment:
        // P = <l(x), G> + <r(x), H'> + <l(x), r(x)>*Q
        let w = transcript.challenge_scalar(b"w");
        let Q = w * CurveValue::generator();

        let G_factors = iter::repeat_n(FieldValue::<ScalarField>::from(1), nm)
            .collect::<Vec<FieldValue<ScalarField>>>();
        let H_factors = util::exp_iter(y.invert())
            .take(nm)
            .collect::<Vec<FieldValue<ScalarField>>>();

        // this variable exists for backwards compatibility
        let _c = transcript.challenge_scalar(b"c");

        let ipp_proof = InnerProductProof::new(
            &Q,
            &G_factors,
            &H_factors,
            bp_gens.G(nm).cloned().collect(),
            bp_gens.H(nm).cloned().collect(),
            l_vec,
            r_vec,
            transcript,
        );

        // compute challenge `d` for consistency with the verifier
        transcript.append_scalar(b"ipp_a", &ipp_proof.a);
        transcript.append_scalar(b"ipp_b", &ipp_proof.b);
        let _d = transcript.challenge_scalar(b"d");

        RangeProof {
            A,
            S,
            T_1,
            T_2,
            t_x,
            t_x_blinding,
            e_blinding,
            ipp_proof,
        }
    }

    pub fn to_bytes(&self) -> Vec<Byte<BooleanValue>> {
        let mut buf = Vec::with_capacity(7 * UNIT_LEN + self.ipp_proof.serialized_size());
        buf.extend_from_slice(&self.A.to_bytes());
        buf.extend_from_slice(&self.S.to_bytes());
        buf.extend_from_slice(&self.T_1.to_bytes());
        buf.extend_from_slice(&self.T_2.to_bytes());
        buf.extend_from_slice(&self.t_x.to_le_bytes());
        buf.extend_from_slice(&self.t_x_blinding.to_le_bytes());
        buf.extend_from_slice(&self.e_blinding.to_le_bytes());
        buf.extend_from_slice(&self.ipp_proof.to_bytes());
        buf
    }
}

#[cfg(test)]
mod tests {
    use super::RangeProof;
    use crate::{
        core::{
            bounds::FieldBounds,
            circuits::boolean::boolean_value::BooleanValue,
            expressions::{
                domain::Domain,
                expr::EvalValue,
                field_expr::{FieldExpr, InputKind},
            },
            global_value::{global_expr_store::with_local_expr_store_as_global, value::FieldValue},
            ir_builder::{ExprStore, IRBuilder},
        },
        utils::{
            field::ScalarField,
            used_field::UsedField,
            zkp::{
                pedersen::{Pedersen, PedersenCommitment, PedersenOpening},
                transcript::Transcript,
                util::UNIT_LEN,
            },
        },
    };
    use curve25519_dalek::ristretto::CompressedRistretto;
    use merlin::Transcript as MerlinTranscript;
    use rand::{Rng, RngCore};
    use rustc_hash::FxHashMap;
    use zk_elgamal_proof::{
        encryption::pedersen::{
            Pedersen as SolanaPedersen,
            PedersenCommitment as SolanaPedersenCommitment,
            PedersenOpening as SolanaPedersenOpening,
        },
        range_proof::RangeProof as SolanaRangeProof,
    };

    #[allow(non_snake_case)]
    #[test]
    fn test_aggregated_rangeproof() {
        let rng = &mut crate::utils::test_rng::get();

        let bit_lengths = vec![64, 32, 32];
        let mut amounts = bit_lengths
            .iter()
            .map(|bit_length| {
                let rand = rng.next_u64();
                if *bit_length < 64 {
                    rand % (1u64 << bit_length)
                } else {
                    rand
                }
            })
            .collect::<Vec<u64>>();
        // we flip a coin and generate an invalid proof if the bit is false
        let is_valid_proof = rng.gen_bool(0.5);
        amounts
            .iter_mut()
            .zip(bit_lengths.clone())
            .for_each(|(amount, bit_length)| {
                if !is_valid_proof && bit_length < 64 {
                    *amount += 1u64 << bit_length;
                };
            });

        // generate commitments to the amounts
        let (commitments, openings): (Vec<SolanaPedersenCommitment>, Vec<SolanaPedersenOpening>) =
            amounts
                .iter()
                .map(|amount| SolanaPedersen::new(*amount))
                .unzip();

        let mut solana_prover_transcript = MerlinTranscript::new(b"Test");
        let mut solana_verifier_transcript = MerlinTranscript::new(b"Test");

        let solana_proof = SolanaRangeProof::new(
            amounts.clone(),
            bit_lengths.clone(),
            openings.iter().collect::<Vec<&SolanaPedersenOpening>>(),
            &mut solana_prover_transcript,
        )
        .unwrap();

        let solana_verification = solana_proof.verify(
            commitments
                .iter()
                .collect::<Vec<&SolanaPedersenCommitment>>(),
            bit_lengths.clone(),
            &mut solana_verifier_transcript,
        );

        assert_eq!(solana_verification.is_ok(), is_valid_proof);

        // Generate a proof with arcis

        let mut expr_store = IRBuilder::new();

        // add amounts as inputs
        let mut input_vals = FxHashMap::<usize, EvalValue>::default();
        for i in 0..amounts.len() {
            let _ = expr_store.push_field(FieldExpr::Input(
                i,
                FieldBounds::new(
                    ScalarField::from(0),
                    ScalarField::power_of_two(bit_lengths[i]) - ScalarField::from(1),
                )
                .as_input_info(InputKind::Secret),
            ));
            input_vals.insert(i, EvalValue::Scalar(ScalarField::from(amounts[i])));
        }

        let outputs = with_local_expr_store_as_global(
            || {
                let amounts = (0..amounts.len())
                    .map(FieldValue::<ScalarField>::from_id)
                    .collect::<Vec<FieldValue<ScalarField>>>();

                let (commitments, openings): (Vec<PedersenCommitment>, Vec<PedersenOpening>) =
                    amounts.iter().map(|amount| Pedersen::new(*amount)).unzip();

                let mut arcis_prover_transcript = Transcript::<BooleanValue>::new(b"Test");

                let arcis_proof = RangeProof::new(
                    amounts,
                    bit_lengths.clone(),
                    openings.iter().collect::<Vec<&PedersenOpening>>(),
                    &mut arcis_prover_transcript,
                );

                let mut output_ids = arcis_proof
                    .to_bytes()
                    .into_iter()
                    .map(|byte| FieldValue::<ScalarField>::from(byte).get_id())
                    .collect::<Vec<usize>>();
                output_ids.extend(
                    commitments
                        .into_iter()
                        .flat_map(|commitment| {
                            commitment.get_point().compress().to_bytes().to_vec()
                        })
                        .map(|byte| FieldValue::<ScalarField>::from(byte).get_id())
                        .collect::<Vec<usize>>(),
                );

                output_ids
            },
            &mut expr_store,
        );

        let ir = expr_store.into_ir(outputs);
        let result = ir
            .eval_with_log(
                rng,
                &mut input_vals,
                false,
                false,
                !is_valid_proof,
                std::iter::empty(),
            )
            .map(|x| {
                x.into_iter()
                    .map(ScalarField::unwrap)
                    .collect::<Vec<ScalarField>>()
            })
            .unwrap();

        let lg_n = bit_lengths
            .iter()
            .sum::<usize>()
            .next_power_of_two()
            .trailing_zeros() as usize;

        let mut arcis_proof_bytes = result
            .iter()
            .map(|byte| byte.to_le_bytes()[0])
            .collect::<Vec<u8>>();

        let commitments_bytes =
            arcis_proof_bytes.split_off(7 * UNIT_LEN + (lg_n * 2 + 2) * UNIT_LEN);

        let commitments = commitments_bytes
            .iter()
            .map(|byte| byte.to_le_bytes()[0])
            .collect::<Vec<u8>>()
            .chunks(32)
            .map(|chunk| {
                SolanaPedersenCommitment::new(
                    CompressedRistretto(chunk.to_vec().try_into().unwrap_or_else(|v: Vec<u8>| {
                        panic!("Expected a Vec of length 32 (found {})", v.len())
                    }))
                    .decompress()
                    .unwrap(),
                )
            })
            .collect::<Vec<SolanaPedersenCommitment>>();

        let arcis_proof = SolanaRangeProof::from_bytes(&arcis_proof_bytes).unwrap();

        let mut arcis_verifier_transcript = MerlinTranscript::new(b"Test");

        let arcis_verification = arcis_proof.verify(
            commitments
                .iter()
                .collect::<Vec<&SolanaPedersenCommitment>>(),
            bit_lengths,
            &mut arcis_verifier_transcript,
        );

        assert_eq!(arcis_verification.is_ok(), is_valid_proof);
    }
}
