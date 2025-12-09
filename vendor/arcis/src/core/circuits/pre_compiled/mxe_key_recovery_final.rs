use crate::{
    core::{
        circuits::pre_compiled::constants::{MXE_KEY_RECOVERY_K, MXE_KEY_RECOVERY_N},
        compile::*,
        expressions::field_expr::{FieldExpr, InputInfo, InputKind},
        global_value::global_expr_store::with_local_expr_store_as_global,
        ir_builder::{ExprStore, IRBuilder},
    },
    types::ArcisArray,
    utils::{
        crypto::key::{RESCUE_KEY_COUNT, X25519_PRIVATE_KEY_COUNT},
        key_recovery::key_recovery_final,
    },
    ArcisField,
    ArcisValue,
};
use arcis_interface::{CircuitInterface, Value};
use ff::PrimeField;
use std::rc::Rc;

pub fn mxe_key_recovery_final_circuit() -> Vec<u8> {
    let mut expr_store = IRBuilder::new();
    let all_key_share_ids = (0..6 * MXE_KEY_RECOVERY_N)
        .map(|i| {
            expr_store.push_field(FieldExpr::Input(
                i,
                Rc::new(InputInfo::<ArcisField>::from(InputKind::Secret)),
            ))
        })
        .collect::<Vec<usize>>();
    let error_ids = (6 * MXE_KEY_RECOVERY_N..2 * 6 * MXE_KEY_RECOVERY_N)
        .map(|i| {
            expr_store.push_field(FieldExpr::Input(
                i,
                Rc::new(InputInfo::<ArcisField>::from(InputKind::Plaintext)),
            ))
        })
        .collect::<Vec<usize>>();
    let alpha_pow_ids = (2 * 6 * MXE_KEY_RECOVERY_N
        ..2 * 6 * MXE_KEY_RECOVERY_N + MXE_KEY_RECOVERY_K)
        .map(|i| {
            expr_store.push_field(FieldExpr::Input(
                i,
                Rc::new(InputInfo::<ArcisField>::from(InputKind::Plaintext)),
            ))
        })
        .collect::<Vec<usize>>();
    let scaled_polynomial_ids = (2 * 6 * MXE_KEY_RECOVERY_N + MXE_KEY_RECOVERY_K
        ..2 * 6 * MXE_KEY_RECOVERY_N + 2 * MXE_KEY_RECOVERY_K)
        .map(|i| {
            expr_store.push_field(FieldExpr::Input(
                i,
                Rc::new(InputInfo::<ArcisField>::from(InputKind::Plaintext)),
            ))
        })
        .collect::<Vec<usize>>();

    let x25519_private_key_and_rescue_key_ids = with_local_expr_store_as_global(
        || {
            let all_key_shares = all_key_share_ids
                .chunks(MXE_KEY_RECOVERY_N)
                .map(|chunk| {
                    ArcisArray::from(
                        TryInto::<[ArcisValue; MXE_KEY_RECOVERY_N]>::try_into(
                            chunk
                                .iter()
                                .copied()
                                .map(ArcisValue::from_id)
                                .collect::<Vec<ArcisValue>>(),
                        )
                        .unwrap_or_else(|v: Vec<ArcisValue>| {
                            panic!(
                                "Expected a Vec of length {} (found {})",
                                MXE_KEY_RECOVERY_N,
                                v.len()
                            )
                        }),
                    )
                })
                .collect::<Vec<ArcisArray<MXE_KEY_RECOVERY_N>>>()
                .try_into()
                .unwrap_or_else(|v: Vec<ArcisArray<MXE_KEY_RECOVERY_N>>| {
                    panic!("Expected a Vec of length 6 (found {})", v.len())
                });
            let errors = error_ids
                .chunks(MXE_KEY_RECOVERY_N)
                .map(|chunk| {
                    ArcisArray::from(
                        TryInto::<[ArcisValue; MXE_KEY_RECOVERY_N]>::try_into(
                            chunk
                                .iter()
                                .copied()
                                .map(ArcisValue::from_id)
                                .collect::<Vec<ArcisValue>>(),
                        )
                        .unwrap_or_else(|v: Vec<ArcisValue>| {
                            panic!(
                                "Expected a Vec of length {} (found {})",
                                MXE_KEY_RECOVERY_N,
                                v.len()
                            )
                        }),
                    )
                })
                .collect::<Vec<ArcisArray<MXE_KEY_RECOVERY_N>>>()
                .try_into()
                .unwrap_or_else(|v: Vec<ArcisArray<MXE_KEY_RECOVERY_N>>| {
                    panic!("Expected a Vec of length 6 (found {})", v.len())
                });
            let alpha_pows = ArcisArray::from(
                TryInto::<[ArcisValue; MXE_KEY_RECOVERY_K]>::try_into(
                    alpha_pow_ids
                        .into_iter()
                        .map(ArcisValue::from_id)
                        .collect::<Vec<ArcisValue>>(),
                )
                .unwrap_or_else(|v: Vec<ArcisValue>| {
                    panic!(
                        "Expected a Vec of length {} (found {})",
                        MXE_KEY_RECOVERY_K,
                        v.len()
                    )
                }),
            );
            let scaled_polynomials = ArcisArray::from(
                TryInto::<[ArcisValue; MXE_KEY_RECOVERY_K]>::try_into(
                    scaled_polynomial_ids
                        .into_iter()
                        .map(ArcisValue::from_id)
                        .collect::<Vec<ArcisValue>>(),
                )
                .unwrap_or_else(|v: Vec<ArcisValue>| {
                    panic!(
                        "Expected a Vec of length {} (found {})",
                        MXE_KEY_RECOVERY_K,
                        v.len()
                    )
                }),
            );

            let (x25519_private_key, rescue_key) =
                key_recovery_final::<MXE_KEY_RECOVERY_N, MXE_KEY_RECOVERY_K>(
                    all_key_shares,
                    errors,
                    alpha_pows,
                    scaled_polynomials,
                );

            let mut all_key_ids = x25519_private_key
                .inner()
                .into_iter()
                .map(|key| key.get_id())
                .collect::<Vec<usize>>();
            all_key_ids.append(
                &mut rescue_key
                    .inner()
                    .into_iter()
                    .map(|key| key.get_id())
                    .collect::<Vec<usize>>(),
            );

            all_key_ids
        },
        &mut expr_store,
    );

    let ir = expr_store.into_ir(x25519_private_key_and_rescue_key_ids);
    let compiled_circuit = Compiler::optimize_into_circuitable(ir).to_async_mpc_circuit();
    bincode::serialize(&compiled_circuit).unwrap()
}

pub fn mxe_key_recovery_final_interface() -> String {
    let field_size = ArcisField::NUM_BITS as usize;
    // input types
    let all_key_share_types = vec![
        Value::MScalar {
            size_in_bits: field_size
        };
        6 * MXE_KEY_RECOVERY_N
    ];
    let mut error_types = vec![
        Value::Scalar {
            size_in_bits: field_size
        };
        6 * MXE_KEY_RECOVERY_N
    ];
    let mut alpha_pow_types = vec![
        Value::Scalar {
            size_in_bits: field_size
        };
        MXE_KEY_RECOVERY_K
    ];
    let mut scaled_polynomial_types = vec![
        Value::Scalar {
            size_in_bits: field_size
        };
        MXE_KEY_RECOVERY_K
    ];
    let mut input_types = all_key_share_types;
    input_types.append(&mut error_types);
    input_types.append(&mut alpha_pow_types);
    input_types.append(&mut scaled_polynomial_types);

    // output types
    let x25519_private_key_typs =
        vec![Value::MScalar { size_in_bits: 1 }; X25519_PRIVATE_KEY_COUNT];
    let mut rescue_key_types = vec![
        Value::MScalar {
            size_in_bits: field_size,
        };
        RESCUE_KEY_COUNT
    ];
    let mut output_types = x25519_private_key_typs;
    output_types.append(&mut rescue_key_types);

    let interface = CircuitInterface::new(
        "mxe_key_recovery_final".to_string(),
        input_types,
        output_types,
    );
    interface.serialize().unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{core::circuits::pre_compiled::constants::ARTIFACTS_DIR, AsyncMPCCircuit};
    use num_bigint::BigUint;
    use std::fs;

    // This test overwrites the current circuit and interface.
    // ⚠️ Only run intentionally, using: cargo test --all-features -- --ignored
    #[test]
    #[ignore]
    fn write_mxe_key_recovery_final_circuit() {
        fs::create_dir_all(ARTIFACTS_DIR).expect("Failed to create artifacts directory");

        let circuit = mxe_key_recovery_final_circuit();
        fs::write(
            format!("{}/mxe_key_recovery_final/circuit.arcis", ARTIFACTS_DIR),
            &circuit,
        )
        .expect("Failed to write circuit artifact");

        let interface = mxe_key_recovery_final_interface();
        fs::write(
            format!("{}/mxe_key_recovery_final/circuit.idarc", ARTIFACTS_DIR),
            interface.as_bytes(),
        )
        .expect("Failed to write interface artifact");
    }

    #[test]
    fn test_mxe_key_recovery_final_circuit() {
        let circuit = mxe_key_recovery_final_circuit();
        let expected_circuit = fs::read(format!(
            "{}/mxe_key_recovery_final/circuit.arcis",
            ARTIFACTS_DIR
        ))
        .expect("Failed to read stored circuit");
        // `assert_eq!` displays the objects in case of error.
        // Here the objects are unreadable and long.
        // The length causes problems in RustRover.
        assert!(circuit == expected_circuit, "Circuit mismatch");

        let deserialized: AsyncMPCCircuit =
            bincode::deserialize(&circuit).expect("Deserialization failed");
        deserialized.mock_eval_big_uint(vec![
            BigUint::from(0u8);
            2 * 6 * MXE_KEY_RECOVERY_N + 2 * MXE_KEY_RECOVERY_K
        ]);

        let interface = mxe_key_recovery_final_interface();
        let expected_interface = fs::read_to_string(format!(
            "{}/mxe_key_recovery_final/circuit.idarc",
            ARTIFACTS_DIR
        ))
        .expect("Failed to read stored interface");
        assert_eq!(interface, expected_interface, "Interface mismatch");
    }
}
