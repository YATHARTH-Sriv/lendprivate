use crate::{
    core::{
        circuits::{
            boolean::boolean_value::BooleanValue,
            pre_compiled::constants::{MXE_KEY_RECOVERY_D, MXE_KEY_RECOVERY_N},
        },
        compile::*,
        expressions::field_expr::{FieldExpr, InputInfo, InputKind},
        global_value::global_expr_store::with_local_expr_store_as_global,
        ir_builder::{ExprStore, IRBuilder},
    },
    types::ArcisArray,
    utils::{
        crypto::key::{X25519PrivateKey, X25519PublicKey, X25519_PRIVATE_KEY_COUNT},
        key_recovery::key_recovery_syndromes,
        used_field::UsedField,
    },
    ArcisField,
    ArcisValue,
};
use arcis_interface::{CircuitInterface, Value};
use ff::PrimeField;
use std::rc::Rc;

pub fn mxe_key_recovery_syndromes_circuit() -> Vec<u8> {
    let mut expr_store = IRBuilder::new();
    let x25519_private_key_ids = (0..X25519_PRIVATE_KEY_COUNT)
        .map(|i| {
            expr_store.push_field(FieldExpr::Input(
                i,
                Rc::new(InputInfo::<ArcisField> {
                    kind: InputKind::Secret,
                    min: ArcisField::from(0),
                    max: ArcisField::from(1),
                    ..InputInfo::default()
                }),
            ))
        })
        .collect::<Vec<usize>>();
    let inp_ids = (0..MXE_KEY_RECOVERY_N)
        .flat_map(|i| {
            let mut ids = (0..6)
                .map(|j| {
                    // the key shares
                    expr_store.push_field(FieldExpr::Input(
                        X25519_PRIVATE_KEY_COUNT + i * 7 + j,
                        Rc::new(InputInfo::<ArcisField>::from(InputKind::Secret)),
                    ))
                })
                .collect::<Vec<usize>>();
            // the public key
            ids.push(expr_store.push_field(FieldExpr::Input(
                X25519_PRIVATE_KEY_COUNT + i * 7 + 6,
                Rc::new(InputInfo::<ArcisField>::from(InputKind::Plaintext)),
            )));
            ids
        })
        .collect::<Vec<usize>>();
    let d_minus_one_id = expr_store.push_field(FieldExpr::Input(
        X25519_PRIVATE_KEY_COUNT + MXE_KEY_RECOVERY_N * 7,
        Rc::new(InputInfo::<ArcisField> {
            kind: InputKind::Plaintext,
            min: ArcisField::from(0),
            max: ArcisField::from(MXE_KEY_RECOVERY_D as u64 - 1),
            ..InputInfo::default()
        }),
    ));
    let nonce_id = expr_store.push_field(FieldExpr::Input(
        X25519_PRIVATE_KEY_COUNT + MXE_KEY_RECOVERY_N * 7 + 1,
        Rc::new(InputInfo::<ArcisField> {
            kind: InputKind::Plaintext,
            min: ArcisField::from(0),
            max: ArcisField::power_of_two(128) - ArcisField::from(1),
            ..InputInfo::default()
        }),
    ));

    let all_key_share_and_syndrome_ids = with_local_expr_store_as_global(
        || {
            let x25519_private_key = X25519PrivateKey::<BooleanValue>::new_from_inner(
                x25519_private_key_ids
                    .into_iter()
                    .map(|id| BooleanValue::from(ArcisValue::from_id(id)))
                    .collect::<Vec<BooleanValue>>()
                    .try_into()
                    .unwrap_or_else(|v: Vec<BooleanValue>| {
                        panic!(
                            "Expected a Vec of length {} (found {})",
                            X25519_PRIVATE_KEY_COUNT,
                            v.len()
                        )
                    }),
            );
            let all_key_shares_enc = (0..6)
                .map(|i| {
                    ArcisArray::from(
                        TryInto::<[ArcisValue; MXE_KEY_RECOVERY_N]>::try_into(
                            inp_ids
                                .iter()
                                .skip(i)
                                .step_by(7)
                                .map(|id| ArcisValue::from_id(*id))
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
            let public_key = X25519PublicKey::new_from_inner(ArcisArray::from(
                TryInto::<[ArcisValue; MXE_KEY_RECOVERY_N]>::try_into(
                    inp_ids
                        .into_iter()
                        .skip(6)
                        .step_by(7)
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
            ));
            let d_minus_one = ArcisValue::from_id(d_minus_one_id);
            let nonce = ArcisValue::from_id(nonce_id);

            let (all_key_shares, syndromes) =
                key_recovery_syndromes::<MXE_KEY_RECOVERY_N, { MXE_KEY_RECOVERY_D - 1 }>(
                    x25519_private_key,
                    all_key_shares_enc,
                    public_key,
                    d_minus_one,
                    nonce,
                );

            let mut all_key_share_ids = all_key_shares
                .into_iter()
                .flat_map(|shares| {
                    shares
                        .into_iter()
                        .map(|share| share.get_id())
                        .collect::<Vec<usize>>()
                })
                .collect::<Vec<usize>>();
            let mut syndrome_ids = syndromes
                .into_iter()
                .flat_map(|s| s.into_iter().map(|s| s.get_id()).collect::<Vec<usize>>())
                .collect::<Vec<usize>>();
            all_key_share_ids.append(&mut syndrome_ids);

            all_key_share_ids
        },
        &mut expr_store,
    );

    let ir = expr_store.into_ir(all_key_share_and_syndrome_ids);
    let compiled_circuit = Compiler::optimize_into_circuitable(ir).to_async_mpc_circuit();
    bincode::serialize(&compiled_circuit).unwrap()
}

pub fn mxe_key_recovery_syndromes_interface() -> String {
    let field_size = ArcisField::NUM_BITS as usize;
    // input types
    let x25519_private_key_types =
        vec![Value::MScalar { size_in_bits: 1 }; X25519_PRIVATE_KEY_COUNT];
    let mut inp_types = (0..MXE_KEY_RECOVERY_N)
        .flat_map(|_| {
            let mut types = vec![
                Value::MScalar {
                    size_in_bits: field_size
                };
                6
            ];
            types.push(Value::Scalar {
                size_in_bits: field_size,
            });
            types
        })
        .collect::<Vec<Value>>();
    let d_minus_one_type = Value::Scalar {
        size_in_bits: (MXE_KEY_RECOVERY_D - 1).ilog2() as usize + 1,
    };
    let nonce_type = Value::Scalar { size_in_bits: 128 };
    let mut input_types = x25519_private_key_types;
    input_types.append(&mut inp_types);
    input_types.push(d_minus_one_type);
    input_types.push(nonce_type);

    // output types
    let all_key_share_types = vec![
        Value::MScalar {
            size_in_bits: field_size
        };
        6 * MXE_KEY_RECOVERY_N
    ];
    let mut syndrome_types = vec![
        Value::Scalar {
            size_in_bits: field_size
        };
        6 * (MXE_KEY_RECOVERY_D - 1)
    ];
    let mut output_types = all_key_share_types;
    output_types.append(&mut syndrome_types);

    let interface = CircuitInterface::new(
        "mxe_key_recovery_syndromes".to_string(),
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
    fn write_mxe_key_recovery_syndromes_circuit() {
        fs::create_dir_all(ARTIFACTS_DIR).expect("Failed to create artifacts directory");

        let circuit = mxe_key_recovery_syndromes_circuit();
        fs::write(
            format!("{}/mxe_key_recovery_syndromes/circuit.arcis", ARTIFACTS_DIR),
            &circuit,
        )
        .expect("Failed to write circuit artifact");

        let interface = mxe_key_recovery_syndromes_interface();
        fs::write(
            format!("{}/mxe_key_recovery_syndromes/circuit.idarc", ARTIFACTS_DIR),
            interface.as_bytes(),
        )
        .expect("Failed to write interface artifact");
    }

    #[test]
    fn test_mxe_key_recovery_syndromes_circuit() {
        let circuit = mxe_key_recovery_syndromes_circuit();
        let expected_circuit = fs::read(format!(
            "{}/mxe_key_recovery_syndromes/circuit.arcis",
            ARTIFACTS_DIR
        ))
        .expect("Failed to read stored circuit");
        // `assert_eq!` displays the objects in case of error.
        // Here the objects are unreadable and long.
        // The length causes problems in RustRover.
        assert!(circuit == expected_circuit, "Circuit mismatch");

        let deserialized: AsyncMPCCircuit =
            bincode::deserialize(&circuit).expect("Deserialization failed");
        // for the x25519 private key we can simply set 0
        let mut inputs = vec![BigUint::from(0u8); X25519_PRIVATE_KEY_COUNT];
        // for the key shares we can again set 0, but for the public key we need to provide a valid
        // x-coordinate
        for _ in 0..MXE_KEY_RECOVERY_N {
            let mut shares = vec![BigUint::from(0u8); 6];
            shares.push(BigUint::from(9u8));
            inputs.append(&mut shares);
        }
        // for d_minus_one and the nonce we can again set 0
        inputs.append(&mut vec![BigUint::from(0u8); 2]);
        deserialized.mock_eval_big_uint(inputs);

        let interface = mxe_key_recovery_syndromes_interface();
        let expected_interface = fs::read_to_string(format!(
            "{}/mxe_key_recovery_syndromes/circuit.idarc",
            ARTIFACTS_DIR
        ))
        .expect("Failed to read stored interface");
        assert_eq!(interface, expected_interface, "Interface mismatch");
    }
}
