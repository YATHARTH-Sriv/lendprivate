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
        crypto::key::{
            RescueKey,
            X25519PrivateKey,
            X25519PublicKey,
            RESCUE_KEY_COUNT,
            X25519_PRIVATE_KEY_COUNT,
        },
        key_recovery::key_recovery_init,
        used_field::UsedField,
    },
    ArcisField,
    ArcisValue,
};
use arcis_interface::{CircuitInterface, Value};
use ff::PrimeField;
use std::rc::Rc;

pub fn mxe_key_recovery_init_circuit() -> Vec<u8> {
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
    let rescue_key_ids = (X25519_PRIVATE_KEY_COUNT..X25519_PRIVATE_KEY_COUNT + RESCUE_KEY_COUNT)
        .map(|i| {
            expr_store.push_field(FieldExpr::Input(
                i,
                Rc::new(InputInfo::<ArcisField>::from(InputKind::Secret)),
            ))
        })
        .collect::<Vec<usize>>();
    let n_id = expr_store.push_field(FieldExpr::Input(
        X25519_PRIVATE_KEY_COUNT + RESCUE_KEY_COUNT,
        Rc::new(InputInfo::<ArcisField> {
            kind: InputKind::Plaintext,
            min: ArcisField::from(0),
            max: ArcisField::from(MXE_KEY_RECOVERY_N as u64),
            ..InputInfo::default()
        }),
    ));
    let g_ids = (X25519_PRIVATE_KEY_COUNT + RESCUE_KEY_COUNT + 1
        ..X25519_PRIVATE_KEY_COUNT + RESCUE_KEY_COUNT + 1 + MXE_KEY_RECOVERY_D)
        .map(|i| {
            expr_store.push_field(FieldExpr::Input(
                i,
                Rc::new(InputInfo::<ArcisField>::from(InputKind::Plaintext)),
            ))
        })
        .collect::<Vec<usize>>();
    let public_key_ids = (X25519_PRIVATE_KEY_COUNT + RESCUE_KEY_COUNT + 1 + MXE_KEY_RECOVERY_D
        ..X25519_PRIVATE_KEY_COUNT
            + RESCUE_KEY_COUNT
            + 1
            + MXE_KEY_RECOVERY_D
            + MXE_KEY_RECOVERY_N)
        .map(|i| {
            expr_store.push_field(FieldExpr::Input(
                i,
                Rc::new(InputInfo::<ArcisField>::from(InputKind::Plaintext)),
            ))
        })
        .collect::<Vec<usize>>();
    let nonce_id = expr_store.push_field(FieldExpr::Input(
        X25519_PRIVATE_KEY_COUNT + RESCUE_KEY_COUNT + 1 + MXE_KEY_RECOVERY_D + MXE_KEY_RECOVERY_N,
        Rc::new(InputInfo::<ArcisField> {
            kind: InputKind::Plaintext,
            min: ArcisField::from(0),
            max: ArcisField::power_of_two(128) - ArcisField::from(1),
            ..InputInfo::default()
        }),
    ));

    let key_share_ids = with_local_expr_store_as_global(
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
            let rescue_key = RescueKey::<ArcisValue>::new_from_inner(
                rescue_key_ids
                    .into_iter()
                    .map(ArcisValue::from_id)
                    .collect::<Vec<ArcisValue>>()
                    .try_into()
                    .unwrap_or_else(|v: Vec<ArcisValue>| {
                        panic!(
                            "Expected a Vec of length {} (found {})",
                            RESCUE_KEY_COUNT,
                            v.len()
                        )
                    }),
            );
            let n = ArcisValue::from_id(n_id);
            let g = g_ids
                .into_iter()
                .map(ArcisValue::from_id)
                .collect::<Vec<ArcisValue>>()
                .try_into()
                .unwrap_or_else(|v: Vec<ArcisValue>| {
                    panic!(
                        "Expected a Vec of length {} (found {})",
                        MXE_KEY_RECOVERY_D,
                        v.len()
                    )
                });
            let public_key = X25519PublicKey::new_from_inner(ArcisArray::from(
                TryInto::<[ArcisValue; MXE_KEY_RECOVERY_N]>::try_into(
                    public_key_ids
                        .into_iter()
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
            let nonce = ArcisValue::from_id(nonce_id);

            let key_shares = key_recovery_init::<MXE_KEY_RECOVERY_N, MXE_KEY_RECOVERY_D>(
                x25519_private_key,
                rescue_key,
                n,
                g,
                public_key,
                nonce,
            );

            (0..MXE_KEY_RECOVERY_N)
                .flat_map(|i| {
                    key_shares
                        .iter()
                        .map(|share| share[i].get_id())
                        .collect::<Vec<usize>>()
                })
                .collect::<Vec<usize>>()
        },
        &mut expr_store,
    );

    let ir = expr_store.into_ir(key_share_ids);
    let compiled_circuit = Compiler::optimize_into_circuitable(ir).to_async_mpc_circuit();
    bincode::serialize(&compiled_circuit).unwrap()
}

pub fn mxe_key_recovery_init_interface() -> String {
    let field_size = ArcisField::NUM_BITS as usize;
    // input types
    let x25519_private_key_types =
        vec![Value::MScalar { size_in_bits: 1 }; X25519_PRIVATE_KEY_COUNT];
    let mut rescue_key_types = vec![
        Value::MScalar {
            size_in_bits: field_size
        };
        RESCUE_KEY_COUNT
    ];
    let n_type = Value::Scalar {
        size_in_bits: MXE_KEY_RECOVERY_N.ilog2() as usize + 1,
    };
    let mut g_types = vec![
        Value::Scalar {
            size_in_bits: field_size
        };
        MXE_KEY_RECOVERY_D
    ];
    let mut public_key_types = vec![
        Value::Scalar {
            size_in_bits: field_size
        };
        MXE_KEY_RECOVERY_N
    ];
    let nonce_type = Value::Scalar { size_in_bits: 128 };
    let mut input_types = x25519_private_key_types;
    input_types.append(&mut rescue_key_types);
    input_types.push(n_type);
    input_types.append(&mut g_types);
    input_types.append(&mut public_key_types);
    input_types.push(nonce_type);

    // output types
    let output_types = vec![
        Value::MScalar {
            size_in_bits: field_size
        };
        MXE_KEY_RECOVERY_N * 6
    ];

    let interface = CircuitInterface::new(
        "mxe_key_recovery_init".to_string(),
        input_types,
        output_types,
    );
    interface.serialize().unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        core::circuits::pre_compiled::constants::ARTIFACTS_DIR,
        utils::crypto::key::X25519_PRIVATE_KEY_COUNT,
        AsyncMPCCircuit,
    };
    use num_bigint::BigUint;
    use std::fs;

    // This test overwrites the current circuit and interface.
    // ⚠️ Only run intentionally, using: cargo test --all-features -- --ignored
    #[test]
    #[ignore]
    fn write_mxe_key_recovery_init_circuit() {
        fs::create_dir_all(ARTIFACTS_DIR).expect("Failed to create artifacts directory");

        let circuit = mxe_key_recovery_init_circuit();
        fs::write(
            format!("{}/mxe_key_recovery_init/circuit.arcis", ARTIFACTS_DIR),
            &circuit,
        )
        .expect("Failed to write circuit artifact");

        let interface = mxe_key_recovery_init_interface();
        fs::write(
            format!("{}/mxe_key_recovery_init/circuit.idarc", ARTIFACTS_DIR),
            interface.as_bytes(),
        )
        .expect("Failed to write interface artifact");
    }

    #[test]
    fn test_mxe_key_recovery_init_circuit() {
        let circuit = mxe_key_recovery_init_circuit();
        let expected_circuit = fs::read(format!(
            "{}/mxe_key_recovery_init/circuit.arcis",
            ARTIFACTS_DIR
        ))
        .expect("Failed to read stored circuit");
        // `assert_eq!` displays the objects in case of error.
        // Here the objects are unreadable and long.
        // The length causes problems in RustRover.
        assert!(circuit == expected_circuit, "Circuit mismatch");

        let deserialized: AsyncMPCCircuit =
            bincode::deserialize(&circuit).expect("Deserialization failed");
        // for the x25519 private key, the rescue key, n and g we can simply set 0
        let mut inputs = vec![
            BigUint::from(0u8);
            X25519_PRIVATE_KEY_COUNT + RESCUE_KEY_COUNT + 1 + MXE_KEY_RECOVERY_D
        ];
        // for the public keys we need to provide valid x-coordinates
        inputs.append(&mut vec![BigUint::from(9u8); MXE_KEY_RECOVERY_N]);
        // for the nonce we can again set 0
        inputs.push(BigUint::from(0u8));
        deserialized.mock_eval_big_uint(inputs);

        let interface = mxe_key_recovery_init_interface();
        let expected_interface = fs::read_to_string(format!(
            "{}/mxe_key_recovery_init/circuit.idarc",
            ARTIFACTS_DIR
        ))
        .expect("Failed to read stored interface");
        assert_eq!(interface, expected_interface, "Interface mismatch");
    }
}
