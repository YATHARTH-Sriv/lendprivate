use crate::{
    core::{
        circuits::boolean::{
            boolean_value::BooleanValue,
            ed25519::{Ed25519SecretKey, Ed25519SigningKey},
        },
        compile::*,
        global_value::{global_expr_store::with_local_expr_store_as_global, value::FieldValue},
        ir_builder::IRBuilder,
    },
    traits::{Random, Reveal, ToLeBytes},
    utils::{
        crypto::key::{
            AES128Key,
            AES192Key,
            AES256Key,
            RescueKey,
            X25519PrivateKey,
            X25519PublicKey,
            AES_128_KEY_COUNT,
            AES_192_KEY_COUNT,
            AES_256_KEY_COUNT,
            ED25519_SECRET_KEY_COUNT,
            ED25519_SIGNING_KEY_HASH_PREFIX_COUNT,
            ED25519_VERIFYING_KEY_COUNT,
            RESCUE_KEY_COUNT,
            X25519_PRIVATE_KEY_COUNT,
        },
        field::{BaseField, ScalarField},
        zkp::{
            elgamal::ElGamalKeypair,
            pubkey_validity::{PubkeyValidityProof, PubkeyValidityProofData},
        },
    },
    ArcisField,
};
use arcis_interface::{CircuitInterface, Value};
use ff::PrimeField;
use zk_elgamal_proof::sigma_proofs::PUBKEY_VALIDITY_PROOF_LEN;

#[allow(clippy::type_complexity)]
fn mxe_keygen() -> (
    X25519PrivateKey<BooleanValue>,
    X25519PublicKey<FieldValue<BaseField>>,
    RescueKey<FieldValue<BaseField>>,
    AES128Key<BooleanValue>,
    AES192Key<BooleanValue>,
    AES256Key<BooleanValue>,
    Ed25519SecretKey,
    Ed25519SigningKey,
    ElGamalKeypair,
    PubkeyValidityProof,
) {
    // x25519
    let x25519_private_key = X25519PrivateKey::<BooleanValue>::random();
    let x25519_public_key = X25519PublicKey::get_public_key(x25519_private_key);
    // rescue
    let rescue_key = RescueKey::<FieldValue<BaseField>>::random();
    // aes
    let aes_128_key = AES128Key::<BooleanValue>::random();
    let aes_192_key = AES192Key::<BooleanValue>::random();
    let aes_256_key = AES256Key::<BooleanValue>::random();
    // ed25519
    let ed25519_secret_key = Ed25519SecretKey::random();
    let ed25519_signing_key = Ed25519SigningKey::from(ed25519_secret_key);
    let ed25519_signing_key = Ed25519SigningKey::new(
        ed25519_signing_key.s,
        ed25519_signing_key.hash_prefix,
        ed25519_signing_key.verifying_key.reveal(),
    );
    // ElGamal
    let elgamal_keypair = ElGamalKeypair::new_rand();
    let pubkey_validity_proof = PubkeyValidityProofData::new(&elgamal_keypair).proof;

    (
        x25519_private_key,
        x25519_public_key,
        rescue_key,
        aes_128_key,
        aes_192_key,
        aes_256_key,
        ed25519_secret_key,
        ed25519_signing_key,
        elgamal_keypair,
        pubkey_validity_proof,
    )
}

pub fn mxe_keygen_circuit() -> Vec<u8> {
    let mut expr_store = IRBuilder::new();
    let output_ids = with_local_expr_store_as_global(
        || {
            let (
                x25519_private_key,
                x25519_public_key,
                rescue_key,
                aes_128_key,
                aes_192_key,
                aes_256_key,
                ed25519_secret_key,
                ed25519_signing_key,
                elgamal_keypair,
                pubkey_validity_proof,
            ) = mxe_keygen();

            // x25519
            let mut output_ids = x25519_private_key
                .inner()
                .into_iter()
                .map(|bit| FieldValue::<BaseField>::from(bit).get_id())
                .collect::<Vec<usize>>();
            output_ids.push(x25519_public_key.inner().get_id());
            // rescue
            output_ids.append(
                &mut rescue_key
                    .inner()
                    .into_iter()
                    .map(|val| val.get_id())
                    .collect::<Vec<usize>>(),
            );
            // aes
            output_ids.append(
                &mut aes_128_key
                    .inner()
                    .into_iter()
                    .flat_map(|byte| byte.to_vec())
                    .map(|bit| bit.get_id())
                    .collect::<Vec<usize>>(),
            );
            output_ids.append(
                &mut aes_192_key
                    .inner()
                    .into_iter()
                    .flat_map(|byte| byte.to_vec())
                    .map(|bit| bit.get_id())
                    .collect::<Vec<usize>>(),
            );
            output_ids.append(
                &mut aes_256_key
                    .inner()
                    .into_iter()
                    .flat_map(|byte| byte.to_vec())
                    .map(|bit| bit.get_id())
                    .collect::<Vec<usize>>(),
            );
            // ed25519
            output_ids.append(
                &mut ed25519_secret_key
                    .inner()
                    .into_iter()
                    .flat_map(|byte| byte.to_vec())
                    .map(|bit| bit.get_id())
                    .collect::<Vec<usize>>(),
            );
            output_ids.push(ed25519_signing_key.s.get_id());
            output_ids.append(
                &mut ed25519_signing_key
                    .hash_prefix
                    .into_iter()
                    .flat_map(|byte| byte.to_vec())
                    .map(|bit| bit.get_id())
                    .collect::<Vec<usize>>(),
            );
            output_ids.append(
                &mut ed25519_signing_key
                    .verifying_key
                    .public_key_encoded
                    .into_iter()
                    .map(|byte| FieldValue::<BaseField>::from(byte).get_id())
                    .collect::<Vec<usize>>(),
            );
            // ElGamal
            output_ids.push(elgamal_keypair.secret().get_scalar().get_id());
            output_ids.push(elgamal_keypair.pubkey().get_point().get_id());
            output_ids.append(
                &mut pubkey_validity_proof
                    .Y
                    .to_bytes()
                    .into_iter()
                    .map(|byte| FieldValue::<BaseField>::from(byte).get_id())
                    .collect::<Vec<usize>>(),
            );
            output_ids.append(
                &mut pubkey_validity_proof
                    .z
                    .to_le_bytes()
                    .into_iter()
                    .map(|byte| FieldValue::<BaseField>::from(byte).get_id())
                    .collect::<Vec<usize>>(),
            );

            output_ids
        },
        &mut expr_store,
    );
    let ir = expr_store.into_ir(output_ids);
    let compiled_circuit = Compiler::optimize_into_circuitable(ir).to_async_mpc_circuit();
    bincode::serialize(&compiled_circuit).unwrap()
}

pub fn mxe_keygen_interface() -> String {
    let arcis_field_size = ArcisField::NUM_BITS as usize;
    let scalar_field_size = ScalarField::NUM_BITS as usize;
    let x25519_private_key_type =
        vec![Value::MScalar { size_in_bits: 1 }; X25519_PRIVATE_KEY_COUNT];
    let x25519_public_key_type = Value::PublicKey {
        size_in_bits: arcis_field_size,
    };
    let mut rescue_key_type = vec![
        Value::MScalar {
            size_in_bits: arcis_field_size,
        };
        RESCUE_KEY_COUNT
    ];
    let mut aes_128_key_type = vec![Value::MBool; AES_128_KEY_COUNT];
    let mut aes_192_key_type = vec![Value::MBool; AES_192_KEY_COUNT];
    let mut aes_256_key_type = vec![Value::MBool; AES_256_KEY_COUNT];
    let mut ed25519_secret_key_type = vec![Value::MBool; ED25519_SECRET_KEY_COUNT];
    let ed25519_signing_key_s_type = Value::MScalar {
        size_in_bits: scalar_field_size,
    };
    let mut ed25519_signing_key_hash_prefix_type =
        vec![Value::MBool; ED25519_SIGNING_KEY_HASH_PREFIX_COUNT];
    let mut ed25519_verifying_key =
        vec![Value::Scalar { size_in_bits: 8 }; ED25519_VERIFYING_KEY_COUNT];
    let elgamal_secret_key_type = Value::MScalar {
        size_in_bits: scalar_field_size,
    };
    let elgamal_public_key_type = Value::Point;
    let mut pubkey_validity_proof_type =
        vec![Value::Scalar { size_in_bits: 8 }; PUBKEY_VALIDITY_PROOF_LEN];

    let mut key_types = x25519_private_key_type;
    key_types.push(x25519_public_key_type);
    key_types.append(&mut rescue_key_type);
    key_types.append(&mut aes_128_key_type);
    key_types.append(&mut aes_192_key_type);
    key_types.append(&mut aes_256_key_type);
    key_types.append(&mut ed25519_secret_key_type);
    key_types.push(ed25519_signing_key_s_type);
    key_types.append(&mut ed25519_signing_key_hash_prefix_type);
    key_types.append(&mut ed25519_verifying_key);
    key_types.push(elgamal_secret_key_type);
    key_types.push(elgamal_public_key_type);
    key_types.append(&mut pubkey_validity_proof_type);

    let interface = CircuitInterface::new("mxe_keygen".to_string(), Vec::new(), key_types);
    interface.serialize().unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{core::circuits::pre_compiled::constants::ARTIFACTS_DIR, AsyncMPCCircuit};
    use std::fs;

    // This test overwrites the current circuit and interface.
    // ⚠️ Only run intentionally, using: cargo test --all-features -- --ignored
    #[test]
    #[ignore]
    fn write_keygen_circuit() {
        fs::create_dir_all(ARTIFACTS_DIR).expect("Failed to create artifacts directory");

        let circuit = mxe_keygen_circuit();
        fs::write(
            format!("{}/mxe_keygen/circuit.arcis", ARTIFACTS_DIR),
            &circuit,
        )
        .expect("Failed to write circuit artifact");

        let interface = mxe_keygen_interface();
        fs::write(
            format!("{}/mxe_keygen/circuit.idarc", ARTIFACTS_DIR),
            interface.as_bytes(),
        )
        .expect("Failed to write interface artifact");
    }

    #[test]
    fn test_keygen_circuit() {
        let circuit = mxe_keygen_circuit();
        let expected_circuit = fs::read(format!("{}/mxe_keygen/circuit.arcis", ARTIFACTS_DIR))
            .expect("Failed to read stored circuit");
        // `assert_eq!` displays the objects in case of error.
        // Here the objects are unreadable and long.
        // The length causes problems in RustRover.
        assert!(circuit == expected_circuit, "Circuit mismatch");

        let deserialized: AsyncMPCCircuit =
            bincode::deserialize(&circuit).expect("Deserialization failed");
        deserialized.mock_eval_big_uint(Vec::new());

        let interface = mxe_keygen_interface();
        let expected_interface =
            fs::read_to_string(format!("{}/mxe_keygen/circuit.idarc", ARTIFACTS_DIR))
                .expect("Failed to read stored interface");
        assert_eq!(interface, expected_interface, "Interface mismatch");
    }
}
