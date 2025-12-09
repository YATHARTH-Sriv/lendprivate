use crate::{
    core::circuits::{
        arithmetic::key_recovery_reed_solomon::{
            KeyRecoveryReedSolomonFinal,
            KeyRecoveryReedSolomonInit,
        },
        boolean::{boolean_array::BooleanArray, boolean_value::BooleanValue},
    },
    traits::{FromLeBits, GetBit},
    types::ArcisArray,
    utils::crypto::{
        key::{
            RescueKey,
            X25519PrivateKey,
            X25519PublicKey,
            RESCUE_KEY_COUNT,
            X25519_PRIVATE_KEY_COUNT,
        },
        rescue_cipher::RescueCipher,
    },
    ArcisField,
    ArcisValue,
};

/// Threshold secret-shares the MXE keys and encrypts under the provided public keys.
/// TODOs:
/// 1. the nodes must check n <= N
/// 2. the nodes must compute g = KeyRecoveryReedSolomonInit::compute_generator_polynomial::<D,
///    ArcisField>(d), with D = N - (N - 1) / 3 and d = n - (n - 1)/ 3
/// 3. the nodes must check that the n first public keys are valid and distinct (otherwise some
///    nodes would hold more than one secret-share) and that the remaining N - n public keys
///    correspond to PublicKey::default()
pub fn key_recovery_init<const N: usize, const D: usize>(
    x25519_private_key: X25519PrivateKey<BooleanValue>,
    rescue_key: RescueKey<ArcisValue>,
    n: ArcisValue,
    g: [ArcisValue; D],
    public_key: X25519PublicKey<ArcisArray<N>>,
    nonce: ArcisValue,
) -> [ArcisArray<N>; 6] {
    assert_eq!(D, N - (N - 1) / 3);
    let x25519_private_key_compressed =
        ArcisValue::from_le_bits(x25519_private_key.inner().to_vec(), false);
    let mut all_keys = vec![x25519_private_key_compressed];
    all_keys.append(&mut rescue_key.inner().to_vec());

    // threshold secret-share the keys
    let all_key_shares = all_keys
        .into_iter()
        .map(|key| {
            ArcisArray::from(KeyRecoveryReedSolomonInit::encode::<
                N,
                D,
                BooleanValue,
                ArcisValue,
            >(key, g, (n - 1) / 3 + 1))
        })
        .collect::<Vec<ArcisArray<N>>>();

    // for each provided public key, encrypt the 6 key shares
    let x25519_private_key_vec = X25519PrivateKey::<BooleanArray<N>>::from(x25519_private_key);
    let cipher = RescueCipher::new_with_client_from_key_pair(x25519_private_key_vec, public_key);
    let all_key_shares_enc = cipher.encrypt(all_key_shares, ArcisArray::from(nonce));

    all_key_shares_enc
        .try_into()
        .unwrap_or_else(|v: Vec<ArcisArray<N>>| {
            panic!("Expected a Vec of length 6 (found {})", v.len())
        })
}

/// First MPC step of the reconstruction of the MXE keys. Each input consists of:
/// - the 6 threshold secret-shares of the node in the super-cluster
/// - the public key of the node in the super-cluster
///
/// TODOs:
/// 1. the nodes must check that the n first public keys are distinct (otherwise some nodes would
///    hold more than one secret-share) and that the remaining N - n public keys correspond to
///    PublicKey::default()
/// 2. the nodes must check that d_minus_one = n - (n - 1)/ 3 - 1
pub fn key_recovery_syndromes<const N: usize, const DMINUSONE: usize>(
    x25519_private_key: X25519PrivateKey<BooleanValue>,
    all_key_shares_enc: [ArcisArray<N>; 6],
    public_key: X25519PublicKey<ArcisArray<N>>,
    d_minus_one: ArcisValue,
    nonce: ArcisValue,
) -> ([ArcisArray<N>; 6], [ArcisArray<DMINUSONE>; 6]) {
    assert_eq!(DMINUSONE, N - (N - 1) / 3 - 1);
    let x25519_private_key_vec = X25519PrivateKey::<BooleanArray<N>>::from(x25519_private_key);
    let cipher = RescueCipher::new_with_client_from_key_pair(x25519_private_key_vec, public_key);
    let all_key_shares = cipher.decrypt(all_key_shares_enc.to_vec(), ArcisArray::from(nonce));

    let syndromes = all_key_shares
        .iter()
        .map(|shares| {
            ArcisArray::from(KeyRecoveryReedSolomonFinal::compute_syndromes::<
                N,
                DMINUSONE,
                ArcisField,
                BooleanValue,
                ArcisValue,
            >(<[ArcisValue; N]>::from(*shares), d_minus_one))
        })
        .collect::<Vec<ArcisArray<DMINUSONE>>>();

    (
        all_key_shares
            .try_into()
            .unwrap_or_else(|v: Vec<ArcisArray<N>>| {
                panic!("Expected a Vec of length 6 (found {})", v.len())
            }),
        syndromes
            .try_into()
            .unwrap_or_else(|v: Vec<ArcisArray<DMINUSONE>>| {
                panic!("Expected a Vec of length 6 (found {})", v.len())
            }),
    )
}

/// Last MPC step of the reconstruction of the MXE keys. Each input consists of:
/// - the key shares for all 6 keys to recover
/// - the public errors for all 6 keys to recover
/// - alpha_pows, computed by each node
/// - scaled_polynomials, computed by each node
///
/// TODOs:
/// 1. the nodes must check that the K - k last elements of alpha_pows and scaled_polynomials are 0
pub fn key_recovery_final<const N: usize, const K: usize>(
    all_key_shares: [ArcisArray<N>; 6],
    errors: [ArcisArray<N>; 6],
    alpha_pows: ArcisArray<K>,
    scaled_polynomials: ArcisArray<K>,
) -> (X25519PrivateKey<BooleanValue>, RescueKey<ArcisValue>) {
    assert_eq!(K, (N - 1) / 3 + 1);
    let all_keys = all_key_shares
        .into_iter()
        .zip(errors)
        .map(|(r, e)| {
            let s = KeyRecoveryReedSolomonFinal::subtract_errors::<N, ArcisValue>(
                <[ArcisValue; N]>::from(r),
                <[ArcisValue; N]>::from(e),
            );
            KeyRecoveryReedSolomonFinal::decode::<N, K, BooleanValue, ArcisValue>(
                s,
                <[ArcisValue; K]>::from(alpha_pows),
                <[ArcisValue; K]>::from(scaled_polynomials),
            )
        })
        .collect::<Vec<ArcisValue>>();
    let x25519_private_key_compressed = all_keys[0];
    let x25519_private_key = (0..X25519_PRIVATE_KEY_COUNT)
        .map(|i| x25519_private_key_compressed.get_bit(i, false))
        .collect::<Vec<BooleanValue>>();
    let rescue_key = all_keys.into_iter().skip(1).collect::<Vec<ArcisValue>>();

    (
        X25519PrivateKey::new_from_inner(x25519_private_key.try_into().unwrap_or_else(
            |v: Vec<BooleanValue>| {
                panic!(
                    "Expected a Vec of length {} (found {})",
                    X25519_PRIVATE_KEY_COUNT,
                    v.len()
                )
            },
        )),
        RescueKey::new_from_inner(rescue_key.try_into().unwrap_or_else(|v: Vec<ArcisValue>| {
            panic!(
                "Expected a Vec of length {} (found {})",
                RESCUE_KEY_COUNT,
                v.len()
            )
        })),
    )
}
