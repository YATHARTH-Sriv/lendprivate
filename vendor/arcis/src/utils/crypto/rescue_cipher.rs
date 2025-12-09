use crate::{
    core::{
        circuits::boolean::{
            boolean_array::BooleanArray,
            boolean_value::{Boolean, BooleanValue},
        },
        expressions::{circuit::BaseCircuitId::GetSharedSecret, expr::Expr, other_expr::OtherExpr},
        mxe_input::{MxeBaseInput, MxeFieldInput, MxeInput},
    },
    traits::FromLeBytes,
    types::ArcisArray,
    utils::{
        crypto::{
            hkdf::{HKDF_RescuePrime, HKDF},
            key::{
                RescueKey,
                X25519PrivateKey,
                X25519PublicKey,
                MXE_RESCUE_KEY,
                MXE_X25519_PRIVATE_KEY,
                RESCUE_KEY_COUNT,
                X25519_PRIVATE_KEY_COUNT,
            },
            rescue_desc::{RescueArg, RescueDesc},
        },
        elliptic_curve::F25519,
        matrix::Matrix,
    },
    ArcisField,
    ArcisValue,
};
use ff::Field;

/// The Arcis Rescue cipher. This is an MPC implementation of the Marvellous Rescue cipher,
/// see https://tosc.iacr.org/index.php/ToSC/article/view/8695/8287. We use it in Counter (CTR)
/// mode, see https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38a.pdf (Section 6.5).
#[allow(dead_code)]
pub struct RescueCipher<T: RescueArg<ArcisField>> {
    desc: RescueDesc<T, ArcisField>,
}

pub trait RescueCipherArg: F25519 + RescueArg<ArcisField> {
    fn get_client_rescue_key_from_key_pair<B: Boolean>(
        private_key: X25519PrivateKey<B>,
        public_key: X25519PublicKey<Self>,
    ) -> RescueKey<Self>
    where
        Self: From<B>;
    fn get_client_rescue_key(public_key: X25519PublicKey<Self>) -> RescueKey<Self>;
    fn get_mxe_rescue_key() -> RescueKey<Self>;
    fn reveal(self) -> Self;
}

impl RescueCipherArg for ArcisField {
    fn get_client_rescue_key_from_key_pair<B: Boolean>(
        private_key: X25519PrivateKey<B>,
        public_key: X25519PublicKey<Self>,
    ) -> RescueKey<Self>
    where
        ArcisField: From<B>,
    {
        let mut inps = private_key
            .inner()
            .into_iter()
            .map(ArcisField::from)
            .collect::<Vec<ArcisField>>();
        inps.push(public_key.inner());
        let shared_secret = GetSharedSecret.apply(inps)[0];
        let hkdf = HKDF_RescuePrime::<Self>::new();
        RescueKey::new_from_inner(hkdf.okm(Vec::new(), vec![shared_secret], Vec::new()))
    }

    fn get_client_rescue_key(public_key: X25519PublicKey<Self>) -> RescueKey<Self> {
        Self::get_client_rescue_key_from_key_pair(
            X25519PrivateKey::<bool>::from_le_bytes(MXE_X25519_PRIVATE_KEY),
            public_key,
        )
    }

    fn get_mxe_rescue_key() -> RescueKey<Self> {
        RescueKey::new_from_inner(
            MXE_RESCUE_KEY
                .iter()
                .map(|key| ArcisField::from_le_bytes(*key))
                .collect::<Vec<Self>>()
                .try_into()
                .unwrap_or_else(|v: Vec<Self>| {
                    panic!(
                        "Expected a Vec of length {} (found {})",
                        RESCUE_KEY_COUNT,
                        v.len()
                    )
                }),
        )
    }

    fn reveal(self) -> Self {
        self
    }
}

impl RescueCipherArg for ArcisValue {
    fn get_client_rescue_key_from_key_pair<B: Boolean>(
        private_key: X25519PrivateKey<B>,
        public_key: X25519PublicKey<Self>,
    ) -> RescueKey<Self>
    where
        ArcisValue: From<B>,
    {
        let mut inps = private_key
            .inner()
            .into_iter()
            .map(ArcisValue::from)
            .collect::<Vec<ArcisValue>>();
        inps.push(public_key.inner());
        let shared_secret = GetSharedSecret.apply(inps)[0];
        let hkdf = HKDF_RescuePrime::<Self>::new();
        RescueKey::new_from_inner(hkdf.okm(Vec::new(), vec![shared_secret], Vec::new()))
    }

    fn get_client_rescue_key(public_key: X25519PublicKey<Self>) -> RescueKey<Self> {
        Self::get_client_rescue_key_from_key_pair(
            X25519PrivateKey::new_from_inner(
                (0..X25519_PRIVATE_KEY_COUNT)
                    .map(|i| {
                        BooleanValue::from(ArcisValue::from_expr(Expr::Other(OtherExpr::MxeKey(
                            MxeInput::BaseOnly(MxeBaseInput::X25519PrivateKey(i)),
                        ))))
                    })
                    .collect::<Vec<BooleanValue>>()
                    .try_into()
                    .unwrap_or_else(|v: Vec<BooleanValue>| {
                        panic!(
                            "Expected a Vec of length {} (found {})",
                            X25519_PRIVATE_KEY_COUNT,
                            v.len()
                        )
                    }),
            ),
            public_key,
        )
    }

    fn get_mxe_rescue_key() -> RescueKey<Self> {
        RescueKey::new_from_inner(
            (0..RESCUE_KEY_COUNT)
                .map(|i| {
                    ArcisValue::from_expr(Expr::Other(OtherExpr::MxeKey(MxeInput::Base(
                        MxeFieldInput::RescueKey(i),
                    ))))
                })
                .collect::<Vec<Self>>()
                .try_into()
                .unwrap_or_else(|v: Vec<Self>| {
                    panic!(
                        "Expected a Vec of length {} (found {})",
                        RESCUE_KEY_COUNT,
                        v.len()
                    )
                }),
        )
    }

    fn reveal(self) -> Self {
        crate::traits::Reveal::reveal(self)
    }
}

impl<const N: usize> RescueCipherArg for ArcisArray<N> {
    fn get_client_rescue_key_from_key_pair<B: Boolean>(
        private_key: X25519PrivateKey<B>,
        public_key: X25519PublicKey<Self>,
    ) -> RescueKey<Self>
    where
        ArcisArray<N>: From<B>,
    {
        let mut inps = private_key
            .inner()
            .into_iter()
            .map(ArcisArray::from)
            .collect::<Vec<ArcisArray<N>>>();
        inps.push(public_key.inner());
        let shared_secret = GetSharedSecret.apply(inps)[0];
        let hkdf = HKDF_RescuePrime::<Self>::new();
        RescueKey::new_from_inner(hkdf.okm(Vec::new(), vec![shared_secret], Vec::new()))
    }

    fn get_client_rescue_key(public_key: X25519PublicKey<Self>) -> RescueKey<Self> {
        Self::get_client_rescue_key_from_key_pair(
            X25519PrivateKey::new_from_inner(
                (0..X25519_PRIVATE_KEY_COUNT)
                    .map(|i| {
                        BooleanArray::from(BooleanValue::from(ArcisValue::from_expr(Expr::Other(
                            OtherExpr::MxeKey(MxeInput::BaseOnly(MxeBaseInput::X25519PrivateKey(
                                i,
                            ))),
                        ))))
                    })
                    .collect::<Vec<BooleanArray<N>>>()
                    .try_into()
                    .unwrap_or_else(|v: Vec<BooleanArray<N>>| {
                        panic!(
                            "Expected a Vec of length {} (found {})",
                            X25519_PRIVATE_KEY_COUNT,
                            v.len()
                        )
                    }),
            ),
            public_key,
        )
    }

    fn get_mxe_rescue_key() -> RescueKey<Self> {
        RescueKey::new_from_inner(
            (0..RESCUE_KEY_COUNT)
                .map(|i| {
                    ArcisArray::from(ArcisValue::from_expr(Expr::Other(OtherExpr::MxeKey(
                        MxeInput::Base(MxeFieldInput::RescueKey(i)),
                    ))))
                })
                .collect::<Vec<Self>>()
                .try_into()
                .unwrap_or_else(|v: Vec<Self>| {
                    panic!(
                        "Expected a Vec of length {} (found {})",
                        RESCUE_KEY_COUNT,
                        v.len()
                    )
                }),
        )
    }

    fn reveal(self) -> Self {
        crate::traits::Reveal::reveal(self)
    }
}

impl<T: RescueCipherArg> RescueCipher<T> {
    fn new(key: RescueKey<T>) -> Self {
        RescueCipher {
            desc: RescueDesc::new_cipher_desc(Matrix::from(key)),
        }
    }

    pub fn new_with_client(public_key: X25519PublicKey<T>) -> Self {
        let rescue_key = T::get_client_rescue_key(public_key);
        Self::new(rescue_key)
    }

    pub fn new_with_client_from_key_pair<B: Boolean>(
        private_key: X25519PrivateKey<B>,
        public_key: X25519PublicKey<T>,
    ) -> Self
    where
        T: From<B>,
    {
        let rescue_key = T::get_client_rescue_key_from_key_pair(private_key, public_key);
        Self::new(rescue_key)
    }

    pub fn new_for_mxe() -> Self {
        Self::new(T::get_mxe_rescue_key())
    }

    fn get_counter(nonce: T, n_blocks: usize) -> Vec<T> {
        (0..n_blocks).fold(Vec::new(), |mut acc, i| {
            acc.extend([
                nonce,
                T::from(ArcisField::from(i as u64)),
                T::from(ArcisField::ZERO),
                T::from(ArcisField::ZERO),
                T::from(ArcisField::ZERO),
            ]);
            acc
        })
    }

    fn encrypt_batch(
        desc: &RescueDesc<T, ArcisField>,
        ptxt: &[T],
        counter: &[T],
        output: &mut Vec<T>,
    ) {
        let n_ptxt = ptxt.len();
        let encrypted_counter = desc.permute(&Matrix::from(counter.to_vec()));
        output.extend(
            (Matrix::from(ptxt)
                + Matrix::from(
                    encrypted_counter
                        .into_iter()
                        .take(n_ptxt)
                        .collect::<Vec<T>>(),
                ))
            .into_iter()
            .map(|c| <T as RescueCipherArg>::reveal(c)),
        )
    }
    /// Encrypt the masked plaintext vector in Counter (CTR) mode.
    pub fn encrypt(&self, masked_plaintext: Vec<T>, nonce: T) -> Vec<T> {
        // According to https://crypto.stackexchange.com/questions/1666/can-i-safely-replace-xor-with-add-in-a-stream-cipher
        // we can mask `ptxt` by `desc.permute(counter)` via addition (as opposed to XORing)
        // without any loss of security.
        let plaintext = masked_plaintext;
        let n_blocks = plaintext.len().div_ceil(self.desc.m);
        let counter = RescueCipher::get_counter(nonce, n_blocks);

        let mut result = Vec::new();
        for i in 0..n_blocks {
            let cnt = self.desc.m * i;
            Self::encrypt_batch(
                &self.desc,
                &plaintext[cnt..(cnt + self.desc.m).min(plaintext.len())],
                &counter[cnt..cnt + self.desc.m],
                &mut result,
            )
        }
        result
    }

    fn decrypt_batch(
        desc: &RescueDesc<T, ArcisField>,
        ctxt: &[T],
        counter: &[T],
        output: &mut Vec<T>,
    ) {
        let n_ctxt = ctxt.len();
        let encrypted_counter = desc.permute(&Matrix::from(counter.to_vec()));
        output.extend(
            Matrix::from(ctxt)
                - Matrix::from(
                    encrypted_counter
                        .into_iter()
                        .take(n_ctxt)
                        .collect::<Vec<T>>(),
                ),
        )
    }

    /// Decrypt the ciphertext vector in Counter (CTR) mode.
    pub fn decrypt(&self, ciphertext: Vec<T>, nonce: T) -> Vec<T> {
        // According to https://crypto.stackexchange.com/questions/1666/can-i-safely-replace-xor-with-add-in-a-stream-cipher
        // we can unmask `ctxt` by `desc.permute(counter)` via subtraction (as opposed to
        // XORing) without any loss of security.
        let n_blocks = ciphertext.len().div_ceil(self.desc.m);
        let counter = RescueCipher::get_counter(nonce, n_blocks);

        let mut decrypted = Vec::new();
        for i in 0..n_blocks {
            let cnt = self.desc.m * i;
            Self::decrypt_batch(
                &self.desc,
                &ciphertext[cnt..(cnt + self.desc.m).min(ciphertext.len())],
                &counter[cnt..cnt + self.desc.m],
                &mut decrypted,
            );
        }
        decrypted
    }
}
