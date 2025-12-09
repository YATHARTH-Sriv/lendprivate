use crate::{
    core::{
        circuits::boolean::{
            aes::{AES128, AES192, AES256},
            boolean_value::Boolean,
            byte::Byte,
        },
        expressions::{
            circuit::{BaseCircuitId::GetSharedSecret, CircuitArg},
            expr::Expr,
            other_expr::OtherExpr,
        },
        mxe_input::{MxeBaseInput, MxeInput},
    },
    traits::{Reveal, ToLeBytes},
    utils::{
        crypto::{
            hkdf::{HKDF_Sha3_256, HKDF},
            key::{
                AES128Key,
                AES192Key,
                AES256Key,
                X25519PublicKey,
                MXE_AES128_KEY,
                MXE_AES192_KEY,
                MXE_AES256_KEY,
            },
        },
        elliptic_curve::F25519,
    },
    ArcisValue,
};

macro_rules! impl_aes_cipher {
    ($t: ident, $block_cipher: ident, $key: ident, $mxe_key: ident, $key_len:expr) => {
        /// The Arcis AES cipher. We use it in Counter (CTR) mode, see
        /// https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38a.pdf (Section 6.5).
        #[allow(dead_code)]
        pub struct $t<B: Boolean> {
            block_cipher: $block_cipher<B>,
        }

        impl<B: Boolean> $t<B> {
            fn new(key: $key<B>) -> Self {
                Self {
                    block_cipher: $block_cipher::new(key),
                }
            }

            fn get_client_aes_key<
                T: F25519 + CircuitArg + ToLeBytes<BooleanOutput = B> + Copy + From<ArcisValue>,
            >(
                key: X25519PublicKey<T>,
            ) -> $key<B> {
                let mut inps = (0..251)
                    .map(|i| {
                        T::from(ArcisValue::from_expr(Expr::Other(OtherExpr::MxeKey(
                            MxeInput::BaseOnly(MxeBaseInput::X25519PrivateKey(i)),
                        ))))
                    })
                    .collect::<Vec<T>>();
                inps.push(key.inner());
                let shared_secret = GetSharedSecret.apply(inps)[0];
                let hkdf = HKDF_Sha3_256::new();
                let shared_secret_bytes = shared_secret.to_le_bytes().to_vec();
                $key::new_from_inner(hkdf.okm(Vec::new(), shared_secret_bytes, Vec::new()))
            }

            pub fn new_with_client<
                T: F25519 + CircuitArg + ToLeBytes<BooleanOutput = B> + Copy + From<ArcisValue>,
            >(
                public_key: X25519PublicKey<T>,
            ) -> Self {
                let key = Self::get_client_aes_key(public_key);
                Self::new(key)
            }

            fn get_mxe_aes_key() -> $key<B> {
                $key::new_from_inner(
                    $mxe_key
                        .iter()
                        .map(|byte| Byte::from(*byte))
                        .collect::<Vec<Byte<B>>>()
                        .try_into()
                        .unwrap_or_else(|v: Vec<Byte<B>>| {
                            panic!("Expected a Vec of length {} (found {})", $key_len, v.len())
                        }),
                )
            }

            pub fn new_for_mxe() -> Self {
                let key = Self::get_mxe_aes_key();
                Self::new(key)
            }

            fn encrypt_batch(
                block_cipher: &$block_cipher<B>,
                ptxt: &[Byte<B>],
                counter: [Byte<B>; 16],
                output: &mut Vec<Byte<B>>,
                reveal_output: bool,
            ) {
                let encrypted_counter = block_cipher
                    .encrypt_block(counter)
                    .into_iter()
                    .take(ptxt.len())
                    .collect::<Vec<Byte<B>>>();
                output.extend(
                    ptxt.iter()
                        .zip(encrypted_counter)
                        .map(|(p, e)| {
                            let encrypted = *p ^ e;
                            if reveal_output {
                                encrypted.reveal()
                            } else {
                                encrypted
                            }
                        })
                        .collect::<Vec<Byte<B>>>(),
                )
            }

            /// Encrypt the masked plaintext vector in Counter (CTR) mode.
            pub fn encrypt(
                &self,
                masked_plaintext: Vec<Byte<B>>,
                nonce: [Byte<B>; 8],
            ) -> Vec<Byte<B>> {
                let mut result = Vec::new();
                masked_plaintext
                    .chunks(16)
                    .enumerate()
                    .for_each(|(i, chunk)| {
                        // we follow https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38a.pdf
                        // (Appendix B.2, second approach)
                        let mut counter = nonce.to_vec();
                        // the counter is nonce | index_bytes, with index_bytes being the big-endian
                        // encoding of i
                        let mut index_bytes = i
                            .to_be_bytes()
                            .into_iter()
                            .map(Byte::from)
                            .collect::<Vec<Byte<B>>>();
                        counter.append(&mut index_bytes);
                        Self::encrypt_batch(
                            &self.block_cipher,
                            chunk,
                            counter.try_into().unwrap_or_else(|v: Vec<Byte<B>>| {
                                panic!("Expected a Vec of length 16 (found {})", v.len())
                            }),
                            &mut result,
                            true,
                        )
                    });

                result
            }

            /// Decrypt the ciphertext vector in Counter (CTR) mode.
            pub fn decrypt(&self, ciphertext: Vec<Byte<B>>, nonce: [Byte<B>; 8]) -> Vec<Byte<B>> {
                let mut result = Vec::new();
                ciphertext.chunks(16).enumerate().for_each(|(i, chunk)| {
                    // we follow https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38a.pdf
                    // (Appendix B.2, second approach)
                    let mut counter = nonce.to_vec();
                    // the counter is nonce | index_bytes, with index_bytes being the big-endian
                    // encoding of i
                    let mut index_bytes = i
                        .to_be_bytes()
                        .into_iter()
                        .map(Byte::from)
                        .collect::<Vec<Byte<B>>>();
                    counter.append(&mut index_bytes);
                    Self::encrypt_batch(
                        &self.block_cipher,
                        chunk,
                        counter.try_into().unwrap_or_else(|v: Vec<Byte<B>>| {
                            panic!("Expected a Vec of length 16 (found {})", v.len())
                        }),
                        &mut result,
                        false,
                    )
                });

                result
            }
        }
    };
}

impl_aes_cipher!(AES128Cipher, AES128, AES128Key, MXE_AES128_KEY, 16);
impl_aes_cipher!(AES192Cipher, AES192, AES192Key, MXE_AES192_KEY, 24);
impl_aes_cipher!(AES256Cipher, AES256, AES256Key, MXE_AES256_KEY, 32);
