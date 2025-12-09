use crate::{
    core::{
        circuits::boolean::{
            boolean_array::BooleanArray,
            boolean_value::{Boolean, BooleanValue},
            byte::Byte,
        },
        global_value::value::FieldValue,
    },
    traits::{FromLeBits, FromLeBytes, GetBit, Random, Reveal, Select},
    utils::{
        elliptic_curve::{ProjectiveEdwardsPoint, F25519},
        field::BaseField,
        matrix::Matrix,
    },
};

pub const X25519_PRIVATE_KEY_COUNT: usize = 251;
pub const X25519_PUBLIC_KEY_COUNT: usize = 1;
pub const X25519_PUBLIC_KEY_BYTES_COUNT: usize = 32;
pub const RESCUE_KEY_COUNT: usize = 5;
pub const AES_128_KEY_COUNT: usize = 128;
pub const AES_192_KEY_COUNT: usize = 192;
pub const AES_256_KEY_COUNT: usize = 256;
pub const ED25519_SECRET_KEY_COUNT: usize = 256;
pub const ED25519_SIGNING_KEY_S_COUNT: usize = 1;
pub const ED25519_SIGNING_KEY_HASH_PREFIX_COUNT: usize = 256;
pub const ED25519_VERIFYING_KEY_COUNT: usize = 32;
pub const ELGAMAL_SECRET_KEY_COUNT: usize = 1;
pub const ELGAMAL_PUBKEY_COUNT: usize = 1;
pub const ELGAMAL_PUBKEY_BYTES_COUNT: usize = 32;

/// This is the x25519 public key obtained by a clamped multiplication between the 0-private key
/// and the generator G. It corresponds to 2^254 * G (hence the logarithm with respect to basis G is
/// 2^254 mod \ell).
pub const DEFAULT_MXE_X25519_PUBLIC_KEY: [u8; 32] = [
    0x2f, 0xe5, 0x7d, 0xa3, 0x47, 0xcd, 0x62, 0x43, 0x15, 0x28, 0xda, 0xac, 0x5f, 0xbb, 0x29, 0x7,
    0x30, 0xff, 0xf6, 0x84, 0xaf, 0xc4, 0xcf, 0xc2, 0xed, 0x90, 0x99, 0x5f, 0x58, 0xcb, 0x3b, 0x74,
];

/// The Arcis Rescue key type. A key is an array of length 5 of secret-shared
/// elements of the finite field with p = 2^255 - 19 elements.
/// The client rescue key is obtained as
/// key = rescue_prime_hash(GetSharedSecret(mxe_x25519_private_key, public_key)),
/// while the mxe rescue key corresponds to 5 randomly generated secret-shared
/// elements of the field with p elements.
#[derive(Copy, Clone)]
pub struct RescueKey<T: Clone + Copy + Random>([T; RESCUE_KEY_COUNT]);

impl<T: Clone + Copy + Random> RescueKey<T> {
    pub fn new_from_inner(a: [T; RESCUE_KEY_COUNT]) -> Self {
        Self(a)
    }

    pub fn inner(&self) -> [T; RESCUE_KEY_COUNT] {
        self.0
    }
}

impl<T: Clone + Copy + Random> Random for RescueKey<T> {
    fn random() -> Self {
        Self(
            (0..5)
                .map(|_| T::random())
                .collect::<Vec<T>>()
                .try_into()
                .unwrap_or_else(|v: Vec<T>| {
                    panic!("Expected a Vec of length 5 (found {})", v.len())
                }),
        )
    }
}

impl<T: Clone + Copy + Random> From<RescueKey<T>> for Matrix<T> {
    fn from(key: RescueKey<T>) -> Self {
        Matrix::from(key.0.to_vec())
    }
}

macro_rules! impl_aes_key {
    ($t: ident, $byte_len:expr) => {
        /// The Arcis AES key type.
        #[derive(Clone)]
        pub struct $t<B: Boolean>([Byte<B>; $byte_len]);

        impl<B: Boolean> $t<B> {
            pub fn new_from_inner(a: [Byte<B>; $byte_len]) -> Self {
                Self(a)
            }

            pub fn inner(&self) -> [Byte<B>; $byte_len] {
                self.0
            }
        }

        impl<B: Boolean> Random for $t<B> {
            fn random() -> Self {
                Self(
                    (0..$byte_len)
                        .map(|_| Byte::<B>::random())
                        .collect::<Vec<Byte<B>>>()
                        .try_into()
                        .unwrap_or_else(|v: Vec<Byte<B>>| {
                            panic!("Expected a Vec of length {} (found {})", $byte_len, v.len())
                        }),
                )
            }
        }

        impl $t<BooleanValue> {
            pub fn compress(&self) -> [FieldValue<BaseField>; ($byte_len as usize).div_ceil(16)] {
                self.0
                    .chunks(16)
                    .map(|bytes| {
                        FieldValue::<BaseField>::from_le_bits(
                            bytes
                                .into_iter()
                                .flat_map(|byte| byte.to_vec())
                                .collect::<Vec<BooleanValue>>(),
                            false,
                        )
                    })
                    .collect::<Vec<FieldValue<BaseField>>>()
                    .try_into()
                    .unwrap_or_else(|v: Vec<FieldValue<BaseField>>| {
                        panic!(
                            "Expected a Vec of length {} (found {})",
                            ($byte_len + 15) / 16,
                            v.len()
                        )
                    })
            }
        }
    };
}

impl_aes_key!(AES128Key, 16);
impl_aes_key!(AES192Key, 24);
impl_aes_key!(AES256Key, 32);

/// The Arcis private key type. A x25519 private key is a random element of the
/// finite field with ell = 2^252 + 27742317777372353535851937790883648493 elements.
/// In practice, one would generate the private key as 32 random bytes and then perform
/// a clamping operation (see e.g. [curve25519-dalek](https://github.com/dalek-cryptography/curve25519-dalek/blob/main/curve25519-dalek/src/scalar.rs#L1386) or [noble-curves](https://github.com/paulmillr/noble-curves/blob/main/src/ed25519.ts#L63))
/// which essentially results in a key with 251 random bits. For that reason we define the Arcis
/// private key as 251 secret-shared random bits.
#[derive(Copy, Clone)]
pub struct X25519PrivateKey<B: Boolean>([B; X25519_PRIVATE_KEY_COUNT]);

impl<B: Boolean> X25519PrivateKey<B> {
    pub fn new_from_inner(u: [B; X25519_PRIVATE_KEY_COUNT]) -> Self {
        Self(u)
    }
    pub fn inner(&self) -> [B; X25519_PRIVATE_KEY_COUNT] {
        self.0
    }
}

impl<B: Boolean> Random for X25519PrivateKey<B> {
    fn random() -> Self {
        Self(
            (0..X25519_PRIVATE_KEY_COUNT)
                .map(|_| B::random())
                .collect::<Vec<B>>()
                .try_into()
                .unwrap_or_else(|v: Vec<B>| {
                    panic!("Expected a Vec of length 251 (found {})", v.len())
                }),
        )
    }
}

impl FromLeBytes for X25519PrivateKey<bool> {
    fn from_le_bytes(bytes: [u8; 32]) -> Self {
        let bits = bytes
            .into_iter()
            .flat_map(|byte| Byte::from(byte).to_vec())
            .collect::<Vec<bool>>();
        // the Arcis Private Key are simply the bits 3..254 of the 32-byte random private key
        X25519PrivateKey::new_from_inner(bits[3..254].to_vec().try_into().unwrap_or_else(
            |v: Vec<bool>| {
                panic!(
                    "Expected a Vec of length {} (found {})",
                    X25519_PRIVATE_KEY_COUNT,
                    v.len()
                )
            },
        ))
    }
}

impl<const N: usize> From<X25519PrivateKey<BooleanValue>> for X25519PrivateKey<BooleanArray<N>> {
    fn from(value: X25519PrivateKey<BooleanValue>) -> Self {
        Self(
            value
                .inner()
                .into_iter()
                .map(BooleanArray::from)
                .collect::<Vec<BooleanArray<N>>>()
                .try_into()
                .unwrap_or_else(|v: Vec<BooleanArray<N>>| {
                    panic!("Expected a Vec of length 251 (found {})", v.len())
                }),
        )
    }
}

/// The Arcis public key type. A public key is a public (i.e., not secret-shared)
/// element of the finite field with p = 2^255 - 19 elements.
#[derive(Copy, Clone)]
pub struct X25519PublicKey<T: F25519>(T);

impl<T: F25519> X25519PublicKey<T> {
    pub fn new_from_inner(u: T) -> Self {
        Self(u)
    }
    pub fn inner(&self) -> T {
        self.0
    }

    #[allow(non_snake_case)]
    pub fn get_public_key<B: Boolean + Select<T, T, T>>(
        private_key: X25519PrivateKey<B>,
    ) -> X25519PublicKey<T>
    where
        T: GetBit<Output = B>,
    {
        // generator of the cyclic subgroup of large prime order
        let G = ProjectiveEdwardsPoint::<T>::generator();
        // Q: is revealing the projective public key revealing more about the
        // private key than revealing the affine public key?
        let public_key = G.mul_clamped(private_key).to_affine().reveal();
        X25519PublicKey::new_from_inner(public_key.to_montgomery().0)
    }
}

impl<T: F25519 + FromLeBytes> Default for X25519PublicKey<T> {
    fn default() -> Self {
        Self(T::from_le_bytes(DEFAULT_MXE_X25519_PUBLIC_KEY))
    }
}

// Randomly generated private key (consisting of 32 random bytes).
pub(crate) const MXE_X25519_PRIVATE_KEY: [u8; 32] = [
    198, 115, 252, 8, 36, 188, 14, 191, 134, 106, 91, 91, 255, 99, 166, 87, 194, 246, 162, 190,
    223, 44, 53, 49, 236, 108, 155, 138, 114, 200, 156, 168,
];

// Five randomly generated elements of the base field.
pub(crate) const MXE_RESCUE_KEY: [[u8; 32]; 5] = [
    [
        124, 219, 118, 100, 151, 174, 173, 201, 180, 159, 95, 202, 109, 154, 90, 104, 99, 221, 206,
        79, 44, 221, 182, 198, 143, 180, 180, 121, 78, 223, 238, 12,
    ],
    [
        158, 10, 32, 122, 234, 85, 113, 2, 69, 115, 151, 149, 163, 189, 216, 108, 160, 21, 118,
        154, 185, 199, 198, 251, 142, 193, 168, 98, 218, 59, 20, 9,
    ],
    [
        45, 115, 67, 23, 196, 46, 150, 202, 33, 22, 44, 144, 204, 34, 166, 30, 183, 63, 38, 213,
        166, 150, 234, 191, 201, 13, 79, 86, 171, 100, 140, 15,
    ],
    [
        209, 1, 108, 251, 175, 105, 199, 246, 83, 186, 72, 0, 15, 236, 105, 110, 5, 109, 41, 216,
        148, 98, 208, 128, 32, 47, 224, 93, 90, 176, 33, 2,
    ],
    [
        179, 142, 132, 221, 113, 147, 206, 83, 22, 121, 245, 155, 239, 204, 18, 158, 119, 190, 54,
        17, 28, 17, 247, 191, 151, 147, 118, 151, 38, 169, 21, 4,
    ],
];

// 16 randomly generated bytes.
pub(crate) const MXE_AES128_KEY: [u8; 16] = [
    124, 219, 118, 100, 151, 174, 173, 201, 180, 159, 95, 202, 109, 154, 90, 104,
];

// 24 randomly generated bytes.
pub(crate) const MXE_AES192_KEY: [u8; 24] = [
    159, 234, 203, 164, 191, 151, 2, 150, 165, 97, 217, 48, 4, 227, 91, 13, 244, 2, 222, 234, 226,
    187, 253, 127,
];

// 32 randomly generated bytes.
pub(crate) const MXE_AES256_KEY: [u8; 32] = [
    196, 120, 191, 34, 144, 89, 36, 185, 242, 159, 162, 158, 170, 37, 234, 191, 33, 141, 52, 147,
    253, 3, 58, 49, 169, 146, 53, 185, 1, 55, 60, 87,
];

// 32 randomly generated bytes.
pub(crate) const MXE_ED25519_SECRET_KEY: [u8; 32] = [
    13, 192, 52, 244, 242, 224, 239, 161, 194, 4, 155, 74, 60, 148, 207, 43, 188, 194, 251, 154,
    142, 189, 227, 93, 25, 249, 65, 205, 121, 53, 203, 22,
];

// Signing key s derived from MXE_ED25519_SECRET_KEY.
pub(crate) const MXE_ED25519_SIGNING_KEY_S: [u8; 32] = [
    60, 248, 182, 157, 91, 202, 9, 247, 187, 176, 179, 140, 115, 51, 98, 253, 44, 82, 56, 212, 19,
    155, 154, 68, 254, 17, 132, 223, 74, 130, 165, 12,
];

// Signing key hash-prefix derived from MXE_ED25519_SECRET_KEY.
pub(crate) const MXE_ED25519_SIGNING_KEY_HASH_PREFIX: [u8; 32] = [
    217, 141, 36, 192, 41, 135, 248, 83, 212, 208, 84, 27, 188, 50, 69, 245, 68, 207, 121, 207, 6,
    115, 30, 27, 94, 187, 91, 113, 18, 219, 27, 64,
];

// Verifying key derived from MXE_ED25519_SECRET_KEY.
pub(crate) const MXE_ED25519_VERIFYING_KEY: [u8; 32] = [
    14, 32, 126, 133, 202, 216, 28, 182, 228, 95, 141, 94, 34, 155, 36, 238, 53, 102, 82, 241, 81,
    180, 136, 239, 169, 22, 226, 133, 195, 171, 252, 7,
];

// Randomly generated element of the scalar field.
pub(crate) const MXE_ELGAMAL_SECRET_KEY: [u8; 32] = [
    57, 71, 187, 92, 7, 239, 222, 40, 252, 52, 135, 191, 198, 199, 173, 77, 31, 119, 254, 244, 152,
    71, 131, 255, 183, 183, 182, 191, 87, 99, 182, 3,
];

// Public key derived from MXE_ELGAMAL_SECRET_KEY, stored as CompressedRistretto.
pub(crate) const MXE_ELGAMAL_PUBKEY: [u8; 32] = [
    168, 163, 137, 87, 0, 80, 192, 23, 16, 133, 172, 238, 187, 164, 133, 148, 115, 126, 183, 16,
    220, 95, 125, 82, 16, 175, 99, 114, 226, 131, 197, 111,
];
