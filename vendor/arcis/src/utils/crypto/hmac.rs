use crate::{
    core::circuits::boolean::{
        boolean_value::Boolean,
        byte::Byte,
        sha3::{SHA3_256, SHA3_512},
    },
    traits::FromLeBytes,
    utils::crypto::{rescue_desc::RescueArg, rescue_prime_hash::RescuePrimeHash},
    ArcisField,
};
use ff::Field;

pub trait HMAC<T> {
    fn digest(&self, key: Vec<T>, message: Vec<T>) -> Vec<T>;
}

/// The Arcis HMAC-Rescue-Prime function.
#[derive(Debug)]
#[allow(non_camel_case_types)]
pub struct HMAC_RescuePrime<T: RescueArg<ArcisField>> {
    pub hasher: RescuePrimeHash<T>,
}

impl<T: RescueArg<ArcisField>> HMAC_RescuePrime<T> {
    pub fn new() -> Self {
        Self {
            hasher: RescuePrimeHash::new(),
        }
    }
}

impl<T: RescueArg<ArcisField>> HMAC<T> for HMAC_RescuePrime<T> {
    fn digest(&self, mut key: Vec<T>, mut message: Vec<T>) -> Vec<T> {
        // We follow https://datatracker.ietf.org/doc/html/rfc2104, though since Rescue-Prime is not based
        // on the Merkle-Damgard construction we cannot have an exact anology between the
        // parameters. For our purpose, we set B = L = hasher.rate.
        // Note: since Rescue-Prime is based on the sponge construction, the above mentioned HMAC
        // could be replaced by the simpler keyed hash function hasher.digest(key || message),
        // see e.g. https://keccak.team/files/SpongeFunctions.pdf (Appendix B) or
        // https://keccak.team/keccak_strengths.html.
        // TODO: we can decide later if we want to go with the simpler MAC or not.
        if key.len() > self.hasher.rate {
            panic!("length of key is supposed to be at most the hash function's rate (found {} and {})", key.len(), self.hasher.rate);
        }
        let ipad = T::from(ArcisField::from_le_bytes([0x36; 32]));
        let opad = T::from(ArcisField::from_le_bytes([0x5c; 32]));
        // the key is first extended to length B
        key.append(&mut vec![
            T::from(ArcisField::ZERO);
            self.hasher.rate - key.len()
        ]);
        // inner padding
        let mut key_plus_ipad = key.iter().map(|k| *k + ipad).collect::<Vec<T>>();
        key_plus_ipad.append(&mut message);
        let mut inner_digest = self.hasher.digest(key_plus_ipad).to_vec();
        // outer padding
        let mut key_plus_opad = key.iter().map(|k| *k + opad).collect::<Vec<T>>();
        key_plus_opad.append(&mut inner_digest);
        self.hasher.digest(key_plus_opad)
    }
}

impl<T: RescueArg<ArcisField>> Default for HMAC_RescuePrime<T> {
    fn default() -> Self {
        Self::new()
    }
}

macro_rules! impl_hmac_sha3 {
    ($t: ident, $hasher: ident) => {
        /// The Arcis HMAC-SHA3 function.
        #[derive(Clone, Debug)]
        #[allow(non_camel_case_types)]
        pub struct $t {
            pub hasher: $hasher,
        }

        impl $t {
            pub fn new() -> Self {
                Self { hasher: $hasher::new() }
            }
        }

        impl<B: Boolean> HMAC<Byte<B>> for $t {
            fn digest(&self, mut key: Vec<Byte<B>>, mut message: Vec<Byte<B>>) -> Vec<Byte<B>> {
                // for our purpose, B = hasher.rate_in_bytes and L = byte-length of the digest
                if key.len() > self.hasher.rate_in_bytes() {
                    panic!("length of key is supposed to be at most the hash function's rate in bytes (found {} and {})", key.len(), self.hasher.rate_in_bytes());
                }
                let ipad = Byte::from(0x36);
                let opad = Byte::from(0x5C);
                // the key is first extended to length B
                key.append(&mut vec![
                    Byte::from(0u8);
                    self.hasher.rate_in_bytes() - key.len()
                ]);
                // inner padding
                let mut key_xor_ipad = key.iter().map(|k| *k ^ ipad).collect::<Vec<Byte<B>>>();
                key_xor_ipad.append(&mut message);
                let mut inner_digest = self.hasher.digest(key_xor_ipad).to_vec();
                // outer padding
                let mut key_xor_opad = key.iter().map(|k| *k ^ opad).collect::<Vec<Byte<B>>>();
                key_xor_opad.append(&mut inner_digest);
                self.hasher.digest(key_xor_opad).to_vec()
            }
        }

        impl Default for $t {
            fn default() -> Self {
                Self::new()
            }
        }
    };
}

impl_hmac_sha3!(HMAC_Sha3_256, SHA3_256);
impl_hmac_sha3!(HMAC_Sha3_512, SHA3_512);
