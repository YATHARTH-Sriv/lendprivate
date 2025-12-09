use crate::{
    utils::{
        crypto::rescue_desc::{RescueArg, RescueDesc},
        matrix::Matrix,
    },
    ArcisField,
};
use ff::Field;
use std::ops::IndexMut;

/// The Arcis Rescue-Prime hash funtion. This is an MPC implementation of the Rescue-Prime hash function, see https://eprint.iacr.org/2020/1143.pdf.
/// We use it with fixed m = 6 and capacity = 1, hence rate = 5. According to Section 2.2, this
/// offers ArcisField::NUM_BITS / 2 bits of security against collision, preimage and second-preimage
/// attacks.
#[derive(Debug)]
pub struct RescuePrimeHash<T: RescueArg<ArcisField>> {
    desc: RescueDesc<T, ArcisField>,
    pub rate: usize,
}

impl<T: RescueArg<ArcisField>> RescuePrimeHash<T> {
    pub fn new() -> Self {
        RescuePrimeHash {
            desc: RescueDesc::new_hash_desc(6, 1),
            rate: 6 - 1,
        }
    }

    // This is Algorithm 1 from https://eprint.iacr.org/2020/1143.pdf, though with the padding (see Algorithm 2).
    // The hash function outputs self.rate elements.
    pub fn digest(&self, mut message: Vec<T>) -> Vec<T> {
        message.push(T::from(ArcisField::ONE));
        if message.len() % self.rate != 0 {
            message.append(&mut vec![
                T::from(ArcisField::ZERO);
                self.rate - (message.len() % self.rate)
            ]);
        }
        let mut state = Matrix::new((self.desc.m, 1), T::from(ArcisField::ZERO));
        message.chunks(self.rate).for_each(|chunk| {
            chunk.iter().copied().enumerate().for_each(|(i, s)| {
                *state.index_mut((i, 0)) = *state.index_mut((i, 0)) + s;
            });
            state = self.desc.permute(&state);
        });

        state.into_iter().take(self.rate).collect::<Vec<T>>()
    }
}

impl<T: RescueArg<ArcisField>> Default for RescuePrimeHash<T> {
    fn default() -> Self {
        Self::new()
    }
}
