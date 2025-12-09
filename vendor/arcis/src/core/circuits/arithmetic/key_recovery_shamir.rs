use crate::{
    core::{
        actually_used_field::ActuallyUsedField,
        bounds::FieldBounds,
        circuits::{
            boolean::boolean_value::{Boolean, BooleanValue},
            traits::arithmetic_circuit::ArithmeticCircuit,
        },
        expressions::expr::EvalFailure,
        global_value::value::FieldValue,
    },
    traits::{GreaterThan, Invert, Random},
    utils::number::Number,
};
use rand::{seq::SliceRandom, thread_rng};
use std::ops::{Add, AddAssign, Mul, MulAssign};

#[derive(Clone, Debug, Default)]
pub struct KeyRecoveryShamirInit;

impl KeyRecoveryShamirInit {
    /// Shamir secret-shares the value val as the constant term of a polynomial
    /// of degree deg and evaluates at the points 1, .., n (inclusive).
    /// The remaining N - n secret-shares are set to 0.
    pub fn shamir_secret_share<
        const N: usize,
        B: Boolean,
        T: Random
            + Mul<T, Output = T>
            + MulAssign<T>
            + AddAssign<T>
            + GreaterThan<T, Output = B>
            + From<B>
            + From<usize>
            + Copy,
    >(
        val: T,
        deg: T,
        n: T,
    ) -> [T; N] {
        let mut coeffs = vec![val];
        coeffs.append(&mut (0..N - 1).map(|_| T::random()).collect::<Vec<T>>());
        (1..N + 1)
            .map(|i| {
                let mut res = T::from(0);
                // it is important to set pow = 0 as soon as i > n
                // otherwise, whoever gets to decrypt sufficiently many of
                // these secret-shares will be able to recover the key
                let mut pow = T::from(T::from(i).le(n));
                coeffs.iter().enumerate().for_each(|(j, c)| {
                    res += pow * *c * T::from(T::from(j).le(deg));
                    pow *= T::from(i);
                });
                res
            })
            .collect::<Vec<T>>()
            .try_into()
            .unwrap_or_else(|v: Vec<T>| {
                panic!("Expected a Vec of length {} (found {})", N, v.len())
            })
    }
}

#[derive(Clone, Debug, Default)]
pub struct KeyRecoveryShamirFinal;

impl KeyRecoveryShamirFinal {
    pub fn lagrange_interpolate_at_zero<
        const N: usize,
        T: Mul<T, Output = T> + Add<T, Output = T> + From<usize> + Copy,
    >(
        inps: [(T, T); N],
    ) -> T {
        inps.into_iter()
            .fold(T::from(0), |acc, (poly, y)| acc + y * poly)
    }
}

#[derive(Clone, Debug)]
#[allow(dead_code)]
struct TestKeyRecovery {
    deg: usize,
    n: usize,
}

impl TestKeyRecovery {
    #[allow(dead_code)]
    pub fn new(deg: usize, n: usize) -> Self {
        Self { deg, n }
    }
}

const N: usize = 100;

impl<F: ActuallyUsedField> ArithmeticCircuit<F> for TestKeyRecovery {
    fn eval(&self, x: Vec<F>) -> Result<Vec<F>, EvalFailure> {
        if x.len() != 1 {
            panic!("expected input of length 1 (found {})", x.len());
        }
        if self.n > N {
            return EvalFailure::err_ub("n too large");
        }
        Ok(x)
    }

    fn bounds(&self, _bounds: Vec<FieldBounds<F>>) -> Vec<FieldBounds<F>> {
        vec![FieldBounds::All]
    }

    fn run(&self, vals: Vec<FieldValue<F>>) -> Vec<FieldValue<F>>
    where
        F: ActuallyUsedField,
    {
        // computed by the source MXE M (we omit the encryption)
        let all_secret_shares =
            KeyRecoveryShamirInit::shamir_secret_share::<N, BooleanValue, FieldValue<F>>(
                vals[0],
                FieldValue::<F>::from(self.deg),
                FieldValue::<F>::from(self.n),
            );

        // computed by the program/nodes of M and put on chain
        let mut secret_shares = all_secret_shares
            .into_iter()
            .take(self.n)
            .enumerate()
            .map(|(i, secret_share)| (i + 1, secret_share))
            .collect::<Vec<(usize, FieldValue<F>)>>();

        // simulates a random subset of deg + 1 shares for the recovery
        // these are authenticated via zkps and put on chain
        let mut rng = thread_rng();
        secret_shares.shuffle(&mut rng);
        let secret_shares = secret_shares
            .into_iter()
            .take(self.deg + 1)
            .collect::<Vec<(usize, FieldValue<F>)>>();

        // computed by the program/nodes of the target MXE M'
        let (xs, mut ys): (Vec<usize>, Vec<FieldValue<F>>) = secret_shares.iter().copied().unzip();
        let mut lagrange_basis_polynomials = xs
            .iter()
            .copied()
            .map(|x| {
                let num = xs
                    .iter()
                    .copied()
                    .filter(|val| *val != x)
                    .map(|val| -Number::from(val))
                    .reduce(|a, b| a * b)
                    .unwrap();
                let denom = xs
                    .iter()
                    .copied()
                    .filter(|val| *val != x)
                    .map(|val| Number::from(x) - Number::from(val))
                    .reduce(|a, b| a * b)
                    .unwrap();
                FieldValue::from(F::from(num) * F::from(denom).invert())
            })
            .collect::<Vec<FieldValue<F>>>();
        lagrange_basis_polynomials.append(&mut vec![FieldValue::<F>::from(0); N - (self.deg + 1)]);
        ys.append(&mut vec![FieldValue::<F>::from(0); N - (self.deg + 1)]);

        // computed by M' (we omit the decryption)
        vec![KeyRecoveryShamirFinal::lagrange_interpolate_at_zero::<
            N,
            FieldValue<F>,
        >(
            lagrange_basis_polynomials
                .into_iter()
                .zip(ys)
                .collect::<Vec<(FieldValue<F>, FieldValue<F>)>>()
                .try_into()
                .unwrap_or_else(|v: Vec<(FieldValue<F>, FieldValue<F>)>| {
                    panic!("Expected a Vec of length {} (found {})", N, v.len())
                }),
        )]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        core::circuits::traits::arithmetic_circuit::tests::TestedArithmeticCircuit,
        ArcisField,
    };
    use rand::Rng;

    impl TestedArithmeticCircuit<ArcisField> for TestKeyRecovery {
        fn gen_desc<R: Rng + ?Sized>(rng: &mut R) -> Self {
            let mut deg = 3;
            while rng.gen_bool(0.75) {
                deg += 1;
            }
            let mut n = deg + 1;
            while rng.gen_bool(0.75) {
                n += 1;
            }
            Self::new(deg as usize, n as usize)
        }

        fn gen_n_inputs<R: Rng + ?Sized>(&self, _rng: &mut R) -> usize {
            1
        }
    }

    #[test]
    fn tested_recovery() {
        TestKeyRecovery::test(2, 1)
    }
}
