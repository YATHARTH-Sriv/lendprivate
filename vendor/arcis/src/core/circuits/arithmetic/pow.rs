use crate::{
    core::{
        actually_used_field::ActuallyUsedField,
        bounds::FieldBounds,
        circuits::traits::arithmetic_circuit::ArithmeticCircuit,
        expressions::{expr::EvalFailure, field_expr::FieldExpr},
        global_value::value::FieldValue,
    },
    traits::{Invert, Pow, Reveal},
    utils::{number::Number, used_field::UsedField},
};
use std::ops::Mul;

/// Pow by a constant.
#[derive(Clone, Debug)]
pub struct PowCircuit {
    pub exponent: Number,
}

pub fn smart_pow<T: Mul<T, Output = T> + Clone + From<i32>>(a: T, b: &Number) -> T {
    assert!(*b > 0);
    let pows: Vec<T> = (0..b.bits())
        .scan(a.clone(), |c, _| {
            let res = Some(c.clone());
            *c = (c.clone()) * (c.clone());
            res
        })
        .collect();
    let mut res = T::from(1);
    for (i, pow) in pows.into_iter().enumerate() {
        if b.bit(i) {
            res = res * pow;
        }
    }
    res
}

impl PowCircuit {
    #[allow(unused)]
    pub fn new(exponent: Number) -> Self {
        Self { exponent }
    }
}

impl<F: UsedField> ArithmeticCircuit<F> for PowCircuit {
    fn eval(&self, x: Vec<F>) -> Result<Vec<F>, EvalFailure> {
        Ok(x.into_iter().map(|val| val.pow(&self.exponent)).collect())
    }

    fn bounds(&self, bounds: Vec<FieldBounds<F>>) -> Vec<FieldBounds<F>> {
        bounds
            .into_iter()
            .map(|bound| {
                if self.exponent == 0 {
                    FieldBounds::new(F::ONE, F::ONE)
                } else {
                    smart_pow(bound, &self.exponent)
                }
            })
            .collect()
    }

    fn run(&self, vals: Vec<FieldValue<F>>) -> Vec<FieldValue<F>>
    where
        F: ActuallyUsedField,
    {
        assert!(vals.len() == 1);
        let pow = if self.exponent == 0 {
            FieldValue::<F>::from(1)
        } else if vals[0].is_plaintext() {
            FieldValue::<F>::new(FieldExpr::Pow(vals[0], self.exponent.clone()))
        } else if self.exponent == F::get_alpha_inverse() {
            // We compute x^alpha_inverse as follows:
            // 1. generate a random lambda and compute lambda^-(alpha_inverse^-1) = lambda^-alpha
            // 2. compute z = x * lambda^-alpha and open z
            // 3. compute z^alpha_inverse = x^alpha_inverse * lambda^-1
            // 4. return z^alpha_inverse * lambda = x^alpha_inverse

            // 1.
            let lambda = FieldValue::<F>::random();
            // In order to compute lambda^-alpha we first compute lambda^-1,
            // which we then raise to the power alpha.
            let lambda_inv = lambda.invert();
            let lambda_pow_neg_alpha = smart_pow(lambda_inv, &F::get_alpha());

            // 2. multiplicatively mask x
            let z = (vals[0] * lambda_pow_neg_alpha).reveal();

            // 3. compute pow on the public value z
            let z_pow_alpha_inverse =
                FieldValue::<F>::new(FieldExpr::Pow(z, F::get_alpha_inverse()));

            // 4. unmask
            z_pow_alpha_inverse * lambda
        } else if self.exponent == (F::modulus() - 1) / 2 {
            // We compute x^(p-1)/2 as follows:
            // 1. generate a random lambda and compute lambda^(p-1)/2
            // 2. compute z = x * lambda and open z
            // 3. compute z^(p-1)/2 = x^(p-1)/2 * lambda^(p-1)/2
            // 4. return z^(p-1)/2 * lambda^(p-1)/2 = x^(p-1)/2

            // 1.
            let lambda = FieldValue::<F>::random();
            let lambda_pow_exponent = smart_pow(lambda, &self.exponent);

            // 2. multiplicatively mask x
            let z = (vals[0] * lambda).reveal();

            // 3. compute pow on the public value z
            let z_pow_exponent = FieldValue::<F>::new(FieldExpr::Pow(z, self.exponent.clone()));

            // 4. unmask
            z_pow_exponent * lambda_pow_exponent
        } else {
            smart_pow(vals[0], &self.exponent)
        };
        vec![pow]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        core::circuits::traits::arithmetic_circuit::tests::TestedArithmeticCircuit,
        ArcisField,
    };
    use num_traits::ToPrimitive;
    use rand::Rng;
    use std::marker::PhantomData;

    #[test]
    fn test_smart_pow() {
        let alpha = 5usize;
        let alpha_number = Number::from(alpha);
        for number in [Number::from(-1), 5.into(), (-3).into()] {
            let tested = smart_pow(number.clone(), &alpha_number);
            let expected = {
                let mut res = Number::from(1);
                for _ in 0..alpha {
                    res = res * &number
                }
                res
            };

            assert_eq!(tested, expected);
        }
    }

    impl<F: ActuallyUsedField> TestedArithmeticCircuit<F> for PowCircuit {
        fn gen_desc<R: Rng + ?Sized>(rng: &mut R) -> Self {
            // Often try the special case alpha == 0.
            if rng.gen_bool(0.25) {
                return Self::new(0.into());
            }
            let r = rng.next_u64() % 4;
            match r {
                0 => Self::new((rng.next_u64() % 256).into()),
                1 => Self::new(F::get_alpha_inverse()),
                2 => Self::new((F::modulus() - 1) / 2),
                _ => Self::new(rng.next_u64().into()),
            }
        }

        fn gen_n_inputs<R: Rng + ?Sized>(&self, _rng: &mut R) -> usize {
            1
        }

        fn extra_checks(&self, inputs: Vec<F>, outputs: Vec<F>) {
            assert_eq!(inputs.len(), outputs.len());
            inputs.into_iter().zip(outputs).for_each(|(input, output)| {
                if self.exponent == 0 {
                    assert_eq!(output, F::ONE);
                } else if let Some(n) = self.exponent.to_u8() {
                    let mut res = input;
                    for _ in 1..n {
                        res *= input
                    }
                    assert_eq!(output, res);
                }
            })
        }
    }
    #[test]
    fn tested() {
        PowCircuit::test_with_marker(64, 4, PhantomData::<ArcisField>)
    }
}
