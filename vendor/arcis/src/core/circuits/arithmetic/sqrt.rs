use crate::{
    core::{
        actually_used_field::ActuallyUsedField,
        bounds::FieldBounds,
        circuits::{
            arithmetic::smart_pow,
            boolean::boolean_value::BooleanValue,
            traits::arithmetic_circuit::ArithmeticCircuit,
        },
        expressions::expr::EvalFailure,
        global_value::value::FieldValue,
    },
    traits::{GetBit, Pow, Select},
    utils::number::Number,
};
use std::ops::{Add, Mul, Sub};

/// Compute the square-root of the finite field element. Return 0 for quadratic non-residues.
#[derive(Clone, Debug)]
pub struct SqrtCircuit;

// TODO: add a flag that allows to avoid the is_zero circuit in the multiplicative masking
/// Compute the square-root of the finite field element.
/// Return (1, a.sqrt()) for quadratic residues.
/// Return (0, 0) for quadratic non-residues.
pub fn sqrt<
    F: ActuallyUsedField,
    B: Select<T, T, T> + Copy,
    T: GetBit<Output = B>
        + Copy
        + Add<T, Output = T>
        + Sub<T, Output = T>
        + Mul<T, Output = T>
        + Pow
        + From<i32>
        + From<Number>
        + From<F>,
>(
    a: T,
) -> (B, T) {
    let p = F::modulus();
    if &p % 8 == 1 {
        panic!("p % 8 == 1 not supported");
    };
    if &p % 4 == 3 {
        // Note: is_square and pow can be computed with one Beaver multiplication in the online
        // phase (though requires same amount of pre-processing as two calls to pow)
        // TODO: replace all smart_pow() calls with .pow()
        let is_square = a.pow(&((&p - 1) / 2));
        // is_square_bit is 0 or 1
        let is_square_bit = T::from(1) - is_square * (is_square - T::from(1)) * T::from(F::TWO_INV);
        let is_square_bool = is_square_bit.get_bit(0, false);
        let pow = smart_pow(a, &((&p + 1) / 4));

        (is_square_bool, is_square_bool.select(pow, T::from(0)))
    } else {
        // we're in the case p % 8 == 5
        let is_square = a.pow(&((&p - 1) / 2));
        let is_fourth_power = smart_pow(a, &((&p - 1) / 4));
        // is_square_bit is 0 or 1
        let is_square_bit = T::from(1) - is_square * (is_square - T::from(1)) * T::from(F::TWO_INV);
        let is_square_bool = is_square_bit.get_bit(0, false);
        // is_fourth_power_bit can be different from 0 or 1
        // (though is_square_bit * is_fourth_power_bit is 0 or 1, except for a = 0
        // in which case is_fourth_power_bit = TWO_INV, but pow = 0)
        let is_fourth_power_bit = (is_fourth_power + T::from(1)) * T::from(F::TWO_INV);
        let is_fourth_power_bool = is_fourth_power_bit.get_bit(0, false);
        let pow = smart_pow(a, &((&p + 3) / 8));

        (
            is_square_bool,
            is_square_bool.select(
                pow * is_fourth_power_bool
                    .select(T::from(1), T::from(F::from(2).pow(&((&p - 1) / 4)))),
                T::from(0),
            ),
        )
    }
}

impl<F: ActuallyUsedField> ArithmeticCircuit<F> for SqrtCircuit {
    fn eval(&self, x: Vec<F>) -> Result<Vec<F>, EvalFailure> {
        Ok(x.into_iter().map(|val| sqrt::<F, bool, _>(val).1).collect())
    }

    fn bounds(&self, bounds: Vec<FieldBounds<F>>) -> Vec<FieldBounds<F>> {
        vec![FieldBounds::All; bounds.len()]
    }

    fn run(&self, vals: Vec<FieldValue<F>>) -> Vec<FieldValue<F>> {
        vals.into_iter()
            .map(|val| sqrt::<F, BooleanValue, _>(val).1)
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        core::circuits::traits::arithmetic_circuit::tests::TestedArithmeticCircuit,
        utils::{field::ScalarField, used_field::UsedField},
    };
    use ff::Field;
    use rand::Rng;
    use std::marker::PhantomData;

    #[test]
    fn test_sqrt() {
        assert_eq!(
            sqrt::<ScalarField, bool, _>(ScalarField::ZERO),
            (true, ScalarField::ZERO)
        );
        assert_eq!(
            sqrt::<ScalarField, bool, _>(ScalarField::ONE),
            (true, ScalarField::ONE)
        );
        let rng = &mut crate::utils::test_rng::get();
        for _ in 0..100 {
            let x = ScalarField::random(&mut *rng);
            let computed = sqrt::<ScalarField, bool, _>(x);
            let sqrt_computed = (computed.0, computed.1.abs());
            let expected = x.sqrt();
            let is_square_expected = expected.is_some();
            let sqrt_expected = if is_square_expected.into() {
                (true, expected.unwrap().abs())
            } else {
                (false, ScalarField::ZERO)
            };
            assert_eq!(sqrt_computed, sqrt_expected);
        }
    }

    impl<F: ActuallyUsedField> TestedArithmeticCircuit<F> for SqrtCircuit {
        fn gen_desc<R: Rng + ?Sized>(_rng: &mut R) -> Self {
            Self
        }

        fn gen_n_inputs<R: Rng + ?Sized>(&self, _rng: &mut R) -> usize {
            1
        }

        fn extra_checks(&self, inputs: Vec<F>, outputs: Vec<F>) {
            assert_eq!(inputs.len(), outputs.len());
            inputs.into_iter().zip(outputs).for_each(|(val, output)| {
                let p = F::modulus();
                let is_square = val.pow(&((&p - 1) / 2));
                let expected = if is_square == F::ONE { val } else { F::ZERO };
                assert_eq!(output * output, expected);
            })
        }
    }
    #[test]
    fn tested() {
        SqrtCircuit::test_with_marker(1, 64, PhantomData::<ScalarField>)
    }
}
