use crate::{
    core::{
        bounds::FieldBounds,
        circuits::{
            boolean::boolean_value::BooleanValue,
            traits::arithmetic_circuit::ArithmeticCircuit,
        },
        expressions::expr::EvalFailure,
        global_value::value::FieldValue,
    },
    traits::Random,
    utils::{crypto::key::X25519PrivateKey, field::BaseField, used_field::UsedField},
};
use ff::Field;

#[derive(Debug, Clone, Copy)]
pub struct RandomPrivateKey;

impl ArithmeticCircuit<BaseField> for RandomPrivateKey {
    fn eval(&self, x: Vec<BaseField>) -> Result<Vec<BaseField>, EvalFailure> {
        assert_eq!(x.len(), 0);
        let private_key = X25519PrivateKey::<bool>::random();
        Ok(private_key
            .inner()
            .into_iter()
            .map(BaseField::from)
            .collect::<Vec<BaseField>>())
    }

    fn bounds(&self, _bounds: Vec<FieldBounds<BaseField>>) -> Vec<FieldBounds<BaseField>> {
        vec![FieldBounds::new(
            BaseField::ZERO,
            BaseField::power_of_two(251) - BaseField::ZERO,
        )]
    }

    fn run(&self, _vals: Vec<FieldValue<BaseField>>) -> Vec<FieldValue<BaseField>> {
        let private_key = X25519PrivateKey::<BooleanValue>::random();
        private_key
            .inner()
            .into_iter()
            .map(FieldValue::<BaseField>::from)
            .collect::<Vec<FieldValue<BaseField>>>()
    }
}
