use crate::{
    core::{
        expressions::expr::EvalValue,
        mxe_input::{ArxInput, MxeInput},
    },
    utils::{number::Number, used_field::UsedField},
    ArcisField,
    AsyncMPCCircuit,
};
use ff::PrimeField;
use num_bigint::{BigInt, BigUint, ToBigInt};
use num_traits::FromBytes;
use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize, Deserialize)]
pub struct ArcisInstruction {
    pub circuit: AsyncMPCCircuit,
    pub metadata: ArcisMetadata,
}

impl ArcisInstruction {
    pub fn mock_eval_vec_signed_numbers(&self, inputs: Vec<Number>) -> Vec<Number> {
        let numbers: Vec<Number> = self
            .metadata
            .input_order
            .iter()
            .map(|x| match *x {
                ArcisInput::InputId(id) => {
                    let mut x = inputs[id].clone();
                    if x < 0 {
                        x = x + ArcisField::modulus();
                    }
                    assert!(x >= 0);
                    x
                }
                ArcisInput::Mxe(input) => match input.mock_eval() {
                    EvalValue::Bit(a) => a.into(),
                    EvalValue::Scalar(a) => a.to_unsigned_number(),
                    EvalValue::Base(a) => a.to_unsigned_number(),
                    EvalValue::Curve(c) => {
                        let x = BigUint::from_le_bytes(c.to_bytes().as_ref());
                        x.to_bigint().unwrap().into()
                    }
                },
            })
            .collect();

        let v = numbers
            .into_iter()
            .map(|mut x| {
                if x < 0 {
                    x = x + ArcisField::modulus();
                }
                assert!(x >= 0);
                let x = BigInt::from(x);
                x.to_biguint().unwrap()
            })
            .collect();
        let res = self.circuit.mock_eval_big_uint(v);
        res.into_iter()
            .map(|x| {
                let mut x: Number = x.to_bigint().unwrap().into();
                if x >= ArcisField::TWO_INV.to_unsigned_number() {
                    x = x - ArcisField::modulus();
                }
                x
            })
            .collect()
    }
}

#[derive(Debug, Serialize, Deserialize, Default)]
pub struct ArcisMetadata {
    pub input_order: Vec<ArcisInput>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ArcisInput {
    InputId(usize),
    Mxe(MxeInput),
}
