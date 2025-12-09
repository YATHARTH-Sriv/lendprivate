use crate::{
    core::{
        actually_used_field::ActuallyUsedField,
        bounds::{FieldBounds, IsBounds},
        circuits::arithmetic::sqrt,
        expressions::{circuit::ArithmeticCircuitId, expr::EvalFailure},
    },
    traits::{Invert, Pow},
    utils::{
        ignore_for_equality::IgnoreForEquality,
        number::Number,
        unique_id::UniqueId,
        used_field::UsedField,
    },
};
use arcis_internal_expr_macro::Expr;
use serde::{Deserialize, Serialize};
use std::{cell::Cell, marker::PhantomData, rc::Rc};

pub type InputId = usize;
pub type PlayerId = u16;

type Curve = primitives::algebra::elliptic_curve::Curve25519Ristretto;

/// The kind of input.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum InputKind {
    Secret,
    SecretFromPlayer(PlayerId),
    Plaintext,
}
impl InputKind {
    pub fn is_plaintext(&self) -> bool {
        match self {
            InputKind::Secret => false,
            InputKind::SecretFromPlayer(_) => false,
            InputKind::Plaintext => true,
        }
    }
    pub fn to_input(
        self,
        algebraic_type: core_utils::circuit::AlgebraicType,
    ) -> core_utils::circuit::Input<Curve> {
        let batched = core_utils::circuit::Batched::No;
        match self {
            InputKind::Secret => core_utils::circuit::Input::Share {
                algebraic_type,
                batched,
            },
            InputKind::SecretFromPlayer(i) => core_utils::circuit::Input::SecretPlaintext {
                inputer: i,
                algebraic_type,
                batched,
            },
            InputKind::Plaintext => {
                core_utils::circuit::Input::BaseField(core_utils::circuit::BaseFieldPlaintext::<
                    Curve,
                >::Input(1))
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct InputInfo<F: UsedField> {
    pub kind: InputKind,
    pub min: F,
    pub max: F,
    pub name: String,
    pub has_already_been_found_unused: IgnoreForEquality<Cell<bool>>,
}

impl<F: UsedField> Default for InputInfo<F> {
    fn default() -> Self {
        let kind = InputKind::Plaintext;
        let min = F::ZERO;
        let max = F::ONE;
        let name = "default".to_owned();
        let has_already_been_found_unused = IgnoreForEquality(Cell::new(false));
        Self {
            kind,
            min,
            max,
            name,
            has_already_been_found_unused,
        }
    }
}

impl<F: UsedField> InputInfo<F> {
    pub fn is_plaintext(&self) -> bool {
        self.kind.is_plaintext()
    }
}

impl<F: UsedField> From<InputKind> for InputInfo<F> {
    fn from(value: InputKind) -> Self {
        InputInfo {
            kind: value,
            min: F::ZERO,
            max: -F::ONE,
            ..InputInfo::default()
        }
    }
}

static RANDOM_VAL_ID: UniqueId = UniqueId::new();
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RandomValId(usize);

impl RandomValId {
    pub fn new() -> RandomValId {
        RandomValId(RANDOM_VAL_ID.get())
    }
}

impl Default for RandomValId {
    fn default() -> Self {
        Self::new()
    }
}

/// Expressions for arithmetic circuits.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, Expr)]
pub enum FieldExpr<F: UsedField, T: Clone, C: Clone = T, P: Clone = T> {
    // T =
    // C = Condition, a scalar boolean
    // P = Positive, a scalar > 0
    /// An input that will produce a scalar.
    Input(InputId, Rc<InputInfo<F>>),
    /// Addition between two scalars.
    Add(T, T),
    /// Subtraction between two scalars.
    Sub(T, T),
    /// Multiplication between two scalars.
    Mul(T, T),
    /// Linear combination. Each scalar is multiplied by a constant, then a constant is added.
    LinComb(Vec<(T, F)>, F),
    ///  equal to the result of the unsigned comparison > between two scalars.
    Gt(T, T),
    ///  equal to the result of the unsigned comparison >= between two scalars.
    Ge(T, T),
    ///  equal to the remainder of the Euclidean division between two scalars.
    /// Modulo 0 results in undefined behavior.
    Rem(T, P),
    /// Reveals a scalar, making it plaintext.
    /// Revealing an already revealed or plaintext scalar will work and not increase circuit size.
    Reveal(T),
    /// A scalar constant.
    Val(F),
    PrivateVal(F),
    ///  equal to the selection between two scalars
    /// according to a scalar representing a boolean.
    /// The condition being outside {0, 1} is undefined behavior.
    Where(C, T, T),
    ///  equal to the result of the comparison == between two scalars.
    Equal(T, T),
    ///  equal to the opposite of a scalar.
    Neg(T),
    ///  equal to the absolute value of a scalar.
    /// Absolute value is defined as:
    ///    x if       0 <= x <= (p-1)/2,
    ///  p-x if (p+1)/2 <= x <= p-1
    Abs(T),
    ///  equal to the Euclidean division of a scalar by 2^k.
    LogicalRightShift(T, usize),
    ///  equal to the quotient of the Euclidean division between two scalars.
    /// The divisor being 0 results in undefined behavior.
    Div(T, P),
    /// Asserts that a scalar is inside the given bounds.
    /// The scalar being outside the given bounds results in undefined behavior.
    Bounds(T, FieldBounds<F>),
    /// A scalar equal to the inverse of an item in the field.
    /// Reveals if P is zero. The inverse of 0 is 0.
    FieldInverse(P),
    /// Boolean or. x+y-xy
    BitOr(C, C),
    /// Boolean xor. x+y-2*xy
    BitXor(C, C),
    /// A scalar equal to the ith result of applying the circuit to the provided scalars.
    /// If there are i or fewer results, then the result is zero.
    SubCircuit(Vec<T>, ArithmeticCircuitId, usize),
    /// A uniformly random value.
    RandomVal(RandomValId),
    /// The square root in the field,
    Sqrt(T),
    /// Finite field power
    Pow(T, Number),
    /// If x € [0; 2^n[, Cap(x, n) = x. In any case, Cap(x, n) € [0; 2^n[.
    Cap(T, usize),
}

impl<F: UsedField> FieldExpr<F, bool> {
    pub fn is_plaintext(&self) -> bool {
        match self {
            FieldExpr::Input(_, info) => info.is_plaintext(),
            FieldExpr::Reveal(_) => true,
            FieldExpr::Val(_) => true,
            FieldExpr::PrivateVal(_) => false,
            FieldExpr::RandomVal(_) => false,
            _ => self.get_deps().iter().all(|x: &bool| *x),
        }
    }
}

impl<F: UsedField, T: Clone, C: Clone, P: Clone> FieldExpr<F, T, C, P> {
    pub fn is_eval_deterministic_fn_from_deps(&self) -> bool {
        !matches!(
            self,
            FieldExpr::Input(_, _)
                | FieldExpr::RandomVal(_)
                | FieldExpr::Sqrt(_)
                | FieldExpr::Cap(_, _)
        )
    }
    pub fn get_input(&self) -> Option<InputId> {
        match self {
            FieldExpr::Input(id, _) => Some(*id),
            _ => None,
        }
    }
    pub fn get_input_name(&self) -> &str {
        match self {
            FieldExpr::Input(_, info) => info.name.as_str(),
            _ => "",
        }
    }
    pub fn get_is_input_already_optimized_out(&self) -> Option<&Cell<bool>> {
        match self {
            FieldExpr::Input(_, info) => Some(&info.has_already_been_found_unused.0),
            _ => None,
        }
    }
}

impl<F: ActuallyUsedField> FieldExpr<F, F> {
    pub fn eval(self) -> Result<F, EvalFailure> {
        use FieldExpr::*;
        let val: F = match self {
            Input(_, _) => EvalFailure::err_imp("Input not evaluable here")?,
            Add(e1, e2) => e1 + e2,
            LinComb(vec, c) => vec.into_iter().map(|(e, factor)| e * factor).sum::<F>() + c,
            Val(v) => v,
            Mul(e1, e2) => e1 * e2,
            Gt(e1, e2) => (e1 > e2).into(),
            Ge(e1, e2) => (e1 >= e2).into(),
            Where(e1, e2, e3) => {
                if e1 == F::ONE {
                    e2
                } else if e1 == F::ZERO {
                    e3
                } else {
                    EvalFailure::err_ub("Where condition input should be 1 or 0")?
                }
            }
            Equal(e1, e2) => (e1 == e2).into(),
            Rem(e1, e2) => {
                if e2 == F::ZERO {
                    EvalFailure::err_ub("Modulo by 0")?
                } else {
                    let div = e1.unsigned_euclidean_division(e2);
                    e1 - div * e2
                }
            }
            Reveal(e) => e,
            Abs(e) => e.abs(),
            LogicalRightShift(e, s) => (e.to_unsigned_number() >> s).into(),
            Div(e1, e2) => {
                if e2 == F::ZERO {
                    EvalFailure::err_ub("Division by 0")?
                } else {
                    e1.unsigned_euclidean_division(e2)
                }
            }
            Bounds(e, b) => {
                if b.contains(e) {
                    e
                } else {
                    EvalFailure::err_bounds(format!("Bounds input {e:?} should be in {b:?}"))?
                }
            }
            Sub(e1, e2) => e1 - e2,
            Neg(e) => -e,
            FieldInverse(e) => e.invert(),
            BitOr(e1, e2) => {
                if !e1.is_binary() || !e2.is_binary() {
                    EvalFailure::err_ub("BitOr non boolean input")?
                }
                e1 + e2 - e1 * e2
            }
            BitXor(e1, e2) => {
                if !e1.is_binary() || !e2.is_binary() {
                    EvalFailure::err_ub("BitXor non boolean input")?
                }
                e1 + e2 - F::from(2) * e1 * e2
            }
            PrivateVal(v) => v,
            SubCircuit(v, c, i) => c.to_circuit().eval(v)?.get(i).cloned().unwrap_or(F::ZERO),
            RandomVal(_) => EvalFailure::err_imp("RandomVal not evaluable here")?,
            Sqrt(v) => {
                let (is_real, res) = sqrt::<F, bool, F>(v);
                if is_real {
                    res
                } else {
                    EvalFailure::err_ub("Non-quadratic residue.")?
                }
            }
            Pow(v, e) => v.pow(&e),
            Cap(x, n) => {
                if x < F::power_of_two(n) {
                    x
                } else {
                    EvalFailure::err_ub("Input of capping failed")?
                }
            }
        };
        Ok(val)
    }
}

/// Bounds of a == b.
fn equal_bounds<F: UsedField>(b1: FieldBounds<F>, b2: FieldBounds<F>) -> FieldBounds<F> {
    if let (Some(c1), Some(c2)) = (b1.as_constant(), b2.as_constant()) {
        if c1 == c2 {
            FieldBounds::from(F::ONE)
        } else {
            FieldBounds::from(F::ZERO)
        }
    } else if b1.inter(b2).is_empty() {
        FieldBounds::from(F::ZERO)
    } else {
        FieldBounds::new(F::ZERO, F::ONE)
    }
}

/// Bounds of a1 / a2, where / is integer Euclidean division.
/// Division by zero is UB but b2 containing zero will not crash this function.
pub fn div_bounds<F: UsedField>(b1: FieldBounds<F>, b2: FieldBounds<F>) -> FieldBounds<F> {
    let (min1, max1) = b1.to_unsigned_number_pair();
    let (min2, max2) = b2.to_unsigned_number_pair();

    // division by 0 is impossible, hence the max.
    FieldBounds::new(
        (min1 / max2.max(1.into())).into(),
        (max1 / min2.max(1.into())).into(),
    )
}

fn rem_bounds<F: UsedField>(b1: FieldBounds<F>, b2: FieldBounds<F>) -> FieldBounds<F> {
    if let (Some(c1), Some(c2)) = (b1.as_constant(), b2.as_constant()) {
        if c2 == F::ZERO {
            return FieldBounds::from(F::ZERO);
        }
        let res: F = (c1.to_unsigned_number() % c2.to_unsigned_number()).into();
        FieldBounds::from(res)
    } else {
        FieldBounds::new(F::ZERO, b2.unsigned_max() - F::ONE)
    }
}

/// Bounds of a >> c, where >> is unsigned right shift and c a constant.
pub fn shr_bounds<F: UsedField>(b: FieldBounds<F>, c: usize, signed: bool) -> FieldBounds<F> {
    let (min, max) = if signed {
        b.to_signed_number_pair()
    } else {
        b.to_unsigned_number_pair()
    };
    FieldBounds::new((min >> c).into(), (max >> c).into())
}

pub fn boolean_bounds<F: UsedField>(contains_0: bool, contains_1: bool) -> FieldBounds<F> {
    let min = if contains_0 { F::ZERO } else { F::ONE };
    let max = if contains_1 { F::ONE } else { F::ZERO };
    FieldBounds::new(min, max)
}

impl<F: ActuallyUsedField> FieldExpr<F, FieldBounds<F>> {
    pub fn bounds(self) -> FieldBounds<F> {
        use FieldExpr::*;
        match self {
            Input(_, info) => FieldBounds::new(info.min, info.max),
            Add(b1, b2) => b1 + b2,
            Sub(b1, b2) => b1 + (-b2),
            Mul(b1, b2) => b1 * b2,
            LinComb(v, c) => v
                .into_iter()
                .map(|(b, factor)| b * factor)
                .fold(FieldBounds::from(c), std::ops::Add::add),

            Gt(b1, b2) => {
                let (b1_min, b1_max) = b1.min_and_max(false);
                let (b2_min, b2_max) = b2.min_and_max(false);
                FieldBounds::new((b1_min > b2_max).into(), (b1_max > b2_min).into())
            }
            Ge(b1, b2) => {
                let (b1_min, b1_max) = b1.min_and_max(false);
                let (b2_min, b2_max) = b2.min_and_max(false);
                FieldBounds::new((b1_min >= b2_max).into(), (b1_max >= b2_min).into())
            }
            Rem(b1, b2) => rem_bounds(b1, b2),
            Reveal(b) => b,
            Val(b) => FieldBounds::from(b),
            Where(b1, b2, b3) => {
                let can_be_true = b1.contains(F::ONE);
                let can_be_false = b1.contains(F::ZERO);
                if can_be_true && can_be_false {
                    b2.union(b3)
                } else if can_be_true {
                    b2
                } else if can_be_false {
                    b3
                } else {
                    FieldBounds::Empty
                }
            }
            Equal(b1, b2) => equal_bounds(b1, b2),
            Neg(b) => -b,
            Abs(b) => FieldBounds::new(b.min_abs(), b.max_abs()),
            LogicalRightShift(b, c) => shr_bounds(b, c, false),
            Div(b1, b2) => div_bounds(b1, b2),
            Bounds(b1, b2) => b1.inter(b2),
            FieldInverse(b) => {
                if let Some(x) = b.as_constant() {
                    FieldBounds::from(x.invert())
                } else {
                    FieldBounds::All
                }
            }
            BitOr(b1, b2) => {
                let contains_1 = b1.contains(F::ONE) || b2.contains(F::ONE);
                let contains_0 = b1.contains(F::ZERO) && b2.contains(F::ZERO);
                boolean_bounds(contains_0, contains_1)
            }
            BitXor(b1, b2) => {
                let contains_0 = (b1.contains(F::ONE) && b2.contains(F::ONE))
                    || (b1.contains(F::ZERO) && b2.contains(F::ZERO));
                let contains_1 = (b1.contains(F::ONE) && b2.contains(F::ZERO))
                    || (b1.contains(F::ZERO) && b2.contains(F::ONE));
                boolean_bounds(contains_0, contains_1)
            }
            PrivateVal(v) => FieldBounds::from(v),
            SubCircuit(v, c, i) => c
                .to_circuit()
                .bounds(v)
                .get(i)
                .cloned()
                .unwrap_or(FieldBounds::new(F::ZERO, F::ZERO)),
            RandomVal(_) => FieldBounds::All,
            Sqrt(b) => {
                if let Some(x) = b.as_constant() {
                    FieldBounds::from(sqrt::<F, bool, F>(x).1)
                } else {
                    FieldBounds::All
                }
            }
            Pow(b, e) => {
                if let Some(x) = b.as_constant() {
                    FieldBounds::from(x.pow(&e))
                } else {
                    FieldBounds::All
                }
            }
            Cap(b, n) => {
                let max = F::power_of_two(n) - F::ONE;
                if b.unsigned_max() <= max {
                    b
                } else {
                    FieldBounds::new(F::ZERO, max)
                }
            }
        }
    }
}

macro_rules! expr_lincomb {
    ($(($e:expr, $factor:expr)),*) => (vec![$(($e, $factor.into())),*]);
    ($(($e:expr, $factor:expr)),*; $c: expr) => (FieldExpr::LinComb(vec![$(($e, $factor.into())),*], $c.into()));
}
pub(crate) use expr_lincomb;

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::utils::number::Number;
    use rand::Rng;

    impl<F: UsedField> InputInfo<F> {
        pub fn generate<R: Rng + ?Sized>(
            rng: &mut R,
            lower: &Number,
            upper: &Number,
        ) -> Rc<InputInfo<F>> {
            let l: F = lower.clone().into();
            let u: F = (upper - 1).into();
            let min = F::gen_inclusive_range(rng, l, u);
            let max = F::gen_inclusive_range(rng, l, u);
            let (min, max) = if max - l < min - l {
                (max, min)
            } else {
                (min, max)
            };
            Rc::new(InputInfo {
                kind: InputKind::Secret,
                min,
                max,
                ..InputInfo::default()
            })
        }
    }
}
