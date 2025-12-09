use crate::{
    core::{
        actually_used_field::ActuallyUsedField,
        bounds::{FieldBounds, IsBounds},
        circuits::{
            arithmetic::PowCircuit,
            boolean::{boolean_value::BooleanValue, byte::Byte},
            traits::arithmetic_circuit::ArithmeticCircuit,
        },
        expressions::{
            conversion_expr::ConversionExpr::{BitNumToBit, BitToBitNum},
            expr::Expr,
            field_expr::{FieldExpr, RandomValId},
        },
        global_value::{global_expr_store::with_global_expr_store_as_local, value::FieldValue},
        ir_builder::{ExprStore, IRBuilder},
    },
    traits::{
        Equal,
        FromLeBits,
        GetBit,
        GreaterEqual,
        GreaterThan,
        Invert,
        Pow,
        Random,
        Reveal,
        Select,
        Selectable,
        ToLeBytes,
    },
    utils::{field::BaseField, number::Number},
};
use num_traits::Zero;
use std::{
    iter::Sum,
    ops::{
        Add,
        AddAssign,
        BitOr,
        BitXor,
        Div,
        DivAssign,
        Mul,
        MulAssign,
        Neg,
        Not,
        Rem,
        RemAssign,
        Shr,
        Sub,
        SubAssign,
    },
};

impl<F: ActuallyUsedField> FieldValue<F> {
    pub fn expr(&self) -> Expr<usize> {
        with_global_expr_store_as_local(|expr_store| expr_store.get_expr(self.get_id()).clone())
    }

    pub fn with_bounds(&self, bounds: impl Into<FieldBounds<F>>) -> FieldValue<F> {
        Self::new(FieldExpr::Bounds(*self, bounds.into()))
    }

    pub fn bounds(&self) -> FieldBounds<F> {
        F::bounds_to_field_bounds(with_global_expr_store_as_local(|expr_store| {
            *expr_store.get_bounds(self.get_id())
        }))
    }

    pub fn abs(&self) -> FieldValue<F> {
        Self::new(FieldExpr::Abs(*self))
    }
    /// 1 if self >= 0, -1 otherwise
    pub fn sign(&self) -> FieldValue<F> {
        2 * FieldValue::from(self.lt(FieldValue::from(F::TWO_INV))) - 1
    }
    pub fn is_bool(&self) -> bool {
        self.bounds().unsigned_max() <= F::ONE
    }
    pub fn is_plaintext(&self) -> bool {
        with_global_expr_store_as_local(|expr_store| expr_store.get_is_plaintext(self.get_id()))
    }
    pub fn as_constant(&self) -> Option<F> {
        self.bounds().as_constant()
    }
    pub fn is_constant(&self) -> bool {
        self.as_constant().is_some()
    }
    pub fn signed_lt(self, other: FieldValue<F>) -> BooleanValue {
        let offset = self
            .bounds()
            .signed_min()
            .min(other.bounds().signed_min(), true);
        (self - offset).lt(other - offset)
    }
    pub fn signed_le(self, other: FieldValue<F>) -> BooleanValue {
        let offset = self
            .bounds()
            .signed_min()
            .min(other.bounds().signed_min(), true);
        (self - offset).le(other - offset)
    }
    pub fn signed_gt(self, other: FieldValue<F>) -> BooleanValue {
        let offset = self
            .bounds()
            .signed_min()
            .min(other.bounds().signed_min(), true);
        (self - offset).gt(other - offset)
    }
    pub fn signed_ge(self, other: FieldValue<F>) -> BooleanValue {
        let offset = self
            .bounds()
            .signed_min()
            .min(other.bounds().signed_min(), true);
        (self - offset).ge(other - offset)
    }

    pub fn random() -> FieldValue<F> {
        FieldValue::new(FieldExpr::RandomVal(RandomValId::new()))
    }
}

impl FieldValue<BaseField> {
    pub fn get_lsb(&self) -> BooleanValue {
        self.get_bit(0, false)
    }
}

impl<F: ActuallyUsedField> GetBit for FieldValue<F> {
    type Output = BooleanValue;

    fn get_bit(&self, index: usize, signed: bool) -> Self::Output {
        let bounds = self.bounds();
        let circuit_size = bounds.bin_size(signed);
        let id = self.get_id();
        if circuit_size == 0 {
            BooleanValue::from(false)
        } else if index < circuit_size {
            BooleanValue::new(with_global_expr_store_as_local(|expr_store| {
                <IRBuilder as ExprStore<F>>::push_conversion(
                    expr_store,
                    BitNumToBit(id, index, signed),
                )
            }))
        } else if signed {
            BooleanValue::new(with_global_expr_store_as_local(|expr_store| {
                <IRBuilder as ExprStore<F>>::push_conversion(
                    expr_store,
                    BitNumToBit(id, circuit_size - 1, signed),
                )
            }))
        } else {
            BooleanValue::from(false)
        }
    }
}

impl<F: ActuallyUsedField> FromLeBits<BooleanValue> for FieldValue<F> {
    fn from_le_bits(bits: Vec<BooleanValue>, signed: bool) -> Self {
        FieldValue::<F>::from_id(with_global_expr_store_as_local(|expr_store| {
            <IRBuilder as ExprStore<F>>::push_conversion(
                expr_store,
                BitToBitNum(
                    bits.into_iter()
                        .map(|bit| bit.get_id())
                        .collect::<Vec<usize>>(),
                    signed,
                ),
            )
        }))
    }
}

impl<F: ActuallyUsedField> ToLeBytes for FieldValue<F> {
    type BooleanOutput = BooleanValue;

    fn to_le_bytes(self) -> [Byte<Self::BooleanOutput>; 32] {
        (0..256)
            .map(|i| self.get_bit(i, false))
            .collect::<Vec<BooleanValue>>()
            .chunks(8)
            .map(|chunk| {
                Byte::new(
                    chunk
                        .to_vec()
                        .try_into()
                        .unwrap_or_else(|v: Vec<BooleanValue>| {
                            panic!("Expected a Vec of length 8 (found {})", v.len())
                        }),
                )
            })
            .collect::<Vec<Byte<Self::BooleanOutput>>>()
            .try_into()
            .unwrap_or_else(|v: Vec<Byte<Self::BooleanOutput>>| {
                panic!("Expected a Vec of length 32 (found {})", v.len())
            })
    }
}

impl<F: ActuallyUsedField> Random for FieldValue<F> {
    fn random() -> Self {
        FieldValue::<F>::random()
    }
}

impl<F: ActuallyUsedField> Reveal for FieldValue<F> {
    fn reveal(self) -> Self {
        FieldValue::new(FieldExpr::Reveal(self))
    }
}

macro_rules! field_value_from {
    ($t: ty) => {
        impl<F: ActuallyUsedField> From<$t> for FieldValue<F> {
            fn from(number: $t) -> FieldValue<F> {
                FieldValue::new(FieldExpr::Val(Number::from(number).into()))
            }
        }
        impl<'a, F: ActuallyUsedField> From<&'a $t> for FieldValue<F> {
            fn from(number: &'a $t) -> FieldValue<F> {
                FieldValue::new(FieldExpr::Val(Number::from(number.clone()).into()))
            }
        }
    };
}
field_value_from!(bool);
field_value_from!(i8);
field_value_from!(i16);
field_value_from!(i32);
field_value_from!(i64);
field_value_from!(i128);
field_value_from!(u8);
field_value_from!(u16);
field_value_from!(u32);
field_value_from!(u64);
field_value_from!(u128);
field_value_from!(usize);
field_value_from!(Number);

impl<F: ActuallyUsedField> From<F> for FieldValue<F> {
    fn from(number: F) -> FieldValue<F> {
        FieldValue::new(FieldExpr::Val(number))
    }
}

impl<F: ActuallyUsedField> From<BooleanValue> for FieldValue<F> {
    fn from(b: BooleanValue) -> Self {
        FieldValue::<F>::from_le_bits(vec![b], false)
    }
}

impl<F: ActuallyUsedField> From<Byte<BooleanValue>> for FieldValue<F> {
    fn from(byte: Byte<BooleanValue>) -> Self {
        FieldValue::<F>::from_le_bits(byte.to_vec(), false)
    }
}

macro_rules! impl_right_scalar_binop {
    ($t: ident, $op: ident, $e: ident, $s: ty) => {
        impl<F: ActuallyUsedField> $t<$s> for FieldValue<F> {
            type Output = FieldValue<F>;
            fn $op(self, rhs: $s) -> Self::Output {
                FieldValue::new(FieldExpr::$e(self, rhs.into()))
            }
        }
        impl<'a, F: ActuallyUsedField> $t<$s> for &'a FieldValue<F> {
            type Output = FieldValue<F>;
            fn $op(self, rhs: $s) -> Self::Output {
                FieldValue::new(FieldExpr::$e(self.clone(), rhs.into()))
            }
        }
        impl<'b, F: ActuallyUsedField> $t<&'b $s> for FieldValue<F> {
            type Output = FieldValue<F>;
            fn $op(self, rhs: &'b $s) -> Self::Output {
                FieldValue::new(FieldExpr::$e(self, rhs.clone().into()))
            }
        }
        impl<'a, 'b, F: ActuallyUsedField> $t<&'b $s> for &'a FieldValue<F> {
            type Output = FieldValue<F>;
            fn $op(self, rhs: &'b $s) -> Self::Output {
                FieldValue::new(FieldExpr::$e(self.clone(), rhs.clone().into()))
            }
        }
    };
}

macro_rules! impl_right_trait_binop {
    ($t: ident, $op: ident, $e: ident) => {
        impl<F: ActuallyUsedField, T: Into<FieldValue<F>>> $t<T> for FieldValue<F> {
            type Output = FieldValue<F>;
            fn $op(self, rhs: T) -> Self::Output {
                FieldValue::new(FieldExpr::$e(self, rhs.into()))
            }
        }
    };
}

macro_rules! impl_left_scalar_binop {
    ($t: ident, $op: ident, $e: ident, $s: ty) => {
        impl<F: ActuallyUsedField> $t<FieldValue<F>> for $s {
            type Output = FieldValue<F>;
            fn $op(self, rhs: FieldValue<F>) -> Self::Output {
                FieldValue::new(FieldExpr::$e(self.into(), rhs))
            }
        }
        impl<'a, F: ActuallyUsedField> $t<FieldValue<F>> for &'a $s {
            type Output = FieldValue<F>;
            fn $op(self, rhs: FieldValue<F>) -> Self::Output {
                FieldValue::new(FieldExpr::$e(self.clone().into(), rhs))
            }
        }
        impl<'b, F: ActuallyUsedField> $t<&'b FieldValue<F>> for $s {
            type Output = FieldValue<F>;
            fn $op(self, rhs: &'b FieldValue<F>) -> Self::Output {
                FieldValue::new(FieldExpr::$e(self.into(), rhs.clone()))
            }
        }
        impl<'a, 'b, F: ActuallyUsedField> $t<&'b FieldValue<F>> for &'a $s {
            type Output = FieldValue<F>;
            fn $op(self, rhs: &'b FieldValue<F>) -> Self::Output {
                FieldValue::new(FieldExpr::$e(self.clone().into(), rhs.clone()))
            }
        }
    };
}

macro_rules! impl_sym_binop {
    ($t: ident, $op: ident, $e: ident) => {
        impl_right_trait_binop!($t, $op, $e);
        impl_left_scalar_binop!($t, $op, $e, i32);
        impl_left_scalar_binop!($t, $op, $e, Number);
        //impl_left_scalar_binop!($t, $op, $e, F);
    };
}

macro_rules! impl_bool_right_trait_binop {
    ($t: ident, $op: ident, $e: ident) => {
        impl<F: ActuallyUsedField, T: Into<FieldValue<F>>> $t<T> for FieldValue<F> {
            type Output = BooleanValue;
            fn $op(self, rhs: T) -> Self::Output {
                BooleanValue::from(FieldValue::new(FieldExpr::$e(self, rhs.into())))
            }
        }
    };
}

macro_rules! impl_bool_left_scalar_binop {
    ($t: ident, $op: ident, $e: ident, $s: ty) => {
        impl<F: ActuallyUsedField> $t<FieldValue<F>> for $s {
            type Output = BooleanValue;
            fn $op(self, rhs: FieldValue<F>) -> Self::Output {
                BooleanValue::from(FieldValue::new(FieldExpr::$e(self.into(), rhs)))
            }
        }
        impl<'a, F: ActuallyUsedField> $t<FieldValue<F>> for &'a $s {
            type Output = BooleanValue;
            fn $op(self, rhs: FieldValue<F>) -> Self::Output {
                BooleanValue::from(FieldValue::new(FieldExpr::$e(self.clone().into(), rhs)))
            }
        }
        impl<'b, F: ActuallyUsedField> $t<&'b FieldValue<F>> for $s {
            type Output = BooleanValue;
            fn $op(self, rhs: &'b FieldValue<F>) -> Self::Output {
                BooleanValue::from(FieldValue::new(FieldExpr::$e(self.into(), rhs.clone())))
            }
        }
        impl<'a, 'b, F: ActuallyUsedField> $t<&'b FieldValue<F>> for &'a $s {
            type Output = BooleanValue;
            fn $op(self, rhs: &'b FieldValue<F>) -> Self::Output {
                BooleanValue::from(FieldValue::new(FieldExpr::$e(
                    self.clone().into(),
                    rhs.clone(),
                )))
            }
        }
    };
}

macro_rules! impl_bool_sym_binop {
    ($t: ident, $op: ident, $e: ident) => {
        impl_bool_right_trait_binop!($t, $op, $e);
        impl_bool_left_scalar_binop!($t, $op, $e, i32);
        impl_bool_left_scalar_binop!($t, $op, $e, Number);
        //impl_bool_left_scalar_binop!($t, $op, $e, F);
    };
}

macro_rules! impl_assign_binop {
    ($t: ident, $assign_op: ident, $op: tt) => {
        impl<F: ActuallyUsedField, T: Into<FieldValue<F>>> $t<T> for FieldValue<F> {
            fn $assign_op(&mut self, rhs: T) {
                *self = *self $op rhs;
            }
        }
    };
}

impl_sym_binop!(Add, add, Add);
impl_sym_binop!(Sub, sub, Sub);
impl_sym_binop!(Mul, mul, Mul);
impl_sym_binop!(Div, div, Div);
impl_sym_binop!(Rem, rem, Rem);
impl_sym_binop!(BitOr, bitor, BitOr);
impl_sym_binop!(BitXor, bitxor, BitXor);
impl_bool_sym_binop!(Equal, eq, Equal);
impl_bool_sym_binop!(GreaterEqual, ge, Ge);
impl_bool_sym_binop!(GreaterThan, gt, Gt);
impl_right_scalar_binop!(Shr, shr, LogicalRightShift, usize);
impl_assign_binop!(AddAssign, add_assign, +);
impl_assign_binop!(SubAssign, sub_assign, -);
impl_assign_binop!(MulAssign, mul_assign, *);
impl_assign_binop!(DivAssign, div_assign, /);
impl_assign_binop!(RemAssign, rem_assign, %);

impl<F: ActuallyUsedField> Neg for FieldValue<F> {
    type Output = FieldValue<F>;
    fn neg(self) -> Self::Output {
        FieldValue::new(FieldExpr::Neg(self))
    }
}
impl<F: ActuallyUsedField> Neg for &FieldValue<F> {
    type Output = FieldValue<F>;
    fn neg(self) -> Self::Output {
        FieldValue::new(FieldExpr::Neg(*self))
    }
}
impl<F: ActuallyUsedField> Not for FieldValue<F> {
    type Output = FieldValue<F>;
    fn not(self) -> Self::Output {
        1 - self
    }
}
impl<F: ActuallyUsedField> Not for &FieldValue<F> {
    type Output = FieldValue<F>;
    fn not(self) -> Self::Output {
        1 - self
    }
}
impl<F: ActuallyUsedField> Selectable<FieldValue<F>> for FieldValue<F> {
    type Conditional = FieldValue<F>;
    type Output = FieldValue<F>;

    fn construct_selection(condition: Self::Conditional, a: Self, b: Self) -> Self::Output {
        FieldValue::new(FieldExpr::Where(condition, a, b))
    }
}

impl<F: ActuallyUsedField> Selectable<FieldValue<F>> for &FieldValue<F> {
    type Conditional = FieldValue<F>;
    type Output = FieldValue<F>;

    fn construct_selection(
        condition: Self::Conditional,
        a: Self,
        b: FieldValue<F>,
    ) -> Self::Output {
        FieldValue::new(FieldExpr::Where(condition, *a, b))
    }
}
impl<F: ActuallyUsedField> Selectable<&FieldValue<F>> for FieldValue<F> {
    type Conditional = FieldValue<F>;
    type Output = FieldValue<F>;

    fn construct_selection(
        condition: Self::Conditional,
        a: Self,
        b: &FieldValue<F>,
    ) -> Self::Output {
        FieldValue::new(FieldExpr::Where(condition, a, *b))
    }
}

impl<'a, 'b, F: ActuallyUsedField> Selectable<&'b FieldValue<F>> for &'a FieldValue<F> {
    type Conditional = FieldValue<F>;
    type Output = FieldValue<F>;

    fn construct_selection(
        condition: Self::Conditional,
        a: &'a FieldValue<F>,
        b: &'b FieldValue<F>,
    ) -> Self::Output {
        FieldValue::new(FieldExpr::Where(condition, *a, *b))
    }
}

impl<F: ActuallyUsedField, T, U, V> Select<T, U, V> for FieldValue<F>
where
    T: Selectable<V, Conditional = FieldValue<F>, Output = U>,
{
    fn select(self, t: T, u: V) -> U {
        T::construct_selection(self, t, u)
    }
}
impl<F: ActuallyUsedField, T, U, V> Select<T, U, V> for &FieldValue<F>
where
    T: Selectable<V, Conditional = FieldValue<F>, Output = U>,
{
    fn select(self, t: T, u: V) -> U {
        T::construct_selection(*self, t, u)
    }
}

impl<F: ActuallyUsedField> Zero for FieldValue<F> {
    fn zero() -> Self {
        0.into()
    }

    fn is_zero(&self) -> bool {
        F::expr_to_field_expr(self.expr()) == Some(FieldExpr::Val(F::ZERO))
    }
}

impl<F: ActuallyUsedField> Sum for FieldValue<F> {
    fn sum<I: Iterator<Item = Self>>(iter: I) -> Self {
        iter.fold(0.into(), |acc, x| acc + x)
    }
}

impl<F: ActuallyUsedField> Invert for FieldValue<F> {
    fn invert(self) -> Self {
        Self::new(FieldExpr::FieldInverse(self))
    }
}

impl<F: ActuallyUsedField> Pow for FieldValue<F> {
    fn pow(self, e: &Number) -> Self {
        let e = e % (F::modulus() - 1);
        let pow_circuit = PowCircuit::new(e);
        pow_circuit.run(vec![self])[0]
    }
}

// TODO: uncomment when fixed, Marius
// #[cfg(test)]
// mod tests {
//     use crate::ArcisField;
//     use super::*;
//     #[test]
//     fn random_bit() {
//         <FieldValue<ArcisField> as RandomBit>::random_bit();
//     }
// }
