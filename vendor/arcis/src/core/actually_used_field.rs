use crate::{
    core::{
        bounds::{Bounds, FieldBounds},
        expressions::{
            conversion_expr::ConversionExpr,
            domain::Domain,
            expr::{EvalValue, Expr},
            field_expr::{FieldExpr, InputKind},
        },
    },
    traits::{GetBit, Random, Reveal},
    utils::{
        field::{BaseField, ScalarField},
        used_field::UsedField,
    },
};

type Curve = primitives::algebra::elliptic_curve::Curve25519Ristretto;
type Gate = core_utils::circuit::Gate<Curve>;

/// A trait for actually used fields: fields which have Exprs.
pub trait ActuallyUsedField: UsedField {
    fn bounds_to_field_bounds(b: Bounds) -> FieldBounds<Self>;
    fn field_bounds_to_bounds(field: FieldBounds<Self>) -> Bounds;
    fn field_expr_to_expr<T: Clone>(expr: FieldExpr<Self, T>) -> Expr<T>;
    fn conversion_expr_to_expr<T: Clone>(expr: ConversionExpr<Self, T>) -> Expr<T>;
    fn expr_to_field_expr<T: Clone>(expr: Expr<T>) -> Option<FieldExpr<Self, T>>;
    fn expr_to_conversion_expr<T: Clone>(expr: Expr<T>) -> Option<ConversionExpr<Self, T>>;
    fn eval_value_to_field(eval_value: EvalValue) -> Self;
    fn field_to_eval_value(a: Self) -> EvalValue;
    fn field_to_constant_gate(a: Self) -> Gate;
    fn field_type() -> core_utils::circuit::FieldType;
    fn algebraic_type() -> core_utils::circuit::AlgebraicType;
    fn input(kind: InputKind) -> core_utils::circuit::Input<Curve>;
}

impl ActuallyUsedField for ScalarField {
    fn bounds_to_field_bounds(b: Bounds) -> FieldBounds<Self> {
        if let Bounds::Scalar(s) = b {
            s
        } else {
            panic!("invalid bounds");
        }
    }
    fn field_bounds_to_bounds(b: FieldBounds<Self>) -> Bounds {
        Bounds::Scalar(b)
    }
    fn field_expr_to_expr<T: Clone>(expr: FieldExpr<Self, T>) -> Expr<T> {
        Expr::Scalar(expr)
    }
    fn conversion_expr_to_expr<T: Clone>(expr: ConversionExpr<Self, T>) -> Expr<T> {
        Expr::ScalarConversion(expr)
    }

    fn expr_to_field_expr<T: Clone>(expr: Expr<T>) -> Option<FieldExpr<Self, T>> {
        if let Expr::Scalar(e) = expr {
            Some(e)
        } else {
            None
        }
    }

    fn expr_to_conversion_expr<T: Clone>(expr: Expr<T>) -> Option<ConversionExpr<Self, T>> {
        if let Expr::ScalarConversion(e) = expr {
            Some(e)
        } else {
            None
        }
    }
    fn eval_value_to_field(eval_value: EvalValue) -> Self {
        let EvalValue::Scalar(x) = eval_value else {
            panic!("wrong inner type for eval_value")
        };
        x
    }
    fn field_to_eval_value(a: Self) -> EvalValue {
        EvalValue::Scalar(a)
    }

    fn field_to_constant_gate(a: Self) -> Gate {
        Gate::Input {
            input_type: core_utils::circuit::Input::Scalar(core_utils::circuit::ScalarPlaintext::<
                Curve,
            >::Fixed(
                primitives::algebra::elliptic_curve::Scalar::<Curve>::from_le_bytes(
                    &a.to_le_bytes(),
                )
                .expect("failed to convert"),
            )),
        }
    }
    fn field_type() -> core_utils::circuit::FieldType {
        core_utils::circuit::FieldType::ScalarField
    }

    fn algebraic_type() -> core_utils::circuit::AlgebraicType {
        core_utils::circuit::AlgebraicType::ScalarField
    }
    fn input(kind: InputKind) -> core_utils::circuit::Input<Curve> {
        let algebraic_type = Self::algebraic_type();
        kind.to_input(algebraic_type)
    }
}

impl ActuallyUsedField for BaseField {
    fn bounds_to_field_bounds(b: Bounds) -> FieldBounds<Self> {
        BaseField::unwrap(b)
    }

    fn field_bounds_to_bounds(field: FieldBounds<Self>) -> Bounds {
        BaseField::wrap(field)
    }

    fn field_expr_to_expr<T: Clone>(expr: FieldExpr<Self, T>) -> Expr<T> {
        Expr::Base(expr)
    }

    fn conversion_expr_to_expr<T: Clone>(expr: ConversionExpr<Self, T>) -> Expr<T> {
        Expr::BaseConversion(expr)
    }

    fn expr_to_field_expr<T: Clone>(expr: Expr<T>) -> Option<FieldExpr<Self, T>> {
        if let Expr::Base(e) = expr {
            Some(e)
        } else {
            None
        }
    }

    fn expr_to_conversion_expr<T: Clone>(expr: Expr<T>) -> Option<ConversionExpr<Self, T>> {
        if let Expr::BaseConversion(e) = expr {
            Some(e)
        } else {
            None
        }
    }

    fn eval_value_to_field(eval_value: EvalValue) -> Self {
        BaseField::unwrap(eval_value)
    }
    fn field_to_eval_value(a: Self) -> EvalValue {
        EvalValue::Base(a)
    }
    fn field_to_constant_gate(a: Self) -> Gate {
        Gate::Input {
            input_type: core_utils::circuit::Input::BaseField(
                core_utils::circuit::BaseFieldPlaintext::<Curve>::Fixed(primitives::algebra::elliptic_curve::curve::BaseFieldElement::<Curve>::from_le_bytes(&a.to_le_bytes()).expect("failed to convert")),
            ),
        }
    }
    fn field_type() -> core_utils::circuit::FieldType {
        core_utils::circuit::FieldType::BaseField
    }

    fn algebraic_type() -> core_utils::circuit::AlgebraicType {
        core_utils::circuit::AlgebraicType::BaseField
    }
    fn input(kind: InputKind) -> core_utils::circuit::Input<Curve> {
        let algebraic_type = Self::algebraic_type();
        let batched = core_utils::circuit::Batched::No;
        match kind {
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

impl<F: ActuallyUsedField> GetBit for F {
    type Output = bool;

    fn get_bit(&self, index: usize, signed: bool) -> Self::Output {
        if signed {
            self.signed_bit(index)
        } else {
            self.unsigned_bit(index)
        }
    }
}

impl<F: ActuallyUsedField> Random for F {
    fn random() -> Self {
        let rng = &mut rand::thread_rng();
        F::random(rng)
    }
}

impl<F: ActuallyUsedField> Reveal for F {
    fn reveal(self) -> Self {
        self
    }
}
