use crate::core::{
    actually_used_field::ActuallyUsedField,
    circuits::boolean::{
        boolean_value::BooleanValue,
        utils::{abs, equal, euclidean_division, greater_than, shift_right, CircuitType},
    },
    compile_passes::compilation_pass::LocalCompilationPass,
    expressions::{expr::Expr, field_expr::FieldExpr},
    global_value::{global_expr_store::with_local_expr_store_as_global, value::FieldValue},
    ir_builder::IRBuilder,
};

/// Builds unoptimized boolean circuits.
#[derive(Default)]
pub struct BooleanCircuitBuilder {
    expr_store: IRBuilder,
}

impl BooleanCircuitBuilder {
    fn build_circuits<F: ActuallyUsedField>(&mut self, expr: FieldExpr<F, usize>) -> Expr<usize> {
        build_circuits(expr, &mut self.expr_store)
    }
}

fn build_circuits<F: ActuallyUsedField>(
    expr: FieldExpr<F, usize>,
    expr_store: &mut IRBuilder,
) -> Expr<usize> {
    use FieldExpr::*;
    match expr {
        Equal(e1, e2) if !expr_store.get_is_plaintext(e1) || !expr_store.get_is_plaintext(e2) => {
            with_local_expr_store_as_global(
                || {
                    FieldValue::<F>::from(equal(
                        FieldValue::<F>::from_id(e1),
                        FieldValue::<F>::from_id(e2),
                        CircuitType::default(),
                    ))
                    .expr()
                },
                expr_store,
            )
        }
        Gt(e1, e2) if !expr_store.get_is_plaintext(e1) || !expr_store.get_is_plaintext(e2) => {
            with_local_expr_store_as_global(
                || {
                    FieldValue::<F>::from(greater_than(
                        FieldValue::<F>::from_id(e1),
                        FieldValue::<F>::from_id(e2),
                        BooleanValue::from(false),
                    ))
                    .expr()
                },
                expr_store,
            )
        }
        Ge(e1, e2) if !expr_store.get_is_plaintext(e1) || !expr_store.get_is_plaintext(e2) => {
            with_local_expr_store_as_global(
                || {
                    FieldValue::<F>::from(greater_than(
                        FieldValue::<F>::from_id(e1),
                        FieldValue::<F>::from_id(e2),
                        BooleanValue::from(true),
                    ))
                    .expr()
                },
                expr_store,
            )
        }
        Abs(e) => {
            with_local_expr_store_as_global(|| abs(FieldValue::<F>::from_id(e)).expr(), expr_store)
        }
        Div(e1, e2) if !expr_store.get_is_plaintext(e1) || !expr_store.get_is_plaintext(e2) => {
            with_local_expr_store_as_global(
                || {
                    euclidean_division(FieldValue::<F>::from_id(e1), FieldValue::<F>::from_id(e2))
                        .0
                        .expr()
                },
                expr_store,
            )
        }
        Rem(e1, e2) if !expr_store.get_is_plaintext(e1) || !expr_store.get_is_plaintext(e2) => {
            with_local_expr_store_as_global(
                || {
                    euclidean_division(FieldValue::<F>::from_id(e1), FieldValue::<F>::from_id(e2))
                        .1
                        .expr()
                },
                expr_store,
            )
        }
        LogicalRightShift(e, c) => with_local_expr_store_as_global(
            || shift_right(FieldValue::<F>::from_id(e), c, false).expr(),
            expr_store,
        ),
        _ => F::field_expr_to_expr(expr),
    }
}

impl LocalCompilationPass for BooleanCircuitBuilder {
    fn expr_store(&mut self) -> &mut IRBuilder {
        &mut self.expr_store
    }

    fn transform(&mut self, expr: Expr<usize>) -> Expr<usize> {
        match expr {
            Expr::Scalar(e) => self.build_circuits(e),
            Expr::Base(e) => self.build_circuits(e),
            _ => expr,
        }
    }
}
