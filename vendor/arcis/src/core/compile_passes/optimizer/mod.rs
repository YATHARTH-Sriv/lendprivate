mod bits_and_other;
mod optimize_curve;
mod optimize_field;

use crate::core::{
    compile_passes::compilation_pass::{CompilationPass, LocalCompilationPass},
    expressions::expr::Expr,
    ir::IntermediateRepresentation,
    ir_builder::IRBuilder,
};

/// Optimizes the already-built circuits.
#[derive(Default)]
pub struct Optimizer {
    expr_store: IRBuilder,
}
impl Optimizer {
    pub fn optimize(old_ir: IntermediateRepresentation) -> IntermediateRepresentation {
        Self::make_and_run(old_ir)
    }
}

impl LocalCompilationPass for Optimizer {
    fn expr_store(&mut self) -> &mut IRBuilder {
        &mut self.expr_store
    }

    fn transform(&mut self, expr: Expr<usize>) -> Expr<usize> {
        match expr {
            Expr::Scalar(e) => self.optimize_field_expr(e),
            Expr::Bit(e) => self.optimize_bit_expr(e),
            Expr::ScalarConversion(e) => self.optimize_conversion_expr(e),
            Expr::Base(e) => self.optimize_field_expr(e),
            Expr::BaseConversion(e) => self.optimize_conversion_expr(e),
            Expr::Curve(e) => self.optimize_curve_expr(e),
            Expr::Other(_) => expr,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        core::{
            circuits::boolean::utils::{equal, CircuitType},
            compile::tests::RNGIds,
            compile_passes::compilation_pass::CompilationPass,
            expressions::{
                bit_expr::{
                    BitExpr::{self, *},
                    BitInputInfo,
                    GenBitExpr,
                },
                conversion_expr::ConversionExpr::*,
                expr::{EvalValue, Expr::*},
                field_expr::{FieldExpr::Input, InputInfo, InputKind},
            },
            global_value::{global_expr_store::with_local_expr_store_as_global, value::FieldValue},
            ir::IntermediateRepresentation,
        },
        utils::{field::ScalarField, number::Number},
    };
    use ff::Field;
    use rand::Rng;
    use rustc_hash::{FxHashMap, FxHashSet};
    use std::rc::Rc;

    fn gen_bit_expr<R: Rng + ?Sized>(r#gen: &mut RNGIds, rng: &mut R) -> BitExpr<usize> {
        (r#gen, rng).r#gen()
    }

    fn count_bit_and(ir: &IntermediateRepresentation) -> usize {
        ir.get_exprs()
            .iter()
            .filter(|e| matches!(e, Bit(And(..))))
            .count()
    }

    /// Tests that binary boolean operations are well optimized by our pipeline.
    #[test]
    fn test_boolean_optimize() {
        let rng = &mut crate::utils::test_rng::get();
        for i in 0..16 {
            let all_are_outputs = i % 2 == 1; // do we output everything or only one expr
            let mut expr_store = IRBuilder::new();
            let input_info = Rc::new(BitInputInfo {
                kind: InputKind::Secret,
                ..BitInputInfo::default()
            });
            let mut expr_gen = RNGIds::new(&Number::from(0), &Number::from(1));
            let input_0 =
                expr_gen.add_expr(&mut expr_store, Bit(BitExpr::Input(0, input_info.clone())));
            expr_gen.add_expr(&mut expr_store, Bit(BitExpr::Input(1, input_info)));
            let mut last_bool_expr_id = input_0;
            for _ in 0..1024 {
                let bool_expr = gen_bit_expr(&mut expr_gen, rng);
                if !bool_expr.is_eval_deterministic_fn_from_deps() {
                    continue;
                }
                if matches!(bool_expr, KeccakF1600(..)) {
                    continue;
                }
                let bool_expr_id = expr_gen.add_expr(&mut expr_store, Bit(bool_expr));
                last_bool_expr_id = bool_expr_id;
            }
            let outputs = if all_are_outputs {
                let n_expr = expr_store.len();
                (input_0..n_expr)
                    .map(|i| expr_store.new_expr(ScalarConversion(BitToBitNum(vec![i], false))))
                    .collect()
            } else {
                let output = expr_store.new_expr(ScalarConversion(BitToBitNum(
                    vec![last_bool_expr_id],
                    false,
                )));
                vec![output]
            };
            let ir = expr_store.into_ir(outputs);
            let opt_ir = Optimizer::make_and_run(ir.clone());
            // twice is sadly necessary
            let opt_ir = Optimizer::make_and_run(opt_ir);

            // Only one AND in the whole circuit.
            assert!(count_bit_and(&opt_ir) <= 1);

            // There are only 16 possible binary operations.
            let n_different = FxHashSet::from_iter(opt_ir.get_outputs().iter().cloned()).len();
            assert!(
                n_different <= 16,
                "n_different is {}, but it should be equal or below 16.\n ir is {opt_ir}",
                n_different
            );

            // Bounded by a constant.
            assert!(opt_ir.get_exprs().len() <= if all_are_outputs { 202 } else { 37 });
            // These constants are the current maximum.
            // 202 is achieved when all 16 boolean binary ops are in the code
            // and there are no Reveal.

            for f_0 in [EvalValue::Bit(false), EvalValue::Bit(true)] {
                for f_1 in [EvalValue::Bit(false), EvalValue::Bit(true)] {
                    let mut input_values = FxHashMap::from_iter([(0, f_0), (1, f_1)].into_iter());
                    let unopt_val = ir.eval(rng, &mut input_values);
                    let opt_val = opt_ir.eval(rng, &mut input_values);
                    assert_eq!(unopt_val, opt_val);
                }
            }
        }
    }

    /// A test for the circuit:
    /// ``#[confidential]
    /// pub fn add_order(order: Order, ob: &mut OrderBook) {
    ///     let mut found: mbool = false.into();
    ///     for i in 0..ORDER_BOOK_SIZE {
    ///         let overwrite = ob.orders[i].size.eq(0) & !found;
    ///         ob.orders[i] = overwrite.select(order, ob.orders[i]);
    ///         found = overwrite | found; // found = overwrite ^ found;
    ///     }
    /// }``
    /// Is XOR better than OR ?
    #[test]
    fn test_boolean_optimize_example() {
        fn build_example(with_xor: bool) -> IntermediateRepresentation {
            let mut expr_store = IRBuilder::new();
            let mut outputs = vec![];
            let input_info = Rc::new(InputInfo {
                kind: InputKind::Secret,
                min: ScalarField::ZERO,
                max: ScalarField::ONE,
                ..InputInfo::default()
            });
            let mut found = expr_store.new_expr(Bit(Val(false)));
            for i in 0usize..4 {
                // Simpler than ob.orders[i].size
                let order = expr_store.new_expr(Scalar(Input(i, input_info.clone())));
                // ob.orders[i].size.eq(0), but in boolean domain
                let eq = with_local_expr_store_as_global(
                    || {
                        FieldValue::<ScalarField>::from(equal(
                            FieldValue::<ScalarField>::from_id(order),
                            FieldValue::<ScalarField>::from(0),
                            CircuitType::default(),
                        ))
                        .expr()
                    },
                    &mut expr_store,
                );
                let ScalarConversion(BitToBitNum(eq, false)) = eq else {
                    panic!("this test needs a rewrite")
                };
                let eq = eq[0];
                // !found
                let not_found = expr_store.new_expr(Bit(Not(found)));
                // let overwrite = ob.orders[i].size.eq(0) & !found;
                let overwrite = expr_store.new_expr(Bit(And(eq, not_found)));
                // Simpler than ob.orders[i] = overwrite.select(order, ob.orders[i]);
                let output =
                    expr_store.new_expr(ScalarConversion(BitToBitNum(vec![overwrite], false)));
                outputs.push(output);
                // found = overwrite | found;
                if with_xor {
                    // with xor
                    found = expr_store.new_expr(Bit(Xor(overwrite, found)));
                } else {
                    // with or
                    // or = !(!a & !b)
                    let not_a = expr_store.new_expr(Bit(Not(overwrite)));
                    let not_b = expr_store.new_expr(Bit(Not(found)));
                    let and = expr_store.new_expr(Bit(And(not_a, not_b)));
                    found = expr_store.new_expr(Bit(Not(and)));
                }
            }
            let output = expr_store.new_expr(ScalarConversion(BitToBitNum(vec![found], false)));
            outputs.push(output);
            expr_store.into_ir(outputs)
        }
        let or_example = build_example(false);
        let xor_example = build_example(true);
        // before opt, xor is better
        assert!(count_bit_and(&or_example) > count_bit_and(&xor_example));
        let opt_or_example = Optimizer::make_and_run(or_example);
        let opt_xor_example = Optimizer::make_and_run(xor_example);
        // after opt, they are equal
        assert_eq!(
            count_bit_and(&opt_or_example),
            count_bit_and(&opt_xor_example)
        );
    }
}
