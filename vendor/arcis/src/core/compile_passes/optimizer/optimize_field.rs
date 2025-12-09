use crate::core::{
    actually_used_field::ActuallyUsedField,
    bounds::IsBounds,
    compile_passes::optimizer::Optimizer,
    expressions::{
        circuit::ArithmeticCircuitId,
        expr::Expr,
        field_expr::{
            expr_lincomb,
            FieldExpr,
            FieldExpr::{LinComb, Val},
        },
    },
    ir_builder::ExprStore,
};
use std::collections::BTreeMap;

impl Optimizer {
    fn is_constant<F: ActuallyUsedField>(&self, e: usize) -> Option<F> {
        self.expr_store.bounds(e).as_constant()
    }
    fn merge_lincomb<F: ActuallyUsedField>(&self, v: Vec<(usize, F)>, c: F) -> Expr<usize> {
        let mut coeffs: BTreeMap<usize, F> = BTreeMap::new();
        let mut new_c = c;
        fn add_expr<F: ActuallyUsedField>(coeffs: &mut BTreeMap<usize, F>, e: usize, factor: F) {
            match coeffs.get_mut(&e) {
                None => {
                    coeffs.insert(e, factor);
                }
                Some(mut_factor) => {
                    *mut_factor += factor;
                }
            }
        }
        for (e, factor) in &v {
            match F::expr_to_field_expr(self.expr_store.get_expr(*e).clone()) {
                // The 16 limit is for performance reasons.
                // Unlimited, this would lead to quadratic complexity for compiling sums
                // And potentially for the circuit size too.
                Some(LinComb(v2, c2)) if v2.len() < 16 => {
                    for (e2, factor2) in v2 {
                        add_expr(&mut coeffs, e2, *factor * factor2)
                    }
                    new_c += *factor * c2;
                }
                Some(Val(c2)) => new_c += *factor * c2,
                _ => add_expr(&mut coeffs, *e, *factor),
            }
        }
        let coeffs: Vec<_> = coeffs
            .iter()
            .filter(|(_, x)| **x != F::ZERO)
            .map(|(expr1, x)| (*expr1, *x))
            .collect();
        if coeffs.is_empty() {
            F::field_expr_to_expr(Val(new_c))
        } else if new_c == F::ZERO && coeffs.len() == 1 && coeffs[0].1 == F::ONE {
            self.expr_store.get_expr(coeffs[0].0).clone()
        } else {
            F::field_expr_to_expr(LinComb(coeffs, new_c))
        }
    }

    pub fn optimize_field_expr<F: ActuallyUsedField>(
        &mut self,
        expr: FieldExpr<F, usize>,
    ) -> Expr<usize> {
        use FieldExpr::*;
        match expr {
            LinComb(v, c) => self.merge_lincomb(v, c),
            Mul(e1, e2) => {
                if let Some(c) = self.is_constant(e1) {
                    self.merge_lincomb(vec![(e2, c)], F::ZERO)
                } else if let Some(c) = self.is_constant(e2) {
                    self.merge_lincomb(vec![(e1, c)], F::ZERO)
                } else if e1 > e2 {
                    F::field_expr_to_expr(Mul(e2, e1))
                } else {
                    F::field_expr_to_expr(expr)
                }
            }
            Equal(e1, e2) => {
                if self.is_constant(e2) == Some(F::ZERO) {
                    // already optimized
                    F::field_expr_to_expr(expr)
                } else {
                    let (e1, e2) = (e1.min(e2), e1.max(e2));
                    let sub = self.merge_lincomb(expr_lincomb!((e1, 1), (e2, -1)), F::ZERO);
                    let e_sub = self.expr_store.new_expr(sub);
                    let is_constant: Option<F> = self.is_constant(e_sub);
                    if let Some(val) = is_constant {
                        F::field_expr_to_expr(Val((val == F::ZERO).into()))
                    } else {
                        let e_zero = self.expr_store.push_field(Val(F::ZERO));
                        F::field_expr_to_expr(Equal(e_sub, e_zero))
                    }
                }
            }
            Gt(e1, e2) => {
                if e1 == e2 {
                    F::field_expr_to_expr(Val(F::ZERO))
                } else if let (Some(c1), Some(c2)) =
                    (self.is_constant::<F>(e1), self.is_constant(e2))
                {
                    F::field_expr_to_expr(Val((c1 > c2).into()))
                } else {
                    F::field_expr_to_expr(expr)
                }
            }
            Ge(e1, e2) => {
                if e1 == e2 {
                    F::field_expr_to_expr(Val(1.into()))
                } else if let (Some(c1), Some(c2)) =
                    (self.is_constant::<F>(e1), self.is_constant(e2))
                {
                    F::field_expr_to_expr(Val((c1 >= c2).into()))
                } else {
                    F::field_expr_to_expr(expr)
                }
            }
            Add(e1, e2) => self.merge_lincomb(expr_lincomb!((e1, 1), (e2, 1)), F::ZERO),
            Sub(e1, e2) => self.merge_lincomb(expr_lincomb!((e1, 1), (e2, -1)), F::ZERO),
            Neg(e) => self.merge_lincomb(expr_lincomb!((e, -1)), F::ZERO),
            Reveal(e) => {
                let expr = self.expr_store.get_expr(e);
                expr.clone()
            }
            Bounds(e, _) => {
                let expr = self.expr_store.get_expr(e);
                expr.clone()
            }
            Where(e1, e2, e3) => {
                let sub = self.merge_lincomb(expr_lincomb!((e2, 1), (e3, -1)), F::ZERO);
                let e_sub = self.expr_store.new_expr(sub);
                let e_prod = self.expr_store.push_field(Mul::<F, _>(e1, e_sub));
                self.merge_lincomb(expr_lincomb!((e_prod, 1), (e3, 1)), F::ZERO)
            }
            BitOr(e1, e2) => {
                let e_prod = self.expr_store.push_field(Mul::<F, _>(e1, e2));
                self.merge_lincomb(expr_lincomb!((e1, 1), (e2, 1), (e_prod, -1)), F::ZERO)
            }
            BitXor(e1, e2) => {
                let e_prod = self.expr_store.push_field(Mul::<F, _>(e1, e2));
                self.merge_lincomb(expr_lincomb!((e1, 1), (e2, 1), (e_prod, -2)), F::ZERO)
            }
            PrivateVal(v) => F::field_expr_to_expr(Val(v)),
            SubCircuit(v, ArithmeticCircuitId::Div, 0) => {
                assert_eq!(v.len(), 2);
                let e_a = v[0];
                let e_b = v[1];
                let expr_b = self.expr_store.get_expr(e_b).clone();
                let res = if let Some(SubCircuit(v2, ArithmeticCircuitId::Sqrt, 0)) =
                    F::expr_to_field_expr(expr_b)
                {
                    SubCircuit(vec![e_a, v2[0]], ArithmeticCircuitId::DivSqrt, 0)
                } else {
                    SubCircuit(v, ArithmeticCircuitId::Div, 0)
                };
                F::field_expr_to_expr(res)
            }
            y => F::field_expr_to_expr(y),
        }
    }
}
