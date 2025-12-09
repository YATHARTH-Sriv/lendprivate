use crate::core::{
    actually_used_field::ActuallyUsedField,
    bounds::FieldBounds,
    circuits::boolean::{
        boolean_value::BooleanValue,
        utils::{addition_circuit, subtraction_circuit, CircuitType},
    },
    compile_passes::compilation_pass::LocalCompilationPass,
    expressions::{
        bit_expr::BitExpr::{self, And, Xor},
        conversion_expr::{
            ConversionExpr,
            ConversionExpr::{BitFromEdaBit, BitNumToBit, EdaBit, ScalarFromEdaBit},
            EdaBitId,
        },
        expr::Expr,
        field_expr::{
            expr_lincomb,
            FieldExpr::{self, Add, LinComb, Mul, Reveal, Val},
        },
    },
    global_value::global_expr_store::with_local_expr_store_as_global,
    ir::IntermediateRepresentation,
    ir_builder::{ExprStore, IRBuilder},
};
use rustc_hash::{FxHashMap, FxHashSet};
use std::marker::PhantomData;

const SECURITY_FACTOR: usize = 40;

fn is_from_scalar_to_bit<F: ActuallyUsedField>(
    conversion_expr: &ConversionExpr<F, usize>,
) -> Option<usize> {
    if let ConversionExpr::BitNumToBit(i, _, _) = conversion_expr {
        Some(*i)
    } else {
        None
    }
}
fn is_conversion_from_scalar_to_bit(expr: &Expr<usize>) -> Option<usize> {
    match expr {
        Expr::ScalarConversion(e) => is_from_scalar_to_bit(e),
        Expr::BaseConversion(e) => is_from_scalar_to_bit(e),
        _ => None,
    }
}

#[derive(Default)]
struct ConversionInfo {
    bit_num_to_bit_to_expr_id: FxHashMap<(usize, usize, bool), usize>,
    security_factor: usize, // constant
}

/// Introduces EdaBits (extended doubly authenticated bits),
/// in order to do the conversions from arithmetic to bool and inversely.
#[derive(Default)]
pub struct EdaBitIntroducer {
    expr_store: IRBuilder,
    conversion_info: ConversionInfo,
}

impl EdaBitIntroducer {
    fn capping_eda_bits<F: ActuallyUsedField>(&mut self, expr: FieldExpr<F, usize>) -> Expr<usize> {
        match expr {
            FieldExpr::Cap(e, size) => {
                let eda_bit_size =
                    (size + self.conversion_info.security_factor).min(F::NUM_BITS as usize);
                let eda_bit_expr_id = self.expr_store.push_conversion(EdaBit(
                    EdaBitId::new(),
                    eda_bit_size,
                    PhantomData::<F>,
                ));
                let eda_bit_scalar_id = self
                    .expr_store
                    .push_conversion(ScalarFromEdaBit::<F, usize>(eda_bit_expr_id));
                let sum_id = self
                    .expr_store
                    .push_field(Add::<F, usize>(e, eda_bit_scalar_id));
                let revealed_sum_id = self.expr_store.push_field(Reveal::<F, usize>(sum_id));
                let revealed_bits: Vec<usize> = (0..size)
                    .map(|i| {
                        self.expr_store.push_conversion(BitNumToBit::<F, usize>(
                            revealed_sum_id,
                            i,
                            false,
                        ))
                    })
                    .collect();
                let eda_bit_bits: Vec<usize> = (0..size)
                    .map(|i| {
                        self.expr_store
                            .push_conversion(BitFromEdaBit::<F, usize>(eda_bit_expr_id, i))
                    })
                    .collect();
                let sub_bits = with_local_expr_store_as_global(
                    || {
                        subtraction_circuit(
                            revealed_bits
                                .iter()
                                .copied()
                                .map(BooleanValue::new)
                                .collect::<Vec<BooleanValue>>(),
                            eda_bit_bits
                                .iter()
                                .copied()
                                .map(BooleanValue::new)
                                .collect::<Vec<BooleanValue>>(),
                            CircuitType::default(),
                        )
                        .into_iter()
                        .map(|bit| bit.get_id())
                        .collect::<Vec<usize>>()
                    },
                    &mut self.expr_store,
                );
                self.conversion_eda_bits(ConversionExpr::<F, _>::BitToBitNum(sub_bits, false))
            }
            _ => F::field_expr_to_expr(expr),
        }
    }
    fn conversion_eda_bits<F: ActuallyUsedField>(
        &mut self,
        expr: ConversionExpr<F, usize>,
    ) -> Expr<usize> {
        use ConversionExpr::*;
        match expr {
            BitNumToBit(e, i, signed) if !self.expr_store.get_is_plaintext(e) => {
                match self
                    .conversion_info
                    .bit_num_to_bit_to_expr_id
                    .get(&(e, i, signed))
                {
                    Some(n) => self.expr_store.get_expr(*n).clone(),
                    None => {
                        // To convert a scalar x to binary, we:
                        // 1. Have an edaBit r, a random number whose unsigned decomposition can be
                        //    accessed.
                        // 2. We compute and reveal s = x + r.
                        // 3. We compute a binary decomposition of s.
                        // 4. We compute s - r in binary.
                        let bounds = <IRBuilder as ExprStore<F>>::bounds(&self.expr_store, e);
                        let num_size = bounds.bin_size(signed);
                        if num_size > 0 {
                            // Maybe we already computed this.
                            if let Some(n) = self.conversion_info.bit_num_to_bit_to_expr_id.get(&(
                                e,
                                num_size - 1,
                                signed,
                            )) {
                                return if signed {
                                    self.expr_store.get_expr(*n).clone()
                                } else {
                                    Expr::Bit(BitExpr::Val(false))
                                };
                            }
                        }
                        let eda_bit_size = (num_size + self.conversion_info.security_factor)
                            .min(F::NUM_BITS as usize);
                        let eda_bit_expr_id = self.expr_store.push_conversion(EdaBit(
                            EdaBitId::new(),
                            eda_bit_size,
                            PhantomData::<F>,
                        ));
                        let eda_bit_scalar_id = self
                            .expr_store
                            .push_conversion(ScalarFromEdaBit::<F, usize>(eda_bit_expr_id));
                        let sum_id = self
                            .expr_store
                            .push_field(Add::<F, usize>(e, eda_bit_scalar_id));
                        // could_underflow would work here as a name too.
                        // If there is overflow when we add eda_bit,
                        // then there will be underflow when we subtract it.
                        let could_overflow =
                            self.expr_store.bounds(sum_id) == FieldBounds::<F>::All;
                        let mut revealed_sum_id =
                            self.expr_store.push_field(Reveal::<F, usize>(sum_id));
                        if could_overflow && signed {
                            // If it could overflow and it is signed,
                            // then we do an unsigned decomposition of x + (p-1)/2,
                            // from which we can extract a signed decomposition of x.
                            let offset = self.expr_store.push_field(Val(F::TWO_INV - F::ONE));
                            revealed_sum_id = self
                                .expr_store
                                .push_field(Add::<F, usize>(revealed_sum_id, offset));
                        }
                        let used_num_size = if could_overflow {
                            F::NUM_BITS as usize
                        } else {
                            num_size
                        };
                        let zero = <IRBuilder as ExprStore<F>>::push_bit(
                            &mut self.expr_store,
                            BitExpr::Val(false),
                        );
                        let mut revealed_bits: Vec<usize> = (0..used_num_size)
                            .map(|i| {
                                self.expr_store.push_conversion(BitNumToBit::<F, usize>(
                                    revealed_sum_id,
                                    i,
                                    // With signed decomposition, it is hard to handle underflow.
                                    // So we only do signed decomposition when no underflow.
                                    (!could_overflow) && signed,
                                ))
                            })
                            .collect();
                        let mut eda_bit_bits: Vec<usize> = (0..used_num_size)
                            .map(|i| {
                                self.expr_store
                                    .push_conversion(BitFromEdaBit::<F, usize>(eda_bit_expr_id, i))
                            })
                            .collect();
                        if could_overflow {
                            // If underflow could happen, we add a bit before subtraction.
                            // That way we will detect underflow during subtraction.
                            revealed_bits.push(zero);
                            eda_bit_bits.push(zero);
                        }
                        let mut sub_bits = with_local_expr_store_as_global(
                            || {
                                subtraction_circuit(
                                    revealed_bits
                                        .iter()
                                        .copied()
                                        .map(BooleanValue::new)
                                        .collect::<Vec<BooleanValue>>(),
                                    eda_bit_bits
                                        .iter()
                                        .copied()
                                        .map(BooleanValue::new)
                                        .collect::<Vec<BooleanValue>>(),
                                    CircuitType::default(),
                                )
                                .into_iter()
                                .map(|bit| bit.get_id())
                                .collect::<Vec<usize>>()
                            },
                            &mut self.expr_store,
                        );
                        if could_overflow {
                            revealed_bits.pop();
                            eda_bit_bits.pop();
                            let minus_one = self.expr_store.push_field(Val(F::from(-1)));
                            // We can do the following loop a million times and it will still be
                            // correct. Underflow might have happened twice
                            // during the subtraction, so we correct it if it
                            // happened by adding p in binary.
                            for _ in 0..2 {
                                // Underflow happened iff the result is negative,
                                // so the sign bit indicates whether we should add modulus.
                                let has_overflow = *(sub_bits.last().unwrap());
                                let minus_one_if_overflow: Vec<usize> = (0..(used_num_size + 1))
                                    .map(|i| {
                                        let bit =
                                            self.expr_store.push_conversion(
                                                BitNumToBit::<F, usize>(minus_one, i, false),
                                            );
                                        <IRBuilder as ExprStore<F>>::push_bit(
                                            &mut self.expr_store,
                                            And(has_overflow, bit),
                                        )
                                    })
                                    .collect();
                                sub_bits = with_local_expr_store_as_global(
                                    || {
                                        addition_circuit(
                                            sub_bits
                                                .iter()
                                                .copied()
                                                .map(BooleanValue::new)
                                                .collect::<Vec<BooleanValue>>(),
                                            minus_one_if_overflow
                                                .iter()
                                                .copied()
                                                .map(BooleanValue::new)
                                                .collect::<Vec<BooleanValue>>(),
                                            BooleanValue::new(has_overflow),
                                            CircuitType::default(),
                                        )
                                        .into_iter()
                                        .map(|bit| bit.get_id())
                                        .collect::<Vec<usize>>()
                                    },
                                    &mut self.expr_store,
                                );
                            }
                            sub_bits.pop();
                            if signed {
                                // From the unsigned decomposition of x + (p-1)/2,
                                // we extract a signed decomposition of x.
                                let offset = self.expr_store.push_field(Val(F::TWO_INV - F::ONE));
                                let offset_bits: Vec<usize> = (0..used_num_size)
                                    .map(|i| {
                                        self.expr_store.push_conversion(BitNumToBit::<F, usize>(
                                            offset, i, false,
                                        ))
                                    })
                                    .collect();
                                sub_bits = with_local_expr_store_as_global(
                                    || {
                                        subtraction_circuit(
                                            sub_bits
                                                .iter()
                                                .copied()
                                                .map(BooleanValue::new)
                                                .collect::<Vec<BooleanValue>>(),
                                            offset_bits
                                                .iter()
                                                .copied()
                                                .map(BooleanValue::new)
                                                .collect::<Vec<BooleanValue>>(),
                                            CircuitType::default(),
                                        )
                                        .into_iter()
                                        .map(|bit| bit.get_id())
                                        .collect::<Vec<usize>>()
                                    },
                                    &mut self.expr_store,
                                );
                            }
                        }
                        sub_bits[0..num_size]
                            .iter()
                            .enumerate()
                            .for_each(|(i, expr_id)| {
                                self.conversion_info
                                    .bit_num_to_bit_to_expr_id
                                    .insert((e, i, signed), *expr_id);
                            });
                        if signed {
                            self.expr_store
                                .get_expr(sub_bits[i.min(num_size - 1)])
                                .clone()
                        } else if i >= num_size {
                            Expr::Bit(BitExpr::Val(false))
                        } else {
                            self.expr_store.get_expr(sub_bits[i]).clone()
                        }
                    }
                }
            }
            BitToBitNum(v, signed) => {
                let n = v.len();
                F::field_expr_to_expr(LinComb(
                    v.iter()
                        .enumerate()
                        .map(|(i, e)| {
                            let c = if signed && i + 1 == n {
                                F::negative_power_of_two(i)
                            } else {
                                F::power_of_two(i)
                            };
                            if self.expr_store.get_is_plaintext(*e) {
                                let scalar =
                                    self.expr_store.push_conversion(ScalarFromPlaintextBit::<F, usize>(*e));
                                (scalar, c)
                            } else {
                                let eda = self.expr_store.push_conversion(EdaBit(
                                    EdaBitId::new(),
                                    1,
                                    PhantomData::<F>,
                                ));
                                let eda_bit =
                                    self.expr_store.push_conversion(BitFromEdaBit::<F, usize>(eda, 0));
                                let eda_scalar =
                                    self.expr_store.push_conversion(ScalarFromEdaBit::<F, usize>(eda));
                                let xor =
                                    <IRBuilder as ExprStore<F>>::push_bit(&mut self.expr_store, Xor(*e, eda_bit));
                                let revealed = <IRBuilder as ExprStore<F>>::push_bit(
                                    &mut self.expr_store,
                                    BitExpr::Reveal(xor),
                                );
                                let revealed_scalar = self.expr_store
                                    .push_conversion(ScalarFromPlaintextBit::<F, usize>(revealed));
                                let prod =
                                    self.expr_store.push_field(Mul::<F, usize>(revealed_scalar, eda_scalar));
                                let scalar_xor = <IRBuilder as ExprStore<F>>::push_field(
                                    &mut self.expr_store,
                                    expr_lincomb!((eda_scalar, 1), (revealed_scalar, 1), (prod, -2); 0),
                                );
                                (scalar_xor, c)
                            }
                        })
                        .collect(),
                    0.into(),
                ))
            }
            _ => F::conversion_expr_to_expr(expr),
        }
    }
}

impl LocalCompilationPass for EdaBitIntroducer {
    fn expr_store(&mut self) -> &mut IRBuilder {
        &mut self.expr_store
    }

    fn setup(&mut self, old_ir: &IntermediateRepresentation) {
        let mut conversions_using_eda_bits: FxHashSet<usize> = FxHashSet::default();
        old_ir.get_exprs().iter().for_each(|x| {
            if let Some(i) = is_conversion_from_scalar_to_bit(x) {
                if !old_ir.get_is_plaintext()[i] && !conversions_using_eda_bits.contains(&i) {
                    conversions_using_eda_bits.insert(i);
                }
            }
        });
        self.conversion_info.security_factor = SECURITY_FACTOR;
    }

    fn transform(&mut self, expr: Expr<usize>) -> Expr<usize> {
        match expr {
            Expr::ScalarConversion(e) => self.conversion_eda_bits(e),
            Expr::BaseConversion(e) => self.conversion_eda_bits(e),
            Expr::Scalar(e) => self.capping_eda_bits(e),
            Expr::Base(e) => self.capping_eda_bits(e),
            _ => expr,
        }
    }
}
