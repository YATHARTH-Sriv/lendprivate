use crate::{
    core::{actually_used_field::ActuallyUsedField, circuits::boolean::boolean_value::Boolean},
    traits::{GreaterEqual, GreaterThan, Invert, Random, Reveal},
};
use std::ops::{Add, AddAssign, Mul, MulAssign, Sub, SubAssign};

// The notation is taken from [here](https://en.wikipedia.org/wiki/Reed%E2%80%93Solomon_error_correction#The_BCH_view:_The_codeword_as_a_sequence_of_coefficients)
// and [here](https://en.wikipedia.org/wiki/Reed%E2%80%93Solomon_error_correction#Peterson%E2%80%93Gorenstein%E2%80%93Zierler_decoder).
// N stands for an upper bound on the block length n, K for an upper bound
// on the message length k, and D = N - K + 1 for the distance.
// If t is the threshold of malicious nodes we want to support we set k = t + 1.

#[derive(Clone, Debug, Default)]
pub struct KeyRecoveryReedSolomonInit;

impl KeyRecoveryReedSolomonInit {
    // Compute the coefficients of the generator polynomial
    // g(x) = (x - alpha) * (x - alpha^2) * .. * (x - alpha^(d - 1))
    // and store them in an array of size D.
    // This is computed by each node.
    #[allow(dead_code)]
    fn compute_generator_polynomial<const D: usize, F: ActuallyUsedField>(d: usize) -> [F; D] {
        let mut g = [F::from(0); D];
        let mut alpha_pow_j = F::MULTIPLICATIVE_GENERATOR;
        g[0] = -alpha_pow_j;
        g[1] = F::from(1);
        for _ in 0..d - 2 {
            alpha_pow_j *= F::MULTIPLICATIVE_GENERATOR;
            let mut tmp = g;
            tmp.rotate_right(1);
            for i in 0..D {
                g[i] *= -alpha_pow_j;
                g[i] += tmp[i];
            }
        }

        g
    }

    /// Encodes the value val using Reed-Solomon encoding.
    /// The message polynomial is any degree-k-1 polynomial
    /// whose sum of coefficients equals val (you can see this
    /// as k-secret-sharing val and then define a polynomial with
    /// coefficients the secret-shares). The message polynomial is
    /// then encoded by multiplying with the generator polynomial g.
    // Here, D is the number of coefficients of the generator polynomial
    // (i.e., it is of degree D - 1) and N is the length of the code.
    // The message is thus of length K = N - D + 1.
    // Typical values: N = 300, D = 201 and K = 100.
    // This guarantees that up to 99 corrupt peers cannot recover the message,
    // nor can they sabotage the recovery and would be identified if they tried.
    pub fn encode<
        const N: usize,
        const D: usize,
        B: Boolean,
        T: Random
            + Mul<T, Output = T>
            + Sub<T, Output = T>
            + AddAssign<T>
            + SubAssign<T>
            + GreaterEqual<T, Output = B>
            + From<B>
            + From<usize>
            + Copy,
    >(
        val: T,
        g: [T; D],
        k: T,
    ) -> [T; N] {
        // Secret-share val and view the secret-shares as the coefficients of
        // the message polynomial p(x). The first k coefficients are non-zero,
        // the remaining ones are 0.
        let mut p = vec![val];
        for i in 0..N - D {
            let r = T::from(T::from(i).lt(k - T::from(1))) * T::random();
            p[0] -= r;
            p.push(r);
        }

        // Perform the polynomial multiplication between
        // g(x) = g[0] + g[1] * x + .. + g[D - 1] * x^(D - 1) and
        // p(x) = p[0] + p[1] * x + .. + p[N - D] * x^(N - D),
        // which yields s(x) of degree N - 1.
        // Note: the actual degrees of g, p and s might be less (for p the degree is k - 1).
        let mut s = [T::from(0); N];
        for i in 0..N {
            for j in 0..=i {
                if i - j < D && j < N - D + 1 {
                    s[i] += g[i - j] * p[j];
                }
            }
        }

        s
    }
}

#[derive(Clone, Debug, Default)]
pub struct KeyRecoveryReedSolomonFinal;

impl KeyRecoveryReedSolomonFinal {
    /// Given the N coefficients of the polynomial r, compute d - 1 syndromes
    /// r(alpha), r(alpha^2), .., r(alpha^(d - 1)).
    pub fn compute_syndromes<
        const N: usize,
        const DMINUSONE: usize,
        F: ActuallyUsedField,
        B: Boolean,
        T: Mul<T, Output = T>
            + AddAssign<T>
            + MulAssign<T>
            + GreaterEqual<T, Output = B>
            + From<B>
            + From<F>
            + From<usize>
            + Reveal
            + Copy,
    >(
        r: [T; N],
        d_minus_one: T,
    ) -> [T; DMINUSONE] {
        // Can be done more efficiently..
        let mut syndromes = [r[0]; DMINUSONE];
        let mut alpha_pow_j = F::MULTIPLICATIVE_GENERATOR;
        for (j, syndrome) in syndromes.iter_mut().enumerate() {
            let mut pow = alpha_pow_j;
            for r_i in r.iter().skip(1) {
                *syndrome += *r_i * T::from(pow);
                pow *= alpha_pow_j;
            }
            // Set syndrome to 0 for j >= d - 1.
            *syndrome *= T::from(T::from(j).lt(d_minus_one));
            alpha_pow_j *= F::MULTIPLICATIVE_GENERATOR;
        }

        syndromes
            .into_iter()
            .map(|syndrome| syndrome.reveal())
            .collect::<Vec<T>>()
            .try_into()
            .unwrap_or_else(|v: Vec<T>| {
                panic!("Expected a Vec of length {} (found {})", DMINUSONE, v.len())
            })
    }

    /// Given the syndromes, compute the errors. This will be done on the node,
    /// using Berlekamp-Massey, Chien search and Forney's algorithm.
    #[allow(dead_code, non_snake_case)]
    fn compute_errors<const N: usize, F: ActuallyUsedField>(syndromes: Vec<F>) -> [F; N] {
        // Compute the error locator polynomial Lambda using the Berlekamp-Massey algorithm.
        // Notation-wise we follow [this](https://en.wikipedia.org/wiki/Berlekamp%E2%80%93Massey_algorithm#Pseudocode).
        let mut C = vec![F::from(1)];
        let mut B = vec![F::from(1)];
        let mut L = 0usize;
        let mut m = 1usize;
        let mut b = F::from(1);
        for n in 0..syndromes.len() {
            let mut d = syndromes[n];
            for i in 1..=L {
                d += C[i] * syndromes[n - i];
            }

            if d.eq(&F::from(0)) {
                m += 1;
            } else if 2 * L <= n {
                let T = C.clone();
                let db_inv = d * b.invert();
                C.append(&mut vec![F::from(0); m + B.len() - C.len()]);
                for i in 0..B.len() {
                    C[m + i] -= db_inv * B[i];
                }
                L = n + 1 - L;
                B = T;
                b = d;
                m = 1usize;
            } else {
                let db_inv = d * b.invert();
                C.append(&mut vec![F::from(0); m + B.len() - C.len()]);
                for i in 0..B.len() {
                    C[m + i] -= db_inv * B[i];
                }
                m += 1;
            }
        }
        // L now corresponds to the number of errors and C corresponds to Lambda.

        // We perform the [Chien search](https://en.wikipedia.org/wiki/Chien_search)
        // to find the roots of the reversed Lambda.
        let mut alpha_pows = vec![F::from(1)];
        for i in 0..L {
            alpha_pows.push(alpha_pows[i] * F::MULTIPLICATIVE_GENERATOR);
        }
        let mut lambdas = C.iter().copied().rev().collect::<Vec<F>>();
        let mut error_locations = vec![lambdas
            .iter()
            .copied()
            .reduce(|a, b| a + b)
            .unwrap()
            .eq(&F::from(0))];
        for _ in 0..N - 1 {
            lambdas = lambdas
                .iter()
                .zip(alpha_pows.clone())
                .map(|(lambda, pow)| *lambda * pow)
                .collect::<Vec<F>>();
            error_locations.push(
                lambdas
                    .iter()
                    .copied()
                    .reduce(|a, b| a + b)
                    .unwrap()
                    .eq(&F::from(0)),
            );
        }

        // [Forney's algorithm](https://en.wikipedia.org/wiki/Forney_algorithm).
        let Lambda_prime = C
            .iter()
            .copied()
            .enumerate()
            .skip(1)
            .map(|(i, lambda)| F::from(i as u64) * lambda)
            .collect::<Vec<F>>();
        let mut Omega = Vec::new();
        for i in 0..L {
            let mut omega_i = F::from(0);
            for j in 0..=i {
                if i - j < syndromes.len() && j < L + 1 {
                    omega_i += syndromes[i - j] * C[j];
                }
            }
            Omega.push(omega_i);
        }

        fn eval_poly<F: ActuallyUsedField>(poly: Vec<F>, x: F) -> F {
            let mut res = poly[0];
            let mut pow = F::from(1);
            for c in poly.into_iter().skip(1) {
                pow *= x;
                res += c * pow;
            }
            res
        }

        let mut errors = [F::from(0); N];
        let mut pow = F::from(1);
        for (i, e) in error_locations.into_iter().enumerate() {
            if e {
                let X_inv = pow.invert();
                let num = eval_poly(Omega.clone(), X_inv);
                let denom = eval_poly(Lambda_prime.clone(), X_inv);
                errors[i] = -num * denom.invert();
            }
            pow *= F::MULTIPLICATIVE_GENERATOR;
        }

        errors
    }

    // We know that the generator polynomial g does not vanish at the consecutive
    // powers alpha^d, .., alpha^(d + k - 1). Observe that for i = 0, .., k - 1, we have
    // s(alpha^(d + i)) = p(alpha^(d + i)) * g(alpha^(d + i)).
    // It suffices to evaluate s(alpha^(d + i)), for i = 0, .., k - 1, to know the value
    // of p at k distinct points, more precisely,
    // p(alpha^(d + i)) = s(alpha^(d + i)) / g(alpha^(d + i)), for i = 0, .., k - 1.
    // Since we are interested in p(1) we compute the Lagrange polynomials evaluated at 1,
    // l_{alpha^(d + i)}(1), for i = 0, .., k - 1, and divide them by g(alpha^(d + i)).
    // This will be computed by each node.
    #[allow(dead_code)]
    fn compute_scaled_polynomials<const K: usize, F: ActuallyUsedField>(
        d: usize,
        k: usize,
    ) -> ([F; K], [F; K]) {
        let alpha_pows = (0..d + k - 1)
            .scan(F::from(1), |acc, _| {
                *acc *= F::MULTIPLICATIVE_GENERATOR;
                Some(*acc)
            })
            .collect::<Vec<F>>();
        // Lagrange polynomials at 1 multiplied by the inverse of g(alpha^(d + i)).
        let mut scaled_polynomials = alpha_pows
            .iter()
            .copied()
            .skip(d - 1)
            .map(|x| {
                // numerator of Lagrange polynomial
                let num = alpha_pows
                    .iter()
                    .copied()
                    .skip(d - 1)
                    .filter(|val| *val != x)
                    .map(|val| F::from(1) - val)
                    .reduce(|a, b| a * b)
                    .unwrap();
                // denominator of Lagrange polynomial
                let denom = alpha_pows
                    .iter()
                    .copied()
                    .skip(d - 1)
                    .filter(|val| *val != x)
                    .map(|val| x - val)
                    .reduce(|a, b| a * b)
                    .unwrap();
                let poly = num * denom.invert();
                let g_at_alpha_pow = alpha_pows
                    .iter()
                    .copied()
                    .take(d - 1)
                    .map(|z| x - z)
                    .reduce(|a, b| a * b)
                    .unwrap();
                poly * g_at_alpha_pow.invert()
            })
            .collect::<Vec<F>>();

        // We remove the first d - 1 powers of alpha and
        // fill up alpha_pows and scaled_polynomials with zeros.
        let mut alpha_pows = alpha_pows.iter().copied().skip(d - 1).collect::<Vec<F>>();
        alpha_pows.append(&mut vec![F::from(0); K - k]);
        scaled_polynomials.append(&mut vec![F::from(0); K - k]);

        (
            alpha_pows.try_into().unwrap_or_else(|v: Vec<F>| {
                panic!("Expected a Vec of length {} (found {})", K, v.len())
            }),
            scaled_polynomials.try_into().unwrap_or_else(|v: Vec<F>| {
                panic!("Expected a Vec of length {} (found {})", K, v.len())
            }),
        )
    }

    /// Once the error polynomial e is computed, subtract it from r.
    pub fn subtract_errors<const N: usize, T: Sub<T, Output = T>>(r: [T; N], e: [T; N]) -> [T; N] {
        r.into_iter()
            .zip(e)
            .map(|(coeff_r, coeff_e)| coeff_r - coeff_e)
            .collect::<Vec<T>>()
            .try_into()
            .unwrap_or_else(|v: Vec<T>| {
                panic!("Expected a Vec of length {} (found {})", N, v.len())
            })
    }

    /// Recover the polynomial p from the corrected codeword s and evaluate at 1
    /// to obtain val (equivalently, sum the coefficients of p).
    pub fn decode<
        const N: usize,
        const K: usize,
        B: Boolean,
        T: Mul<T, Output = T>
            + MulAssign<T>
            + Add<T, Output = T>
            + AddAssign<T>
            + GreaterThan<T, Output = B>
            + From<usize>
            + Copy,
    >(
        s: [T; N],
        alpha_pows: [T; K],
        scaled_polynomials: [T; K],
    ) -> T {
        // compute s(alpha^d), .., s(alpha^(d + k - 1))
        let s_at_alpha_pows = alpha_pows
            .into_iter()
            .map(|alpha_pow_j| {
                let mut pow = alpha_pow_j;
                let mut s_at_alpha_pow = s[0];
                for s_i in s.iter().skip(1) {
                    s_at_alpha_pow += *s_i * pow;
                    pow *= alpha_pow_j;
                }
                s_at_alpha_pow
            })
            .collect::<Vec<T>>();

        // scaled_polynomials are of the form l_{alpha^(d + i)}(1) / g(alpha^(d + i)),
        // for i = 0, .., k - 1. Multiplying the ith s_at_alpha_pow by the ith scaled_polynomial
        // yields s(alpha^(d + i)) * l_{alpha^(d + i)}(1) / g(alpha^(d + i))
        // = p(alpha^(d + i)) * l_{alpha^(d + i)}(1).
        // Summing all the above yields p(1).
        scaled_polynomials
            .into_iter()
            .zip(s_at_alpha_pows)
            .map(|(poly, s_at_alpha_pow)| poly * s_at_alpha_pow)
            .reduce(|a, b| a + b)
            .unwrap()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        core::{
            bounds::FieldBounds,
            circuits::boolean::boolean_value::BooleanValue,
            expressions::{
                expr::EvalValue,
                field_expr::{FieldExpr, InputKind},
            },
            global_value::{global_expr_store::with_local_expr_store_as_global, value::FieldValue},
            ir_builder::{ExprStore, IRBuilder},
        },
        utils::field::BaseField,
    };
    use rand::{seq::SliceRandom, Rng};

    const N: usize = 300;
    const K: usize = (N - 1) / 3 + 1;
    const D: usize = N - K + 1;

    #[allow(dead_code)]
    struct TestKeyRecovery {
        n: usize,
        k: usize,
        d: usize,
    }

    impl TestKeyRecovery {
        #[allow(dead_code)]
        pub fn new(n: usize) -> Self {
            let k = (n - 1) / 3 + 1;
            Self { n, k, d: n - k + 1 }
        }
    }

    #[test]
    fn test_recovery() {
        // Generate the desc.
        let mut rng = &mut crate::utils::test_rng::get();
        let mut n = N;
        while rng.gen_bool(0.875) && n > 4 {
            n -= 1;
        }
        let desc = TestKeyRecovery::new(n);

        // ##### Encoding #####

        // Generate the input.
        let mut expr_store = IRBuilder::new();
        let input = BaseField::random();
        let input_id = expr_store.push_field(FieldExpr::Input(
            0,
            FieldBounds::<BaseField>::All.as_input_info(InputKind::Secret),
        ));

        // Computed by each node.
        let g = KeyRecoveryReedSolomonInit::compute_generator_polynomial::<D, BaseField>(desc.d);

        // Computed by the source MXE M (we omit the encryption).
        let s_ids = with_local_expr_store_as_global(
            || {
                let s = KeyRecoveryReedSolomonInit::encode::<
                    N,
                    D,
                    BooleanValue,
                    FieldValue<BaseField>,
                >(
                    FieldValue::<BaseField>::from_id(input_id),
                    g.into_iter()
                        .map(FieldValue::<BaseField>::from)
                        .collect::<Vec<FieldValue<BaseField>>>()
                        .try_into()
                        .unwrap_or_else(|v: Vec<FieldValue<BaseField>>| {
                            panic!("Expected a Vec of length {} (found {})", D, v.len())
                        }),
                    FieldValue::<BaseField>::from(desc.k),
                );

                s.into_iter().map(|val| val.get_id())
            },
            &mut expr_store,
        )
        .collect::<Vec<usize>>();
        let ir = expr_store.into_ir(s_ids);
        let mut input_map = [EvalValue::Base(input)].into_iter().enumerate().collect();
        let s = ir
            .eval(rng, &mut input_map)
            .map(|x| {
                x.into_iter()
                    .map(BaseField::eval_value_to_field)
                    .collect::<Vec<BaseField>>()
            })
            .unwrap();

        // ##### Key Storage #####

        // We introduce errors.
        let mut errors = vec![BaseField::from(0); desc.n];
        // We can correct up to k - 1 errors.
        let mut nu = desc.k - 1;
        while rng.gen_bool(0.5) && nu > 0 {
            nu -= 1;
        }
        // We also occasionally want to test the case where there is no error.
        if rng.gen_bool(0.125) {
            nu = 0;
        }
        for error in errors.iter_mut().take(nu) {
            *error = BaseField::random();
        }
        errors.shuffle(&mut rng);
        errors.append(&mut vec![BaseField::from(0); N - desc.n]);
        let errors: [BaseField; N] = errors.try_into().unwrap_or_else(|v: Vec<BaseField>| {
            panic!("Expected a Vec of length {} (found {})", N, v.len())
        });

        let r: [BaseField; N] = s
            .into_iter()
            .zip(errors)
            .map(|(val_s, val_e)| val_s + val_e)
            .collect::<Vec<BaseField>>()
            .try_into()
            .unwrap_or_else(|v: Vec<BaseField>| {
                panic!("Expected a Vec of length {} (found {})", N, v.len())
            });

        // ##### Decoding #####

        // Computed by MXE M' (we omit the decryption).
        // First compute the syndromes.
        let mut expr_store = IRBuilder::new();
        let r_ids = (0..N)
            .map(|i| {
                expr_store.push_field(FieldExpr::Input(
                    i,
                    FieldBounds::<BaseField>::All.as_input_info(InputKind::Secret),
                ))
            })
            .collect::<Vec<usize>>();
        let mut r_input = r.iter().map(|x| EvalValue::Base(*x)).enumerate().collect();

        let syndromes_id = with_local_expr_store_as_global(
            || {
                let syndromes = KeyRecoveryReedSolomonFinal::compute_syndromes::<
                    N,
                    { D - 1 },
                    BaseField,
                    BooleanValue,
                    FieldValue<BaseField>,
                >(
                    r_ids
                        .iter()
                        .copied()
                        .map(FieldValue::<BaseField>::from_id)
                        .collect::<Vec<FieldValue<BaseField>>>()
                        .try_into()
                        .unwrap_or_else(|v: Vec<FieldValue<BaseField>>| {
                            panic!("Expected a Vec of length {} (found {})", N, v.len())
                        }),
                    FieldValue::<BaseField>::from(desc.d - 1),
                );

                syndromes.into_iter().map(|val| val.get_id())
            },
            &mut expr_store,
        )
        .collect::<Vec<usize>>();
        let ir = expr_store.into_ir(syndromes_id);
        let syndromes = ir
            .eval(rng, &mut r_input)
            .map(|x| {
                x.into_iter()
                    .map(BaseField::eval_value_to_field)
                    .collect::<Vec<BaseField>>()
            })
            .unwrap();

        // Each node computes the errors, given the public syndromes.
        let e = KeyRecoveryReedSolomonFinal::compute_errors::<N, BaseField>(
            syndromes
                .into_iter()
                .take(desc.d - 1)
                .collect::<Vec<BaseField>>(),
        );
        assert_eq!(e, errors);

        // Computed by each node.
        let (alpha_pows, scaled_polynomials) =
            KeyRecoveryReedSolomonFinal::compute_scaled_polynomials::<K, BaseField>(desc.d, desc.k);

        let mut expr_store = IRBuilder::new();
        // Same r_ids as above (in reality, the former will correspond to the encrypted r's
        // while the latter are the secret-shared r's).
        let r_ids = (0..N)
            .map(|i| {
                expr_store.push_field(FieldExpr::Input(
                    i,
                    FieldBounds::<BaseField>::All.as_input_info(InputKind::Secret),
                ))
            })
            .collect::<Vec<usize>>();

        let recovered_id = with_local_expr_store_as_global(
            || {
                let s = KeyRecoveryReedSolomonFinal::subtract_errors::<N, FieldValue<BaseField>>(
                    r_ids
                        .iter()
                        .copied()
                        .map(FieldValue::<BaseField>::from_id)
                        .collect::<Vec<FieldValue<BaseField>>>()
                        .try_into()
                        .unwrap_or_else(|v: Vec<FieldValue<BaseField>>| {
                            panic!("Expected a Vec of length {} (found {})", N, v.len())
                        }),
                    e.into_iter()
                        .map(FieldValue::<BaseField>::from)
                        .collect::<Vec<FieldValue<BaseField>>>()
                        .try_into()
                        .unwrap_or_else(|v: Vec<FieldValue<BaseField>>| {
                            panic!("Expected a Vec of length {} (found {})", N, v.len())
                        }),
                );
                let recovered = KeyRecoveryReedSolomonFinal::decode::<
                    N,
                    K,
                    BooleanValue,
                    FieldValue<BaseField>,
                >(
                    s,
                    alpha_pows
                        .into_iter()
                        .map(FieldValue::<BaseField>::from)
                        .collect::<Vec<FieldValue<BaseField>>>()
                        .try_into()
                        .unwrap_or_else(|v: Vec<FieldValue<BaseField>>| {
                            panic!("Expected a Vec of length {} (found {})", K, v.len())
                        }),
                    scaled_polynomials
                        .into_iter()
                        .map(FieldValue::<BaseField>::from)
                        .collect::<Vec<FieldValue<BaseField>>>()
                        .try_into()
                        .unwrap_or_else(|v: Vec<FieldValue<BaseField>>| {
                            panic!("Expected a Vec of length {} (found {})", K, v.len())
                        }),
                );

                recovered.get_id()
            },
            &mut expr_store,
        );
        let ir = expr_store.into_ir(vec![recovered_id]);
        let recovered = ir
            .eval(rng, &mut r_input)
            .map(|x| {
                x.into_iter()
                    .map(BaseField::eval_value_to_field)
                    .collect::<Vec<BaseField>>()
            })
            .unwrap()[0];
        assert_eq!(recovered, input);
    }
}
