//! Minimum Description Length (MDL) vitrification stopping law.
//!
//! `scry` promotes a learned rule into a vitrified, zero-token deterministic gate only when the
//! rule *compresses* the evidence it was learned from. In two-part MDL form:
//!
//! ```text
//! L(Rule) + L(Exceptions | Rule) + min_net_gain_bits  <  L(Raw Data)
//! ```
//!
//! Every quantity is an exact codelength in bits computed from combinatorial counts, so the law
//! has no tunable smoothing parameters. The only knobs ([`MdlConfig`]) are safety policy: how
//! much support is required, how many false positives are tolerated, and how strongly a false
//! positive is penalised relative to a false negative.
//!
//! A bloated "Gen-4" rule that memorises individual cases pays for every AST node and literal it
//! carries and fails to compress, so it is rejected as over-crystallised. A compact "Gen-2" rule
//! that captures the structure of the evidence compresses and is promoted.

use crate::actuarial::validate_unit_interval_f64;

/// `log2(c0)` where `c0 ≈ 2.865064` is Rissanen's normalising constant for the universal
/// integer code `log2*`, so that the implied code satisfies Kraft's inequality with equality.
const LOG2_RISSANEN_C0: f64 = 1.518_567_366_364_848_2;

/// Exact `log2(n choose k)`, computed as a stable sum of logarithms (never forms the binomial).
///
/// - `k == 0` or `k == n` returns `0.0` (exactly one subset).
/// - `k > n` returns `f64::NEG_INFINITY` (zero subsets; such a configuration is impossible and
///   the evaluator rejects it during validation before ever asking for its codelength).
pub fn log2_binom(n: usize, k: usize) -> f64 {
    if k > n {
        return f64::NEG_INFINITY;
    }
    let k = k.min(n - k);
    (1..=k)
        .map(|i| ((n - k + i) as f64).log2() - (i as f64).log2())
        .sum()
}

/// Rissanen's universal codelength for a positive integer:
/// `log2*(n) = log2(c0) + log2(n) + log2(log2(n)) + ...`, summing only the positive terms.
///
/// Every additional AST node or parameter therefore pays an honest, strictly non-decreasing
/// number of bits. `n == 0` and `n == 1` both cost exactly `log2(c0)`.
pub fn rissanen_int_bits(n: usize) -> f64 {
    let mut bits = LOG2_RISSANEN_C0;
    let mut term = n as f64;
    loop {
        term = term.log2();
        if term <= 0.0 || !term.is_finite() {
            break;
        }
        bits += term;
    }
    bits
}

/// Description of a candidate vitrified rule.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RuleSpec {
    /// Number of AST nodes in the rule (must be `>= 1`).
    pub ast_nodes: usize,
    /// Size of the grammar vocabulary each node is drawn from (must be `>= 2`).
    pub vocab_size: usize,
    /// Bits needed to spell out embedded literals (paths, PR ids, thresholds). Finite, `>= 0`.
    pub literal_bits: f64,
}

impl RuleSpec {
    /// Fail-closed validation of the rule description.
    pub fn validate(&self) -> Result<(), String> {
        if self.ast_nodes == 0 {
            return Err("rule `ast_nodes` must be >= 1".to_string());
        }
        if self.vocab_size < 2 {
            return Err(format!(
                "rule `vocab_size` must be >= 2 (got {})",
                self.vocab_size
            ));
        }
        if !self.literal_bits.is_finite() || self.literal_bits < 0.0 {
            return Err(format!(
                "rule `literal_bits` must be finite and >= 0 (got {})",
                self.literal_bits
            ));
        }
        Ok(())
    }

    /// `L(Rule) = log2*(ast_nodes) + ast_nodes * log2(vocab_size) + literal_bits`.
    pub fn model_bits(&self) -> f64 {
        rissanen_int_bits(self.ast_nodes)
            + self.ast_nodes as f64 * (self.vocab_size as f64).log2()
            + self.literal_bits
    }
}

/// Confusion counts observed when replaying the candidate rule over its evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VitrificationEvidence {
    /// Number of observed cases `N`.
    pub total_cases: usize,
    /// Number of cases whose true label is positive `P`.
    pub positive_cases: usize,
    /// Positives the rule fires on.
    pub true_positives: usize,
    /// Negatives the rule (wrongly) fires on.
    pub false_positives: usize,
    /// Positives the rule misses.
    pub false_negatives: usize,
}

impl VitrificationEvidence {
    /// Fail-closed consistency check of the confusion counts.
    pub fn validate(&self) -> Result<(), String> {
        let n = self.total_cases;
        let p = self.positive_cases;
        if p > n {
            return Err(format!(
                "impossible evidence: positive_cases {p} > total_cases {n}"
            ));
        }
        let covered = self.true_positives.checked_add(self.false_negatives);
        if covered != Some(p) {
            return Err(format!(
                "impossible evidence: true_positives {} + false_negatives {} != positive_cases {p}",
                self.true_positives, self.false_negatives
            ));
        }
        if self.false_positives > n - p {
            return Err(format!(
                "impossible evidence: false_positives {} > negative cases {}",
                self.false_positives,
                n - p
            ));
        }
        // Implied by the two checks above, kept explicit for readers and future refactors.
        if self.true_positives + self.false_positives > n {
            return Err("impossible evidence: predicted positives exceed total_cases".to_string());
        }
        Ok(())
    }

    /// Cases the rule fires on (`TP + FP`).
    pub fn predicted_positives(&self) -> usize {
        self.true_positives + self.false_positives
    }

    /// Cases the rule does not fire on (`N - TP - FP`).
    pub fn predicted_negatives(&self) -> usize {
        self.total_cases - self.predicted_positives()
    }

    /// False-positive rate among actual negatives, `FP / (N - P)` (`0.0` when there are none).
    pub fn false_positive_rate(&self) -> f64 {
        let negatives = self.total_cases - self.positive_cases;
        if negatives == 0 {
            0.0
        } else {
            self.false_positives as f64 / negatives as f64
        }
    }
}

/// Safety policy for the stopping law.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct MdlConfig {
    /// Minimum `total_cases` before any verdict other than `DeferInsufficientSupport` (`>= 1`).
    pub min_support_cases: usize,
    /// Hard veto: reject when `FP / (N - P)` exceeds this rate, however well the rule compresses.
    pub max_false_positive_rate: f64,
    /// Multiplier (`>= 1.0`) on the bits spent locating false positives, making a wrongly-firing
    /// vitrified gate (P0 safety) costlier than a missed detection.
    pub false_positive_bit_weight: f64,
    /// Margin (`>= 0`) by which the rule must beat the raw encoding.
    pub min_net_gain_bits: f64,
}

impl Default for MdlConfig {
    /// `min_support_cases = 10`, `max_false_positive_rate = 0.05`,
    /// `false_positive_bit_weight = 2.0`, `min_net_gain_bits = 1.0`.
    fn default() -> Self {
        Self {
            min_support_cases: 10,
            max_false_positive_rate: 0.05,
            false_positive_bit_weight: 2.0,
            min_net_gain_bits: 1.0,
        }
    }
}

impl MdlConfig {
    /// Fail-closed validation of the policy knobs.
    pub fn validate(&self) -> Result<(), String> {
        if self.min_support_cases == 0 {
            return Err("`min_support_cases` must be >= 1".to_string());
        }
        validate_unit_interval_f64(self.max_false_positive_rate, "max_false_positive_rate")?;
        if !self.false_positive_bit_weight.is_finite() || self.false_positive_bit_weight < 1.0 {
            return Err(format!(
                "`false_positive_bit_weight` must be finite and >= 1.0 (got {})",
                self.false_positive_bit_weight
            ));
        }
        if !self.min_net_gain_bits.is_finite() || self.min_net_gain_bits < 0.0 {
            return Err(format!(
                "`min_net_gain_bits` must be finite and >= 0 (got {})",
                self.min_net_gain_bits
            ));
        }
        Ok(())
    }
}

/// Why a candidate rule was refused.
#[derive(Debug, Clone, PartialEq)]
pub enum OverfitReason {
    /// `L(Rule) + L(Exceptions | Rule) + min_net_gain_bits >= L(Raw Data)`.
    NoCompression,
    /// The false-positive safety veto tripped.
    FalsePositiveVeto { observed_rate: f64, max_rate: f64 },
}

/// Outcome of the stopping law.
#[derive(Debug, Clone, PartialEq)]
pub enum MdlVerdict {
    /// The rule compresses the evidence and passes the safety veto: vitrify it.
    Promote {
        raw_bits: f64,
        model_bits: f64,
        exception_bits: f64,
        /// `raw_bits - model_bits - exception_bits` (strictly greater than `min_net_gain_bits`).
        net_gain_bits: f64,
        /// `raw_bits / (model_bits + exception_bits)`.
        compression_ratio: f64,
    },
    /// The rule is over-crystallised or unsafe: keep it as a token-spending heuristic.
    RejectOverfit {
        raw_bits: f64,
        model_bits: f64,
        exception_bits: f64,
        /// `model_bits + exception_bits + min_net_gain_bits - raw_bits`. Positive for
        /// `NoCompression`; may be negative when only the false-positive veto tripped.
        excess_bits: f64,
        reason: OverfitReason,
    },
    /// Too few cases to judge; fail closed and keep observing.
    DeferInsufficientSupport {
        observed_cases: usize,
        min_required: usize,
    },
}

impl MdlVerdict {
    pub fn is_promote(&self) -> bool {
        matches!(self, Self::Promote { .. })
    }
}

/// `L(Data) = log2(N + 1) + log2 C(N, P)`: send `P`, then which `P` of the `N` cases are positive.
pub fn raw_data_bits(evidence: &VitrificationEvidence) -> f64 {
    ((evidence.total_cases + 1) as f64).log2()
        + log2_binom(evidence.total_cases, evidence.positive_cases)
}

/// `L(Exceptions | Rule)`: given the rule's predictions, send the false positives among the
/// predicted positives and the false negatives among the predicted negatives:
///
/// ```text
/// log2(PP + 1) + w * log2 C(PP, FP)  +  log2(PN + 1) + log2 C(PN, FN)
/// ```
///
/// where `w = false_positive_bit_weight` scales only the bits that locate false positives, so a
/// perfect rule pays no safety surcharge.
pub fn exception_bits(evidence: &VitrificationEvidence, config: &MdlConfig) -> f64 {
    let pp = evidence.predicted_positives();
    let pn = evidence.predicted_negatives();
    ((pp + 1) as f64).log2()
        + config.false_positive_bit_weight * log2_binom(pp, evidence.false_positives)
        + ((pn + 1) as f64).log2()
        + log2_binom(pn, evidence.false_negatives)
}

/// Apply the exact two-part MDL stopping law. Returns `Err` (fail closed) on any invalid rule,
/// evidence, or configuration.
pub fn evaluate_vitrification(
    rule: &RuleSpec,
    evidence: &VitrificationEvidence,
    config: &MdlConfig,
) -> Result<MdlVerdict, String> {
    rule.validate()?;
    evidence.validate()?;
    config.validate()?;

    if evidence.total_cases < config.min_support_cases {
        return Ok(MdlVerdict::DeferInsufficientSupport {
            observed_cases: evidence.total_cases,
            min_required: config.min_support_cases,
        });
    }

    let raw_bits = raw_data_bits(evidence);
    let model_bits = rule.model_bits();
    let exception_bits = exception_bits(evidence, config);
    let encoded = model_bits + exception_bits;
    let excess_bits = encoded + config.min_net_gain_bits - raw_bits;

    let observed_rate = evidence.false_positive_rate();
    if observed_rate > config.max_false_positive_rate {
        return Ok(MdlVerdict::RejectOverfit {
            raw_bits,
            model_bits,
            exception_bits,
            excess_bits,
            reason: OverfitReason::FalsePositiveVeto {
                observed_rate,
                max_rate: config.max_false_positive_rate,
            },
        });
    }
    if excess_bits < 0.0 {
        Ok(MdlVerdict::Promote {
            raw_bits,
            model_bits,
            exception_bits,
            net_gain_bits: raw_bits - encoded,
            compression_ratio: raw_bits / encoded,
        })
    } else {
        Ok(MdlVerdict::RejectOverfit {
            raw_bits,
            model_bits,
            exception_bits,
            excess_bits,
            reason: OverfitReason::NoCompression,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn whet_mdl_rissanen_monotone_and_constant() {
        assert!((LOG2_RISSANEN_C0 - 2.865_064_f64.log2()).abs() < 1e-6);
        let mut prev = rissanen_int_bits(1);
        for n in 2..2000 {
            let cur = rissanen_int_bits(n);
            assert!(cur >= prev, "log2* must be non-decreasing at n={n}");
            prev = cur;
        }
        // log2*(16) = c + 4 + 2 + 1
        assert!((rissanen_int_bits(16) - (LOG2_RISSANEN_C0 + 7.0)).abs() < 1e-12);
    }
}
