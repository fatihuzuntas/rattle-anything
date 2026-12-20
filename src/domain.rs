//! Input domains, deterministic sampling, and held-out input generation.

use std::collections::HashSet;

use anyhow::{Result, ensure};

use crate::model::{Case, ScalarType, Sig, Value};

/// Maximum input domain size eligible for exhaustive enumeration (2^20 = 1,048,576).
pub const EXHAUSTIVE_LIMIT: u128 = 1 << 20;

/// Default seed used when `--seed` is omitted.
pub const DEFAULT_SEED: u64 = 0;

/// A seed drawn from the operating system's randomness, for samples that must not be predictable.
pub fn random_seed() -> u64 {
    use std::hash::{BuildHasher, Hasher};
    std::collections::hash_map::RandomState::new()
        .build_hasher()
        .finish()
}

/// Default number of held-out inputs sampled when the domain exceeds [`EXHAUSTIVE_LIMIT`].
pub const DEFAULT_HELD_OUT: usize = 10_000;

/// Deterministic SplitMix64 pseudo-random number generator.
#[derive(Debug, Clone)]
pub struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    /// Creates a generator initialized with `seed`.
    pub const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    /// Produces the next 64-bit pseudo-random value.
    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// Generates a pseudo-random scalar value belonging to `ty`.
    pub fn next_value(&mut self, ty: ScalarType) -> Value {
        let bits = self.next_u64();
        match ty {
            ScalarType::U8 => Value::UInt(u64::from((bits >> 56) as u8)),
            ScalarType::U16 => Value::UInt(u64::from((bits >> 48) as u16)),
            ScalarType::U32 => Value::UInt(u64::from((bits >> 32) as u32)),
            ScalarType::U64 => Value::UInt(bits),
            ScalarType::Bool => Value::Bool((bits >> 63) != 0),
        }
    }

    /// Generates a pseudo-random argument tuple for `sig`.
    pub fn next_tuple(&mut self, sig: &Sig) -> Vec<Value> {
        sig.params()
            .iter()
            .map(|param| self.next_value(param.ty))
            .collect()
    }

    fn next_usize(&mut self, upper: usize) -> usize {
        debug_assert!(upper > 0);
        (self.next_u64() % (upper as u64)) as usize
    }
}

/// Returns the number of distinct values of `ty`.
pub const fn type_cardinality(ty: ScalarType) -> u128 {
    match ty {
        ScalarType::Bool => 2,
        ScalarType::U8 => 1 << 8,
        ScalarType::U16 => 1 << 16,
        ScalarType::U32 => 1 << 32,
        ScalarType::U64 => 1 << 64,
    }
}

/// Returns the maximum unsigned integer value for an integer type, or `None` for `bool`.
pub const fn type_max(ty: ScalarType) -> Option<u64> {
    match ty {
        ScalarType::U8 => Some(u8::MAX as u64),
        ScalarType::U16 => Some(u16::MAX as u64),
        ScalarType::U32 => Some(u32::MAX as u64),
        ScalarType::U64 => Some(u64::MAX),
        ScalarType::Bool => None,
    }
}

/// Returns the exact cardinality of `sig`'s input domain, or `None` if it overflows `u128`.
pub fn domain_size(sig: &Sig) -> Option<u128> {
    sig.params().iter().try_fold(1u128, |acc, param| {
        acc.checked_mul(type_cardinality(param.ty))
    })
}

/// Returns `true` when `sig`'s input domain is at most [`EXHAUSTIVE_LIMIT`] (2^20).
pub fn is_exhaustive_eligible(sig: &Sig) -> bool {
    domain_size(sig).is_some_and(|size| size <= EXHAUSTIVE_LIMIT)
}

/// Exhaustively enumerates every input tuple in `sig`'s domain in deterministic lexicographic order.
///
/// Fails if the domain size exceeds [`EXHAUSTIVE_LIMIT`].
pub fn enumerate(sig: &Sig) -> Result<Vec<Vec<Value>>> {
    let size = domain_size(sig);
    ensure!(
        size.is_some_and(|n| n <= EXHAUSTIVE_LIMIT),
        "input domain for {sig} exceeds exhaustive limit of {EXHAUSTIVE_LIMIT} (2^20)"
    );
    let total = size.expect("checked above") as usize;
    let params = sig.params();
    let arity = params.len();
    let mut out = Vec::with_capacity(total);
    if total == 0 {
        return Ok(out);
    }

    let radices: Vec<u64> = params
        .iter()
        .map(|p| type_cardinality(p.ty) as u64)
        .collect();
    let mut indices = vec![0u64; arity];

    for _ in 0..total {
        let tuple = params
            .iter()
            .zip(&indices)
            .map(|(param, &idx)| index_to_value(param.ty, idx))
            .collect();
        out.push(tuple);

        for pos in (0..arity).rev() {
            indices[pos] += 1;
            if indices[pos] < radices[pos] {
                break;
            }
            indices[pos] = 0;
        }
    }

    Ok(out)
}

fn index_to_value(ty: ScalarType, idx: u64) -> Value {
    match ty {
        ScalarType::Bool => Value::Bool(idx != 0),
        ScalarType::U8 | ScalarType::U16 | ScalarType::U32 | ScalarType::U64 => Value::UInt(idx),
    }
}

/// Core boundary values for `ty`: `[false, true]` for `bool`, `[0, 1, max - 1, max]` for integers.
fn core_boundary_values(ty: ScalarType) -> Vec<Value> {
    match type_max(ty) {
        None => vec![Value::Bool(false), Value::Bool(true)],
        Some(max) => vec![
            Value::UInt(0),
            Value::UInt(1),
            Value::UInt(max - 1),
            Value::UInt(max),
        ],
    }
}

/// Boundary values plus their ±1 neighbours (`0, 1, 2, max - 2, max - 1, max`).
fn extended_boundary_values(ty: ScalarType) -> Vec<Value> {
    match type_max(ty) {
        None => vec![Value::Bool(false), Value::Bool(true)],
        Some(max) => vec![
            Value::UInt(0),
            Value::UInt(1),
            Value::UInt(2),
            Value::UInt(max - 2),
            Value::UInt(max - 1),
            Value::UInt(max),
        ],
    }
}

/// Midpoint values (`max/2 - 1, max/2, max/2 + 1`) for integers, or `[false, true]` for `bool`.
fn midpoint_values(ty: ScalarType) -> Vec<Value> {
    match type_max(ty) {
        None => vec![Value::Bool(false), Value::Bool(true)],
        Some(max) => {
            let half = max / 2;
            vec![
                Value::UInt(half - 1),
                Value::UInt(half),
                Value::UInt(half + 1),
            ]
        }
    }
}

/// Produces the Cartesian product of per-parameter value lists in deterministic order.
fn cartesian_product(lists: &[Vec<Value>]) -> Vec<Vec<Value>> {
    let mut acc: Vec<Vec<Value>> = vec![Vec::with_capacity(lists.len())];
    for list in lists {
        let mut next = Vec::with_capacity(acc.len() * list.len());
        for prefix in &acc {
            for &val in list {
                let mut tuple = prefix.clone();
                tuple.push(val);
                next.push(tuple);
            }
        }
        acc = next;
    }
    acc
}

/// Deterministic boundary and ±1 neighbour tuples for `sig`, ordered from core boundaries outward.
fn boundary_tuples(sig: &Sig) -> Vec<Vec<Value>> {
    let params = sig.params();
    let mut seen: HashSet<Vec<Value>> = HashSet::new();
    let mut out = Vec::new();

    let mut push = |tuple: Vec<Value>| {
        if seen.insert(tuple.clone()) {
            out.push(tuple);
        }
    };

    // 1. Core boundaries: Cartesian product of {0, 1, max-1, max} (<= 64 tuples for arity 3).
    let core_lists: Vec<Vec<Value>> = params.iter().map(|p| core_boundary_values(p.ty)).collect();
    for tuple in cartesian_product(&core_lists) {
        push(tuple);
    }

    // 2. Boundary ±1 neighbours: Cartesian product of {0, 1, 2, max-2, max-1, max} (<= 216 tuples).
    let ext_lists: Vec<Vec<Value>> = params
        .iter()
        .map(|p| extended_boundary_values(p.ty))
        .collect();
    for tuple in cartesian_product(&ext_lists) {
        push(tuple);
    }

    // 3. Midpoint diagonal and ±1 neighbours (helps detect signed/half-range bugs).
    let mid_lists: Vec<Vec<Value>> = params.iter().map(|p| midpoint_values(p.ty)).collect();
    let max_len = mid_lists.iter().map(Vec::len).max().unwrap_or(0);
    for i in 0..max_len {
        let tuple: Vec<Value> = mid_lists.iter().map(|vals| vals[i % vals.len()]).collect();
        push(tuple);
    }

    out
}

/// Returns the ±1 coordinate neighbours of `tuple` within `sig`'s type bounds.
fn tuple_neighbours(sig: &Sig, tuple: &[Value]) -> Vec<Vec<Value>> {
    let mut out = Vec::new();
    for (idx, (param, &val)) in sig.params().iter().zip(tuple).enumerate() {
        match (type_max(param.ty), val) {
            (Some(max), Value::UInt(n)) => {
                if n > 0 {
                    let mut prev = tuple.to_vec();
                    prev[idx] = Value::UInt(n - 1);
                    out.push(prev);
                }
                if n < max {
                    let mut next = tuple.to_vec();
                    next[idx] = Value::UInt(n + 1);
                    out.push(next);
                }
            }
            (None, Value::Bool(b)) => {
                let mut flipped = tuple.to_vec();
                flipped[idx] = Value::Bool(!b);
                out.push(flipped);
            }
            _ => {}
        }
    }
    out
}

/// Caps a user-supplied count before it is used to preallocate, so a huge count cannot abort.
fn capacity_hint(count: usize) -> usize {
    count.min(EXHAUSTIVE_LIMIT as usize)
}

/// Samples up to `count` unique input tuples for `sig` using `seed`.
///
/// If the entire domain fits within `count`, returns the exhaustive enumeration.
/// Otherwise includes at most `count.div_ceil(2)` boundary tuples (core values `0`, `1`,
/// `max - 1`, `max`, their ±1 neighbours and the midpoints, in [`boundary_tuples`] order)
/// before filling the remainder with SplitMix64 pseudo-random tuples. Capping the boundaries
/// leaves room for seeded inputs even when `count` is small, so `--seed` always matters; a
/// domain whose boundary list already fits under the cap is unchanged.
pub fn sample(sig: &Sig, count: usize, seed: u64) -> Vec<Vec<Value>> {
    if count == 0 {
        return Vec::new();
    }
    if domain_size(sig).is_some_and(|size| size <= count as u128 && size <= EXHAUSTIVE_LIMIT) {
        return enumerate(sig).expect("domain fits within EXHAUSTIVE_LIMIT");
    }

    let mut seen: HashSet<Vec<Value>> = HashSet::with_capacity(capacity_hint(count));
    let mut out: Vec<Vec<Value>> = Vec::with_capacity(capacity_hint(count));

    let boundary_cap = count.div_ceil(2);
    for tuple in boundary_tuples(sig) {
        if out.len() >= boundary_cap {
            break;
        }
        if seen.insert(tuple.clone()) {
            out.push(tuple);
        }
    }

    let mut rng = SplitMix64::new(seed);
    let max_misses = count.saturating_mul(16).max(1024);
    let mut misses = 0usize;
    while out.len() < count && misses < max_misses {
        let tuple = rng.next_tuple(sig);
        if seen.insert(tuple.clone()) {
            out.push(tuple);
            misses = 0;
        } else {
            misses += 1;
        }
    }

    out
}

/// Builds the input list for `record`.
///
/// - When `exhaustive` is `true`, enumerates the full domain (failing if larger than 2^20).
/// - When `exhaustive` is `false`, enumerates the full domain if `domain_size <= cases`,
///   otherwise returns `cases` seeded samples: at most half the cases are boundary values
///   and their ±1 neighbours (in [`boundary_tuples`] order) and the rest are seeded random
///   tuples, so `seed` changes the recording whenever `cases` is smaller than the domain.
pub fn inputs_for_record(
    sig: &Sig,
    cases: u64,
    seed: u64,
    exhaustive: bool,
) -> Result<Vec<Vec<Value>>> {
    if exhaustive {
        return enumerate(sig);
    }
    ensure!(cases > 0, "--cases must be at least 1");
    let count = usize::try_from(cases).unwrap_or(usize::MAX);
    Ok(sample(sig, count, seed))
}

/// Generates held-out input tuples for `sig` that never repeat any tuple in `recorded`.
///
/// - When `sig`'s domain is at most [`EXHAUSTIVE_LIMIT`] (2^20) and `limit` is `None`,
///   returns every unrecorded tuple in the domain.
/// - When `limit` is `Some(n)` and at most `n` unrecorded tuples exist in an exhaustive-eligible
///   domain, returns all remaining unrecorded tuples.
/// - Otherwise, in an exhaustive-eligible domain, returns `n` of the unrecorded tuples:
///   unrecorded boundary values first, then a shuffle of the rest reproducible from `seed`.
/// - In a larger domain, samples `limit.unwrap_or(DEFAULT_HELD_OUT)` unique unrecorded tuples
///   reproducibly from `seed`, prioritizing unrecorded boundary values and ±1 neighbours.
pub fn held_out(sig: &Sig, recorded: &[Case], limit: Option<usize>, seed: u64) -> Vec<Vec<Value>> {
    let recorded_tuples: Vec<Vec<Value>> = recorded.iter().map(|c| c.args.clone()).collect();
    held_out_from_tuples(sig, &recorded_tuples, limit, seed)
}

/// Same as [`held_out`], accepting raw recorded argument tuples directly.
pub fn held_out_from_tuples(
    sig: &Sig,
    recorded: &[Vec<Value>],
    limit: Option<usize>,
    seed: u64,
) -> Vec<Vec<Value>> {
    let recorded_set: HashSet<Vec<Value>> = recorded.iter().cloned().collect();

    if let Some(size) = domain_size(sig)
        && size <= EXHAUSTIVE_LIMIT
    {
        let all = enumerate(sig).expect("domain fits within EXHAUSTIVE_LIMIT");
        let unrecorded: Vec<Vec<Value>> = all
            .into_iter()
            .filter(|tuple| !recorded_set.contains(tuple))
            .collect();

        let Some(target) = limit else {
            return unrecorded;
        };
        if target == 0 {
            return Vec::new();
        }
        if unrecorded.len() <= target {
            return unrecorded;
        }

        // The unrecorded inputs are already listed, so take unrecorded boundaries first and a
        // SplitMix64 Fisher-Yates shuffle of the rest. Rejection sampling could stop short when
        // nearly the whole domain is recorded.
        let boundary_set: HashSet<Vec<Value>> = boundary_tuples(sig).into_iter().collect();
        let (mut prioritized, mut rest): (Vec<Vec<Value>>, Vec<Vec<Value>>) = unrecorded
            .into_iter()
            .partition(|tuple| boundary_set.contains(tuple));
        let mut rng = SplitMix64::new(seed);
        for i in (1..rest.len()).rev() {
            let j = rng.next_usize(i + 1);
            rest.swap(i, j);
        }
        prioritized.extend(rest);
        prioritized.truncate(target);
        return prioritized;
    }

    let target = limit.unwrap_or(DEFAULT_HELD_OUT);
    if target == 0 {
        return Vec::new();
    }
    sample_unrecorded(sig, recorded, &recorded_set, target, seed)
}

fn push_unrecorded(
    tuple: Vec<Value>,
    target: usize,
    recorded_set: &HashSet<Vec<Value>>,
    emitted: &mut HashSet<Vec<Value>>,
    out: &mut Vec<Vec<Value>>,
) -> bool {
    if out.len() >= target || recorded_set.contains(&tuple) {
        return false;
    }
    if emitted.insert(tuple.clone()) {
        out.push(tuple);
        true
    } else {
        false
    }
}

fn sample_unrecorded(
    sig: &Sig,
    recorded: &[Vec<Value>],
    recorded_set: &HashSet<Vec<Value>>,
    target: usize,
    seed: u64,
) -> Vec<Vec<Value>> {
    let mut emitted: HashSet<Vec<Value>> = HashSet::with_capacity(capacity_hint(target));
    let mut out: Vec<Vec<Value>> = Vec::with_capacity(capacity_hint(target));
    let mut rng = SplitMix64::new(seed);

    // 1. Any unrecorded boundary and ±1 boundary tuples.
    for tuple in boundary_tuples(sig) {
        if out.len() >= target {
            return out;
        }
        push_unrecorded(tuple, target, recorded_set, &mut emitted, &mut out);
    }

    // 2. Unrecorded ±1 neighbours of recorded tuples (capped at half the target so random
    //    coverage and seed variation are preserved even for small target sizes).
    if !recorded.is_empty() && out.len() < target {
        let mut neighbours: Vec<Vec<Value>> = Vec::new();
        let mut seen_neighbours: HashSet<Vec<Value>> = HashSet::new();
        for rec in recorded {
            if rec.len() != sig.params().len() {
                continue;
            }
            for nb in tuple_neighbours(sig, rec) {
                if !recorded_set.contains(&nb)
                    && !emitted.contains(&nb)
                    && seen_neighbours.insert(nb.clone())
                {
                    neighbours.push(nb);
                }
            }
        }
        // Shuffle neighbours deterministically by seed before taking up to the neighbour budget.
        for i in (1..neighbours.len()).rev() {
            let j = rng.next_usize(i + 1);
            neighbours.swap(i, j);
        }
        let neighbour_budget = (target - out.len()).min((target / 2).max(1));
        for nb in neighbours.into_iter().take(neighbour_budget) {
            push_unrecorded(nb, target, recorded_set, &mut emitted, &mut out);
        }
    }

    // 3. Fill the remainder with SplitMix64 pseudo-random unrecorded tuples.
    let max_misses = target.saturating_mul(16).max(1024);
    let mut misses = 0usize;
    while out.len() < target && misses < max_misses {
        let tuple = rng.next_tuple(sig);
        if push_unrecorded(tuple, target, recorded_set, &mut emitted, &mut out) {
            misses = 0;
        } else {
            misses += 1;
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::OriginalOutcome;

    fn sig(s: &str) -> Sig {
        s.parse().expect("valid sig")
    }

    #[test]
    fn a_nearly_recorded_domain_still_yields_the_requested_count() {
        let s = sig("(x: u16) -> u16");
        let recorded: Vec<Vec<Value>> = (0..65_500u64).map(|x| vec![Value::UInt(x)]).collect();
        for seed in 0..6 {
            let sample = held_out_from_tuples(&s, &recorded, Some(10), seed);
            assert_eq!(sample.len(), 10, "seed {seed}");
            assert!(sample.iter().all(|tuple| !recorded.contains(tuple)));
        }
    }

    #[test]
    fn capacity_hints_are_capped() {
        assert_eq!(capacity_hint(256), 256);
        assert_eq!(capacity_hint(usize::MAX), 1 << 20);
    }

    #[test]
    fn u8_by_u8_exhaustive_gives_65536_unique_tuples() {
        let s = sig("(x: u8, y: u8) -> u8");
        assert_eq!(domain_size(&s), Some(65_536));
        assert!(is_exhaustive_eligible(&s));

        let all = enumerate(&s).unwrap();
        assert_eq!(all.len(), 65_536);
        let unique: HashSet<&Vec<Value>> = all.iter().collect();
        assert_eq!(unique.len(), 65_536);
        for tuple in &all {
            s.validate_args(tuple).unwrap();
        }

        let via_record = inputs_for_record(&s, 256, 0, true).unwrap();
        assert_eq!(via_record, all);
    }

    #[test]
    fn exhaustive_supports_all_scalar_types_and_arities_and_caps_above_2_20() {
        let bool_sig = sig("(b: bool) -> bool");
        assert_eq!(domain_size(&bool_sig), Some(2));
        assert_eq!(
            enumerate(&bool_sig).unwrap(),
            vec![vec![Value::Bool(false)], vec![Value::Bool(true)]]
        );

        let mixed_arity3 = sig("(a: bool, b: u8, c: bool) -> u8");
        assert_eq!(domain_size(&mixed_arity3), Some(1024));
        let tuples = enumerate(&mixed_arity3).unwrap();
        assert_eq!(tuples.len(), 1024);
        assert_eq!(tuples.iter().collect::<HashSet<_>>().len(), 1024);

        let u16_sig = sig("(x: u16) -> u16");
        assert_eq!(domain_size(&u16_sig), Some(65_536));
        assert_eq!(enumerate(&u16_sig).unwrap().len(), 65_536);

        let too_big_u8_3 = sig("(x: u8, y: u8, z: u8) -> u8");
        assert_eq!(domain_size(&too_big_u8_3), Some(16_777_216));
        assert!(!is_exhaustive_eligible(&too_big_u8_3));
        assert!(enumerate(&too_big_u8_3).is_err());

        let u64_2 = sig("(x: u64, y: u64) -> u64");
        assert_eq!(domain_size(&u64_2), None);
        assert!(!is_exhaustive_eligible(&u64_2));
        assert!(enumerate(&u64_2).is_err());
    }

    #[test]
    fn seeded_sampling_is_reproducible_unique_and_includes_boundaries_and_neighbours() {
        for (spec, expected_vals) in [
            (
                "(x: u8, y: u8) -> u8",
                vec![
                    0u64,
                    1,
                    2,
                    u8::MAX as u64 - 2,
                    u8::MAX as u64 - 1,
                    u8::MAX as u64,
                ],
            ),
            (
                "(x: u16, y: u16) -> u16",
                vec![
                    0u64,
                    1,
                    2,
                    u16::MAX as u64 - 2,
                    u16::MAX as u64 - 1,
                    u16::MAX as u64,
                ],
            ),
            (
                "(x: u32) -> u32",
                vec![
                    0u64,
                    1,
                    2,
                    u32::MAX as u64 - 2,
                    u32::MAX as u64 - 1,
                    u32::MAX as u64,
                ],
            ),
            (
                "(x: u64, y: u64) -> u64",
                vec![0u64, 1, 2, u64::MAX - 2, u64::MAX - 1, u64::MAX],
            ),
        ] {
            let s = sig(spec);
            let a = sample(&s, 256, 42);
            let b = sample(&s, 256, 42);
            let c = sample(&s, 256, 99);
            assert_eq!(a.len(), 256, "{spec}");
            assert_eq!(a, b, "same seed must reproduce for {spec}");
            assert_ne!(a, c, "different seeds must diverge for {spec}");
            assert_eq!(a.iter().collect::<HashSet<_>>().len(), 256, "{spec}");
            for tuple in &a {
                s.validate_args(tuple).unwrap();
            }

            for &v in &expected_vals {
                let target = vec![Value::UInt(v); s.params().len()];
                assert!(
                    a.contains(&target),
                    "expected boundary tuple {target:?} in sample for {spec}"
                );
            }
        }

        // Arity 3 with 256 cases includes all core boundaries and ±1 boundary values.
        let s3 = sig("(x: u64, y: u32, z: bool) -> u64");
        let a3 = sample(&s3, 256, 7);
        assert_eq!(a3.len(), 256);
        assert_eq!(a3.iter().collect::<HashSet<_>>().len(), 256);
        assert!(a3.contains(&vec![Value::UInt(0), Value::UInt(0), Value::Bool(false)]));
        assert!(a3.contains(&vec![
            Value::UInt(u64::MAX),
            Value::UInt(u64::from(u32::MAX)),
            Value::Bool(true)
        ]));
        assert!(a3.contains(&vec![
            Value::UInt(u64::MAX - 1),
            Value::UInt(1),
            Value::Bool(false)
        ]));
        assert!(a3.contains(&vec![
            Value::UInt(2),
            Value::UInt(u32::MAX as u64 - 2),
            Value::Bool(true)
        ]));
    }

    #[test]
    fn small_sample_counts_still_depend_on_the_seed() {
        let s = sig("(x: u8, y: u8) -> u8");
        let a = sample(&s, 16, 1);
        let b = sample(&s, 16, 2);
        assert_eq!(a.len(), 16);
        assert_eq!(b.len(), 16);
        assert_eq!(sample(&s, 16, 1), a, "same seed must reproduce");
        assert_ne!(a, b, "different seeds must differ when --cases is small");
        assert_eq!(a.iter().collect::<HashSet<_>>().len(), 16);

        let is_boundary_like = |v: &Value| match v {
            Value::UInt(n) => matches!(*n, 0 | 1 | 2 | 253 | 254 | 255),
            Value::Bool(_) => true,
        };
        assert!(
            a.iter().any(|tuple| !tuple.iter().all(is_boundary_like)),
            "a small sample must include non-boundary values for {a:?}"
        );
    }

    #[test]
    fn capped_sample_is_a_boundary_prefix_then_seeded_tuples() {
        let s = sig("(x: u8, y: u8) -> u8");
        let boundaries = boundary_tuples(&s);
        let sampled = sample(&s, 16, 5);
        assert_eq!(sampled.len(), 16);
        assert_eq!(&sampled[..8], &boundaries[..8], "boundary order is kept");
        let kept: HashSet<&Vec<Value>> = boundaries[..8].iter().collect();
        assert!(
            sampled[8..].iter().all(|tuple| !kept.contains(tuple)),
            "the seeded tail must not repeat the capped boundaries"
        );

        // A three-argument u64 function keeps half of its default 256 cases seeded.
        let s3 = sig("(x: u64, y: u64, z: u64) -> u64");
        let sample3 = sample(&s3, 256, 0);
        let boundary_set: HashSet<Vec<Value>> = boundary_tuples(&s3).into_iter().collect();
        let seeded = sample3
            .iter()
            .filter(|t| !boundary_set.contains(*t))
            .count();
        assert!(
            seeded >= 128,
            "expected at least 128 seeded inputs, got {seeded}"
        );
    }

    #[test]
    fn held_out_exhausts_small_domains_and_never_repeats_recorded_tuples() {
        let s = sig("(x: u8, y: u8) -> u8");
        let recorded_args = sample(&s, 256, 1);
        let recorded: Vec<Case> = recorded_args
            .iter()
            .map(|args| Case {
                func: "max".to_owned(),
                args: args.clone(),
                outcome: OriginalOutcome::Ok(Value::UInt(0)),
            })
            .collect();

        // Default limit = None on <= 2^20 returns all 65,536 - 256 = 65,280 unseen tuples.
        let unseen = held_out(&s, &recorded, None, 123);
        assert_eq!(unseen.len(), 65_536 - 256);
        let rec_set: HashSet<&Vec<Value>> = recorded_args.iter().collect();
        let unseen_set: HashSet<&Vec<Value>> = unseen.iter().collect();
        assert_eq!(unseen_set.len(), unseen.len());
        assert!(unseen_set.is_disjoint(&rec_set));

        // Explicit limit on <= 2^20 is reproducible by seed and disjoint from recorded.
        let sub1 = held_out(&s, &recorded, Some(500), 77);
        let sub2 = held_out(&s, &recorded, Some(500), 77);
        let sub3 = held_out(&s, &recorded, Some(500), 78);
        assert_eq!(sub1.len(), 500);
        assert_eq!(sub1, sub2);
        assert_ne!(sub1, sub3);
        assert!(sub1.iter().all(|t| !rec_set.contains(t)));
    }

    #[test]
    fn held_out_on_large_domain_is_reproducible_disjoint_and_terminates_when_exhausted() {
        let s = sig("(x: u64, y: u64) -> u64");
        let recorded_args = sample(&s, 256, 5);
        let recorded: Vec<Case> = recorded_args
            .iter()
            .map(|args| Case {
                func: "max".to_owned(),
                args: args.clone(),
                outcome: OriginalOutcome::Ok(Value::UInt(0)),
            })
            .collect();
        let rec_set: HashSet<&Vec<Value>> = recorded_args.iter().collect();

        let h1 = held_out(&s, &recorded, Some(1_000), 42);
        let h2 = held_out(&s, &recorded, Some(1_000), 42);
        let h3 = held_out(&s, &recorded, Some(1_000), 43);
        assert_eq!(h1.len(), 1_000);
        assert_eq!(h1, h2);
        assert_ne!(h1, h3);
        assert_eq!(h1.iter().collect::<HashSet<_>>().len(), 1_000);
        assert!(h1.iter().all(|t| !rec_set.contains(t)));

        // Exhausted tiny domain returns empty without spinning.
        let b = sig("(flag: bool) -> bool");
        let all_bool = vec![
            Case {
                func: "id".to_owned(),
                args: vec![Value::Bool(false)],
                outcome: OriginalOutcome::Ok(Value::Bool(false)),
            },
            Case {
                func: "id".to_owned(),
                args: vec![Value::Bool(true)],
                outcome: OriginalOutcome::Ok(Value::Bool(true)),
            },
        ];
        assert!(held_out(&b, &all_bool, None, 0).is_empty());
        assert!(held_out(&b, &all_bool, Some(10), 0).is_empty());
    }
}
