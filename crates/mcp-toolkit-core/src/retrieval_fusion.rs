//! Deterministic fusion for caller-authorized retrieval candidates.
//!
//! This module does not perform authorization, execute searches, embed text,
//! or calibrate similarity scores. Apply source rights before selecting and
//! ranking candidates in each backend, and recheck current rights before
//! hydrating or emitting results. Filtering an already-capped global list is
//! not equivalent. IDs should be canonical and scoped to the active view.

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU16;

/// An independent ranked retrieval channel. An empty available channel is
/// distinct from a disabled or failed backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RankedChannel<'a> {
    Disabled,
    Unavailable,
    Available {
        /// Descending relevance order. Repeated IDs contribute only once.
        ids: &'a [&'a str],
        /// Whether the backend limited the authorized result window.
        truncated: bool,
    },
}

/// Safe channel summary; intentionally omits backend-specific errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChannelState {
    Disabled,
    Unavailable,
    Available { truncated: bool },
}

/// Caller-owned resource and ranking policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FusionLimits {
    pub max_inputs_per_list: NonZeroU16,
    pub max_id_bytes: NonZeroU16,
    pub max_results: NonZeroU16,
    /// Positive reciprocal-rank smoothing constant.
    pub rank_constant: NonZeroU16,
}

/// Invalid inputs never produce a silently partial ranking.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FusionError {
    InputLimit,
    InvalidId,
}

impl std::fmt::Display for FusionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::InputLimit => "retrieval input limit exceeded",
            Self::InvalidId => "invalid retrieval candidate identifier",
        })
    }
}

impl std::error::Error for FusionError {}

/// One candidate with evidence local to the authorized input windows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FusedCandidate<'a> {
    pub id: &'a str,
    pub exact_match: bool,
    pub lexical_rank: Option<u16>,
    pub semantic_rank: Option<u16>,
}

/// A bounded ranking and the independent state of each channel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FusionResult<'a> {
    pub candidates: Vec<FusedCandidate<'a>>,
    pub lexical: ChannelState,
    pub semantic: ChannelState,
    /// More candidates were available in the supplied windows.
    pub output_truncated: bool,
}

impl<'a> RankedChannel<'a> {
    fn parts(self) -> (&'a [&'a str], ChannelState) {
        match self {
            Self::Disabled => (&[], ChannelState::Disabled),
            Self::Unavailable => (&[], ChannelState::Unavailable),
            Self::Available { ids, truncated } => (ids, ChannelState::Available { truncated }),
        }
    }
}

fn score(lexical: Option<u16>, semantic: Option<u16>, k: u16) -> (u64, u64) {
    let k = u64::from(k);
    match (lexical, semantic) {
        (Some(a), Some(b)) => {
            let (a, b) = (k + u64::from(a), k + u64::from(b));
            (a + b, a * b)
        }
        (Some(r), None) | (None, Some(r)) => (1, k + u64::from(r)),
        (None, None) => (0, 1),
    }
}

/// Rank canonical exact matches first, then use reciprocal-rank fusion:
/// each available channel contributes 1/(k + rank). Ties use ascending ID
/// byte order. Multiple exact matches use this same score/ID order within
/// the exact tier; their input order is ignored. Ranks are one-based after
/// per-channel deduplication. Exact matches may come from an independent
/// authorized lookup.
///
/// Only ranks, not scores from different backends, are compared. Ordering
/// uses exact integer arithmetic. Each smoothed rank is below 2^17, so
/// numerators are below 2^18, denominators below 2^34, and cross products
/// below 2^52. The output is not a confidence estimate.
pub fn fuse_authorized<'a>(
    exact: &[&'a str],
    lexical: RankedChannel<'a>,
    semantic: RankedChannel<'a>,
    limits: FusionLimits,
) -> Result<FusionResult<'a>, FusionError> {
    let (lexical_ids, lexical_state) = lexical.parts();
    let (semantic_ids, semantic_state) = semantic.parts();
    for ids in [exact, lexical_ids, semantic_ids] {
        if ids.len() > usize::from(limits.max_inputs_per_list.get()) {
            return Err(FusionError::InputLimit);
        }
        if ids
            .iter()
            .any(|id| id.len() > usize::from(limits.max_id_bytes.get()) || id.trim().is_empty())
        {
            return Err(FusionError::InvalidId);
        }
    }

    let mut records = BTreeMap::new();
    let entry = |id| FusedCandidate {
        id,
        exact_match: false,
        lexical_rank: None,
        semantic_rank: None,
    };
    for &id in exact {
        records.entry(id).or_insert_with(|| entry(id)).exact_match = true;
    }
    for (is_lexical, ids) in [(true, lexical_ids), (false, semantic_ids)] {
        let mut seen = BTreeSet::new();
        for &id in ids {
            if !seen.insert(id) {
                continue;
            }
            let rank = Some(u16::try_from(seen.len()).expect("validated input limit"));
            let item = records.entry(id).or_insert_with(|| entry(id));
            if is_lexical {
                item.lexical_rank = rank;
            } else {
                item.semantic_rank = rank;
            }
        }
    }

    let k = limits.rank_constant.get();
    let mut scored: Vec<_> = records
        .into_values()
        .map(|candidate| {
            let rank_score = score(candidate.lexical_rank, candidate.semantic_rank, k);
            (candidate, rank_score)
        })
        .collect();
    scored.sort_unstable_by(|(a, (an, ad)), (b, (bn, bd))| {
        b.exact_match
            .cmp(&a.exact_match)
            .then_with(|| (bn * ad).cmp(&(an * bd)))
            .then_with(|| a.id.cmp(b.id))
    });
    let max_results = usize::from(limits.max_results.get());
    let output_truncated = scored.len() > max_results;
    scored.truncate(max_results);
    Ok(FusionResult {
        candidates: scored.into_iter().map(|(candidate, _)| candidate).collect(),
        lexical: lexical_state,
        semantic: semantic_state,
        output_truncated,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limits() -> FusionLimits {
        FusionLimits {
            max_inputs_per_list: NonZeroU16::new(8).unwrap(),
            max_id_bytes: NonZeroU16::new(16).unwrap(),
            max_results: NonZeroU16::new(8).unwrap(),
            rank_constant: NonZeroU16::new(60).unwrap(),
        }
    }

    fn available<'a>(ids: &'a [&'a str]) -> RankedChannel<'a> {
        RankedChannel::Available {
            ids,
            truncated: false,
        }
    }

    #[test]
    fn exact_then_consensus_then_deterministic_ties() {
        let result = fuse_authorized(
            &["exact"],
            available(&["blue", "common"]),
            available(&["amber", "common"]),
            limits(),
        )
        .unwrap();
        assert_eq!(
            result.candidates.iter().map(|c| c.id).collect::<Vec<_>>(),
            ["exact", "common", "amber", "blue"]
        );
    }

    #[test]
    fn exact_tier_uses_score_then_id_not_input_order() {
        let r = fuse_authorized(
            &["z-exact", "b-exact", "a-exact"],
            available(&["other", "b-exact"]),
            RankedChannel::Disabled,
            limits(),
        )
        .unwrap();
        assert_eq!(
            r.candidates.iter().map(|c| c.id).collect::<Vec<_>>(),
            ["b-exact", "a-exact", "z-exact", "other"]
        );
    }

    #[test]
    fn duplicates_neither_boost_nor_depress_other_unique_ranks() {
        let a = fuse_authorized(
            &[],
            available(&["a", "a", "b"]),
            available(&["b"]),
            limits(),
        );
        let b = fuse_authorized(&[], available(&["a", "b"]), available(&["b"]), limits());
        assert_eq!(a, b);
    }

    #[test]
    fn keeps_disabled_failed_and_empty_distinct() {
        let base = fuse_authorized(&[], available(&[]), RankedChannel::Disabled, limits()).unwrap();
        let failed =
            fuse_authorized(&[], available(&[]), RankedChannel::Unavailable, limits()).unwrap();
        assert!(base.candidates.is_empty());
        assert_eq!(base.lexical, ChannelState::Available { truncated: false });
        assert_eq!(base.semantic, ChannelState::Disabled);
        assert_eq!(failed.semantic, ChannelState::Unavailable);
    }

    #[test]
    fn separates_backend_window_from_output_limit() {
        let mut l = limits();
        l.max_results = NonZeroU16::new(1).unwrap();
        let r = fuse_authorized(
            &["exact"],
            RankedChannel::Available {
                ids: &["second"],
                truncated: true,
            },
            RankedChannel::Unavailable,
            l,
        )
        .unwrap();
        assert!(r.output_truncated);
        assert_eq!(r.lexical, ChannelState::Available { truncated: true });
        assert_eq!(r.candidates[0].id, "exact");
    }

    #[test]
    fn rejects_oversized_input_and_invalid_ids() {
        assert_eq!(
            fuse_authorized(&["a"; 9], available(&[]), available(&[]), limits()),
            Err(FusionError::InputLimit)
        );
        assert_eq!(
            fuse_authorized(&["   "], available(&[]), available(&[]), limits()),
            Err(FusionError::InvalidId)
        );
        assert_eq!(
            fuse_authorized(
                &["0123456789abcdef0"],
                available(&[]),
                available(&[]),
                limits()
            ),
            Err(FusionError::InvalidId)
        );
    }

    #[test]
    fn fusion_errors_expose_human_readable_standard_errors() {
        let cases = [
            (FusionError::InputLimit, "retrieval input limit exceeded"),
            (
                FusionError::InvalidId,
                "invalid retrieval candidate identifier",
            ),
        ];
        for (error, message) in cases {
            let error: &dyn std::error::Error = &error;
            assert_eq!(error.to_string(), message);
            assert!(error.source().is_none());
        }
    }

    #[test]
    fn maximum_rank_and_smoothing_fit_exact_comparison() {
        let (n, d) = score(Some(u16::MAX), Some(u16::MAX), u16::MAX);
        let (single_n, single_d) = score(Some(u16::MAX), None, u16::MAX);
        assert_eq!(n * single_d, 2 * single_n * d);
        assert!(n * d < 1_u64 << 52);
        let (near_n, near_d) = score(Some(u16::MAX - 1), Some(u16::MAX), u16::MAX);
        assert!(near_n * d > n * near_d);
    }
}
