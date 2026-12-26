//! # MCP List Pagination
//!
//! Shared cursor pagination helpers for MCP list operations.
//!
//! ## Ownership
//! This module owns transport-neutral helpers for MCP operations that support
//! `PaginatedRequestParams`, such as `tools/list`, `resources/list`,
//! `resources/templates/list`, and `prompts/list`. Complete collection and bounded
//! incremental walking have separate receipt semantics.
//!
//! ## Non-ownership
//! This module does not choose a product's page size, sort order, visibility
//! policy, or stable inventory source. Callers must provide a deterministic item
//! sequence for a cursor to remain meaningful.
//!
//! ## Policy & Guarantees
//! * **Opaque cursors**: Cursor strings intentionally expose no contract beyond
//!   being round-trippable through this helper.
//! * **Fail loud**: Invalid cursors are reported as typed errors so servers can
//!   return MCP `Invalid params` instead of silently restarting pagination.
//! * **Complete catalogue publication**: Client-side collection returns items
//!   only after the cursor chain terminates successfully. A bounded or cyclic
//!   walk fails without returning a partial catalogue.
//!
//! ## References
//! * [MCP pagination](https://modelcontextprotocol.io/specification/2025-11-25/server/utilities/pagination)

use rmcp::model::PaginatedRequestParams;
use std::collections::HashSet;
use std::error::Error;
use std::fmt;
use std::future::Future;

const CURSOR_PREFIX: &str = "mcp-toolkit-offset-v1:";

/// Default maximum number of pages accepted by [`collect_paginated_list`].
pub const DEFAULT_LIST_DRAIN_MAX_PAGES: usize = 64;

/// Default maximum number of items accepted by [`collect_paginated_list`].
pub const DEFAULT_LIST_DRAIN_MAX_ITEMS: usize = 10_000;

/// One page returned by a remote MCP list operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchedListPage<T> {
    pub items: Vec<T>,
    pub next_cursor: Option<String>,
}

impl<T> FetchedListPage<T> {
    /// Builds a fetched page from its items and opaque continuation cursor.
    #[must_use]
    pub fn new(items: Vec<T>, next_cursor: Option<String>) -> Self {
        Self { items, next_cursor }
    }
}

/// Safety limits for a complete remote-list collection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ListDrainLimits {
    pub max_pages: usize,
    pub max_items: usize,
}

impl ListDrainLimits {
    /// Builds explicit page and item limits.
    #[must_use]
    pub const fn new(max_pages: usize, max_items: usize) -> Self {
        Self {
            max_pages,
            max_items,
        }
    }
}

impl Default for ListDrainLimits {
    fn default() -> Self {
        Self::new(DEFAULT_LIST_DRAIN_MAX_PAGES, DEFAULT_LIST_DRAIN_MAX_ITEMS)
    }
}

/// Error returned while collecting a complete remote MCP list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ListDrainError<E> {
    EmptyPageLimit,
    EmptyItemLimit,
    Fetch(E),
    RepeatedCursor(String),
    PageLimitExceeded {
        max_pages: usize,
    },
    ItemLimitExceeded {
        max_items: usize,
        observed_items: usize,
    },
}

impl<E: fmt::Display> fmt::Display for ListDrainError<E> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyPageLimit => {
                formatter.write_str("list page limit must be greater than zero")
            }
            Self::EmptyItemLimit => {
                formatter.write_str("list item limit must be greater than zero")
            }
            Self::Fetch(error) => write!(formatter, "list page fetch failed: {error}"),
            Self::RepeatedCursor(cursor) => {
                write!(formatter, "list pagination repeated cursor {cursor:?}")
            }
            Self::PageLimitExceeded { max_pages } => {
                write!(formatter, "list pagination exceeded {max_pages} pages")
            }
            Self::ItemLimitExceeded {
                max_items,
                observed_items,
            } => write!(
                formatter,
                "list pagination returned {observed_items} items, exceeding the limit of {max_items}"
            ),
        }
    }
}

impl<E: Error + 'static> Error for ListDrainError<E> {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Fetch(error) => Some(error),
            Self::EmptyPageLimit
            | Self::EmptyItemLimit
            | Self::RepeatedCursor(_)
            | Self::PageLimitExceeded { .. }
            | Self::ItemLimitExceeded { .. } => None,
        }
    }
}

/// Collects every page of a remote MCP list before returning any items.
///
/// The first fetch receives `None`. Every non-null `nextCursor` is passed back
/// unchanged as `Some(cursor)`, including the empty string. The collector
/// rejects repeated cursors and hard-limit breaches, so callers can publish the
/// returned vector atomically without accidentally treating a partial page walk
/// as the authoritative catalogue.
///
/// Serialized-byte and wall-clock limits remain transport-host concerns because
/// this helper neither serializes items nor owns I/O timeouts.
///
/// ```
/// # async fn example() -> Result<(), mcp_toolkit_core::pagination::ListDrainError<&'static str>> {
/// use mcp_toolkit_core::pagination::{
///     FetchedListPage, ListDrainLimits, collect_paginated_list,
/// };
///
/// let mut pages = vec![
///     FetchedListPage::new(vec!["alpha"], Some("next".to_string())),
///     FetchedListPage::new(vec!["omega"], None),
/// ]
/// .into_iter();
/// let catalogue = collect_paginated_list(ListDrainLimits::default(), move |_cursor| {
///     std::future::ready(pages.next().ok_or("missing fixture page"))
/// })
/// .await?;
///
/// assert_eq!(catalogue, vec!["alpha", "omega"]);
/// # Ok(())
/// # }
/// ```
///
/// # Errors
/// Returns [`ListDrainError::Fetch`] when the page callback fails,
/// [`ListDrainError::RepeatedCursor`] when a server repeats or cycles a cursor,
/// or a typed limit error when the configured page or item budget is invalid or
/// exceeded.
pub async fn collect_paginated_list<T, E, Fetch, FetchFuture>(
    limits: ListDrainLimits,
    mut fetch_page: Fetch,
) -> Result<Vec<T>, ListDrainError<E>>
where
    Fetch: FnMut(Option<String>) -> FetchFuture,
    FetchFuture: Future<Output = Result<FetchedListPage<T>, E>>,
{
    if limits.max_pages == 0 {
        return Err(ListDrainError::EmptyPageLimit);
    }
    if limits.max_items == 0 {
        return Err(ListDrainError::EmptyItemLimit);
    }

    let mut items = Vec::new();
    let mut cursor = None;
    let mut seen_cursors = HashSet::new();

    for _ in 0..limits.max_pages {
        let page = fetch_page(cursor).await.map_err(ListDrainError::Fetch)?;
        let observed_items = items.len().saturating_add(page.items.len());
        if observed_items > limits.max_items {
            return Err(ListDrainError::ItemLimitExceeded {
                max_items: limits.max_items,
                observed_items,
            });
        }
        items.extend(page.items);

        let Some(next_cursor) = page.next_cursor else {
            return Ok(items);
        };
        if !seen_cursors.insert(next_cursor.clone()) {
            return Err(ListDrainError::RepeatedCursor(next_cursor));
        }
        cursor = Some(next_cursor);
    }

    Err(ListDrainError::PageLimitExceeded {
        max_pages: limits.max_pages,
    })
}

/// Successfully processed pages and items in one bounded incremental walk.
///
/// A completed callback is not proof of durable application, delivery, or
/// acknowledgement. Callers define their own processing and replay semantics.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PageWalkProgress {
    pub pages: usize,
    pub items: usize,
}

/// An incremental walk either reaches the terminal page or pauses at a
/// complete page boundary. A paused cursor is an opaque continuation, not a
/// terminal checkpoint or evidence that subsequent source data was observed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PageWalkOutcome {
    Completed(PageWalkProgress),
    Paused {
        progress: PageWalkProgress,
        next_cursor: String,
    },
}

/// Failures from a bounded incremental walk. Progress counts only earlier
/// successful page callbacks; a failing callback may have partial side
/// effects, which this transport-neutral helper cannot inspect or roll back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PageWalkError<F, P> {
    InvalidLimits,
    Fetch {
        error: F,
        progress: PageWalkProgress,
    },
    Process {
        error: P,
        progress: PageWalkProgress,
    },
    RepeatedCursor {
        cursor: String,
        progress: PageWalkProgress,
    },
    ItemLimitExceeded {
        max_items: usize,
        observed_items: usize,
        progress: PageWalkProgress,
    },
}

impl<F: fmt::Display, P: fmt::Display> fmt::Display for PageWalkError<F, P> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLimits => formatter.write_str("page and item limits must be positive"),
            Self::Fetch { error, .. } => write!(formatter, "page fetch failed: {error}"),
            Self::Process { error, .. } => write!(formatter, "page processing failed: {error}"),
            Self::RepeatedCursor { .. } => {
                formatter.write_str("page walk returned a repeated cursor")
            }
            Self::ItemLimitExceeded {
                max_items,
                observed_items,
                ..
            } => write!(
                formatter,
                "whole page would exceed the {max_items}-item budget ({observed_items} observed)"
            ),
        }
    }
}

impl<F: Error + 'static, P: Error + 'static> Error for PageWalkError<F, P> {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Fetch { error, .. } => Some(error),
            Self::Process { error, .. } => Some(error),
            _ => None,
        }
    }
}

/// Process complete pages without accumulating the entire remote collection.
///
/// Unlike [`collect_paginated_list`], which publishes a catalogue only after
/// complete drainage, this helper calls a consumer once per admitted page.
/// It returns `Completed` only after a null continuation, or `Paused` with
/// the exact cursor when a page or item budget is reached at a complete page
/// boundary. Empty-string cursors are opaque values and are passed unchanged.
///
/// A fetched page that would exceed the remaining item budget is rejected
/// *before* its callback runs. No partial page is processed and no cursor is
/// returned that skips unprocessed items. Earlier callbacks are not rolled
/// back. A caller that needs resumable processing near the item ceiling should
/// choose a source page size compatible with its item budget.
///
/// Cycle checks cover this invocation, including its supplied starting cursor.
/// A caller resuming multiple paused walks must track cross-invocation cycles,
/// if needed. The helper does not choose source ordering, snapshots, visibility,
/// authorization, checkpoint semantics, byte limits, deadlines, or callback
/// idempotence; callers retain those responsibilities.
///
/// # Errors
/// Rejects zero limits, fetch or process failures, repeated cursors, and pages
/// exceeding the item budget. Progress in an error records only successful
/// callback completions, not durable source acknowledgement.
pub async fn walk_paginated_list<T, F, P, Fetch, FetchFuture, Process>(
    limits: ListDrainLimits,
    start_cursor: Option<String>,
    mut fetch_page: Fetch,
    mut process_page: Process,
) -> Result<PageWalkOutcome, PageWalkError<F, P>>
where
    Fetch: FnMut(Option<String>) -> FetchFuture,
    FetchFuture: Future<Output = Result<FetchedListPage<T>, F>>,
    Process: FnMut(Vec<T>) -> Result<(), P>,
{
    if limits.max_pages == 0 || limits.max_items == 0 {
        return Err(PageWalkError::InvalidLimits);
    }

    let mut progress = PageWalkProgress::default();
    let mut cursor = start_cursor;
    let mut seen_cursors = HashSet::new();
    if let Some(initial) = &cursor {
        seen_cursors.insert(initial.clone());
    }

    loop {
        let page = fetch_page(cursor)
            .await
            .map_err(|error| PageWalkError::Fetch { error, progress })?;
        let observed_items = progress.items.saturating_add(page.items.len());
        if page.items.len() > limits.max_items - progress.items {
            return Err(PageWalkError::ItemLimitExceeded {
                max_items: limits.max_items,
                observed_items,
                progress,
            });
        }
        if let Some(next) = &page.next_cursor {
            if !seen_cursors.insert(next.clone()) {
                return Err(PageWalkError::RepeatedCursor {
                    cursor: next.clone(),
                    progress,
                });
            }
        }

        process_page(page.items).map_err(|error| PageWalkError::Process { error, progress })?;
        progress.pages += 1;
        progress.items = observed_items;
        match page.next_cursor {
            None => return Ok(PageWalkOutcome::Completed(progress)),
            Some(next_cursor)
                if progress.pages == limits.max_pages || progress.items == limits.max_items =>
            {
                return Ok(PageWalkOutcome::Paused {
                    progress,
                    next_cursor,
                });
            }
            Some(next_cursor) => cursor = Some(next_cursor),
        }
    }
}

/// Page returned from a deterministic MCP list operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListPage<T> {
    pub items: Vec<T>,
    pub next_cursor: Option<String>,
    pub start: usize,
    pub end: usize,
    pub total: usize,
}

impl<T> ListPage<T> {
    /// Returns `true` when the page did not include every remaining item.
    #[must_use]
    pub fn has_more(&self) -> bool {
        self.next_cursor.is_some()
    }
}

/// Error returned when an MCP pagination request cannot be applied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PaginationError {
    EmptyPageSize,
    InvalidCursor(String),
    CursorOutOfRange { offset: usize, total: usize },
}

impl fmt::Display for PaginationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyPageSize => formatter.write_str("page size must be greater than zero"),
            Self::InvalidCursor(cursor) => write!(formatter, "invalid pagination cursor: {cursor}"),
            Self::CursorOutOfRange { offset, total } => {
                write!(
                    formatter,
                    "pagination cursor offset {offset} is beyond item count {total}"
                )
            }
        }
    }
}

impl Error for PaginationError {}

/// Paginates a stable item slice using an MCP request cursor.
///
/// # Errors
/// Returns [`PaginationError::EmptyPageSize`] when `page_size` is zero,
/// [`PaginationError::InvalidCursor`] when the request cursor was not produced
/// by this helper, or [`PaginationError::CursorOutOfRange`] when the cursor
/// points beyond the supplied item sequence.
pub fn paginate_list<T: Clone>(
    items: &[T],
    request: Option<&PaginatedRequestParams>,
    page_size: usize,
) -> Result<ListPage<T>, PaginationError> {
    if page_size == 0 {
        return Err(PaginationError::EmptyPageSize);
    }

    let start = request
        .and_then(|params| params.cursor.as_deref())
        .map(parse_cursor)
        .transpose()?
        .unwrap_or(0);
    if start > items.len() {
        return Err(PaginationError::CursorOutOfRange {
            offset: start,
            total: items.len(),
        });
    }

    let end = start.saturating_add(page_size).min(items.len());
    let next_cursor = if end < items.len() {
        Some(format!("{CURSOR_PREFIX}{end}"))
    } else {
        None
    };

    Ok(ListPage {
        items: items[start..end].to_vec(),
        next_cursor,
        start,
        end,
        total: items.len(),
    })
}

fn parse_cursor(cursor: &str) -> Result<usize, PaginationError> {
    let Some(offset) = cursor.strip_prefix(CURSOR_PREFIX) else {
        return Err(PaginationError::InvalidCursor(cursor.to_string()));
    };
    offset
        .parse::<usize>()
        .map_err(|_| PaginationError::InvalidCursor(cursor.to_string()))
}

#[cfg(test)]
mod tests {
    use super::{
        FetchedListPage, ListDrainError, ListDrainLimits, PaginationError, collect_paginated_list,
        paginate_list,
    };
    use rmcp::model::PaginatedRequestParams;
    use std::cell::RefCell;
    use std::collections::VecDeque;
    use std::future::Future;
    use std::rc::Rc;
    use std::task::{Context, Poll, Waker};

    fn poll_ready<F: Future>(future: F) -> F::Output {
        let mut context = Context::from_waker(Waker::noop());
        let mut future = Box::pin(future);
        let output = future.as_mut().poll(&mut context);
        match output {
            Poll::Ready(output) => output,
            Poll::Pending => panic!("fixture future unexpectedly returned pending"),
        }
    }

    #[test]
    fn first_page_returns_next_cursor_when_more_items_exist() {
        let items = ["a", "b", "c"];

        let page = paginate_list(&items, None, 2).expect("page should paginate");

        assert_eq!(page.items, vec!["a", "b"]);
        assert_eq!(page.next_cursor.as_deref(), Some("mcp-toolkit-offset-v1:2"));
        assert_eq!(page.start, 0);
        assert_eq!(page.end, 2);
        assert_eq!(page.total, 3);
        assert!(page.has_more());
    }

    #[test]
    fn cursor_page_resumes_at_encoded_offset() {
        let items = ["a", "b", "c"];
        let request = PaginatedRequestParams::default()
            .with_cursor(Some("mcp-toolkit-offset-v1:2".to_string()));

        let page = paginate_list(&items, Some(&request), 2).expect("page should paginate");

        assert_eq!(page.items, vec!["c"]);
        assert_eq!(page.next_cursor, None);
        assert_eq!(page.start, 2);
        assert_eq!(page.end, 3);
        assert_eq!(page.total, 3);
        assert!(!page.has_more());
    }

    #[test]
    fn invalid_cursor_is_rejected() {
        let items = ["a", "b", "c"];
        let request = PaginatedRequestParams::default().with_cursor(Some("2".to_string()));

        let err = paginate_list(&items, Some(&request), 2).expect_err("cursor should fail");

        assert_eq!(err, PaginationError::InvalidCursor("2".to_string()));
    }

    #[test]
    fn out_of_range_cursor_is_rejected() {
        let items = ["a", "b", "c"];
        let request = PaginatedRequestParams::default()
            .with_cursor(Some("mcp-toolkit-offset-v1:4".to_string()));

        let err = paginate_list(&items, Some(&request), 2).expect_err("cursor should fail");

        assert_eq!(
            err,
            PaginationError::CursorOutOfRange {
                offset: 4,
                total: 3
            }
        );
    }

    #[test]
    fn empty_page_size_is_rejected() {
        let items = ["a", "b", "c"];

        let err = paginate_list(&items, None, 0).expect_err("page size should fail");

        assert_eq!(err, PaginationError::EmptyPageSize);
    }

    #[test]
    fn client_drain_collects_every_page_and_round_trips_empty_cursor() {
        let requests = Rc::new(RefCell::new(Vec::new()));
        let recorded_requests = Rc::clone(&requests);
        let mut pages = VecDeque::from([
            FetchedListPage::new(vec!["first"], Some(String::new())),
            FetchedListPage::new(vec!["sentinel"], Some("final".to_string())),
            FetchedListPage::new(vec!["last"], None),
        ]);

        let result = poll_ready(collect_paginated_list(
            ListDrainLimits::new(4, 10),
            move |cursor| {
                recorded_requests.borrow_mut().push(cursor);
                std::future::ready(
                    pages
                        .pop_front()
                        .ok_or_else(|| "missing fixture page".to_string()),
                )
            },
        ));

        assert_eq!(result, Ok(vec!["first", "sentinel", "last"]));
        assert_eq!(
            requests.borrow().as_slice(),
            &[None, Some(String::new()), Some("final".to_string())]
        );
    }

    #[test]
    fn client_drain_rejects_cursor_cycle_without_partial_success() {
        let mut pages = VecDeque::from([
            FetchedListPage::new(vec!["first"], Some("a".to_string())),
            FetchedListPage::new(vec!["second"], Some("b".to_string())),
            FetchedListPage::new(vec!["third"], Some("a".to_string())),
        ]);

        let result = poll_ready(collect_paginated_list(
            ListDrainLimits::new(4, 10),
            move |_cursor| {
                std::future::ready(
                    pages
                        .pop_front()
                        .ok_or_else(|| "missing fixture page".to_string()),
                )
            },
        ));

        assert_eq!(result, Err(ListDrainError::RepeatedCursor("a".to_string())));
    }

    #[test]
    fn client_drain_rejects_page_and_item_limit_breaches() {
        let page_limited = poll_ready(collect_paginated_list(
            ListDrainLimits::new(1, 10),
            |_cursor| {
                std::future::ready(Ok::<_, String>(FetchedListPage::new(
                    vec!["first"],
                    Some("more".to_string()),
                )))
            },
        ));
        let item_limited = poll_ready(collect_paginated_list(
            ListDrainLimits::new(2, 1),
            |_cursor| {
                std::future::ready(Ok::<_, String>(FetchedListPage::new(
                    vec!["first", "sentinel"],
                    None,
                )))
            },
        ));

        assert_eq!(
            page_limited,
            Err(ListDrainError::PageLimitExceeded { max_pages: 1 })
        );
        assert_eq!(
            item_limited,
            Err(ListDrainError::ItemLimitExceeded {
                max_items: 1,
                observed_items: 2,
            })
        );
    }

    #[test]
    fn incremental_walk_pauses_at_boundary_and_resumes_empty_opaque_cursor() {
        use super::{PageWalkOutcome, PageWalkProgress, walk_paginated_list};
        let mut got = Vec::new();
        let first = poll_ready(walk_paginated_list(
            ListDrainLimits::new(1, 10),
            None,
            |cursor| {
                assert_eq!(cursor, None);
                std::future::ready(Ok::<_, String>(FetchedListPage::new(
                    vec![1],
                    Some(String::new()),
                )))
            },
            |items| {
                got.extend(items);
                Ok::<_, String>(())
            },
        ))
        .unwrap();
        let PageWalkOutcome::Paused {
            progress,
            next_cursor,
        } = first
        else {
            panic!("nonterminal page must pause")
        };
        assert_eq!(progress, PageWalkProgress { pages: 1, items: 1 });
        assert_eq!(next_cursor, "");
        let second = poll_ready(walk_paginated_list(
            ListDrainLimits::new(2, 10),
            Some(next_cursor),
            |cursor| {
                assert_eq!(cursor, Some(String::new()));
                std::future::ready(Ok::<_, String>(FetchedListPage::new(vec![2], None)))
            },
            |items| {
                got.extend(items);
                Ok::<_, String>(())
            },
        ))
        .unwrap();
        assert_eq!(
            second,
            PageWalkOutcome::Completed(PageWalkProgress { pages: 1, items: 1 })
        );
        assert_eq!(got, vec![1, 2]);
    }

    #[test]
    fn incremental_walk_item_budget_pauses_only_at_complete_boundary() {
        use super::{PageWalkOutcome, PageWalkProgress, walk_paginated_list};
        let result = poll_ready(walk_paginated_list(
            ListDrainLimits::new(3, 2),
            None,
            |_| {
                std::future::ready(Ok::<_, String>(FetchedListPage::new(
                    vec![1, 2],
                    Some("next".into()),
                )))
            },
            |_| Ok::<_, String>(()),
        ))
        .unwrap();
        assert_eq!(
            result,
            PageWalkOutcome::Paused {
                progress: PageWalkProgress { pages: 1, items: 2 },
                next_cursor: "next".into()
            }
        );
        let terminal = poll_ready(walk_paginated_list(
            ListDrainLimits::new(1, 2),
            None,
            |_| std::future::ready(Ok::<_, String>(FetchedListPage::new(vec![1, 2], None))),
            |_| Ok::<_, String>(()),
        ))
        .unwrap();
        assert_eq!(
            terminal,
            PageWalkOutcome::Completed(PageWalkProgress { pages: 1, items: 2 })
        );
    }

    #[test]
    fn incremental_walk_rejects_overflow_before_partial_page_processing() {
        use super::{PageWalkError, PageWalkProgress, walk_paginated_list};
        let mut pages = VecDeque::from([
            FetchedListPage::new(vec![1], Some("next".into())),
            FetchedListPage::new(vec![2, 3], None),
        ]);
        let mut got = Vec::new();
        let result = poll_ready(walk_paginated_list(
            ListDrainLimits::new(3, 2),
            None,
            |_| std::future::ready(pages.pop_front().ok_or("missing page")),
            |items| {
                got.extend(items);
                Ok::<_, &str>(())
            },
        ));
        assert_eq!(
            result,
            Err(PageWalkError::ItemLimitExceeded {
                max_items: 2,
                observed_items: 3,
                progress: PageWalkProgress { pages: 1, items: 1 },
            })
        );
        assert_eq!(got, vec![1]);
    }

    #[test]
    fn incremental_walk_rejects_cycle_before_processing_repeated_page() {
        use super::{PageWalkError, PageWalkProgress, walk_paginated_list};
        let mut calls = 0;
        let result = poll_ready(walk_paginated_list(
            ListDrainLimits::new(3, 10),
            Some("start".into()),
            |cursor| {
                assert_eq!(cursor.as_deref(), Some("start"));
                std::future::ready(Ok::<_, &str>(FetchedListPage::new(
                    vec![1],
                    Some("start".into()),
                )))
            },
            |_| {
                calls += 1;
                Ok::<_, &str>(())
            },
        ));
        assert_eq!(
            result,
            Err(PageWalkError::RepeatedCursor {
                cursor: "start".into(),
                progress: PageWalkProgress::default()
            })
        );
        assert_eq!(calls, 0);
    }

    #[test]
    fn incremental_walk_rejects_multi_hop_cursor_cycle() {
        use super::{PageWalkError, PageWalkProgress, walk_paginated_list};
        let mut pages = VecDeque::from([
            FetchedListPage::new(vec![1], Some("a".into())),
            FetchedListPage::new(vec![2], Some("b".into())),
            FetchedListPage::new(vec![3], Some("a".into())),
        ]);
        let mut got = Vec::new();
        let result = poll_ready(walk_paginated_list(
            ListDrainLimits::new(4, 10),
            None,
            |_| std::future::ready(pages.pop_front().ok_or("missing page")),
            |items| {
                got.extend(items);
                Ok::<_, &str>(())
            },
        ));
        assert_eq!(
            result,
            Err(PageWalkError::RepeatedCursor {
                cursor: "a".into(),
                progress: PageWalkProgress { pages: 2, items: 2 }
            })
        );
        assert_eq!(got, vec![1, 2]);
    }

    #[test]
    fn incremental_walk_fetch_failure_retains_only_completed_callback_progress() {
        use super::{PageWalkError, PageWalkProgress, walk_paginated_list};
        let mut requested = Vec::new();
        let mut processed = Vec::new();
        let result = poll_ready(walk_paginated_list(
            ListDrainLimits::new(3, 10),
            None,
            |cursor| {
                requested.push(cursor.clone());
                std::future::ready(if cursor.is_none() {
                    Ok(FetchedListPage::<u8>::new(vec![], Some("later".into())))
                } else {
                    Err("read failed")
                })
            },
            |items| {
                processed.push(items);
                Ok::<_, &str>(())
            },
        ));
        assert_eq!(
            result,
            Err(PageWalkError::Fetch {
                error: "read failed",
                progress: PageWalkProgress { pages: 1, items: 0 },
            })
        );
        assert_eq!(requested, vec![None, Some("later".into())]);
        assert_eq!(processed, vec![Vec::<u8>::new()]);
    }

    #[test]
    fn incremental_walk_callback_failure_and_zero_limits_are_explicit() {
        use super::{PageWalkError, PageWalkProgress, walk_paginated_list};
        let result = poll_ready(walk_paginated_list(
            ListDrainLimits::new(2, 10),
            None,
            |_| {
                std::future::ready(Ok::<_, &str>(FetchedListPage::new(
                    vec![1],
                    Some("next".into()),
                )))
            },
            |_| Err::<(), _>("callback failed"),
        ));
        assert_eq!(
            result,
            Err(PageWalkError::Process {
                error: "callback failed",
                progress: PageWalkProgress::default()
            })
        );
        for limits in [ListDrainLimits::new(0, 1), ListDrainLimits::new(1, 0)] {
            let result = poll_ready(walk_paginated_list(
                limits,
                None,
                |_| std::future::ready(Ok::<_, &str>(FetchedListPage::<u8>::new(vec![], None))),
                |_| Ok::<_, &str>(()),
            ));
            assert_eq!(result, Err(PageWalkError::InvalidLimits));
        }
    }

    #[test]
    fn client_drain_rejects_zero_limits_before_fetching() {
        let page_limit = poll_ready(collect_paginated_list(
            ListDrainLimits::new(0, 1),
            |_cursor| {
                std::future::ready(Ok::<_, String>(FetchedListPage::<String>::new(
                    Vec::new(),
                    None,
                )))
            },
        ));
        let item_limit = poll_ready(collect_paginated_list(
            ListDrainLimits::new(1, 0),
            |_cursor| {
                std::future::ready(Ok::<_, String>(FetchedListPage::<String>::new(
                    Vec::new(),
                    None,
                )))
            },
        ));

        assert_eq!(page_limit, Err(ListDrainError::EmptyPageLimit));
        assert_eq!(item_limit, Err(ListDrainError::EmptyItemLimit));
    }
}
