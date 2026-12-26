//! # Bound opaque token storage
//!
//! In-memory, process-local state for bounded continuation and reservation
//! tokens used by MCP servers.
//!
//! ## Security Boundaries
//! * Tokens are unguessable UUIDv4 values and reveal no stored state.
//! * Exact optional session and principal bindings prevent cross-context use.
//! * TTL and count limit retention. Opt into a logical byte budget to reject
//!   pressure without evicting live tokens.
//! * Use `consume`, not `resolve`, for one-shot authority. Restore only after
//!   proving no effect occurred, never after an uncertain dispatch.
//!
//! ```
//! use std::time::Duration;
//! use mcp_toolkit_server::opaque_token::{OpaqueTokenStore, TokenBinding};
//!
//! let store = OpaqueTokenStore::new(Duration::from_secs(60), 32)?;
//! let binding = TokenBinding::new(Some("session-1"), Some("principal-1"));
//! let token = store.create("continuation", binding.clone())?;
//! let consumed = store.consume(&token, &binding)?;
//! assert_eq!(consumed.payload(), &"continuation");
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

use std::collections::{BTreeSet, HashMap};
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use uuid::Uuid;

/// Identifies the request context allowed to use an opaque token.
#[derive(Clone, Default, Eq, PartialEq)]
pub struct TokenBinding {
    session_id: Option<String>,
    principal: Option<String>,
}

impl fmt::Debug for TokenBinding {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TokenBinding")
            .finish_non_exhaustive()
    }
}

impl TokenBinding {
    /// Creates a binding from optional session and principal identifiers.
    ///
    /// Empty identifiers are normalized to absent bindings. Non-empty values,
    /// including leading or trailing whitespace, are preserved exactly.
    #[must_use]
    pub fn new(session_id: Option<&str>, principal: Option<&str>) -> Self {
        Self {
            session_id: normalize_binding(session_id),
            principal: normalize_binding(principal),
        }
    }

    /// Returns the normalized session identifier.
    #[must_use]
    pub fn session_id(&self) -> Option<&str> {
        self.session_id.as_deref()
    }

    /// Returns the normalized principal identifier.
    #[must_use]
    pub fn principal(&self) -> Option<&str> {
        self.principal.as_deref()
    }
}

/// Describes an opaque-token store failure without disclosing stored state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OpaqueTokenError {
    InvalidConfiguration,
    InvalidOrExpired,
    BindingMismatch,
    CapacityExceeded,
    Unavailable,
}

impl fmt::Display for OpaqueTokenError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::InvalidConfiguration => "token store limits must be positive",
            Self::InvalidOrExpired => "opaque token is invalid or expired",
            Self::BindingMismatch => "opaque token does not match the active context",
            Self::CapacityExceeded => "opaque token store capacity exceeded",
            Self::Unavailable => "opaque token store is unavailable",
        };
        formatter.write_str(message)
    }
}

impl std::error::Error for OpaqueTokenError {}

/// Reports bounded store occupancy without exposing tokens or payloads.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OpaqueTokenStats {
    pub entries: usize,
    pub max_entries: usize,
    /// Logical bytes charged to live records, or zero in eviction mode.
    pub bytes: usize,
    /// Aggregate budget; absent in the default eviction mode.
    pub max_bytes: Option<usize>,
    pub ttl: Duration,
}

/// Holds a consumed token reservation that can be restored after a safe retry.
///
/// Keeping the fields private prevents callers from changing bindings, token
/// identity, or expiry between consumption and restoration.
pub struct ConsumedOpaqueToken<T> {
    token: String,
    record: TokenRecord<T>,
    origin: Arc<()>,
}

impl<T> ConsumedOpaqueToken<T> {
    /// Returns the reserved payload.
    #[must_use]
    pub fn payload(&self) -> &T {
        &self.record.payload
    }

    /// Consumes the reservation and returns its payload without restoring it.
    #[must_use]
    pub fn into_payload(self) -> T {
        self.record.payload
    }
}

/// Stores bounded, opaque, context-bound tokens in process memory.
pub struct OpaqueTokenStore<T> {
    ttl: Duration,
    max_entries: usize,
    budget: Option<ByteBudget<T>>,
    origin: Arc<()>,
    inner: Mutex<StoreState<T>>,
}

struct ByteBudget<T> {
    max_bytes: usize,
    measure_payload: fn(&T) -> usize,
}

struct TokenRecord<T> {
    payload: T,
    binding: TokenBinding,
    bytes: usize,
    expires_at: Instant,
    generation: u64,
}

struct StoreState<T> {
    entries: HashMap<String, TokenRecord<T>>,
    bytes: usize,
    expirations: BTreeSet<(Instant, u64, String)>,
    capacity_order: BTreeSet<(u64, String)>,
    next_generation: u64,
}

impl<T> Default for StoreState<T> {
    fn default() -> Self {
        Self {
            entries: HashMap::new(),
            bytes: 0,
            expirations: BTreeSet::new(),
            capacity_order: BTreeSet::new(),
            next_generation: 1,
        }
    }
}

impl<T> OpaqueTokenStore<T> {
    /// Creates a store that evicts the oldest live entry at capacity.
    ///
    /// # Errors
    /// Returns [`OpaqueTokenError::InvalidConfiguration`] when either bound is
    /// zero.
    pub fn new(ttl: Duration, max_entries: usize) -> Result<Self, OpaqueTokenError> {
        if ttl.is_zero() || max_entries == 0 {
            return Err(OpaqueTokenError::InvalidConfiguration);
        }
        Ok(Self {
            ttl,
            max_entries,
            budget: None,
            origin: Arc::new(()),
            inner: Mutex::new(StoreState::default()),
        })
    }

    /// Creates a store that rejects new and restored records over either limit.
    ///
    /// ```
    /// use mcp_toolkit_server::opaque_token::{OpaqueTokenError, OpaqueTokenStore, TokenBinding};
    /// use std::time::Duration;
    /// let store = OpaqueTokenStore::reject_when_full(Duration::from_secs(60), 4, 5, String::len)?;
    /// let binding = TokenBinding::new(None, Some("a"));
    /// let token = store.create("data".to_owned(), binding.clone())?;
    /// assert_eq!(store.create(String::new(), binding.clone()), Err(OpaqueTokenError::CapacityExceeded));
    /// assert_eq!(store.consume(&token, &binding)?.into_payload(), "data");
    /// # Ok::<(), OpaqueTokenError>(())
    /// ```
    ///
    /// # Errors
    /// Returns [`OpaqueTokenError::InvalidConfiguration`] for any zero limit.
    ///
    /// # Security
    /// Charges the measured payload plus UTF-8 binding bytes, not allocator
    /// overhead, fixed-size keys or caller-held reservations. Supply a trusted,
    /// non-panicking measure and keep payload sizes stable while stored.
    /// The measure runs outside the lock on creation and restoration.
    pub fn reject_when_full(
        ttl: Duration,
        max_entries: usize,
        max_bytes: usize,
        measure_payload: fn(&T) -> usize,
    ) -> Result<Self, OpaqueTokenError> {
        if max_bytes == 0 {
            return Err(OpaqueTokenError::InvalidConfiguration);
        }
        let mut store = Self::new(ttl, max_entries)?;
        store.budget = Some(ByteBudget {
            max_bytes,
            measure_payload,
        });
        Ok(store)
    }

    fn charge(&self, payload: &T, binding: &TokenBinding) -> Result<usize, OpaqueTokenError> {
        let Some(budget) = &self.budget else {
            return Ok(0);
        };
        (budget.measure_payload)(payload)
            .checked_add(binding.session_id().map_or(0, str::len))
            .and_then(|bytes| bytes.checked_add(binding.principal().map_or(0, str::len)))
            .ok_or(OpaqueTokenError::CapacityExceeded)
    }

    fn check_capacity(&self, state: &StoreState<T>, bytes: usize) -> Result<(), OpaqueTokenError> {
        if self.budget.as_ref().is_some_and(|budget| {
            state.entries.len() >= self.max_entries || bytes > budget.max_bytes - state.bytes
        }) {
            return Err(OpaqueTokenError::CapacityExceeded);
        }
        Ok(())
    }

    /// Stores a payload and returns a new opaque token.
    ///
    /// # Errors
    /// Returns [`OpaqueTokenError::Unavailable`] if synchronized state is
    /// poisoned or secure randomness is unavailable. Returns
    /// [`OpaqueTokenError::InvalidConfiguration`] when the configured TTL
    /// cannot be represented from the current monotonic instant. In rejection
    /// mode, returns [`OpaqueTokenError::CapacityExceeded`] on pressure or overflow.
    ///
    /// # Security
    /// The returned token carries no payload or binding data. Callers must avoid
    /// logging it because possession still grants use within the bound context.
    pub fn create(&self, payload: T, binding: TokenBinding) -> Result<String, OpaqueTokenError> {
        let bytes = self.charge(&payload, &binding)?;
        let mut state = self
            .inner
            .lock()
            .map_err(|_| OpaqueTokenError::Unavailable)?;
        sweep_expired(&mut state, Instant::now());
        self.check_capacity(&state, bytes)?;
        let token = next_token(&state)?;
        let expires_at = Instant::now()
            .checked_add(self.ttl)
            .ok_or(OpaqueTokenError::InvalidConfiguration)?;
        let generation = take_generation(&mut state)?;
        state.bytes += bytes;
        state.entries.insert(
            token.clone(),
            TokenRecord {
                payload,
                binding,
                bytes,
                expires_at,
                generation,
            },
        );
        index_record(&mut state, token.clone(), generation, expires_at);
        trim_to_capacity(&mut state, self.max_entries);
        Ok(token)
    }

    /// Returns bounded store occupancy.
    ///
    /// # Errors
    /// Returns [`OpaqueTokenError::Unavailable`] if synchronized state is
    /// poisoned.
    pub fn stats(&self) -> Result<OpaqueTokenStats, OpaqueTokenError> {
        let mut state = self
            .inner
            .lock()
            .map_err(|_| OpaqueTokenError::Unavailable)?;
        sweep_expired(&mut state, Instant::now());
        Ok(OpaqueTokenStats {
            entries: state.entries.len(),
            max_entries: self.max_entries,
            bytes: state.bytes,
            max_bytes: self.budget.as_ref().map(|budget| budget.max_bytes),
            ttl: self.ttl,
        })
    }

    /// Removes and reserves a token for one-shot use.
    ///
    /// # Errors
    /// Returns a closed error for missing, expired, mismatched, or unavailable
    /// state. A binding mismatch does not consume the token.
    ///
    /// # Security
    /// Exact binding equality is checked before the record is removed.
    pub fn consume(
        &self,
        token: &str,
        binding: &TokenBinding,
    ) -> Result<ConsumedOpaqueToken<T>, OpaqueTokenError> {
        let mut state = self
            .inner
            .lock()
            .map_err(|_| OpaqueTokenError::Unavailable)?;
        sweep_expired(&mut state, Instant::now());
        if remove_target_if_expired(&mut state, token, Instant::now()) {
            return Err(OpaqueTokenError::InvalidOrExpired);
        }
        let record = state
            .entries
            .get(token)
            .ok_or(OpaqueTokenError::InvalidOrExpired)?;
        if record.binding != *binding {
            return Err(OpaqueTokenError::BindingMismatch);
        }
        let record = remove_record(&mut state, token).ok_or(OpaqueTokenError::Unavailable)?;
        Ok(ConsumedOpaqueToken {
            token: token.to_owned(),
            record,
            origin: Arc::clone(&self.origin),
        })
    }

    /// Restores a consumed reservation if its original lifetime remains valid.
    ///
    /// Returns `false` if the token expired, came from a different store, or
    /// another record already occupies the same token identity.
    /// A rejected restore drops the reservation; it does not evict live tokens.
    ///
    /// # Errors
    /// Returns [`OpaqueTokenError::Unavailable`] if synchronized state is
    /// poisoned, or [`OpaqueTokenError::CapacityExceeded`] if rejection mode
    /// cannot admit the reservation.
    ///
    /// # Security
    /// Restoration preserves the original token, binding, and expiry; retries
    /// cannot extend token lifetime or change authority.
    pub fn restore(&self, consumed: ConsumedOpaqueToken<T>) -> Result<bool, OpaqueTokenError> {
        if !Arc::ptr_eq(&consumed.origin, &self.origin) {
            return Ok(false);
        }
        let charge = self.charge(&consumed.record.payload, &consumed.record.binding);
        let mut state = self
            .inner
            .lock()
            .map_err(|_| OpaqueTokenError::Unavailable)?;
        sweep_expired(&mut state, Instant::now());
        if consumed.record.expires_at <= Instant::now()
            || state.entries.contains_key(&consumed.token)
        {
            return Ok(false);
        }
        let bytes = charge?;
        self.check_capacity(&state, bytes)?;
        let generation = take_generation(&mut state)?;
        let token = consumed.token;
        let mut record = consumed.record;
        record.bytes = bytes;
        state.bytes += bytes;
        record.generation = generation;
        let expires_at = record.expires_at;
        state.entries.insert(token.clone(), record);
        index_record(&mut state, token, generation, expires_at);
        trim_to_capacity(&mut state, self.max_entries);
        Ok(true)
    }
}

impl<T: Clone> OpaqueTokenStore<T> {
    /// Resolves a token without consuming it.
    ///
    /// # Errors
    /// Returns a closed error for missing, expired, mismatched, or unavailable
    /// state. Successful resolution changes neither expiry nor capacity order.
    ///
    /// # Security
    /// Exact binding equality is checked before the payload is cloned.
    pub fn resolve(&self, token: &str, binding: &TokenBinding) -> Result<T, OpaqueTokenError> {
        let mut state = self
            .inner
            .lock()
            .map_err(|_| OpaqueTokenError::Unavailable)?;
        sweep_expired(&mut state, Instant::now());
        if remove_target_if_expired(&mut state, token, Instant::now()) {
            return Err(OpaqueTokenError::InvalidOrExpired);
        }
        {
            let record = state
                .entries
                .get(token)
                .ok_or(OpaqueTokenError::InvalidOrExpired)?;
            if record.binding != *binding {
                return Err(OpaqueTokenError::BindingMismatch);
            }
            Ok(record.payload.clone())
        }
    }
}

fn normalize_binding(value: Option<&str>) -> Option<String> {
    value
        .filter(|value| !value.is_empty())
        .map(ToOwned::to_owned)
}

fn next_token<T>(state: &StoreState<T>) -> Result<String, OpaqueTokenError> {
    loop {
        let mut random = [0_u8; 16];
        getrandom::fill(&mut random).map_err(|_| OpaqueTokenError::Unavailable)?;
        random[6] = (random[6] & 0x0f) | 0x40;
        random[8] = (random[8] & 0x3f) | 0x80;
        let token = Uuid::from_bytes(random).to_string();
        if !state.entries.contains_key(&token) {
            return Ok(token);
        }
    }
}

fn take_generation<T>(state: &mut StoreState<T>) -> Result<u64, OpaqueTokenError> {
    let generation = state.next_generation;
    state.next_generation = state
        .next_generation
        .checked_add(1)
        .ok_or(OpaqueTokenError::Unavailable)?;
    Ok(generation)
}

fn index_record<T>(state: &mut StoreState<T>, token: String, generation: u64, expires_at: Instant) {
    state
        .expirations
        .insert((expires_at, generation, token.clone()));
    state.capacity_order.insert((generation, token));
}

fn take_entry<T>(state: &mut StoreState<T>, token: &str) -> Option<TokenRecord<T>> {
    let record = state.entries.remove(token)?;
    state.bytes -= record.bytes;
    Some(record)
}

fn remove_record<T>(state: &mut StoreState<T>, token: &str) -> Option<TokenRecord<T>> {
    let record = take_entry(state, token)?;
    state
        .expirations
        .remove(&(record.expires_at, record.generation, token.to_owned()));
    state
        .capacity_order
        .remove(&(record.generation, token.to_owned()));
    Some(record)
}

fn sweep_expired<T>(state: &mut StoreState<T>, now: Instant) {
    while let Some((expires_at, _, _)) = state.expirations.first() {
        if *expires_at > now {
            break;
        }
        let Some((_, generation, token)) = state.expirations.pop_first() else {
            break;
        };
        if state
            .entries
            .get(&token)
            .is_some_and(|record| record.generation == generation)
        {
            take_entry(state, &token);
            state.capacity_order.remove(&(generation, token));
        }
    }
}

fn remove_target_if_expired<T>(state: &mut StoreState<T>, token: &str, now: Instant) -> bool {
    if state
        .entries
        .get(token)
        .is_some_and(|record| record.expires_at <= now)
    {
        remove_record(state, token);
        return true;
    }
    false
}

fn trim_to_capacity<T>(state: &mut StoreState<T>, max_entries: usize) {
    while state.entries.len() > max_entries {
        let Some((generation, token)) = state.capacity_order.pop_first() else {
            break;
        };
        if state
            .entries
            .get(&token)
            .is_some_and(|record| record.generation == generation)
        {
            let Some(record) = take_entry(state, &token) else {
                break;
            };
            state
                .expirations
                .remove(&(record.expires_at, generation, token));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        remove_target_if_expired, sweep_expired, OpaqueTokenError, OpaqueTokenStore, TokenBinding,
    };
    use std::time::{Duration, Instant};
    use uuid::Uuid;

    #[test]
    fn token_is_bound_and_consumed_once() {
        let store = OpaqueTokenStore::new(Duration::from_secs(60), 8)
            .unwrap_or_else(|error| panic!("store should be valid: {error}"));
        let owner = TokenBinding::new(Some("session-a"), Some("principal-a"));
        let token = store
            .create("payload", owner.clone())
            .unwrap_or_else(|error| panic!("create should succeed: {error}"));

        assert!(matches!(
            store.consume(
                &token,
                &TokenBinding::new(Some("session-b"), Some("principal-a"))
            ),
            Err(OpaqueTokenError::BindingMismatch)
        ));
        let consumed = store
            .consume(&token, &owner)
            .unwrap_or_else(|error| panic!("owner should consume: {error}"));
        assert_eq!(consumed.payload(), &"payload");
        assert!(matches!(
            store.consume(&token, &owner),
            Err(OpaqueTokenError::InvalidOrExpired)
        ));
        assert_eq!(
            Uuid::parse_str(&token)
                .expect("token should be a UUID")
                .get_version_num(),
            4
        );
    }

    #[test]
    fn binding_preserves_nonempty_identifiers_exactly() {
        let spaced = TokenBinding::new(Some("session-a "), Some(" principal-a"));
        let unspaced = TokenBinding::new(Some("session-a"), Some("principal-a"));
        assert_ne!(spaced, unspaced);

        let store = OpaqueTokenStore::new(Duration::from_secs(60), 8)
            .unwrap_or_else(|error| panic!("store should be valid: {error}"));
        let token = store
            .create("payload", spaced.clone())
            .unwrap_or_else(|error| panic!("create should succeed: {error}"));
        assert_eq!(
            store.consume(&token, &unspaced).err(),
            Some(OpaqueTokenError::BindingMismatch)
        );
        assert!(store.consume(&token, &spaced).is_ok());
    }

    #[test]
    fn restoration_preserves_binding_and_original_expiry() {
        let store = OpaqueTokenStore::reject_when_full(Duration::from_secs(60), 8, 32, |_| 1)
            .unwrap_or_else(|error| panic!("store should be valid: {error}"));
        let owner = TokenBinding::new(Some("session-a"), Some("principal-a"));
        let token = store
            .create(7, owner.clone())
            .unwrap_or_else(|error| panic!("create should succeed: {error}"));
        let consumed = store
            .consume(&token, &owner)
            .unwrap_or_else(|error| panic!("consume should succeed: {error}"));

        let original_expiry = consumed.record.expires_at;
        assert!(store.restore(consumed).unwrap_or(false));
        assert_eq!(
            store.resolve(
                &token,
                &TokenBinding::new(Some("session-a"), Some("principal-b"))
            ),
            Err(OpaqueTokenError::BindingMismatch)
        );
        {
            let mut state = store.inner.lock().expect("store available");
            assert_eq!(state.entries[&token].expires_at, original_expiry);
            assert_eq!(state.bytes, 21);
            sweep_expired(&mut state, original_expiry);
            assert_eq!(state.bytes, 0);
            assert!(state.expirations.is_empty());
            assert!(state.capacity_order.is_empty());
        }
        assert_eq!(
            store.resolve(&token, &owner),
            Err(OpaqueTokenError::InvalidOrExpired)
        );
    }

    #[test]
    fn expired_reservation_cannot_be_reinserted() -> Result<(), OpaqueTokenError> {
        let store = OpaqueTokenStore::reject_when_full(Duration::from_secs(60), 1, 1, |_| 1)?;
        let binding = TokenBinding::default();
        let token = store.create((), binding.clone())?;
        let mut reservation = store.consume(&token, &binding)?;
        reservation.record.expires_at = Instant::now();
        assert!(!store.restore(reservation)?);
        assert_eq!(store.stats()?.bytes, 0);
        assert!(store.create((), binding).is_ok());
        Ok(())
    }

    #[test]
    fn restoration_is_bound_to_the_originating_store() {
        let first = OpaqueTokenStore::new(Duration::from_secs(60), 8)
            .unwrap_or_else(|error| panic!("first store should be valid: {error}"));
        let second = OpaqueTokenStore::new(Duration::from_secs(60), 8)
            .unwrap_or_else(|error| panic!("second store should be valid: {error}"));
        let binding = TokenBinding::default();
        let token = first
            .create(7, binding.clone())
            .unwrap_or_else(|error| panic!("create should succeed: {error}"));
        let consumed = first
            .consume(&token, &binding)
            .unwrap_or_else(|error| panic!("consume should succeed: {error}"));

        assert!(!second.restore(consumed).unwrap_or(true));
        assert_eq!(
            second.resolve(&token, &binding),
            Err(OpaqueTokenError::InvalidOrExpired)
        );
    }

    #[test]
    fn capacity_evicts_oldest_live_token_without_resolve_extending_retention() {
        let store = OpaqueTokenStore::new(Duration::from_secs(60), 2)
            .unwrap_or_else(|error| panic!("store should be valid: {error}"));
        let binding = TokenBinding::default();
        let first = store
            .create(1, binding.clone())
            .unwrap_or_else(|error| panic!("first create should succeed: {error}"));
        let second = store
            .create(2, binding.clone())
            .unwrap_or_else(|error| panic!("second create should succeed: {error}"));
        assert_eq!(store.resolve(&first, &binding), Ok(1));
        let third = store
            .create(3, binding.clone())
            .unwrap_or_else(|error| panic!("third create should succeed: {error}"));

        assert_eq!(
            store.resolve(&first, &binding),
            Err(OpaqueTokenError::InvalidOrExpired)
        );
        assert_eq!(store.resolve(&second, &binding), Ok(2));
        assert_eq!(store.resolve(&third, &binding), Ok(3));
    }

    #[test]
    fn consuming_tokens_removes_all_auxiliary_index_state() {
        let store = OpaqueTokenStore::new(Duration::from_secs(60), 8)
            .unwrap_or_else(|error| panic!("store should be valid: {error}"));
        let binding = TokenBinding::default();
        for value in 0..100 {
            let token = store
                .create(value, binding.clone())
                .unwrap_or_else(|error| panic!("create should succeed: {error}"));
            store
                .consume(&token, &binding)
                .unwrap_or_else(|error| panic!("consume should succeed: {error}"));
        }

        let state = store
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        assert!(state.entries.is_empty());
        assert!(state.expirations.is_empty());
        assert!(state.capacity_order.is_empty());
    }

    #[test]
    fn target_expiry_is_rechecked_after_an_earlier_sweep_boundary() {
        let store = OpaqueTokenStore::reject_when_full(Duration::from_secs(60), 8, 1, |_| 1)
            .unwrap_or_else(|error| panic!("store should be valid: {error}"));
        let binding = TokenBinding::default();
        let token = store
            .create(7, binding)
            .unwrap_or_else(|error| panic!("create should succeed: {error}"));
        let mut state = store
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let expires_at = state.entries[&token].expires_at;
        let before_expiry = expires_at
            .checked_sub(Duration::from_nanos(1))
            .expect("expiry should have a preceding instant");

        sweep_expired(&mut state, before_expiry);
        assert!(state.entries.contains_key(&token));
        assert!(remove_target_if_expired(&mut state, &token, expires_at));
        assert_eq!(state.bytes, 0);
        assert!(state.entries.is_empty());
        assert!(state.expirations.is_empty());
        assert!(state.capacity_order.is_empty());
    }

    #[test]
    fn rejects_zero_limits() {
        assert_eq!(
            OpaqueTokenStore::<()>::new(Duration::ZERO, 1).err(),
            Some(OpaqueTokenError::InvalidConfiguration)
        );
        assert_eq!(
            OpaqueTokenStore::<()>::new(Duration::from_secs(1), 0).err(),
            Some(OpaqueTokenError::InvalidConfiguration)
        );
        let store = OpaqueTokenStore::<()>::new(Duration::MAX, 1)
            .unwrap_or_else(|error| panic!("nonzero limit is accepted initially: {error}"));
        assert_eq!(
            store.create((), TokenBinding::default()).err(),
            Some(OpaqueTokenError::InvalidConfiguration)
        );
    }
}
