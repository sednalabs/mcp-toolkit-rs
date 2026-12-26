//! Exercise process-local token contracts through the public, transport-free API.

use std::sync::Barrier;
use std::thread;
use std::time::Duration;

use mcp_toolkit_server::opaque_token::{
    OpaqueTokenError, OpaqueTokenStats, OpaqueTokenStore, TokenBinding,
};

const TTL: Duration = Duration::from_secs(60);

#[test]
fn pressure_preserves_live_records_and_exact_bindings() -> Result<(), OpaqueTokenError> {
    let store = OpaqueTokenStore::reject_when_full(TTL, 3, 10, String::len)?;
    let binding = TokenBinding::new(Some("é"), Some("p"));
    assert_eq!(format!("{binding:?}"), "TokenBinding { .. }");
    let first = store.create("ab".to_owned(), binding.clone())?;
    let second = store.create("cd".to_owned(), binding.clone())?;
    let full = OpaqueTokenStats {
        entries: 2,
        max_entries: 3,
        bytes: 10,
        max_bytes: Some(10),
        ttl: TTL,
    };
    assert_eq!(store.stats()?, full);
    assert_eq!(
        store.create("x".to_owned(), TokenBinding::default()),
        Err(OpaqueTokenError::CapacityExceeded)
    );
    for wrong in [
        TokenBinding::new(None, Some("p")),
        TokenBinding::new(Some("é"), Some("q")),
        TokenBinding::new(Some("e"), Some("p")),
    ] {
        assert_eq!(
            store.consume(&first, &wrong).err(),
            Some(OpaqueTokenError::BindingMismatch)
        );
    }
    assert_eq!(store.stats()?, full);
    let reservation = store.consume(&first, &binding)?;
    assert_eq!(store.stats()?.bytes, 5);
    let third = store.create("x".to_owned(), TokenBinding::default())?;
    let before = store.stats()?;
    assert_eq!(
        store.restore(reservation),
        Err(OpaqueTokenError::CapacityExceeded)
    );
    assert_eq!(store.stats()?, before);
    assert_eq!(
        store.resolve(&first, &binding),
        Err(OpaqueTokenError::InvalidOrExpired)
    );
    assert_eq!(store.consume(&second, &binding)?.into_payload(), "cd");
    assert_eq!(
        store
            .consume(&third, &TokenBinding::default())?
            .into_payload(),
        "x"
    );
    assert_eq!(store.stats()?.bytes, 0);
    Ok(())
}

#[test]
fn count_pressure_rejects_create_and_restore_even_for_empty_payloads(
) -> Result<(), OpaqueTokenError> {
    let store = OpaqueTokenStore::reject_when_full(TTL, 1, 1, |_| 0)?;
    let binding = TokenBinding::default();
    let first = store.create(1, binding.clone())?;
    let reservation = store.consume(&first, &binding)?;
    let second = store.create(2, binding.clone())?;
    assert_eq!(
        store.create(3, binding.clone()),
        Err(OpaqueTokenError::CapacityExceeded)
    );
    assert_eq!(
        store.restore(reservation),
        Err(OpaqueTokenError::CapacityExceeded)
    );
    assert_eq!(store.consume(&second, &binding)?.into_payload(), 2);
    Ok(())
}

#[test]
fn zero_budget_and_overflow_fail_closed() -> Result<(), OpaqueTokenError> {
    assert_eq!(
        OpaqueTokenStore::reject_when_full(TTL, 2, 0, String::len).err(),
        Some(OpaqueTokenError::InvalidConfiguration)
    );
    let store = OpaqueTokenStore::reject_when_full(TTL, 2, usize::MAX, |bytes: &usize| *bytes)?;
    let binding = TokenBinding::default();
    let first = store.create(usize::MAX, binding.clone())?;
    assert_eq!(
        store.create(1, binding.clone()),
        Err(OpaqueTokenError::CapacityExceeded)
    );
    assert_eq!(
        store.create(usize::MAX, TokenBinding::new(Some("a"), None)),
        Err(OpaqueTokenError::CapacityExceeded)
    );
    assert_eq!(store.consume(&first, &binding)?.into_payload(), usize::MAX);
    assert_eq!(store.stats()?.bytes, 0);
    Ok(())
}

#[test]
fn concurrent_admission_and_consumption_each_have_one_winner() -> Result<(), OpaqueTokenError> {
    let store = OpaqueTokenStore::reject_when_full(TTL, 2, 1, |_| 1)?;
    let binding = TokenBinding::default();
    let barrier = Barrier::new(2);
    let create = || {
        barrier.wait();
        store.create((), binding.clone())
    };
    let token = thread::scope(|scope| {
        let other = scope.spawn(create);
        match (create(), other.join().expect("creator finished")) {
            (Ok(token), Err(OpaqueTokenError::CapacityExceeded))
            | (Err(OpaqueTokenError::CapacityExceeded), Ok(token)) => token,
            _ => panic!("exactly one admission should fit"),
        }
    });
    let consume = || {
        barrier.wait();
        store.consume(&token, &binding)
    };
    thread::scope(|scope| {
        let other = scope.spawn(consume);
        assert!(matches!(
            (consume(), other.join().expect("consumer finished")),
            (Ok(_), Err(OpaqueTokenError::InvalidOrExpired))
                | (Err(OpaqueTokenError::InvalidOrExpired), Ok(_))
        ));
    });
    assert_eq!(store.stats()?.bytes, 0);
    Ok(())
}
