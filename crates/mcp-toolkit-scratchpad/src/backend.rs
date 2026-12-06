//! Owned row-oriented connection used by the scratchpad engine.
//!
//! A connection remains single-threaded, with a separate cancellation handle.
//! Result rows are owned, so metadata operations never overlap a native statement.

use super::native::{Connection, InterruptHandle, Limits, Statement};
use std::{cell::RefCell, path::Path};

pub use super::native::{Column, Param, Rows};

/// A single scratchpad database connection with a bounded result projection.
/// Native statement access is serialized by a checked exclusive borrow.
pub struct ScratchpadConnection {
    native: RefCell<Connection>,
    limits: Limits,
}

impl std::fmt::Debug for ScratchpadConnection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScratchpadConnection")
            .finish_non_exhaustive()
    }
}

impl ScratchpadConnection {
    /// Opens an isolated in-memory engine for bootstrap and offline tests.
    /// # Errors
    /// Returns a native engine initialization error.
    pub fn open_in_memory() -> Result<Self, &'static str> {
        Self::from_connection(Connection::open(None)?, 128)
    }

    pub(crate) fn open_session(path: &Path, max_memory_mb: usize) -> Result<Self, &'static str> {
        Self::from_connection(
            Connection::open_session(path, max_memory_mb)?,
            max_memory_mb,
        )
    }

    fn from_connection(native: Connection, max_memory_mb: usize) -> Result<Self, &'static str> {
        let bytes = max_memory_mb
            .checked_mul(1_000_000)
            .ok_or("memory budget overflow")?;
        let values = bytes / std::mem::size_of::<serde_json::Value>();
        if values == 0 {
            return Err("memory budget too small");
        }
        Ok(Self {
            native: RefCell::new(native),
            limits: Limits {
                rows: values,
                values,
                bytes,
            },
        })
    }

    pub(crate) fn interrupt_handle(&self) -> InterruptHandle {
        // Only the manager calls this before starting a guarded operation.
        self.native.borrow().interrupt_handle()
    }

    /// Executes operator-controlled SQL without projecting a result.
    /// # Errors
    /// Rejects an overlapping operation or a native execution failure.
    /// # Security
    /// This is a trusted engine API, not an MCP tool; callers must retain SQL admission policy.
    pub fn execute_batch(&self, sql: &str) -> Result<(), &'static str> {
        self.native
            .try_borrow_mut()
            .map_err(|_| "connection busy")?
            .execute_batch(sql)
    }

    /// Projects owned rows using the configured session memory budget.
    /// # Errors
    /// Rejects overlapping operations, invalid parameters, unsupported types, and exhausted budgets.
    /// # Security
    /// Call through the guarded scratchpad manager for untrusted read-only SQL.
    pub fn query(&self, sql: &str, params: &[Param<'_>]) -> Result<Rows, &'static str> {
        self.with_statement(sql, |stmt| stmt.query(params, self.limits))
    }

    pub(crate) fn with_statement<T>(
        &self,
        sql: &str,
        execute: impl FnOnce(&mut Statement<'_>) -> Result<T, &'static str>,
    ) -> Result<T, &'static str> {
        let mut native = self
            .native
            .try_borrow_mut()
            .map_err(|_| "connection busy")?;
        let mut stmt = native.prepare(sql)?;
        execute(&mut stmt)
    }
}
