//! # Stdio Server Helpers
//!
//! Small wrappers for the common stdio MCP startup path.
//!
//! ## Rationale
//! Stdio-only MCP servers should not have to repeat the same transport startup
//! and wait-loop boilerplate in every binary.
//!
//! ## Security Boundaries
//! * Stdio transport is process-local; this module does not expose HTTP bearer
//!   auth or network listener behavior.
//! * Callers remain responsible for deciding whether stdio is allowed for their
//!   configured auth posture.
//!
//! ## References
//! * **MCP Transport**: <https://modelcontextprotocol.io/specification/2026-07-28/basic/transports>
//! * RMCP owns current request-metadata and legacy initialize lifecycle selection.

use std::{fmt, num::NonZeroUsize};

use rmcp::{
    serve_server,
    service::{QuitReason, ServerInitializeError},
    transport::{async_rw::AsyncRwTransport, stdio},
    ServerHandler,
};

/// Error returned while serving an MCP server over stdio.
#[derive(Debug)]
pub enum StdioServeError {
    /// MCP startup or a requested legacy initialize handshake failed.
    Initialize(Box<ServerInitializeError>),
    /// The background service task failed while waiting for shutdown.
    Wait(tokio::task::JoinError),
}

impl fmt::Display for StdioServeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Initialize(err) => write!(f, "stdio initialize failed: {err}"),
            Self::Wait(err) => write!(f, "stdio wait failed: {err}"),
        }
    }
}

impl std::error::Error for StdioServeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Initialize(err) => Some(err.as_ref()),
            Self::Wait(err) => Some(err),
        }
    }
}

impl From<ServerInitializeError> for StdioServeError {
    fn from(value: ServerInitializeError) -> Self {
        Self::Initialize(Box::new(value))
    }
}

impl From<tokio::task::JoinError> for StdioServeError {
    fn from(value: tokio::task::JoinError) -> Self {
        Self::Wait(value)
    }
}

/// Opinionated builder for serving a process-local stdio MCP server.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, Default)]
pub struct StdioServerBuilder {
    max_line_length: Option<NonZeroUsize>,
}

impl StdioServerBuilder {
    /// Builds a stdio server builder.
    ///
    /// # Errors
    /// This function does not return errors.
    ///
    /// # Security
    /// Stdio is process-local and does not install HTTP auth surfaces.
    ///
    /// # Panics
    /// This function does not panic.
    pub fn new() -> Self {
        Self::default()
    }

    /// Overrides RMCP's incoming stdio frame limit in bytes, including the LF.
    ///
    /// With no override, RMCP's existing default remains in force. A longer
    /// incoming line is discarded, and reading resumes at the next line.
    /// RMCP may return a generic Invalid Request error for a request ID safely
    /// recoverable from a bounded prefix; uncorrelatable oversized requests
    /// are discarded without a response. Passing `usize::MAX` is effectively
    /// unbounded.
    /// This does not limit outgoing messages.
    #[must_use]
    pub fn with_max_line_length(mut self, max_line_length: NonZeroUsize) -> Self {
        self.max_line_length = Some(max_line_length);
        self
    }

    /// Serves an MCP server over stdio and waits until the service exits.
    ///
    /// # Errors
    /// Returns `StdioServeError::Initialize` when MCP startup or a requested
    /// legacy handshake fails. Returns `StdioServeError::Wait` when the spawned
    /// service task fails.
    ///
    /// # Security
    /// This helper only wires process-local stdio transport. Callers must reject
    /// stdio when their service policy requires HTTP bearer-auth endpoints.
    ///
    /// # Panics
    /// This function does not panic.
    pub async fn serve<S>(self, server: S) -> Result<QuitReason, StdioServeError>
    where
        S: ServerHandler,
    {
        if let Some(limit) = self.max_line_length {
            let (input, output) = stdio();
            let transport =
                AsyncRwTransport::new_server(input, output).with_max_line_length(limit.get());
            let service = serve_server(server, transport).await?;
            Ok(service.waiting().await?)
        } else {
            serve_stdio(server).await
        }
    }
}

/// Serves an MCP server over stdio and waits until the service exits.
///
/// # Errors
/// Returns `StdioServeError::Initialize` when MCP startup or a requested legacy
/// handshake fails. Returns `StdioServeError::Wait` when the spawned service task
/// fails.
///
/// # Security
/// This helper only wires process-local stdio transport. Callers must reject
/// stdio when their service policy requires HTTP bearer-auth endpoints.
///
/// # Panics
/// This function does not panic.
///
/// ```rust,no_run
/// # async fn example<S>(server: S) -> Result<(), mcp_toolkit_server::stdio::StdioServeError>
/// # where S: mcp_toolkit_server::rmcp::ServerHandler,
/// # {
/// let _quit = mcp_toolkit_server::stdio::serve_stdio(server).await?;
/// # Ok(())
/// # }
/// ```
pub async fn serve_stdio<S>(server: S) -> Result<QuitReason, StdioServeError>
where
    S: ServerHandler,
{
    let service = serve_server(server, stdio()).await?;
    let quit = service.waiting().await?;
    Ok(quit)
}
