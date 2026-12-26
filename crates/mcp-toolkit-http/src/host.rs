//! # Host Header Helpers
//!
//! Shared parsing and validation helpers for HTTP authority, `Origin` headers,
//! and base URL derivation.
//!
//! ## Ownership
//! This module owns the logic for parsing and allowlist-based validation of HTTP
//! Host/authority and `Origin` headers.
//!
//! ## Non-ownership
//! This module does not manage the transport layer; it relies on the caller
//! to extract and provide HTTP headers.
//!
//! ## Policy & Guarantees
//! * **DNS Rebinding Defense**: Enforces strict allowlist validation for Host
//!   and `Origin` headers.
//! * **Header Trust**: Honors `x-forwarded-proto` only for scheme derivation.
//!
//! ## Caller Responsibility
//! Callers are responsible for:
//! * Providing a defined set of allowed hostnames.
//! * Handling validation error responses appropriately for their API surface.
//!
//! ## References
//! * RFC 3986: URI syntax (host/port formatting).
//! * RFC 6454: Web Origin concept.

use std::collections::HashSet;
use std::net::Ipv6Addr;

use http::header::{HOST, ORIGIN};
use http::{HeaderMap, StatusCode, Uri};

/// Parsed host header components.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedHost {
    /// The hostname (lowercased, without brackets).
    pub host: String,
    /// Optional numeric port.
    pub port: Option<String>,
    /// True when the host was an IPv6 literal.
    pub ipv6: bool,
}

/// Normalized HTTP authority for Host header allowlist matching.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostAuthority {
    /// The hostname (lowercased, without IPv6 brackets).
    pub host: String,
    /// Optional numeric port.
    pub port: Option<u16>,
}

/// Normalized browser origin for exact Origin allowlist matching.
#[derive(Debug, Clone, PartialEq, Eq)]
enum BrowserOrigin {
    /// The browser's opaque `Origin: null` value.
    Null,
    /// A scheme/host/port origin tuple.
    Tuple {
        /// Lowercase URI scheme.
        scheme: String,
        /// Lowercase hostname without IPv6 brackets.
        host: String,
        /// Optional numeric port.
        port: Option<u16>,
    },
}

/// Host header validation failures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostValidationError {
    MissingHost,
    InvalidHost,
    NotAllowed,
    InvalidOrigin,
    OriginNotAllowed,
}

impl HostValidationError {
    /// Returns the HTTP status code for the validation failure.
    pub fn status_code(self) -> StatusCode {
        match self {
            HostValidationError::MissingHost | HostValidationError::InvalidHost => {
                StatusCode::BAD_REQUEST
            }
            HostValidationError::NotAllowed
            | HostValidationError::InvalidOrigin
            | HostValidationError::OriginNotAllowed => StatusCode::FORBIDDEN,
        }
    }

    /// Returns a short response body for the validation failure.
    pub fn message(self) -> &'static str {
        match self {
            HostValidationError::MissingHost => "Missing Host header",
            HostValidationError::InvalidHost => "Invalid Host header",
            HostValidationError::NotAllowed => "Host not allowed",
            HostValidationError::InvalidOrigin => "Invalid Origin header",
            HostValidationError::OriginNotAllowed => "Origin not allowed",
        }
    }
}

/// Parses a Host header value into host/port components.
pub fn parse_host_header(header: &str) -> Option<ParsedHost> {
    let trimmed = header.trim();
    if trimmed.is_empty() || trimmed.contains('@') {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        let end = rest.find(']')?;
        let host = rest[..end].to_lowercase();
        if host.parse::<Ipv6Addr>().is_err() {
            return None;
        }
        let remainder = &rest[end + 1..];
        let port = match remainder {
            "" => None,
            _ => {
                let port = remainder.strip_prefix(':')?;
                Some(normalize_port(port)?)
            }
        };
        if host.is_empty() {
            return None;
        }
        return Some(ParsedHost {
            host,
            port,
            ipv6: true,
        });
    }
    let (host, port) = match trimmed.split_once(':') {
        Some((host, port)) => (host, Some(normalize_port(port)?)),
        None => (trimmed, None),
    };
    if host.is_empty() {
        return None;
    }
    Some(ParsedHost {
        host: host.to_lowercase(),
        port,
        ipv6: false,
    })
}

/// Validates one request Host header as present, well-formed, and allowlisted.
/// An invalid or duplicate present header is not treated as missing.
pub fn validate_host_header(
    headers: &HeaderMap,
    allowed_hosts: &HashSet<String>,
) -> Result<ParsedHost, HostValidationError> {
    let mut hosts = headers.get_all(HOST).iter();
    let host_header = hosts.next().ok_or(HostValidationError::MissingHost)?;
    if hosts.next().is_some() {
        return Err(HostValidationError::InvalidHost);
    }
    let host_header = host_header
        .to_str()
        .map_err(|_| HostValidationError::InvalidHost)?;
    let parsed = parse_host_header(host_header).ok_or(HostValidationError::InvalidHost)?;
    if !allowed_hosts.contains(&parsed.host) {
        return Err(HostValidationError::NotAllowed);
    }
    Ok(parsed)
}

/// Validates a request Host header against hostname or `host:port` allowlist entries.
///
/// This mirrors rmcp Streamable HTTP host allowlist semantics:
/// * exactly one well-formed Host header is required, including a representable numeric port if supplied,
/// * an empty allowlist permits all well-formed Host headers,
/// * a bare hostname permits any port for that host,
/// * a `host:port` entry permits only that exact port.
pub fn validate_host_authority_header(
    headers: &HeaderMap,
    allowed_hosts: &[String],
) -> Result<HostAuthority, HostValidationError> {
    validate_request_authority(None, headers, allowed_hosts)
}

/// Validates a request authority from `Host` or, when `Host` is absent, from the URI.
///
/// Duplicate Host headers and invalid explicit ports are rejected.
/// This preserves rmcp Streamable HTTP host validation behavior for HTTP/2 and
/// nested-router call paths where `Host` may be represented as `:authority`.
pub fn validate_request_authority(
    uri: Option<&Uri>,
    headers: &HeaderMap,
    allowed_hosts: &[String],
) -> Result<HostAuthority, HostValidationError> {
    let parsed = request_authority(uri, headers)?;
    if !host_authority_is_allowed(&parsed, allowed_hosts) {
        return Err(HostValidationError::NotAllowed);
    }
    Ok(parsed)
}

/// Validates a request `Origin` header against hostname or `host:port` allowlist entries.
///
/// Missing `Origin` is accepted so non-browser MCP clients are not forced to
/// synthesize a browser header. A present malformed or non-allowlisted origin
/// is rejected with HTTP 403 to match Streamable HTTP DNS-rebinding guidance.
pub fn validate_origin_header(
    headers: &HeaderMap,
    allowed_hosts: &[String],
) -> Result<(), HostValidationError> {
    let mut origins = headers.get_all(ORIGIN).iter();
    let Some(origin) = origins.next() else {
        return Ok(());
    };
    if origins.next().is_some() {
        return Err(HostValidationError::InvalidOrigin);
    }
    let origin = origin
        .to_str()
        .map_err(|_| HostValidationError::InvalidOrigin)?;
    let authority = parse_origin_authority(origin).ok_or(HostValidationError::InvalidOrigin)?;
    if !host_authority_is_allowed(&authority, allowed_hosts) {
        return Err(HostValidationError::OriginNotAllowed);
    }
    Ok(())
}

/// Validates a request `Origin` header against full browser origin allowlist entries.
///
/// This mirrors the `rmcp` Streamable HTTP `allowed_origins` semantics:
/// * an empty allowlist permits all origins;
/// * missing `Origin` is accepted;
/// * entries include the scheme, such as `https://app.example.com`;
/// * an allowlist entry without a port permits any port for that origin host;
/// * `"null"` matches the browser's opaque `Origin: null`.
///
/// # Errors
/// Returns `HostValidationError::InvalidOrigin` for malformed or duplicated
/// `Origin` headers, and `HostValidationError::OriginNotAllowed` when a valid
/// origin is not allowlisted.
///
/// # Security
/// Use this for browser-facing Streamable HTTP routes configured with full
/// origins. Missing `Origin` headers are accepted for non-browser MCP clients.
pub fn validate_origin_header_against_allowed_origins(
    headers: &HeaderMap,
    allowed_origins: &[String],
) -> Result<(), HostValidationError> {
    if allowed_origins.is_empty() {
        return Ok(());
    }
    let mut origins = headers.get_all(ORIGIN).iter();
    let Some(origin) = origins.next() else {
        return Ok(());
    };
    if origins.next().is_some() {
        return Err(HostValidationError::InvalidOrigin);
    }
    let origin = origin
        .to_str()
        .map_err(|_| HostValidationError::InvalidOrigin)?;
    let origin = parse_browser_origin(origin).ok_or(HostValidationError::InvalidOrigin)?;
    if !browser_origin_is_allowed(&origin, allowed_origins) {
        return Err(HostValidationError::OriginNotAllowed);
    }
    Ok(())
}

/// Derives the base URL from request headers with allowlist enforcement.
pub fn base_url(
    headers: &HeaderMap,
    allowed_hosts: &HashSet<String>,
    default_host: &str,
) -> String {
    let scheme = headers
        .get("x-forwarded-proto")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("http");
    let host = validate_host_header(headers, allowed_hosts)
        .ok()
        .map(format_host)
        .unwrap_or_else(|| default_host.to_string());
    format!("{scheme}://{host}")
}

fn normalize_port(port: &str) -> Option<String> {
    let trimmed = port.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.chars().all(|ch| ch.is_ascii_digit()) && trimmed.parse::<u16>().is_ok() {
        // Preserve the legacy textual port representation, including leading
        // zeroes, while refusing an unrepresentable explicit port.
        Some(trimmed.to_string())
    } else {
        None
    }
}

fn host_authority_is_allowed(host: &HostAuthority, allowed_hosts: &[String]) -> bool {
    if allowed_hosts.is_empty() {
        return true;
    }
    allowed_hosts
        .iter()
        .filter_map(|allowed| parse_allowed_authority(allowed))
        .any(|allowed| {
            allowed.host == host.host
                && match allowed.port {
                    Some(port) => host.port == Some(port),
                    None => true,
                }
        })
}

fn browser_origin_is_allowed(origin: &BrowserOrigin, allowed_origins: &[String]) -> bool {
    if allowed_origins.is_empty() {
        return true;
    }
    allowed_origins
        .iter()
        .filter_map(|allowed| parse_browser_origin(allowed))
        .any(|allowed| match (&allowed, origin) {
            (BrowserOrigin::Null, BrowserOrigin::Null) => true,
            (
                BrowserOrigin::Tuple {
                    scheme: allowed_scheme,
                    host: allowed_host,
                    port: allowed_port,
                },
                BrowserOrigin::Tuple {
                    scheme: origin_scheme,
                    host: origin_host,
                    port: origin_port,
                },
            ) => {
                allowed_scheme == origin_scheme
                    && allowed_host == origin_host
                    && (allowed_port.is_none() || allowed_port == origin_port)
            }
            _ => false,
        })
}

fn parse_host_authority(header: &str) -> Option<HostAuthority> {
    let authority = http::uri::Authority::try_from(header.trim()).ok()?;
    checked_authority(&authority)
}

// http::uri::Authority::port_u16() returns None for both an absent port
// and an explicitly unrepresentable port. Keep those cases distinct so an
// invalid port cannot acquire the semantics of a portless allowlist entry.
fn checked_authority(authority: &http::uri::Authority) -> Option<HostAuthority> {
    // Host and Origin contain no userinfo. Authority::host() drops it,
    // so validate the raw authority instead of silently normalizing it away.
    let raw = authority.as_str();
    if raw.contains('@') {
        return None;
    }
    let host = authority.host();
    let suffix = raw.strip_prefix(host)?;
    let port = if suffix.is_empty() {
        None
    } else {
        let digits = suffix.strip_prefix(':')?;
        if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        Some(digits.parse::<u16>().ok()?)
    };
    Some(normalize_authority(host, port))
}

fn parse_browser_origin(origin: &str) -> Option<BrowserOrigin> {
    let origin = origin.trim();
    if origin.is_empty() {
        return None;
    }
    if origin.eq_ignore_ascii_case("null") {
        return Some(BrowserOrigin::Null);
    }
    let uri = origin.parse::<Uri>().ok()?;
    let scheme = uri.scheme_str()?.to_ascii_lowercase();
    if let Some(path_and_query) = uri.path_and_query() {
        if path_and_query.as_str() != "/" {
            return None;
        }
    }
    let authority = checked_authority(uri.authority()?)?;
    Some(BrowserOrigin::Tuple {
        scheme,
        host: authority.host,
        port: authority.port,
    })
}

fn parse_origin_authority(origin: &str) -> Option<HostAuthority> {
    let origin = origin.trim();
    if origin.is_empty() || origin.eq_ignore_ascii_case("null") {
        return None;
    }
    let uri = origin.parse::<Uri>().ok()?;
    let scheme = uri.scheme_str()?;
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return None;
    }
    if let Some(path_and_query) = uri.path_and_query() {
        if path_and_query.as_str() != "/" {
            return None;
        }
    }
    checked_authority(uri.authority()?)
}

fn request_authority(
    uri: Option<&Uri>,
    headers: &HeaderMap,
) -> Result<HostAuthority, HostValidationError> {
    let mut hosts = headers.get_all(HOST).iter();
    if let Some(host_header) = hosts.next() {
        if hosts.next().is_some() {
            return Err(HostValidationError::InvalidHost);
        }
        let host_header = host_header
            .to_str()
            .map_err(|_| HostValidationError::InvalidHost)?;
        return parse_host_authority(host_header).ok_or(HostValidationError::InvalidHost);
    }
    let authority = uri
        .and_then(Uri::authority)
        .ok_or(HostValidationError::MissingHost)?;
    checked_authority(authority).ok_or(HostValidationError::InvalidHost)
}

fn parse_allowed_authority(allowed: &str) -> Option<HostAuthority> {
    let allowed = allowed.trim();
    if allowed.is_empty() {
        return None;
    }
    // Bare IPv6 is a supported allowlist spelling, but not a valid
    // unbracketed HTTP Host header.
    if allowed.parse::<std::net::Ipv6Addr>().is_ok() {
        return Some(normalize_authority(allowed, None));
    }
    if let Ok(authority) = http::uri::Authority::try_from(allowed) {
        return checked_authority(&authority);
    }
    Some(normalize_authority(allowed, None))
}

fn normalize_authority(host: &str, port: Option<u16>) -> HostAuthority {
    HostAuthority {
        host: normalize_authority_host(host),
        port,
    }
}

fn normalize_authority_host(host: &str) -> String {
    host.trim_matches('[')
        .trim_matches(']')
        .to_ascii_lowercase()
}

fn format_host(parsed: ParsedHost) -> String {
    let host = if parsed.ipv6 {
        format!("[{}]", parsed.host)
    } else {
        parsed.host
    };
    match parsed.port {
        Some(port) => format!("{host}:{port}"),
        None => host,
    }
}

#[cfg(test)]
mod tests {
    use super::{
        base_url, parse_host_header, validate_host_authority_header, validate_host_header,
        validate_origin_header, validate_origin_header_against_allowed_origins,
        validate_request_authority, HostValidationError,
    };
    use std::collections::HashSet;

    use http::{
        header::{HOST, ORIGIN},
        HeaderMap,
    };

    #[test]
    fn parses_ipv4_host_and_port() {
        let parsed = parse_host_header("example.com:8080").expect("parsed");
        assert_eq!(parsed.host, "example.com");
        assert_eq!(parsed.port.as_deref(), Some("8080"));
        assert!(!parsed.ipv6);
    }

    #[test]
    fn rejects_non_ipv6_extra_colon_segments() {
        assert!(parse_host_header("example.com:80:90").is_none());
    }

    #[test]
    fn parses_ipv6_literal() {
        let parsed = parse_host_header("[::1]:9412").expect("parsed");
        assert_eq!(parsed.host, "::1");
        assert_eq!(parsed.port.as_deref(), Some("9412"));
        assert!(parsed.ipv6);
    }

    #[test]
    fn rejects_bracketed_hostnames() {
        assert!(parse_host_header("[example.com]").is_none());
        let mut headers = HeaderMap::new();
        headers.insert(HOST, "[localhost]".parse().expect("header"));
        let allowed: HashSet<String> = ["localhost".to_string()].into_iter().collect();
        let err = validate_host_header(&headers, &allowed).expect_err("error");
        assert_eq!(err, HostValidationError::InvalidHost);
    }

    #[test]
    fn validate_host_header_rejects_unknown() {
        let mut headers = HeaderMap::new();
        headers.insert(HOST, "example.com".parse().expect("header"));
        let allowed: HashSet<String> = ["localhost".to_string()].into_iter().collect();
        let err = validate_host_header(&headers, &allowed).expect_err("error");
        assert_eq!(err, HostValidationError::NotAllowed);
    }

    #[test]
    fn legacy_host_preserves_string_ports_and_empty_deny() {
        let mut headers = HeaderMap::new();
        let allowed: HashSet<String> = ["example.com".into(), "::1".into()].into();
        for (raw, port, expected_authority) in [
            ("EXAMPLE.com:00080", "00080", "example.com:00080"),
            ("example.com:65535", "65535", "example.com:65535"),
            ("[::1]:00080", "00080", "[::1]:00080"),
        ] {
            headers.insert(HOST, raw.parse().expect("header"));
            assert_eq!(
                validate_host_header(&headers, &allowed)
                    .expect("allowed")
                    .port
                    .as_deref(),
                Some(port)
            );
            assert_eq!(
                base_url(&headers, &allowed, "fallback.invalid"),
                format!("{}://{expected_authority}", http::uri::Scheme::HTTP)
            );
            assert_eq!(
                validate_host_header(&headers, &HashSet::new()),
                Err(HostValidationError::NotAllowed)
            );
        }
    }

    #[test]
    fn legacy_host_rejects_duplicates_userinfo_and_invalid_present_values() {
        let mut headers = HeaderMap::new();
        let allowed: HashSet<String> = [
            "example.com".into(),
            "::1".into(),
            "user@example.com".into(),
        ]
        .into();
        assert_eq!(
            validate_host_header(&headers, &allowed),
            Err(HostValidationError::MissingHost)
        );
        for raw in [
            "example.com:65536",
            "example.com:",
            "example.com:invalid",
            "[::1]:65536",
            "user@example.com",
        ] {
            headers.insert(HOST, raw.parse().expect("header"));
            assert!(parse_host_header(raw).is_none());
            assert_eq!(
                validate_host_header(&headers, &allowed),
                Err(HostValidationError::InvalidHost)
            );
            assert_eq!(
                base_url(&headers, &allowed, "fallback.invalid"),
                format!("{}://fallback.invalid", http::uri::Scheme::HTTP)
            );
        }
        headers.insert(
            HOST,
            http::HeaderValue::from_bytes(&[0xff]).expect("opaque header"),
        );
        assert_eq!(
            validate_host_header(&headers, &allowed),
            Err(HostValidationError::InvalidHost)
        );
        headers.insert(HOST, "example.com".parse().expect("header"));
        headers.append(HOST, "example.com".parse().expect("header"));
        assert_eq!(
            validate_host_header(&headers, &allowed),
            Err(HostValidationError::InvalidHost)
        );
        assert_eq!(
            base_url(&headers, &allowed, "fallback.invalid"),
            format!("{}://fallback.invalid", http::uri::Scheme::HTTP)
        );
    }

    #[test]
    fn legacy_missing_host_only_uri_fallback_matches_consumer_contract() {
        // Same decision shape as the GA4 HTTP consumer: use legacy Host
        // validation first, and inspect the URI only on genuinely MissingHost.
        fn consumer_guard(
            headers: &HeaderMap,
            uri: &http::Uri,
            allowed: &HashSet<String>,
        ) -> Result<(), HostValidationError> {
            match validate_host_header(headers, allowed) {
                Ok(_) => Ok(()),
                Err(HostValidationError::MissingHost) => {
                    let authority = uri
                        .authority()
                        .map(|a| a.as_str())
                        .ok_or(HostValidationError::MissingHost)?;
                    let parsed =
                        parse_host_header(authority).ok_or(HostValidationError::InvalidHost)?;
                    if allowed.contains(&parsed.host) {
                        Ok(())
                    } else {
                        Err(HostValidationError::NotAllowed)
                    }
                }
                Err(err) => Err(err),
            }
        }
        let allowed: HashSet<String> = ["example.com".into()].into();
        let mut headers = HeaderMap::new();
        let good: http::Uri = "https://example.com:443/mcp".parse().expect("URI");
        assert_eq!(consumer_guard(&headers, &good, &allowed), Ok(()));
        let bad: http::Uri = "https://example.com:65536/mcp".parse().expect("URI");
        assert_eq!(
            consumer_guard(&headers, &bad, &allowed),
            Err(HostValidationError::InvalidHost)
        );
        headers.insert(
            HOST,
            http::HeaderValue::from_bytes(&[0xff]).expect("opaque header"),
        );
        assert_eq!(
            consumer_guard(&headers, &good, &allowed),
            Err(HostValidationError::InvalidHost)
        );
        headers.insert(HOST, "example.com".parse().expect("header"));
        headers.append(HOST, "example.com".parse().expect("header"));
        assert_eq!(
            consumer_guard(&headers, &good, &allowed),
            Err(HostValidationError::InvalidHost)
        );
        headers.clear();
        headers.insert(HOST, "example.com:443".parse().expect("header"));
        assert_eq!(consumer_guard(&headers, &good, &allowed), Ok(()));
    }

    #[test]
    fn validate_host_authority_header_honors_port_qualified_allowlist() {
        let mut headers = HeaderMap::new();
        headers.insert(HOST, "example.com:8080".parse().expect("header"));
        let allowed = ["example.com:8080".to_string()];
        let parsed = validate_host_authority_header(&headers, &allowed).expect("allowed host");
        assert_eq!(parsed.host, "example.com");
        assert_eq!(parsed.port, Some(8080));
    }

    #[test]
    fn validate_host_authority_header_rejects_wrong_port() {
        let mut headers = HeaderMap::new();
        headers.insert(HOST, "example.com:8081".parse().expect("header"));
        let allowed = ["example.com:8080".to_string()];
        let err = validate_host_authority_header(&headers, &allowed).expect_err("error");
        assert_eq!(err, HostValidationError::NotAllowed);
    }

    #[test]
    fn validate_host_authority_header_allows_any_port_for_bare_host() {
        let mut headers = HeaderMap::new();
        headers.insert(HOST, "example.com:8081".parse().expect("header"));
        let allowed = ["example.com".to_string()];
        let parsed = validate_host_authority_header(&headers, &allowed).expect("allowed host");
        assert_eq!(parsed.host, "example.com");
        assert_eq!(parsed.port, Some(8081));
    }

    #[test]
    fn validate_host_authority_header_allows_all_when_allowlist_empty() {
        let mut headers = HeaderMap::new();
        headers.insert(HOST, "example.com:8081".parse().expect("header"));
        let parsed = validate_host_authority_header(&headers, &[]).expect("allowed host");
        assert_eq!(parsed.host, "example.com");
        assert_eq!(parsed.port, Some(8081));
    }

    #[test]
    fn authority_rejects_duplicate_host_even_with_uri_or_empty_allowlist() {
        let mut headers = HeaderMap::new();
        headers.append(HOST, "example.com".parse().expect("header"));
        headers.append(HOST, "example.com".parse().expect("header"));
        let uri: http::Uri = "https://example.com/mcp".parse().expect("URI");
        assert_eq!(
            validate_host_authority_header(&headers, &[]),
            Err(HostValidationError::InvalidHost)
        );
        assert_eq!(
            validate_request_authority(Some(&uri), &headers, &["example.com".into()]),
            Err(HostValidationError::InvalidHost)
        );
    }

    #[test]
    fn authority_distinguishes_invalid_explicit_ports_from_absent_ports() {
        // Native http::uri::Authority admits these spellings but its
        // port_u16() discards the invalid explicit port.
        let authority: http::uri::Authority = "example.com:65536".parse().expect("authority");
        assert_eq!(authority.port_u16(), None);

        let mut headers = HeaderMap::new();
        for raw in [
            "example.com:65536",
            "example.com:",
            "example.com:invalid",
            "[::1]:65536",
        ] {
            headers.insert(HOST, raw.parse().expect("header"));
            assert_eq!(
                validate_host_authority_header(&headers, &[]),
                Err(HostValidationError::InvalidHost),
                "{raw}"
            );
            assert_eq!(
                validate_host_authority_header(&headers, &["example.com".into(), "::1".into()]),
                Err(HostValidationError::InvalidHost),
                "{raw}"
            );
        }
        headers.insert(HOST, "example.com".parse().expect("header"));
        for allowed in ["example.com:65536", "example.com:", "example.com:invalid"] {
            assert_eq!(
                validate_host_authority_header(&headers, &[allowed.into()]),
                Err(HostValidationError::NotAllowed)
            );
        }
        headers.clear();
        for raw in ["https://example.com:65536/mcp", "https://example.com:/mcp"] {
            let uri: http::Uri = raw.parse().expect("URI");
            assert_eq!(
                validate_request_authority(Some(&uri), &headers, &[]),
                Err(HostValidationError::InvalidHost)
            );
        }
    }

    #[test]
    fn authority_preserves_valid_dns_ipv6_and_uri_fallback() {
        let mut headers = HeaderMap::new();
        for (raw, allowed, port) in [
            ("EXAMPLE.com", "example.com", None),
            ("example.com:00080", "example.com:80", Some(80)),
            ("example.com:65535", "example.com", Some(65535)),
            ("[::1]", "::1", None),
            ("[::1]:80", "::1", Some(80)),
            ("[::1]:80", "[::1]:80", Some(80)),
        ] {
            headers.insert(HOST, raw.parse().expect("header"));
            assert_eq!(
                validate_host_authority_header(&headers, &[allowed.into()])
                    .expect("allowed authority")
                    .port,
                port
            );
        }
        headers.clear();
        let uri: http::Uri = "https://example.com:443/mcp".parse().expect("URI");
        assert_eq!(
            validate_request_authority(Some(&uri), &headers, &["example.com:443".into()])
                .expect("URI fallback")
                .port,
            Some(443)
        );
        assert_eq!(
            validate_host_authority_header(&headers, &[]),
            Err(HostValidationError::MissingHost)
        );
    }

    #[test]
    fn origin_explicit_invalid_port_never_matches_portless_allowlist() {
        let mut headers = HeaderMap::new();
        for raw in [
            "https://example.com:65536",
            "https://example.com:",
            "https://example.com:invalid",
        ] {
            headers.insert(ORIGIN, raw.parse().expect("origin"));
            assert_eq!(
                validate_origin_header(&headers, &["example.com".into()]),
                Err(HostValidationError::InvalidOrigin)
            );
            assert_eq!(
                validate_origin_header_against_allowed_origins(
                    &headers,
                    &["https://example.com".into()]
                ),
                Err(HostValidationError::InvalidOrigin)
            );
        }
        headers.insert(ORIGIN, "https://example.com".parse().expect("origin"));
        for allowed in [
            "https://example.com:65536",
            "https://example.com:",
            "https://example.com:invalid",
        ] {
            assert_eq!(
                validate_origin_header_against_allowed_origins(&headers, &[allowed.into()]),
                Err(HostValidationError::OriginNotAllowed)
            );
        }
        headers.clear();
        assert!(validate_origin_header_against_allowed_origins(
            &headers,
            &["https://example.com".into()]
        )
        .is_ok());
    }

    #[test]
    fn authority_rejects_userinfo_instead_of_stripping_it() {
        // The underlying URI parser accepts userinfo and returns just the host;
        // Host/Origin validation must not inherit that normalization.
        let authority: http::uri::Authority = "user@example.com".parse().expect("authority");
        assert_eq!(authority.host(), "example.com");
        let mut headers = HeaderMap::new();
        headers.insert(HOST, "user@example.com".parse().expect("header"));
        assert_eq!(
            validate_host_authority_header(&headers, &["example.com".into()]),
            Err(HostValidationError::InvalidHost)
        );
        headers.insert(HOST, "example.com".parse().expect("header"));
        assert_eq!(
            validate_host_authority_header(&headers, &["user@example.com".into()]),
            Err(HostValidationError::NotAllowed)
        );
        headers.clear();
        let uri: http::Uri = "https://user@example.com/mcp".parse().expect("URI");
        assert_eq!(
            validate_request_authority(Some(&uri), &headers, &["example.com".into()]),
            Err(HostValidationError::InvalidHost)
        );
        headers.insert(ORIGIN, "https://user@example.com".parse().expect("origin"));
        assert_eq!(
            validate_origin_header(&headers, &["example.com".into()]),
            Err(HostValidationError::InvalidOrigin)
        );
        assert_eq!(
            validate_origin_header_against_allowed_origins(
                &headers,
                &["https://example.com".into()]
            ),
            Err(HostValidationError::InvalidOrigin)
        );
    }

    #[test]
    fn validate_origin_header_accepts_allowlisted_origin() {
        let mut headers = HeaderMap::new();
        headers.insert(ORIGIN, "https://example.com:8080".parse().expect("origin"));
        let allowed = ["example.com:8080".to_string()];

        validate_origin_header(&headers, &allowed).expect("allowed origin");
    }

    #[test]
    fn validate_origin_header_rejects_unknown_origin() {
        let mut headers = HeaderMap::new();
        headers.insert(ORIGIN, "https://example.com".parse().expect("origin"));
        let allowed = ["localhost".to_string()];

        let err = validate_origin_header(&headers, &allowed).expect_err("origin rejection");

        assert_eq!(err, HostValidationError::OriginNotAllowed);
        assert_eq!(err.status_code(), http::StatusCode::FORBIDDEN);
    }

    #[test]
    fn validate_origin_header_rejects_pathful_origin() {
        let mut headers = HeaderMap::new();
        headers.insert(ORIGIN, "https://example.com/mcp".parse().expect("origin"));
        let allowed = ["example.com".to_string()];

        let err = validate_origin_header(&headers, &allowed).expect_err("origin rejection");

        assert_eq!(err, HostValidationError::InvalidOrigin);
        assert_eq!(err.status_code(), http::StatusCode::FORBIDDEN);
    }

    #[test]
    fn validate_origin_header_rejects_non_http_origin() {
        let mut headers = HeaderMap::new();
        headers.insert(ORIGIN, "ftp://example.com".parse().expect("origin"));
        let allowed = ["example.com".to_string()];

        let err = validate_origin_header(&headers, &allowed).expect_err("origin rejection");

        assert_eq!(err, HostValidationError::InvalidOrigin);
    }

    #[test]
    fn validate_origin_header_rejects_multiple_origins() {
        let mut headers = HeaderMap::new();
        headers.append(ORIGIN, "https://example.com".parse().expect("origin"));
        headers.append(ORIGIN, "https://localhost".parse().expect("origin"));
        let allowed = ["example.com".to_string(), "localhost".to_string()];

        let err = validate_origin_header(&headers, &allowed).expect_err("origin rejection");

        assert_eq!(err, HostValidationError::InvalidOrigin);
    }

    #[test]
    fn validate_origin_header_against_allowed_origins_honors_scheme() {
        let mut headers = HeaderMap::new();
        headers.insert(ORIGIN, "mcp-test://example.com".parse().expect("origin"));
        let allowed = ["https://example.com".to_string()];

        let err =
            validate_origin_header_against_allowed_origins(&headers, &allowed).expect_err("scheme");

        assert_eq!(err, HostValidationError::OriginNotAllowed);
    }

    #[test]
    fn validate_origin_header_against_allowed_origins_allows_portless_entry() {
        let mut headers = HeaderMap::new();
        headers.insert(ORIGIN, "https://example.com:8443".parse().expect("origin"));
        let allowed = ["https://example.com".to_string()];

        validate_origin_header_against_allowed_origins(&headers, &allowed)
            .expect("portless allowed origin");
    }

    #[test]
    fn validate_origin_header_against_allowed_origins_supports_null_origin() {
        let mut headers = HeaderMap::new();
        headers.insert(ORIGIN, "null".parse().expect("origin"));
        let allowed = ["null".to_string()];

        validate_origin_header_against_allowed_origins(&headers, &allowed).expect("null origin");
    }

    #[test]
    fn validate_request_authority_falls_back_to_uri_authority_when_host_absent() {
        let headers = HeaderMap::new();
        let uri = "http://example.com:8080/mcp" // DevSkim: ignore DS137138 absolute URI fixture
            .parse()
            .expect("absolute URI");
        let allowed = ["example.com:8080".to_string()];
        let parsed =
            super::validate_request_authority(Some(&uri), &headers, &allowed).expect("authority");
        assert_eq!(parsed.host, "example.com");
        assert_eq!(parsed.port, Some(8080));
    }

    #[test]
    fn validate_request_authority_prefers_invalid_host_over_uri_fallback() {
        let mut headers = HeaderMap::new();
        headers.insert(HOST, "example.com:80:90".parse().expect("header"));
        let uri = "http://example.com:8080/mcp" // DevSkim: ignore DS137138 absolute URI fixture
            .parse()
            .expect("absolute URI");
        let allowed = ["example.com:8080".to_string()];
        let err = super::validate_request_authority(Some(&uri), &headers, &allowed)
            .expect_err("invalid host wins");
        assert_eq!(err, HostValidationError::InvalidHost);
    }

    #[test]
    fn base_url_falls_back_to_default() {
        let headers = HeaderMap::new();
        let allowed: HashSet<String> = ["localhost".to_string()].into_iter().collect();
        let url = base_url(&headers, &allowed, "localhost:1234");
        assert_eq!(url, "http://localhost:1234");
    }

    #[test]
    fn base_url_falls_back_to_default_on_malformed_host() {
        let mut headers = HeaderMap::new();
        headers.insert(HOST, "example.com:80:90".parse().expect("header"));
        let allowed: HashSet<String> = ["example.com".to_string()].into_iter().collect();
        let url = base_url(&headers, &allowed, "localhost:1234");
        assert_eq!(url, "http://localhost:1234");
    }
}
