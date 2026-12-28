use super::*;

#[test]
fn exact_origin_and_limits() {
    for invalid in [
        "http://127.0.0.1:9",
        "https://user@localhost",
        "https://@localhost",
        "https://localhost?x=1",
        "https://localhost#x",
        "https://localhost/v1/logs",
        "https://localhost/.",
        "https://localhost\\invalid",
        " https://localhost",
        "https://localhost:0",
        "https://localhost:",
        "https://127.1",
        "https://0177.0.0.1:443",
        "https://0x7f000001",
        "https://127.0.0.1.",
    ] {
        assert_eq!(
            origin_url(invalid).unwrap_err(),
            GuardedOtlpError::InvalidConfiguration
        );
    }
    assert_eq!(
        origin_url("https://127.0.0.1:443/")
            .unwrap()
            .join(Signal::Logs.path())
            .unwrap()
            .path(),
        "/v1/logs"
    );
    assert_eq!(
        origin_url("https://[::1]:4443")
            .unwrap()
            .join(Signal::Metrics.path())
            .unwrap()
            .path(),
        "/v1/metrics"
    );
    // The underlying parser accepts these ambiguous forms and normalizes them.
    assert_eq!(
        Url::parse("https://127.1").unwrap().host_str(),
        Some("127.0.0.1")
    );
    assert_eq!(
        Url::parse("https://0177.0.0.1:443").unwrap().host_str(),
        Some("127.0.0.1")
    );
    assert_eq!(
        Url::parse("https://0x7f000001").unwrap().host_str(),
        Some("127.0.0.1")
    );
    assert_eq!(Url::parse("https://localhost:").unwrap().port(), None);
    assert_eq!(
        origin_url("https://EXAMPLE.invalid:443")
            .unwrap()
            .host_str(),
        Some("example.invalid")
    );
    assert_eq!(
        origin_url("https://[0:0:0:0:0:0:0:1]:4443")
            .unwrap()
            .host_str(),
        Some("[::1]")
    );
    assert!(GuardedOtlpLimits::default().validate().is_ok());
    assert!(GuardedOtlpLimits {
        max_request_bytes: MAX_REQUEST_BYTES + 1,
        ..Default::default()
    }
    .validate()
    .is_err());
    assert!(GuardedOtlpLimits {
        max_response_bytes: 0,
        ..Default::default()
    }
    .validate()
    .is_err());
    assert!(GuardedOtlpLimits {
        connect_timeout: Duration::from_secs(20),
        ..Default::default()
    }
    .validate()
    .is_err());
}

#[test]
fn response_proto_closed_errors() {
    use opentelemetry_proto::tonic::collector::logs::v1::ExportLogsPartialSuccess;
    use opentelemetry_proto::tonic::collector::metrics::v1::ExportMetricsPartialSuccess;
    for signal in [Signal::Logs, Signal::Metrics] {
        assert_eq!(signal.validate_response(&[]), Ok(()));
        assert_eq!(
            signal.validate_response(&[0xff]),
            Err(GuardedOtlpError::InvalidResponse)
        );
    }
    for (n, msg) in [(0, ""), (1, ""), (-1, ""), (0, "fictional-response-canary")] {
        let bytes = ExportLogsServiceResponse {
            partial_success: Some(ExportLogsPartialSuccess {
                rejected_log_records: n,
                error_message: msg.into(),
            }),
        }
        .encode_to_vec();
        let expect = if n == 0 && msg.is_empty() {
            Ok(())
        } else {
            Err(GuardedOtlpError::Rejected)
        };
        assert_eq!(Signal::Logs.validate_response(&bytes), expect);
        let bytes = ExportMetricsServiceResponse {
            partial_success: Some(ExportMetricsPartialSuccess {
                rejected_data_points: n,
                error_message: msg.into(),
            }),
        }
        .encode_to_vec();
        assert_eq!(Signal::Metrics.validate_response(&bytes), expect);
    }
    assert!(!GuardedOtlpError::Rejected
        .to_string()
        .contains("fictional-response-canary"));
}

#[cfg(target_os = "linux")]
mod native_tls {
    use super::*;
    use crate::invocation_facts::{
        CacheDisposition, Invocation, InvocationContext, InvocationOutcome, InvocationRole,
        ToolLabelRegistry,
    };
    use crate::private_otel_sink::{PrivateOtelConfig, PrivateOtelRuntime, QueueDisposition};
    use crate::{RequestCorrelationId, TransportMode};
    use rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};
    use rustls::server::WebPkiClientVerifier;
    use rustls::{RootCertStore, ServerConfig, ServerConnection, StreamOwned};
    use std::fs;
    use std::io::Write;
    use std::net::{TcpListener, TcpStream};
    use std::path::Path;
    use std::process::{Command, Stdio};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::thread::JoinHandle;

    struct Pki {
        dir: tempfile::TempDir,
        ca: Vec<u8>,
        wrong_ca: Vec<u8>,
        identity: Vec<u8>,
        wrong_identity: Vec<u8>,
        server: Arc<ServerConfig>,
    }

    fn openssl(dir: &Path, args: &[&str]) {
        let ok = Command::new("openssl")
            .current_dir(dir)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .unwrap()
            .success();
        assert!(ok, "synthetic certificate creation failed");
    }

    fn ca(dir: &Path, name: &str) {
        openssl(
            dir,
            &[
                "req",
                "-x509",
                "-new",
                "-nodes",
                "-newkey",
                "rsa:2048",
                "-days",
                "1",
                "-subj",
                "/CN=Fictional test CA",
                "-addext",
                "basicConstraints=critical,CA:TRUE,pathlen:0",
                "-addext",
                "keyUsage=critical,keyCertSign,cRLSign",
                "-addext",
                "subjectKeyIdentifier=hash",
                "-keyout",
                &format!("{name}.key"),
                "-out",
                &format!("{name}.crt"),
            ],
        );
    }

    fn leaf(dir: &Path, name: &str, issuer: &str, purpose: &str, san: &str) {
        let ext=format!("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid:always\nextendedKeyUsage={purpose}\n{san}\n");
        fs::write(dir.join(format!("{name}.ext")), ext).unwrap();
        openssl(
            dir,
            &[
                "req",
                "-new",
                "-nodes",
                "-newkey",
                "rsa:2048",
                "-subj",
                "/CN=Fictional TLS fixture",
                "-keyout",
                &format!("{name}.key"),
                "-out",
                &format!("{name}.csr"),
            ],
        );
        openssl(
            dir,
            &[
                "x509",
                "-req",
                "-in",
                &format!("{name}.csr"),
                "-CA",
                &format!("{issuer}.crt"),
                "-CAkey",
                &format!("{issuer}.key"),
                "-CAcreateserial",
                "-days",
                "1",
                "-extfile",
                &format!("{name}.ext"),
                "-out",
                &format!("{name}.crt"),
            ],
        );
    }

    fn bytes(dir: &Path, name: &str) -> Vec<u8> {
        fs::read(dir.join(name)).unwrap()
    }

    fn pki() -> Pki {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path();
        ca(p, "ca");
        ca(p, "wrong-ca");
        leaf(
            p,
            "server",
            "ca",
            "serverAuth",
            "subjectAltName=IP:127.0.0.1",
        );
        leaf(p, "client", "ca", "clientAuth", "");
        leaf(p, "wrong-client", "wrong-ca", "clientAuth", "");
        let ca = bytes(p, "ca.crt");
        let wrong_ca = bytes(p, "wrong-ca.crt");
        let mut identity = bytes(p, "client.crt");
        identity.extend(bytes(p, "client.key"));
        let mut wrong_identity = bytes(p, "wrong-client.crt");
        wrong_identity.extend(bytes(p, "wrong-client.key"));
        let server = server_config(p, &ca, rustls::DEFAULT_VERSIONS);
        Pki {
            dir,
            ca,
            wrong_ca,
            identity,
            wrong_identity,
            server,
        }
    }

    fn server_config(
        p: &Path,
        ca: &[u8],
        versions: &[&'static rustls::SupportedProtocolVersion],
    ) -> Arc<ServerConfig> {
        let mut roots = RootCertStore::empty();
        for cert in CertificateDer::pem_slice_iter(ca) {
            roots.add(cert.unwrap()).unwrap();
        }
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let verifier =
            WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
                .build()
                .unwrap();
        let chain = CertificateDer::pem_slice_iter(&bytes(p, "server.crt"))
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let key = PrivateKeyDer::from_pem_slice(&bytes(p, "server.key")).unwrap();
        let server = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(versions)
            .unwrap()
            .with_client_cert_verifier(verifier)
            .with_single_cert(chain, key)
            .unwrap();
        Arc::new(server)
    }

    #[derive(Clone)]
    enum Reply {
        Fixed {
            status: u16,
            kind: &'static str,
            extra: &'static str,
            body: Vec<u8>,
        },
        Chunked {
            chunks: Vec<Vec<u8>>,
            delay: Duration,
        },
        Redirect {
            target: String,
        },
        Reset,
    }

    impl Reply {
        fn ok() -> Self {
            Self::Fixed {
                status: 200,
                kind: PROTOBUF_CONTENT,
                extra: "",
                body: vec![],
            }
        }
        fn script(&self, stream: &mut impl Write) -> std::io::Result<()> {
            match self {
                Self::Fixed {
                    status,
                    kind,
                    extra,
                    body,
                } => {
                    write!(stream,"HTTP/1.1 {status} Synthetic\r\nContent-Type: {kind}\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n",body.len())?;
                    stream.write_all(body)?;
                }
                Self::Redirect { target } => {
                    write!(stream,"HTTP/1.1 302 Synthetic\r\nLocation: {target}\r\nContent-Type: {PROTOBUF_CONTENT}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")?;
                }
                Self::Reset => return Ok(()),
                Self::Chunked { chunks, delay } => {
                    write!(stream,"HTTP/1.1 200 OK\r\nContent-Type: {PROTOBUF_CONTENT}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n")?;
                    stream.flush()?;
                    for chunk in chunks {
                        thread::sleep(*delay);
                        write!(stream, "{:x}\r\n", chunk.len())?;
                        stream.write_all(chunk)?;
                        stream.write_all(b"\r\n")?;
                        stream.flush()?;
                    }
                    stream.write_all(b"0\r\n\r\n")?;
                }
            }
            stream.flush()
        }
    }

    struct RequestReceipt {
        path: String,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    }
    struct Server {
        addr: std::net::SocketAddr,
        stop: Arc<AtomicBool>,
        thread: Option<JoinHandle<()>>,
        requests: Arc<Mutex<Vec<RequestReceipt>>>,
        accepted: Arc<AtomicUsize>,
    }
    impl Server {
        fn start(pki: &Pki, reply: Reply) -> Self {
            Self::start_with_config(pki.server.clone(), reply)
        }
        fn start_with_config(config: Arc<ServerConfig>, reply: Reply) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            listener.set_nonblocking(true).unwrap();
            let stop = Arc::new(AtomicBool::new(false));
            let s = stop.clone();
            let requests = Arc::new(Mutex::new(Vec::new()));
            let records = requests.clone();
            let accepted = Arc::new(AtomicUsize::new(0));
            let a = accepted.clone();
            let worker = thread::spawn(move || {
                while !s.load(Ordering::Acquire) {
                    let accepted = listener.accept();
                    match accepted {
                        Ok((socket, _)) => {
                            a.fetch_add(1, Ordering::Relaxed);
                            socket
                                .set_read_timeout(Some(Duration::from_secs(2)))
                                .unwrap();
                            socket
                                .set_write_timeout(Some(Duration::from_secs(2)))
                                .unwrap();
                            let mut stream = StreamOwned::new(
                                ServerConnection::new(config.clone()).unwrap(),
                                socket,
                            );
                            if let Some(receipt) = read_request(&mut stream) {
                                records.lock().unwrap().push(receipt);
                                let _ = reply.script(&mut stream);
                            }
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(2))
                        }
                        Err(_) => break,
                    }
                }
            });
            Self {
                addr,
                stop,
                thread: Some(worker),
                requests,
                accepted,
            }
        }
        fn origin(&self) -> String {
            format!("https://{}", self.addr)
        }
        fn count(&self) -> usize {
            self.requests.lock().unwrap().len()
        }
    }
    impl Drop for Server {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Release);
            if let Some(h) = self.thread.take() {
                h.join().unwrap()
            }
        }
    }

    fn read_request(stream: &mut (impl Read + Write)) -> Option<RequestReceipt> {
        let mut headers = Vec::new();
        while headers.len() < 16384 {
            let mut byte = [0];
            stream.read_exact(&mut byte).ok()?;
            headers.push(byte[0]);
            if headers.ends_with(b"\r\n\r\n") {
                break;
            }
        }
        if !headers.ends_with(b"\r\n\r\n") {
            return None;
        }
        let text = std::str::from_utf8(&headers).ok()?;
        let mut lines = text.split("\r\n");
        let mut first = lines.next()?.split(' ');
        if first.next()? != "POST" {
            return None;
        }
        let path = first.next()?.to_owned();
        let headers: Vec<_> = lines
            .filter_map(|line| line.split_once(':'))
            .map(|(k, v)| (k.to_ascii_lowercase(), v.trim().to_owned()))
            .collect();
        let len = headers
            .iter()
            .find(|(k, _)| k == "content-length")?
            .1
            .parse::<usize>()
            .ok()?;
        if len > MAX_REQUEST_BYTES {
            return None;
        }
        let mut body = vec![0; len];
        stream.read_exact(&mut body).ok()?;
        Some(RequestReceipt {
            path,
            headers,
            body,
        })
    }

    fn build(pki: &Pki, server: &Server, limits: GuardedOtlpLimits) -> GuardedOtlpExporters {
        GuardedOtlpExporters::new(
            &server.origin(),
            &pki.ca,
            &pki.identity,
            limits,
            Temporality::Cumulative,
        )
        .unwrap()
    }

    fn finish(ex: GuardedOtlpExporters) {
        ex.logs
            .shutdown_with_timeout(Duration::from_secs(5))
            .unwrap();
        ex.metrics
            .shutdown_with_timeout(Duration::from_secs(5))
            .unwrap();
    }

    #[test]
    fn minimum_protocol_floor_preserves_supported_version_agility() {
        let p = pki();
        // The locked rustls versions.rs lists exactly both modern supported
        // versions. Exercise each as the receiver's only permitted version.
        assert_eq!(rustls::ALL_VERSIONS.len(), 2);
        for version in rustls::ALL_VERSIONS {
            let config = server_config(p.dir.path(), &p.ca, std::slice::from_ref(version));
            let server = Server::start_with_config(config, Reply::ok());
            let ex = build(&p, &server, Default::default());
            assert_eq!(ex.logs.transport.submit(Some(vec![])), Ok(()));
            assert_eq!(ex.metrics.transport.submit(Some(vec![])), Ok(()));
            assert_eq!(server.count(), 2);
            finish(ex);
        }
    }

    #[test]
    fn synthetic_mtls_sdk_log_metric_delivery_and_shutdown() {
        let p = pki();
        let server = Server::start(&p, Reply::ok());
        let ex = build(&p, &server, Default::default());
        assert!(!format!("{ex:?}").contains("127.0.0.1"));
        let runtime = PrivateOtelRuntime::new(
            "synthetic-fixture",
            PrivateOtelConfig {
                queue_capacity: 8,
                metric_interval: Duration::from_secs(3600),
            },
            ex.logs,
            ex.metrics,
        )
        .unwrap();
        let context = InvocationContext::new(
            RequestCorrelationId::parse("12345678-1234-4123-8123-123456789abc").unwrap(),
            InvocationRole::Server,
            TransportMode::Stdio,
        );
        let invocation = Invocation::tool_call(
            context,
            &ToolLabelRegistry::default(),
            "unregistered-fixture-canary",
        );
        assert_eq!(
            runtime.record_attempt(
                invocation
                    .start_attempt()
                    .unwrap()
                    .finish(InvocationOutcome::Success, Duration::from_millis(1))
            ),
            QueueDisposition::Accepted
        );
        assert_eq!(
            runtime.record_invocation(invocation.finish(
                InvocationOutcome::Success,
                CacheDisposition::NotObserved,
                Duration::from_millis(2)
            )),
            QueueDisposition::Accepted
        );
        let report = runtime.shutdown();
        assert!(report.log_worker_ok && report.metric_shutdown_ok);
        assert_eq!(report.stats.queued, 2);
        assert_eq!(report.stats.logs_export_ok, 2);
        assert_eq!(report.stats.logs_export_error, 0);
        assert!(report.stats.metric_export_ok > 0);
        let reqs = server.requests.lock().unwrap();
        let log_request_count = reqs.iter().filter(|r| r.path == "/v1/logs").count();
        assert!((1..=2).contains(&log_request_count));
        assert!(reqs.iter().any(|r| r.path == "/v1/metrics"));
        let mut exported_log_records = 0;
        for r in reqs.iter() {
            assert!(r.headers.iter().all(|(k, _)| matches!(
                k.as_str(),
                "host" | "content-type" | "content-length" | "accept" | "connection"
            )));
            assert!(r
                .headers
                .iter()
                .any(|(k, v)| k == "content-type" && v == PROTOBUF_CONTENT));
            if r.path == "/v1/logs" {
                let proto = ExportLogsServiceRequest::decode(r.body.as_slice()).unwrap();
                exported_log_records += proto
                    .resource_logs
                    .iter()
                    .flat_map(|resource| &resource.scope_logs)
                    .map(|scope| scope.log_records.len())
                    .sum::<usize>();
                assert!(!format!("{proto:?}").contains("unregistered-fixture-canary"));
                assert!(format!("{proto:?}").contains("synthetic-fixture"));
                assert!(format!("{proto:?}").contains("_OTHER"));
            } else {
                let proto = ExportMetricsServiceRequest::decode(r.body.as_slice()).unwrap();
                assert!(format!("{proto:?}").contains("mcp.toolkit.invocations"));
                assert!(!format!("{proto:?}").contains("unregistered-fixture-canary"));
            }
        }
        assert_eq!(exported_log_records, 2);
    }

    #[test]
    fn synthetic_mtls_wrong_trust_identity_name_and_plain_http() {
        let p = pki();
        let server = Server::start(&p, Reply::ok());
        let limits = GuardedOtlpLimits {
            total_timeout: Duration::from_secs(2),
            connect_timeout: Duration::from_secs(1),
            ..Default::default()
        };
        for (origin, ca, identity) in [
            (
                server.origin(),
                p.wrong_ca.as_slice(),
                p.identity.as_slice(),
            ),
            (
                server.origin(),
                p.ca.as_slice(),
                p.wrong_identity.as_slice(),
            ),
            (
                format!("https://localhost:{}", server.addr.port()),
                p.ca.as_slice(),
                p.identity.as_slice(),
            ),
        ] {
            let ex =
                GuardedOtlpExporters::new(&origin, ca, identity, limits, Temporality::Cumulative)
                    .unwrap();
            assert!(ex.logs.transport.submit(Some(vec![])).is_err());
            finish(ex);
        }
        let no_identity = Client::builder()
            .tls_backend_rustls()
            .tls_certs_only([Certificate::from_pem(&p.ca).unwrap()])
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(2))
            .build()
            .unwrap();
        assert!(no_identity
            .post(format!("{}/v1/logs", server.origin()))
            .body(vec![])
            .send()
            .is_err());
        let mut plain = TcpStream::connect(server.addr).unwrap();
        let _ = plain.write_all(b"POST /v1/logs HTTP/1.1\r\nContent-Length: 0\r\n\r\n");
        drop(plain);
        assert_eq!(server.count(), 0);
    }

    #[test]
    fn bounded_response_and_no_retry() {
        let p = pki();
        let invalid = vec![
            Reply::Fixed {
                status: 302,
                kind: PROTOBUF_CONTENT,
                extra: "Location: http://127.0.0.1:1/\r\n",
                body: vec![],
            },
            Reply::Fixed {
                status: 204,
                kind: PROTOBUF_CONTENT,
                extra: "",
                body: vec![],
            },
            Reply::Fixed {
                status: 503,
                kind: PROTOBUF_CONTENT,
                extra: "",
                body: b"fictional-response-canary".to_vec(),
            },
            Reply::Fixed {
                status: 200,
                kind: "text/plain",
                extra: "",
                body: vec![],
            },
            Reply::Fixed {
                status: 200,
                kind: PROTOBUF_CONTENT,
                extra: "Content-Type: application/x-protobuf\r\n",
                body: vec![],
            },
            Reply::Reset,
            Reply::Fixed {
                status: 200,
                kind: PROTOBUF_CONTENT,
                extra: "Content-Encoding: gzip\r\n",
                body: vec![1],
            },
            Reply::Fixed {
                status: 200,
                kind: PROTOBUF_CONTENT,
                extra: "",
                body: vec![0xff],
            },
            Reply::Fixed {
                status: 200,
                kind: PROTOBUF_CONTENT,
                extra: "",
                body: vec![0; 65],
            },
            Reply::Chunked {
                chunks: vec![vec![0; 65]],
                delay: Duration::ZERO,
            },
        ];
        let limits = GuardedOtlpLimits {
            max_response_bytes: 64,
            ..Default::default()
        };
        for reply in invalid {
            let server = Server::start(&p, reply);
            let ex = build(&p, &server, limits);
            let result = ex.logs.transport.submit(Some(vec![]));
            assert!(result.is_err());
            assert!(!format!("{:?}", result).contains("fictional-response-canary"));
            assert_eq!(server.count(), 1, "exactly one attempted HTTP export");
            assert_eq!(
                server.accepted.load(Ordering::Relaxed),
                1,
                "no transport retry"
            );
            finish(ex);
        }
        let server = Server::start(
            &p,
            Reply::Chunked {
                chunks: vec![vec![0]; 24],
                delay: Duration::from_millis(100),
            },
        );
        let limits = GuardedOtlpLimits {
            connect_timeout: Duration::from_millis(300),
            total_timeout: Duration::from_millis(350),
            ..Default::default()
        };
        let ex = build(&p, &server, limits);
        let start = Instant::now();
        assert!(ex.logs.transport.submit(Some(vec![])).is_err());
        assert!(
            start.elapsed() < Duration::from_secs(1),
            "slow body exceeded total deadline"
        );
        assert_eq!(server.count(), 1);
        finish(ex);
        assert!(
            start.elapsed() < Duration::from_millis(1500),
            "worker shutdown outlasted the bounded slow-body request"
        );
    }

    #[test]
    fn redirect_target_and_partial_response_fail_closed() {
        use opentelemetry_proto::tonic::collector::logs::v1::ExportLogsPartialSuccess;
        use opentelemetry_proto::tonic::collector::metrics::v1::ExportMetricsPartialSuccess;
        let p = pki();
        let target = TcpListener::bind("127.0.0.1:0").unwrap();
        target.set_nonblocking(true).unwrap();
        let server = Server::start(
            &p,
            Reply::Redirect {
                target: format!("https://{}/v1/logs", target.local_addr().unwrap()),
            },
        );
        let ex = build(&p, &server, Default::default());
        assert!(ex.logs.transport.submit(Some(vec![])).is_err());
        assert_eq!(server.count(), 1);
        assert!(matches!(target.accept(),Err(e) if e.kind()==std::io::ErrorKind::WouldBlock));
        finish(ex);
        for (signal, body) in [
            (
                Signal::Logs,
                ExportLogsServiceResponse {
                    partial_success: Some(ExportLogsPartialSuccess {
                        rejected_log_records: 1,
                        error_message: "fictional-response-canary".into(),
                    }),
                }
                .encode_to_vec(),
            ),
            (
                Signal::Metrics,
                ExportMetricsServiceResponse {
                    partial_success: Some(ExportMetricsPartialSuccess {
                        rejected_data_points: -1,
                        error_message: "fictional-response-canary".into(),
                    }),
                }
                .encode_to_vec(),
            ),
        ] {
            let server = Server::start(
                &p,
                Reply::Fixed {
                    status: 200,
                    kind: PROTOBUF_CONTENT,
                    extra: "",
                    body,
                },
            );
            let ex = build(&p, &server, Default::default());
            let result = match signal {
                Signal::Logs => ex.logs.transport.submit(Some(vec![])),
                Signal::Metrics => ex.metrics.transport.submit(Some(vec![])),
            };
            assert_eq!(result, Err(GuardedOtlpError::Rejected));
            assert_eq!(server.count(), 1);
            assert!(!format!("{result:?}").contains("fictional-response-canary"));
            finish(ex);
        }
    }

    #[test]
    fn request_cap_and_shutdown() {
        let p = pki();
        let server = Server::start(&p, Reply::ok());
        let ex = build(
            &p,
            &server,
            GuardedOtlpLimits {
                max_request_bytes: 8,
                ..Default::default()
            },
        );
        assert_eq!(
            ex.logs.transport.submit(Some(vec![0; 9])),
            Err(GuardedOtlpError::RequestTooLarge)
        );
        assert_eq!(server.count(), 0);
        ex.logs
            .shutdown_with_timeout(Duration::from_secs(2))
            .unwrap();
        assert_eq!(
            ex.logs.transport.submit(Some(vec![])),
            Err(GuardedOtlpError::Closed)
        );
        ex.metrics
            .shutdown_with_timeout(Duration::from_secs(2))
            .unwrap();
    }

    #[test]
    fn ambient_config_and_proxy_in_isolated_child() {
        for key in AMBIENT_KEYS {
            let mut child = Command::new("/proc/self/exe");
            for name in AMBIENT_KEYS {
                child.env_remove(name);
            }
            let status = child
                .args([
                    "--exact",
                    "guarded_otlp::tests::native_tls::ambient_config_child",
                    "--ignored",
                ])
                .env(key, "fictional-ambient-canary")
                .status()
                .unwrap();
            assert!(status.success());
        }
        let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
        proxy.set_nonblocking(true).unwrap();
        // Construct a genuine loopback cleartext proxy for the negative
        // control; the guarded client must never attempt a connection to it.
        let mut proxy_url =
            Url::parse(&format!("https://{}", proxy.local_addr().unwrap())).unwrap();
        proxy_url.set_scheme("http").unwrap();
        let addr = proxy_url.as_str();
        let mut child = Command::new("/proc/self/exe");
        for name in AMBIENT_KEYS {
            child.env_remove(name);
        }
        let status = child
            .args([
                "--exact",
                "guarded_otlp::tests::native_tls::ambient_proxy_child",
                "--ignored",
            ])
            .env("HTTPS_PROXY", addr)
            .env("HTTP_PROXY", addr)
            .env("ALL_PROXY", addr)
            .env("https_proxy", addr)
            .env("http_proxy", addr)
            .env("all_proxy", addr)
            .env("NO_PROXY", "")
            .env("no_proxy", "")
            .status()
            .unwrap();
        assert!(status.success());
        assert!(matches!(proxy.accept(),Err(e) if e.kind()==std::io::ErrorKind::WouldBlock));
    }

    #[test]
    #[ignore = "invoked only in an isolated test subprocess"]
    fn ambient_config_child() {
        assert_eq!(ambient_check(), Err(GuardedOtlpError::AmbientConfiguration));
        assert_eq!(
            GuardedOtlpExporters::new(
                "https://localhost",
                &[],
                &[],
                Default::default(),
                Temporality::Cumulative
            )
            .unwrap_err(),
            GuardedOtlpError::AmbientConfiguration
        );
    }

    #[test]
    #[ignore = "invoked only in an isolated test subprocess"]
    fn ambient_proxy_child() {
        let p = pki();
        let server = Server::start(&p, Reply::ok());
        let ex = build(&p, &server, Default::default());
        assert_eq!(ex.logs.transport.submit(Some(vec![])), Ok(()));
        assert_eq!(server.count(), 1);
        finish(ex);
    }
}
