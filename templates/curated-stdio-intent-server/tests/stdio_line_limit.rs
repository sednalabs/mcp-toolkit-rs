use serde_json::{json, Value};
use std::{
    io::{BufRead, BufReader, Write},
    process::{Child, ChildStderr, ChildStdin, ChildStdout, Command, Stdio},
    sync::{mpsc, Arc, Mutex},
    thread,
    time::{Duration, Instant},
};

const LIMIT: usize = 512;
const MARKER: &str = "synthetic-discard-probe";
const ENV: &str = "EXAMPLE_MCP_STDIO_MAX_LINE_BYTES";

struct Process {
    child: Arc<Mutex<Child>>,
    cancel: mpsc::Sender<()>,
    timer: Option<thread::JoinHandle<()>>,
}

impl Process {
    fn start(command: &mut Command) -> (Self, ChildStdin, ChildStdout, ChildStderr) {
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("start MCP process");
        let input = child.stdin.take().unwrap();
        let output = child.stdout.take().unwrap();
        let stderr = child.stderr.take().unwrap();
        let child = Arc::new(Mutex::new(child));
        let timed = Arc::clone(&child);
        let (cancel, timer) = mpsc::channel();
        // Cap the whole interaction, including blocking pipe writes and reads.
        let timer = thread::spawn(move || {
            if timer.recv_timeout(Duration::from_secs(20)).is_err() {
                let _ = timed.lock().unwrap().kill();
            }
        });
        (
            Self {
                child,
                cancel,
                timer: Some(timer),
            },
            input,
            output,
            stderr,
        )
    }

    fn wait_for_exit(&self) -> std::process::ExitStatus {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(status) = self
                .child
                .lock()
                .unwrap()
                .try_wait()
                .expect("poll MCP process exit")
            {
                return status;
            }
            assert!(
                Instant::now() < deadline,
                "MCP did not exit after input closed"
            );
            thread::sleep(Duration::from_millis(5));
        }
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.cancel.send(());
        let mut child = self.child.lock().unwrap();
        let _ = child.kill();
        let _ = child.wait();
        drop(child);
        if let Some(timer) = self.timer.take() {
            timer.join().unwrap();
        }
    }
}

fn packet(value: Value) -> String {
    format!("{value}\n")
}

fn ping(id: u64) -> Value {
    json!({"jsonrpc":"2.0","id":id,"method":"ping"})
}

#[test]
fn configured_stdio_limit_rejects_oversized_frames_and_preserves_the_next() {
    for capped in [true, false] {
        let mut command = Command::new(env!("CARGO_BIN_EXE_curated-stdio-intent-server"));
        command
            .env_remove(ENV)
            .env_remove("EXAMPLE_MCP_TOOL_PROFILE");
        if capped {
            command.env(ENV, LIMIT.to_string());
        }
        let (server, mut input, output, stderr) = Process::start(&mut command);
        let stderr_reader = thread::spawn(move || std::io::read_to_string(stderr).unwrap());
        let (send, receive) = mpsc::channel();
        let reader = thread::spawn(move || {
            for line in BufReader::new(output).lines() {
                let line = line.unwrap();
                assert!(!line.contains(MARKER));
                let response: Value = serde_json::from_str(&line).expect("only JSON-RPC on stdout");
                if send.send(response).is_err() {
                    break;
                }
            }
        });
        let reply = |id| {
            let msg = receive.recv_timeout(Duration::from_secs(10)).unwrap();
            assert_eq!(msg["id"], id);
            assert!(msg["result"].is_object(), "{msg}");
            msg
        };
        let rejected = |id| {
            let msg = receive.recv_timeout(Duration::from_secs(10)).unwrap();
            assert_eq!(msg["id"], id);
            assert_eq!(msg["error"]["code"], -32600);
            assert_eq!(msg["error"]["message"], "Invalid request");
            assert!(msg["error"].get("data").is_none(), "{msg}");
            assert!(msg.get("result").is_none(), "{msg}");
        };

        let init = packet(json!({
            "jsonrpc":"2.0","id":1,"method":"initialize","params":{
                "protocolVersion":"2025-11-25","capabilities":{},
                "clientInfo":{"name":"line-limit-contract","version":"1"}
            }
        }));
        assert!(init.len() < LIMIT);
        input.write_all(init.as_bytes()).unwrap();
        assert_eq!(reply(1)["result"]["protocolVersion"], "2025-11-25");
        input
            .write_all(
                packet(json!({
                    "jsonrpc":"2.0","method":"notifications/initialized","params":{}
                }))
                .as_bytes(),
            )
            .unwrap();

        let boundary = ping(2).to_string();
        let boundary = format!("{boundary}{}\n", " ".repeat(LIMIT - 1 - boundary.len()));
        assert_eq!(boundary.len(), LIMIT);
        input.write_all(boundary.as_bytes()).unwrap();
        reply(2);

        let over_boundary = ping(5).to_string();
        let over_boundary = format!(
            "{over_boundary}{}\n",
            " ".repeat(LIMIT - over_boundary.len())
        );
        assert_eq!(over_boundary.len(), LIMIT + 1);
        input.write_all(over_boundary.as_bytes()).unwrap();
        if capped {
            rejected(5);
        } else {
            reply(5);
        }

        // Valid JSON-RPC, larger than a transport read chunk. It must not be
        // dispatched or echoed under the cap, but the identical request works
        // with the untouched default. Then verify recovery on the next line.
        let oversized = packet(json!({
            "jsonrpc":"2.0","id":3,"method":"ping",
            "params":{"_meta":{"test":MARKER.repeat(1024)}}
        }));
        input.write_all(oversized.as_bytes()).unwrap();
        if capped {
            rejected(3);
            // A request with its ID beyond the bounded prefix cannot safely
            // receive a correlated error. It must not execute or get a reply.
            let late_id = format!(
                r#"{{"jsonrpc":"2.0","method":"ping","params":{{"_meta":{{"test":"{}"}}}},"id":6}}"#,
                MARKER.repeat(1024)
            );
            assert!(late_id.find(r#""id":6"#).unwrap() > LIMIT);
            input.write_all(late_id.as_bytes()).unwrap();
            input.write_all(b"\n").unwrap();
        } else {
            reply(3);
        }
        input.write_all(packet(ping(4)).as_bytes()).unwrap();
        reply(4);

        drop(input);
        assert!(server.wait_for_exit().success());
        reader.join().unwrap();
        assert_eq!(receive.try_iter().count(), 0, "unexpected further response");
        let stderr = stderr_reader.join().unwrap();
        assert!(!stderr.contains(MARKER));
        assert!(
            stderr.len() <= 1024,
            "excessive diagnostics for discarded lines"
        );
    }
}

#[test]
fn zero_stdio_limit_is_rejected_before_the_server_starts() {
    let (server, input, stdout, stderr) = Process::start(
        Command::new(env!("CARGO_BIN_EXE_curated-stdio-intent-server")).env(ENV, "0"),
    );
    drop(input);
    let output = thread::spawn(move || std::io::read_to_string(stdout).unwrap());
    let error = thread::spawn(move || std::io::read_to_string(stderr).unwrap());
    assert!(!server.wait_for_exit().success());
    assert!(output.join().unwrap().is_empty());
    assert!(error.join().unwrap().contains("must be a positive integer"));
}
