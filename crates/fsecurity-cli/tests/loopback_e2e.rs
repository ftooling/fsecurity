// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Furkan Köykıran

//! Live loopback end-to-end verification for `fsecurity` and `fsecurity-mcp`.
//!
//! The test starts a deliberately vulnerable HTTP server on `127.0.0.1:0`,
//! synthesizes a vulnerable workspace in a temporary directory and exercises
//! the real CLI binary and the real `fsecurity-mcp` stdio JSON-RPC server. No
//! external network target is contacted.

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

const FAKE_SESSION_COOKIE: &str = "abc123def456";
const AUTH_TOKEN: &str = "loopback-e2e-token";

struct TestServer {
    addr: SocketAddr,
    requests: Arc<Mutex<Vec<String>>>,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl TestServer {
    fn start(env_body: String) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        listener.set_nonblocking(true).expect("nonblocking");
        let addr = listener.local_addr().expect("addr");
        let requests = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let thread_requests = Arc::clone(&requests);
        let thread_stop = Arc::clone(&stop);
        let thread_env = env_body.clone();
        let handle = thread::spawn(move || {
            while !thread_stop.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => handle_connection(stream, &thread_requests, &thread_env),
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            addr,
            requests,
            stop,
            handle: Some(handle),
        }
    }

    fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    fn other_port_url(&self) -> String {
        format!(
            "http://127.0.0.1:{}/",
            self.addr.port().wrapping_add(1).max(1)
        )
    }

    fn requests(&self) -> Vec<String> {
        self.requests.lock().expect("requests").clone()
    }

    fn request_count(&self) -> usize {
        self.requests.lock().expect("requests").len()
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn handle_connection(mut stream: TcpStream, requests: &Arc<Mutex<Vec<String>>>, env_body: &str) {
    // Winsock accepted sockets inherit the listener's nonblocking mode, so a
    // read before the request arrives would otherwise return WouldBlock and
    // answer an empty request.
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 1024];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(count) => {
                buffer.extend_from_slice(&chunk[..count]);
                if buffer.windows(4).any(|window| window == b"\r\n\r\n") {
                    break;
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                if Instant::now() >= deadline {
                    break;
                }
                thread::sleep(Duration::from_millis(5));
            }
            Err(_) => break,
        }
    }
    let text = String::from_utf8_lossy(&buffer);
    let mut lines = text.lines();
    let first = lines.next().unwrap_or_default();
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or("GET").to_string();
    let target = parts.next().unwrap_or("/").to_string();
    let mut headers = HashMap::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_string());
        }
    }
    requests
        .lock()
        .expect("requests")
        .push(format!("{method} {target}"));
    let (path, query) = match target.split_once('?') {
        Some((path, query)) => (path, Some(query)),
        None => (target.as_str(), None),
    };

    let mut status = 200u16;
    let mut reason = "OK";
    let mut content_type = "text/html; charset=utf-8".to_string();
    let mut extra_headers: Vec<(String, String)> = vec![
        ("X-Powered-By".to_string(), "VulnLab/1.0".to_string()),
        ("Server".to_string(), "VulnLab/1.0".to_string()),
    ];
    let mut body = String::from(
        "<!doctype html><html><head><title>Vuln Lab</title></head><body>hello</body></html>",
    );

    if method == "TRACE" {
        status = 405;
        reason = "Method Not Allowed";
        body = String::new();
    } else if method == "OPTIONS" {
        extra_headers.push(("Allow".to_string(), "GET, HEAD, OPTIONS, TRACE".to_string()));
        body = String::new();
    } else if path == "/" && query.is_some_and(|query| query.contains("next=")) {
        status = 302;
        reason = "Found";
        extra_headers.push((
            "Location".to_string(),
            "https://fsecurity-probe.example/".to_string(),
        ));
        body = String::new();
    } else {
        match path {
            "/" => {
                extra_headers.push((
                    "Set-Cookie".to_string(),
                    format!("session={FAKE_SESSION_COOKIE}; Path=/"),
                ));
            }
            "/robots.txt" => {
                content_type = "text/plain".to_string();
                body = "User-agent: *\nDisallow: /admin\nDisallow: /internal\n".to_string();
            }
            "/.well-known/security.txt" => {
                content_type = "text/plain".to_string();
                body = "Contact: mailto:security@example.invalid\nExpires: 2030-01-01T00:00:00Z\n"
                    .to_string();
            }
            "/.env" => {
                content_type = "text/plain".to_string();
                body = env_body.to_string();
            }
            "/debug" => {
                content_type = "text/plain".to_string();
                body = "Traceback (most recent call last):\n  File \"app.py\", line 1, in <module>\nRuntimeError: boom\n".to_string();
            }
            "/private" => {
                content_type = "text/plain".to_string();
                body = "Welcome admin dashboard for authorized operators.".to_string();
            }
            _ => {
                status = 404;
                reason = "Not Found";
                content_type = "text/plain".to_string();
                body = "not found".to_string();
            }
        }
    }
    if let Some(origin) = headers.get("origin") {
        extra_headers.push(("Access-Control-Allow-Origin".to_string(), origin.clone()));
        extra_headers.push((
            "Access-Control-Allow-Credentials".to_string(),
            "true".to_string(),
        ));
    }
    let mut response = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (name, value) in &extra_headers {
        response.push_str(&format!("{name}: {value}\r\n"));
    }
    response.push_str("\r\n");
    response.push_str(&body);
    let _ = stream.write_all(response.as_bytes());
    let _ = stream.flush();
}

fn write_file(root: &Path, rel: &str, content: &str) {
    let path = root.join(rel);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).expect("mkdir");
    }
    std::fs::write(path, content).expect("write file");
}

fn run_cli(args: &[&str], cwd: &Path, envs: &[(&str, &str)]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_fsecurity"));
    command.args(args).current_dir(cwd);
    for (key, value) in envs {
        command.env(key, value);
    }
    command.output().expect("run fsecurity")
}

fn stdout_text(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn assert_cli_success(label: &str, output: &Output) {
    assert!(
        output.status.success(),
        "{label} failed with status {:?}\nstdout: {}\nstderr: {}",
        output.status.code(),
        stdout_text(output),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn parse_stdout_json(output: &Output) -> Value {
    serde_json::from_str(&stdout_text(output)).unwrap_or_else(|error| {
        panic!(
            "stdout was not JSON ({error}): {}\nstderr: {}",
            stdout_text(output),
            String::from_utf8_lossy(&output.stderr)
        )
    })
}

fn mcp_binary() -> PathBuf {
    let name = format!("fsecurity-mcp{}", std::env::consts::EXE_SUFFIX);
    let current = std::env::current_exe().expect("current exe");
    for ancestor in current.ancestors() {
        let candidate = ancestor.join(&name);
        if candidate.is_file() {
            return candidate;
        }
    }
    let manifest_candidate = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/debug")
        .join(&name);
    assert!(
        manifest_candidate.is_file(),
        "fsecurity-mcp binary not found near {}; run cargo test --workspace",
        current.display()
    );
    manifest_candidate
}

struct McpClient {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout_rx: Receiver<String>,
    next_id: u64,
}

impl McpClient {
    fn start(workspace: &Path, scope: &str, ledger: &Path) -> Self {
        let mut child = Command::new(mcp_binary())
            .arg("--workspace")
            .arg(workspace)
            .arg("--scope")
            .arg(scope)
            .arg("--ledger")
            .arg(ledger)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn fsecurity-mcp");
        let stdin = child.stdin.take().expect("stdin");
        let stdout = child.stdout.take().expect("stdout");
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let mut reader = BufReader::new(stdout);
            let mut line = String::new();
            loop {
                line.clear();
                match reader.read_line(&mut line) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        if tx.send(line.clone()).is_err() {
                            break;
                        }
                    }
                }
            }
        });
        Self {
            child,
            stdin: Some(stdin),
            stdout_rx: rx,
            next_id: 0,
        }
    }

    fn send(&mut self, value: &Value) {
        let stdin = self.stdin.as_mut().expect("stdin open");
        writeln!(stdin, "{value}").expect("write rpc");
        stdin.flush().expect("flush rpc");
    }

    fn request(&mut self, method: &str, params: Value) -> Value {
        self.next_id += 1;
        let id = self.next_id;
        self.send(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        }));
        loop {
            let line = self
                .stdout_rx
                .recv_timeout(Duration::from_secs(30))
                .unwrap_or_else(|error| panic!("timed out waiting for MCP response {id}: {error}"));
            let value: Value = serde_json::from_str(line.trim())
                .unwrap_or_else(|error| panic!("invalid MCP frame ({error}): {line}"));
            if value.get("id") == Some(&json!(id)) {
                return value;
            }
        }
    }

    fn notify(&mut self, method: &str) {
        self.send(&json!({ "jsonrpc": "2.0", "method": method }));
    }

    fn call(&mut self, name: &str, arguments: Value) -> (bool, Value) {
        let response = self.request(
            "tools/call",
            json!({ "name": name, "arguments": arguments }),
        );
        let result = response
            .get("result")
            .unwrap_or_else(|| panic!("missing result for {name}: {response}"));
        let is_error = result
            .get("isError")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let structured = result
            .get("structuredContent")
            .cloned()
            .or_else(|| {
                result
                    .get("content")
                    .and_then(Value::as_array)
                    .and_then(|items| items.first())
                    .and_then(|item| item.get("text"))
                    .and_then(Value::as_str)
                    .and_then(|text| serde_json::from_str(text).ok())
            })
            .unwrap_or(Value::Null);
        (is_error, structured)
    }

    fn shutdown(mut self) {
        drop(self.stdin.take());
        for _ in 0..150 {
            if let Ok(Some(_)) = self.child.try_wait() {
                return;
            }
            thread::sleep(Duration::from_millis(20));
        }
        let _ = self.child.kill();
    }
}

fn module_set(value: &Value) -> Vec<String> {
    value["report"]["findings"]
        .as_array()
        .expect("findings array")
        .iter()
        .filter_map(|finding| finding["module"].as_str().map(ToString::to_string))
        .collect()
}

#[test]
fn loopback_e2e_cli_and_mcp() {
    let fake_aws = format!("{}{}", "AKIA", "IOSFODNN7EXAMPLE");
    let fake_stripe = format!("{}{}", "sk_live_", "9".repeat(24));
    let env_body =
        format!("APP_SECRET={fake_stripe}\nDB_PASSWORD=super-secret-value-123\nDEBUG=true\n");
    let server = TestServer::start(env_body.clone());
    let temp = tempfile::tempdir().expect("tempdir");
    let root = temp.path();
    let workspace = root.join("vuln-workspace");
    let ledger = root.join("state").join("ledger.sqlite");
    let port = server.addr.port();

    // ---- synthesize a vulnerable local workspace -------------------------
    write_file(
        &workspace,
        "src/config.py",
        &format!("AWS_ACCESS_KEY_ID = \"{fake_aws}\"\n"),
    );
    write_file(&workspace, "service/.env", &env_body);
    write_file(
        &workspace,
        "src/app.py",
        "import pickle\nimport subprocess\n\ndef lookup(cursor, user_id, cmd, raw):\n    cursor.execute(f\"SELECT * FROM users WHERE id = {user_id}\")\n    subprocess.run(cmd, shell=True)\n    return pickle.loads(raw)\n",
    );
    write_file(
        &workspace,
        "web/app.js",
        "target.innerHTML = userInput;\nchild_process.exec(cmd);\n",
    );
    write_file(
        &workspace,
        "web/search.ts",
        "export function run(db: any, id: string) { return db.query(`SELECT * FROM users WHERE id = ${id}`); }\n",
    );
    write_file(&workspace, "Dockerfile", "FROM ubuntu:latest\nUSER root\n");
    write_file(
        &workspace,
        ".github/workflows/ci.yml",
        "on:\n  push:\npermissions: write-all\njobs:\n  build:\n    steps:\n      - uses: actions/checkout@v4\n      - run: echo ${{ github.event.issue.title }}\n",
    );
    write_file(
        &workspace,
        "infra/main.tf",
        "resource \"demo\" \"db\" {\n  publicly_accessible = true\n  cidr_blocks = [\"0.0.0.0/0\"]\n}\n",
    );

    // ---- strict scope files ----------------------------------------------
    let scope_toml = format!(
        r#"# loopback e2e scope
schema_version = 1
engagement = "loopback-e2e"
mode = "active"
allow_loopback = true
allow_deep = true
allow_external_tools = false
max_rps = 100.0
timeout_ms = 4000
max_body_bytes = 65536
max_requests = 64
methods = ["GET", "HEAD", "OPTIONS", "TRACE"]

[[targets]]
name = "loopback-lab"
domains = ["localhost"]
cidrs = ["127.0.0.1/32"]
url_prefixes = ["http://127.0.0.1:{port}/"]
methods = ["GET", "HEAD", "OPTIONS", "TRACE"]
"#
    );
    write_file(root, "scope.toml", &scope_toml);
    write_file(
        root,
        "scope-no-loopback.toml",
        &scope_toml.replace("allow_loopback = true", "allow_loopback = false"),
    );

    // ---- (a) Scope Guard fails closed before any socket ------------------
    let other = server.other_port_url();
    let out_of_scope = [
        ("http://example.com/", "prefix_not_allowed"),
        (other.as_str(), "prefix_not_allowed"),
        (
            "http://169.254.169.254/latest/meta-data/",
            "metadata_endpoint",
        ),
    ];
    for (url, expected) in out_of_scope {
        let checked = run_cli(
            &["scope", "check", "--scope", "scope.toml", url, "--json"],
            root,
            &[],
        );
        assert_eq!(checked.status.code(), Some(2), "scope check {url}");
        let body = parse_stdout_json(&checked);
        assert_eq!(body["allowed"], false, "{body}");
        assert_eq!(body["error"]["code"], expected, "{body}");
    }
    let checked = run_cli(
        &[
            "scope",
            "check",
            "--scope",
            "scope.toml",
            &format!("{}/", server.url()),
            "--probe",
            "active",
            "--json",
        ],
        root,
        &[],
    );
    assert_cli_success("scope check allowed", &checked);
    let allowed = parse_stdout_json(&checked);
    assert_eq!(allowed["allowed"], true, "{allowed}");
    assert_eq!(allowed["decision"]["resolved"][0], "127.0.0.1");
    assert_eq!(allowed["decision"]["target"], "loopback-lab");

    // Out-of-scope probe and loopback-disabled probe must not reach the lab.
    assert_eq!(server.request_count(), 0);
    let denied = run_cli(
        &[
            "probe",
            "http://example.com/",
            "--scope",
            "scope.toml",
            "--ledger",
            ledger.to_str().expect("ledger"),
            "--json",
        ],
        root,
        &[],
    );
    assert_eq!(denied.status.code(), Some(2));
    assert_eq!(
        parse_stdout_json(&denied)["error"]["code"],
        "prefix_not_allowed"
    );
    let denied = run_cli(
        &[
            "probe",
            &server.url(),
            "--scope",
            "scope-no-loopback.toml",
            "--ledger",
            ledger.to_str().expect("ledger"),
            "--json",
        ],
        root,
        &[],
    );
    assert_eq!(denied.status.code(), Some(2));
    assert_eq!(
        parse_stdout_json(&denied)["error"]["code"],
        "loopback_blocked"
    );
    assert_eq!(
        server.request_count(),
        0,
        "denied probes must not open sockets"
    );

    // ---- (b) inside-out audit detects real workspace issues ---------------
    let audited = run_cli(
        &[
            "audit",
            workspace.to_str().expect("ws"),
            "--ledger",
            ledger.to_str().expect("ledger"),
            "--no-deps",
            "--json",
        ],
        root,
        &[],
    );
    assert_cli_success("audit workspace", &audited);
    let audit_json = parse_stdout_json(&audited);
    let audit_modules = module_set(&audit_json);
    for expected in [
        "secret-aws-access-key",
        "secret-dotenv",
        "sink-sql-injection",
        "sink-command-injection",
        "sink-unsafe-deserialization",
        "sink-xss",
        "iac-docker-base-image",
        "iac-docker-root-user",
        "iac-actions-unpinned",
        "iac-actions-write-all",
        "iac-actions-script-injection",
        "iac-terraform-public-database",
        "iac-terraform-open-ingress",
    ] {
        assert!(
            audit_modules.contains(&expected.to_string()),
            "audit missing {expected}: {audit_modules:?}"
        );
    }
    let audit_text = audit_json.to_string();
    assert!(
        !audit_text.contains(&fake_aws),
        "raw AWS key leaked in audit output"
    );
    assert!(
        !audit_text.contains(&fake_stripe),
        "raw Stripe key leaked in audit output"
    );
    assert!(
        !audit_text.contains("super-secret-value-123"),
        "raw dotenv secret leaked"
    );
    assert!(
        audit_text.contains("<redacted"),
        "evidence must be redacted"
    );
    assert!(
        !workspace.join(".fsecurity").exists(),
        "audit must not write inside the audited workspace"
    );
    assert_eq!(
        server.request_count(),
        0,
        "audit must not touch the network"
    );

    // ---- (c) outside-in probe: passive + active + deep --------------------
    let probe_args = [
        "probe",
        &server.url(),
        "--scope",
        "scope.toml",
        "--ledger",
        ledger.to_str().expect("ledger"),
        "--active",
        "--deep",
        "--baseline-path",
        "/private",
        "--json",
    ];
    let probed = run_cli(
        &probe_args,
        root,
        &[
            ("FSECURITY_BASELINE_HEADER_NAME", "Authorization"),
            (
                "FSECURITY_BASELINE_HEADER_VALUE",
                &format!("Bearer {AUTH_TOKEN}"),
            ),
        ],
    );
    assert_cli_success("active deep probe", &probed);
    let probe_json = parse_stdout_json(&probed);
    let probe_modules = module_set(&probe_json);
    for expected in [
        "http-headers",
        "cookie-flags",
        "cors-reflection",
        "exposure-dotenv",
        "exposure-debug",
        "open-redirect",
        "method-tampering",
        "auth-baseline",
        "http-info-disclosure",
    ] {
        assert!(
            probe_modules.contains(&expected.to_string()),
            "probe missing {expected}: {probe_modules:?}"
        );
    }
    assert!(!probe_modules.contains(&"http-csp".to_string()));
    let probe_text = probe_json.to_string();
    assert!(
        !probe_text.contains(&fake_stripe),
        "raw secret leaked in probe output"
    );
    assert!(!probe_text.contains("super-secret-value-123"));
    assert!(
        !probe_text.contains(AUTH_TOKEN),
        "baseline auth header value leaked"
    );
    assert!(
        probe_text.contains("APP_SECRET=<redacted"),
        "dotenv keys must be redacted"
    );
    let surface = probe_json["report"]["surface"].as_array().expect("surface");
    assert!(
        surface.iter().any(|item| item["kind"] == "robots"),
        "robots.txt not discovered"
    );
    assert!(
        surface.iter().any(|item| item["kind"] == "security_txt"),
        "security.txt not discovered"
    );
    assert!(
        surface.iter().any(|item| item["kind"] == "exposure"),
        "exposure surface missing"
    );
    let checks = probe_json["report"]["checks_run"]
        .as_array()
        .expect("checks");
    for expected in [
        "http_headers",
        "cors_reflection",
        "active_exposures",
        "open_redirect",
        "method_policy",
        "auth_baseline",
    ] {
        assert!(
            checks.iter().any(|item| item == expected),
            "checks_run missing {expected}"
        );
    }
    // The CORS reflection check used the synthetic origin, never leaked.
    assert!(
        server
            .requests()
            .iter()
            .any(|req| req.starts_with("TRACE "))
    );
    assert!(
        server
            .requests()
            .iter()
            .any(|req| req.starts_with("OPTIONS "))
    );

    // A passive-mode probe with --active must fail closed even in scope.
    write_file(
        root,
        "scope-passive.toml",
        &scope_toml.replace("mode = \"active\"", "mode = \"passive\""),
    );
    let gate = run_cli(
        &[
            "probe",
            &server.url(),
            "--scope",
            "scope-passive.toml",
            "--ledger",
            ledger.to_str().expect("ledger"),
            "--active",
            "--json",
        ],
        root,
        &[],
    );
    assert_eq!(gate.status.code(), Some(2));
    assert_eq!(
        parse_stdout_json(&gate)["error"]["code"],
        "active_mode_required"
    );

    // ---- (d) deterministic Markdown, SARIF and HackerOne reports ----------
    let reports = root.join("reports");
    let md_one = reports.join("report-one.md");
    let md_two = reports.join("report-two.md");
    for out in [&md_one, &md_two] {
        let exported = run_cli(
            &[
                "report",
                "--ledger",
                ledger.to_str().expect("ledger"),
                "--format",
                "md",
                "--out",
                out.to_str().expect("out"),
                "--engagement",
                "loopback-e2e",
            ],
            root,
            &[],
        );
        assert_cli_success("markdown report", &exported);
    }
    let md_one_text = std::fs::read_to_string(&md_one).expect("md one");
    let md_two_text = std::fs::read_to_string(&md_two).expect("md two");
    assert_eq!(
        md_one_text, md_two_text,
        "Markdown export must be deterministic"
    );
    for needle in [
        "# loopback-e2e Security Assessment Report",
        "Exposed .env file",
        "Reflected CORS origin with credentials enabled",
        "## Observed Surface",
        "Proof SHA-256",
    ] {
        assert!(md_one_text.contains(needle), "markdown missing {needle}");
    }
    assert!(!md_one_text.contains(&fake_stripe));
    assert!(!md_one_text.contains(&fake_aws));
    assert!(!md_one_text.contains("super-secret-value-123"));
    assert!(!md_one_text.contains(AUTH_TOKEN));

    let sarif_path = reports.join("report.sarif");
    let exported = run_cli(
        &[
            "report",
            "--ledger",
            ledger.to_str().expect("ledger"),
            "--format",
            "sarif",
            "--out",
            sarif_path.to_str().expect("out"),
        ],
        root,
        &[],
    );
    assert_cli_success("sarif report", &exported);
    let sarif: Value = serde_json::from_str(&std::fs::read_to_string(&sarif_path).expect("sarif"))
        .expect("sarif json");
    assert_eq!(sarif["version"], "2.1.0");
    assert_eq!(sarif["runs"][0]["tool"]["driver"]["name"], "fsecurity");
    let results = sarif["runs"][0]["results"].as_array().expect("results");
    assert!(
        results.len() >= 15,
        "expected many SARIF results, got {}",
        results.len()
    );
    let rule_ids: Vec<&str> = results
        .iter()
        .filter_map(|result| result["ruleId"].as_str())
        .collect();
    for expected in [
        "exposure-dotenv",
        "cors-reflection",
        "open-redirect",
        "auth-baseline",
        "sink-sql-injection",
    ] {
        assert!(
            rule_ids.contains(&expected),
            "SARIF missing rule {expected}: {rule_ids:?}"
        );
    }
    assert!(results.iter().all(|result| {
        result["partialFingerprints"]["fsecurity/v1"]
            .as_str()
            .is_some_and(|value| value.len() == 64)
    }));
    assert!(
        !std::fs::read_to_string(&sarif_path)
            .expect("sarif")
            .contains(&fake_stripe)
    );

    let h1_path = reports.join("report-h1.md");
    let exported = run_cli(
        &[
            "report",
            "--ledger",
            ledger.to_str().expect("ledger"),
            "--format",
            "h1",
            "--out",
            h1_path.to_str().expect("out"),
            "--engagement",
            "loopback-e2e",
        ],
        root,
        &[],
    );
    assert_cli_success("h1 report", &exported);
    let h1 = std::fs::read_to_string(&h1_path).expect("h1");
    for needle in [
        "HackerOne-style Disclosure Drafts: loopback-e2e",
        "### Steps To Reproduce",
        "### Impact",
        "never submit automatically",
    ] {
        assert!(h1.contains(needle), "h1 missing {needle}");
    }
    assert!(!h1.contains(&fake_stripe));

    // ---- (e) CLI panel snapshots follow the shared wire contract ----------
    for (panel, kind) in [
        ("scope_guard_status", "status_ledger"),
        ("findings_table", "table"),
        ("attack_surface", "table"),
        ("report_actions", "action_bar"),
    ] {
        let panel_out = run_cli(
            &[
                "panel",
                "--panel",
                panel,
                "--workspace",
                root.to_str().expect("root"),
                "--scope",
                "scope.toml",
                "--ledger",
                ledger.to_str().expect("ledger"),
            ],
            root,
            &[],
        );
        assert_cli_success(&format!("panel {panel}"), &panel_out);
        let snapshot = parse_stdout_json(&panel_out);
        assert_eq!(snapshot["schema_version"], 1, "panel {panel}: {snapshot}");
        assert_eq!(snapshot["kind"], kind, "panel {panel}: {snapshot}");
        match panel {
            "scope_guard_status" => {
                assert_eq!(snapshot["badge"]["tone"], "ok", "{snapshot}");
                assert!(
                    snapshot["badge"]["label"]
                        .as_str()
                        .expect("label")
                        .contains("loopback-e2e")
                );
                assert!(snapshot["items"].as_array().expect("items").len() >= 5);
            }
            "findings_table" => {
                assert_eq!(snapshot["columns"].as_array().expect("columns").len(), 5);
                assert!(!snapshot["rows"].as_array().expect("rows").is_empty());
            }
            "attack_surface" => {
                assert_eq!(snapshot["columns"].as_array().expect("columns").len(), 5);
                assert!(!snapshot["rows"].as_array().expect("rows").is_empty());
            }
            "report_actions" => {
                let actions = snapshot["actions"].as_array().expect("actions");
                assert_eq!(actions.len(), 3);
                let commands: Vec<&str> = actions
                    .iter()
                    .filter_map(|action| action["command"].as_str())
                    .collect();
                assert_eq!(commands, vec!["export-md", "export-sarif", "export-h1"]);
                assert!(actions.iter().all(|action| action["args"] == json!([])));
            }
            _ => {}
        }
    }

    // ---- (f) real fsecurity-mcp stdio JSON-RPC session --------------------
    let mcp_ledger = root.join("state").join("mcp-ledger.sqlite");
    let mut rpc = McpClient::start(root, "scope.toml", &mcp_ledger);
    let init = rpc.request(
        "initialize",
        json!({
            "protocolVersion": "2026-07-28",
            "capabilities": {},
            "clientInfo": { "name": "fsecurity-e2e", "version": "0.1.0" }
        }),
    );
    assert_eq!(
        init["result"]["serverInfo"]["name"], "fsecurity-mcp",
        "{init}"
    );
    rpc.notify("notifications/initialized");
    let tools = rpc.request("tools/list", json!({}));
    let tool_names: Vec<&str> = tools["result"]["tools"]
        .as_array()
        .expect("tools")
        .iter()
        .filter_map(|tool| tool["name"].as_str())
        .collect();
    assert_eq!(
        tool_names,
        vec![
            "scope_status",
            "scope_validate",
            "audit_workspace",
            "scan_secrets",
            "probe_http_surface",
            "check_cors_headers",
            "external_tool",
            "record_finding",
            "list_findings",
            "export_report",
            "panel_snapshot",
        ]
    );

    let (is_error, status) = rpc.call("scope_status", json!({}));
    assert!(!is_error, "{status}");
    assert_eq!(status["ok"], true);
    assert_eq!(status["configured"], true);
    assert_eq!(status["engagement"], "loopback-e2e");
    assert_eq!(status["mode"], "active");

    let (is_error, validated) = rpc.call(
        "scope_validate",
        json!({ "url": "http://169.254.169.254/latest/meta-data/" }),
    );
    assert!(!is_error, "{validated}");
    assert_eq!(validated["allowed"], false);
    assert_eq!(validated["error"]["code"], "metadata_endpoint");

    let (is_error, denied) = rpc.call(
        "probe_http_surface",
        json!({ "url": "http://example.com/" }),
    );
    assert!(
        is_error,
        "out-of-scope MCP probe must fail closed: {denied}"
    );
    assert_eq!(denied["ok"], false);
    assert_eq!(denied["error"]["code"], "prefix_not_allowed");

    let (is_error, bridge_denied) = rpc.call(
        "external_tool",
        json!({ "tool": "trivy", "target": "vuln-workspace" }),
    );
    assert!(
        is_error,
        "external_tool must fail closed without allow_external_tools: {bridge_denied}"
    );
    assert_eq!(bridge_denied["ok"], false);
    assert_eq!(bridge_denied["error"]["code"], "external_tools_not_allowed");

    let (is_error, bridge_invalid) = rpc.call(
        "external_tool",
        json!({ "tool": "powershell", "target": "vuln-workspace" }),
    );
    assert!(
        is_error,
        "unknown bridge must fail closed: {bridge_invalid}"
    );
    assert_eq!(bridge_invalid["ok"], false);
    assert_eq!(bridge_invalid["error"]["code"], "invalid_arguments");

    let (is_error, audited) = rpc.call(
        "audit_workspace",
        json!({ "path": "vuln-workspace", "scan": "all" }),
    );
    assert!(!is_error, "{audited}");
    assert_eq!(audited["ok"], true);
    let mcp_audit_modules = module_set(&audited);
    assert!(
        mcp_audit_modules.contains(&"secret-aws-access-key".to_string()),
        "{mcp_audit_modules:?}"
    );
    assert!(mcp_audit_modules.contains(&"sink-sql-injection".to_string()));
    assert!(!audited.to_string().contains(&fake_aws));

    // Path confinement: auditing outside the workspace root must fail.
    let (is_error, escape) = rpc.call("audit_workspace", json!({ "path": "../" }));
    assert!(is_error, "{escape}");
    assert_eq!(
        escape["error"]["code"], "path_outside_workspace",
        "{escape}"
    );

    let (is_error, secrets) = rpc.call("scan_secrets", json!({ "path": "vuln-workspace" }));
    assert!(!is_error, "{secrets}");
    assert!(!secrets["findings"].as_array().expect("findings").is_empty());
    assert!(!secrets.to_string().contains(&fake_stripe));

    let (is_error, probed) = rpc.call(
        "probe_http_surface",
        json!({ "url": server.url(), "active": true, "deep": false }),
    );
    assert!(!is_error, "{probed}");
    let mcp_probe_modules = module_set(&probed);
    assert!(
        mcp_probe_modules.contains(&"cors-reflection".to_string()),
        "{mcp_probe_modules:?}"
    );
    assert!(mcp_probe_modules.contains(&"exposure-dotenv".to_string()));
    assert!(!probed.to_string().contains(&fake_stripe));

    let (is_error, cors) = rpc.call("check_cors_headers", json!({ "url": server.url() }));
    assert!(!is_error, "{cors}");
    let cors_titles: Vec<&str> = cors["report"]["findings"]
        .as_array()
        .expect("cors findings")
        .iter()
        .filter_map(|finding| finding["title"].as_str())
        .collect();
    assert!(
        cors_titles.contains(&"Reflected CORS origin with credentials enabled"),
        "{cors_titles:?}"
    );

    let (is_error, recorded) = rpc.call(
        "record_finding",
        json!({
            "title": "Manual verified disclosure",
            "severity": "high",
            "asset": server.url(),
            "description": "Operator-verified issue recorded through MCP.",
            "evidence": "GET /private returns 200 without authentication.",
            "remediation": "Enforce authentication on /private.",
            "module": "manual-review",
            "source": "manual",
            "cwe": "CWE-306"
        }),
    );
    assert!(!is_error, "{recorded}");
    assert_eq!(recorded["ok"], true);
    assert_eq!(recorded["created"], true);
    assert!(recorded["id"].as_str().expect("id").starts_with("FSEC-"));

    let (is_error, listed) = rpc.call("list_findings", json!({ "severity": "high", "limit": 100 }));
    assert!(!is_error, "{listed}");
    assert!(
        listed["findings"]
            .as_array()
            .expect("list")
            .iter()
            .any(|finding| finding["title"] == "Manual verified disclosure")
    );
    assert!(!listed.to_string().contains(&fake_stripe));

    let (is_error, exported) = rpc.call("export_report", json!({ "format": "sarif" }));
    assert!(!is_error, "{exported}");
    assert_eq!(exported["ok"], true);
    let report_rel = exported["path"].as_str().expect("path");
    assert!(
        report_rel.starts_with(".fsecurity/reports/"),
        "{report_rel}"
    );
    let report_path = root.join(report_rel);
    let report_bytes = std::fs::read(&report_path).expect("exported report exists");
    assert_eq!(
        report_bytes.len() as u64,
        exported["bytes"].as_u64().expect("bytes")
    );
    let exported_sarif: Value = serde_json::from_slice(&report_bytes).expect("exported sarif json");
    assert_eq!(exported_sarif["version"], "2.1.0");
    assert!(
        exported_sarif["runs"][0]["results"]
            .as_array()
            .expect("results")
            .len()
            >= 10
    );

    let (is_error, escape) = rpc.call(
        "export_report",
        json!({ "format": "md", "out": "../escape.md" }),
    );
    assert!(is_error, "{escape}");
    assert_eq!(
        escape["error"]["code"], "path_outside_workspace",
        "{escape}"
    );

    // A symlink planted inside the workspace must not redirect a report write
    // outside the workspace root.
    #[cfg(unix)]
    {
        let outside_target = root.join("outside-target.txt");
        std::fs::write(&outside_target, "untouched").expect("outside target");
        std::fs::create_dir_all(root.join("reports")).expect("reports dir");
        std::os::unix::fs::symlink(&outside_target, root.join("reports/link.md")).expect("symlink");
        let (is_error, symlink_escape) = rpc.call(
            "export_report",
            json!({ "format": "md", "out": "reports/link.md" }),
        );
        assert!(
            is_error,
            "symlink output must be rejected: {symlink_escape}"
        );
        assert_eq!(
            symlink_escape["error"]["code"], "path_outside_workspace",
            "{symlink_escape}"
        );
        assert_eq!(
            std::fs::read_to_string(&outside_target).expect("outside target"),
            "untouched",
            "symlink target must not be overwritten"
        );
    }

    let (is_error, panel) = rpc.call("panel_snapshot", json!({ "panel": "findings_table" }));
    assert!(!is_error, "{panel}");
    assert_eq!(panel["schema_version"], 1);
    assert_eq!(panel["kind"], "table");
    assert!(!panel["rows"].as_array().expect("rows").is_empty());
    let (is_error, badge) = rpc.call("panel_snapshot", json!({ "panel": "scope_guard_status" }));
    assert!(!is_error, "{badge}");
    assert_eq!(badge["kind"], "status_ledger");
    assert_eq!(badge["schema_version"], 1);
    let (is_error, actions) = rpc.call("panel_snapshot", json!({ "panel": "report_actions" }));
    assert!(!is_error, "{actions}");
    assert_eq!(actions["kind"], "action_bar");
    let encoded = actions.to_string();
    assert!(encoded.len() <= 256 * 1024);

    rpc.shutdown();
    println!(
        "loopback e2e ok: {} HTTP requests served, {} audit findings, {} probe findings, {} final messages",
        server.request_count(),
        audit_modules.len(),
        probe_modules.len(),
        actions["schema_version"]
    );
}
