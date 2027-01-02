// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Furkan Köykıran

//! Bounded subprocess execution without a shell.
//!
//! External security CLIs and dependency adapters run through
//! [`run_bounded`] or [`run_sandboxed_prepared`]: stdout and stderr are drained
//! with a hard byte cap and the child is killed when the wall-clock timeout
//! expires. No shell is ever involved. [`run_sandboxed_prepared`] additionally
//! clears inherited environment variables and points `HOME`, `XDG_*` and temp
//! directories at an ephemeral directory that is deleted as soon as the child
//! exits.

use std::io::Read;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

/// Output of a bounded command invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundedOutput {
    /// Process exit code when the process exited normally.
    pub exit_code: Option<i32>,
    /// Captured standard output (possibly truncated).
    pub stdout: String,
    /// Captured standard error (possibly truncated).
    pub stderr: String,
    /// Whether stdout exceeded the byte cap.
    pub stdout_truncated: bool,
    /// Whether stderr exceeded the byte cap.
    pub stderr_truncated: bool,
    /// Whether the process was killed after the timeout.
    pub timed_out: bool,
}

fn read_bounded<R: Read>(mut reader: R, cap: usize) -> (Vec<u8>, bool) {
    let mut output = Vec::new();
    let mut truncated = false;
    let mut buffer = [0u8; 4096];
    loop {
        match reader.read(&mut buffer) {
            Ok(0) => break,
            Ok(count) => {
                if output.len() < cap {
                    let take = (cap - output.len()).min(count);
                    output.extend_from_slice(&buffer[..take]);
                    if take < count {
                        truncated = true;
                    }
                } else {
                    truncated = true;
                }
            }
            Err(_) => break,
        }
    }
    (output, truncated)
}

fn spawn_reader<R: Read + Send + 'static>(
    pipe: Option<R>,
    cap: usize,
) -> mpsc::Receiver<(Vec<u8>, bool)> {
    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || {
        let result = match pipe {
            Some(reader) => read_bounded(reader, cap),
            None => (Vec::new(), false),
        };
        let _ = sender.send(result);
    });
    receiver
}

fn collect_output(
    mut child: Child,
    timeout: Duration,
    max_output: usize,
) -> Result<BoundedOutput, String> {
    let stdout_rx = spawn_reader(child.stdout.take(), max_output);
    let stderr_rx = spawn_reader(child.stderr.take(), max_output);
    let started = Instant::now();
    let mut timed_out = false;
    let exit_code = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status.code(),
            Ok(None) => {
                if started.elapsed() >= timeout {
                    timed_out = true;
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
    };
    let (stdout, stdout_truncated) = if timed_out {
        (Vec::new(), false)
    } else {
        stdout_rx
            .recv_timeout(Duration::from_secs(1))
            .unwrap_or_default()
    };
    let (stderr, stderr_truncated) = if timed_out {
        (Vec::new(), false)
    } else {
        stderr_rx
            .recv_timeout(Duration::from_secs(1))
            .unwrap_or_default()
    };
    Ok(BoundedOutput {
        exit_code,
        stdout: String::from_utf8_lossy(&stdout).into_owned(),
        stderr: String::from_utf8_lossy(&stderr).into_owned(),
        stdout_truncated,
        stderr_truncated,
        timed_out,
    })
}

/// Run `program` with `args` without a shell, bounded output and timeout.
///
/// # Errors
///
/// Returns an error string when the process cannot be spawned.
pub fn run_bounded(
    program: &Path,
    args: &[String],
    cwd: Option<&Path>,
    envs: &[(&str, &str)],
    timeout: Duration,
    max_output: usize,
) -> Result<BoundedOutput, String> {
    let mut command = Command::new(program);
    command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (key, value) in envs {
        command.env(key, value);
    }
    if let Some(dir) = cwd {
        command.current_dir(dir);
    }
    let child = command.spawn().map_err(|error| error.to_string())?;
    collect_output(child, timeout, max_output)
}

/// Run `program` in an ephemeral, environment-isolated sandbox without a shell.
///
/// Inherited environment variables are cleared except for the minimal OS keys
/// needed to launch a binary. `HOME`, `USERPROFILE`, `XDG_CONFIG_HOME`,
/// `XDG_CACHE_HOME`, `XDG_DATA_HOME`, `XDG_STATE_HOME`, `APPDATA`,
/// `LOCALAPPDATA`, `TMPDIR`, `TMP` and `TEMP` are pointed at a per-invocation
/// temporary directory that is removed when the child finishes. `extra_env`
/// is applied last. `cwd` fixes the working directory at `workspace_root` when
/// provided, otherwise at the ephemeral sandbox root. The `prepare` callback
/// receives the sandbox root directory before the child starts and can
/// populate isolated caches or configuration inside it.
///
/// # Errors
///
/// Returns an error string when the sandbox, staged files or process cannot be
/// created.
pub fn run_sandboxed_prepared<F>(
    program: &Path,
    args: &[String],
    workspace_root: Option<&Path>,
    extra_env: &[(&str, &str)],
    timeout: Duration,
    max_output: usize,
    prepare: F,
) -> Result<BoundedOutput, String>
where
    F: FnOnce(&Path) -> Result<(), String>,
{
    let sandbox = tempfile::Builder::new()
        .prefix("fsecurity-bridge-")
        .tempdir()
        .map_err(|error| format!("cannot create ephemeral sandbox: {error}"))?;
    let root = sandbox.path();
    for dir in ["config", "cache", "data", "state", "tmp"] {
        std::fs::create_dir(root.join(dir))
            .map_err(|error| format!("cannot initialize ephemeral sandbox: {error}"))?;
    }
    prepare(root)?;
    let env_dirs = [
        ("HOME", root.to_path_buf()),
        ("USERPROFILE", root.to_path_buf()),
        ("XDG_CONFIG_HOME", root.join("config")),
        ("XDG_CACHE_HOME", root.join("cache")),
        ("XDG_DATA_HOME", root.join("data")),
        ("XDG_STATE_HOME", root.join("state")),
        ("APPDATA", root.join("config")),
        ("LOCALAPPDATA", root.join("cache")),
        ("TMPDIR", root.join("tmp")),
        ("TMP", root.join("tmp")),
        ("TEMP", root.join("tmp")),
    ];
    let mut command = Command::new(program);
    command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env_clear();
    for key in ["PATH", "SystemRoot", "WINDIR", "PATHEXT", "COMSPEC", "TERM"] {
        if let Some(value) = std::env::var_os(key) {
            command.env(key, value);
        }
    }
    command.env("NO_COLOR", "1");
    for (key, value) in env_dirs {
        command.env(key, value);
    }
    for (key, value) in extra_env {
        command.env(key, value);
    }
    command.current_dir(workspace_root.unwrap_or(root));
    let child = command.spawn().map_err(|error| error.to_string())?;
    collect_output(child, timeout, max_output)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn captures_output_and_enforces_cap_and_timeout() {
        let script = Path::new("/bin/sh");
        let output = run_bounded(
            script,
            &["-c".to_string(), "printf 'hello'".to_string()],
            None,
            &[],
            Duration::from_secs(2),
            4,
        )
        .expect("spawn");
        assert_eq!(output.exit_code, Some(0));
        assert_eq!(output.stdout, "hell");
        assert!(output.stdout_truncated);
        assert!(!output.timed_out);

        let slow = run_bounded(
            script,
            &["-c".to_string(), "sleep 5".to_string()],
            None,
            &[],
            Duration::from_millis(150),
            1024,
        )
        .expect("spawn");
        assert!(slow.timed_out);
        assert_eq!(slow.exit_code, None);
    }

    #[test]
    fn sandbox_isolates_home_config_temp_and_inherited_env() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().expect("tempdir");
        let script = dir.path().join("print-env");
        std::fs::write(
            &script,
            "#!/bin/sh\nprintf 'HOME=%s\\nXDG_CONFIG_HOME=%s\\nXDG_CACHE_HOME=%s\\nTMPDIR=%s\\nNO_COLOR=%s\\nSEMGREP_SEND_METRICS=%s\\nCARGO_MANIFEST_DIR=%s\\nPWD=%s\\n' \"$HOME\" \"$XDG_CONFIG_HOME\" \"$XDG_CACHE_HOME\" \"$TMPDIR\" \"$NO_COLOR\" \"$SEMGREP_SEND_METRICS\" \"$CARGO_MANIFEST_DIR\" \"$PWD\"\n",
        )
        .expect("script");
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        let output = run_sandboxed_prepared(
            &script,
            &[],
            Some(dir.path()),
            &[("SEMGREP_SEND_METRICS", "off")],
            Duration::from_secs(2),
            4096,
            |_| Ok(()),
        )
        .expect("sandboxed spawn");
        assert_eq!(output.exit_code, Some(0));
        let values: std::collections::HashMap<&str, &str> = output
            .stdout
            .lines()
            .filter_map(|line| line.split_once('='))
            .collect();
        let home = values["HOME"];
        assert!(home.contains("fsecurity-bridge-"), "{home}");
        assert_eq!(values["XDG_CONFIG_HOME"], format!("{home}/config"));
        assert_eq!(values["XDG_CACHE_HOME"], format!("{home}/cache"));
        assert_eq!(values["TMPDIR"], format!("{home}/tmp"));
        assert_eq!(values["NO_COLOR"], "1");
        assert_eq!(values["SEMGREP_SEND_METRICS"], "off");
        assert_eq!(values["CARGO_MANIFEST_DIR"], "");
        assert_eq!(
            std::fs::canonicalize(values["PWD"]).expect("cwd"),
            std::fs::canonicalize(dir.path()).expect("workspace")
        );
        assert!(
            !Path::new(home).exists(),
            "ephemeral sandbox must be removed"
        );
    }
}
