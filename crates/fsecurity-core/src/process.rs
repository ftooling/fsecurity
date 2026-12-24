// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Furkan Köykıran

//! Bounded subprocess execution without a shell.
//!
//! External security CLIs and dependency adapters run through
//! [`run_bounded`]: stdout and stderr are drained with a hard byte cap and the
// child is killed when the wall-clock timeout expires. No shell is ever
//! involved.

use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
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
    /// Whether reader threads were abandoned before finishing, so output may
    /// have been lost.
    pub readers_abandoned: bool,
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
    let mut child = command.spawn().map_err(|error| error.to_string())?;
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

    // After the child has exited (or been killed), wait for the reader threads
    // to finish draining the OS pipe buffers so no stdout/stderr evidence is
    // silently discarded. A generous bound tied to max_output keeps the join
    // bounded while allowing large outputs to drain. If the bound expires,
    // record readers_abandoned so callers know output may have been lost.
    let reader_timeout = Duration::from_millis(100)
        .saturating_mul(max_output.saturating_div(1024).max(1) as u32)
        .max(Duration::from_secs(5));
    let mut readers_abandoned = false;

    let (stdout, stdout_truncated) = match stdout_rx.recv_timeout(reader_timeout) {
        Ok(result) => result,
        Err(mpsc::RecvTimeoutError::Timeout) => {
            readers_abandoned = true;
            (Vec::new(), false)
        }
        Err(mpsc::RecvTimeoutError::Disconnected) => (Vec::new(), false),
    };
    let (stderr, stderr_truncated) = match stderr_rx.recv_timeout(reader_timeout) {
        Ok(result) => result,
        Err(mpsc::RecvTimeoutError::Timeout) => {
            readers_abandoned = true;
            (Vec::new(), false)
        }
        Err(mpsc::RecvTimeoutError::Disconnected) => (Vec::new(), false),
    };

    Ok(BoundedOutput {
        exit_code,
        stdout: String::from_utf8_lossy(&stdout).into_owned(),
        stderr: String::from_utf8_lossy(&stderr).into_owned(),
        stdout_truncated,
        stderr_truncated,
        timed_out,
        readers_abandoned,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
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

    #[cfg(unix)]
    #[test]
    fn timeout_preserves_partial_output_and_flags_abandonment() {
        let script = Path::new("/bin/sh");
        // Produce more output than max_output so the reader thread is still
        // draining when the timeout kills the child.
        let output = run_bounded(
            script,
            &[
                "-c".to_string(),
                "for i in $(seq 1 1000); do printf 'aaaaaaaaaa'; done".to_string(),
            ],
            None,
            &[],
            Duration::from_millis(50),
            64,
        )
        .expect("spawn");

        assert!(output.timed_out);
        assert_eq!(output.exit_code, None);
        // Partial output must be preserved, not silently discarded.
        assert!(!output.stdout.is_empty(), "stdout must not be empty on timeout");
        assert!(output.stdout.len() <= 64, "stdout must respect the byte cap");
        // Truncation reflects the byte cap, not a lost join.
        assert!(output.stdout_truncated);
        // readers_abandoned is only true if the generous join bound expired.
        if output.readers_abandoned {
            assert!(!output.stdout.is_empty(), "abandoned readers must not lose partial output");
        }
    }
}
