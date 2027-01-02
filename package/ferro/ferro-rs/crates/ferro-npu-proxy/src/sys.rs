// SPDX-License-Identifier: GPL-2.0-only
//! System utilities: sysroot path resolution, bounded-timeout command execution,
//! and testable `CmdRunner` / `Clock` abstractions.

use std::io::{self, Read, Write};
use std::os::raw::c_int;
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};

use ferro_sys::libc_ffi::{
    fcntl, poll, pollfd, EINTR, F_GETFL, F_SETFL, O_NONBLOCK, POLLERR, POLLHUP, POLLIN,
};

/// Return `true` when `root` targets the live host root filesystem (`"/"` or empty).
pub fn is_live_root(root: &Path) -> bool {
    root.as_os_str().is_empty() || root == Path::new("/")
}

/// Resolve an absolute path (`"/etc/npu-proxy/..."`) inside `root`.
pub fn resolve_root(root: &Path, abs_path: &str) -> PathBuf {
    if is_live_root(root) {
        PathBuf::from(abs_path)
    } else {
        root.join(abs_path.trim_start_matches('/'))
    }
}

/// Captured subprocess execution result.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CmdOutput {
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
}

/// Abstraction over external CLI invocations (`ip`, `nft`, init scripts).
pub trait CmdRunner: Send + Sync {
    fn run(&self, bin: &str, args: &[&str], timeout_ms: u64) -> Result<CmdOutput, String>;

    fn run_with_stdin(
        &self,
        bin: &str,
        args: &[&str],
        stdin_data: &str,
        timeout_ms: u64,
    ) -> Result<CmdOutput, String> {
        let _ = stdin_data;
        self.run(bin, args, timeout_ms)
    }
}

/// Monotonic millisecond clock abstraction for deterministic watchdog tests.
pub trait Clock: Send + Sync {
    fn now_ms(&self) -> u64;
}

/// Real monotonic clock backed by `ferro_sys::libc_ffi::monotonic_ms`.
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_ms(&self) -> u64 {
        ferro_sys::libc_ffi::monotonic_ms()
    }
}

fn set_pipe_nonblocking(fd: c_int) {
    unsafe {
        let flags = fcntl(fd, F_GETFL, 0);
        if flags >= 0 {
            let _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK);
        }
    }
}

fn drain_nonblocking(file: &mut std::process::ChildStdout, buf: &mut Vec<u8>) -> bool {
    let mut tmp = [0u8; 4096];
    loop {
        match file.read(&mut tmp) {
            Ok(0) => return true,
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return false,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return true,
        }
    }
}

fn drain_stderr_nonblocking(file: &mut std::process::ChildStderr, buf: &mut Vec<u8>) -> bool {
    let mut tmp = [0u8; 4096];
    loop {
        match file.read(&mut tmp) {
            Ok(0) => return true,
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return false,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return true,
        }
    }
}

/// Real subprocess runner with `LD_PRELOAD` stripped, concurrent pipe draining, and strict timeout.
pub struct RealCmdRunner;

impl RealCmdRunner {
    fn exec_inner(
        bin: &str,
        args: &[&str],
        stdin_data: Option<&str>,
        timeout_ms: u64,
    ) -> Result<CmdOutput, String> {
        let mut cmd = Command::new(bin);
        cmd.args(args)
            .env_remove("LD_PRELOAD")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if stdin_data.is_some() {
            cmd.stdin(Stdio::piped());
        } else {
            cmd.stdin(Stdio::null());
        }

        let mut child = cmd
            .spawn()
            .map_err(|e| format!("failed executing {bin}: {e}"))?;

        if let Some(data) = stdin_data {
            if let Some(mut stdin) = child.stdin.take() {
                let _ = stdin.write_all(data.as_bytes());
            }
        }

        let mut out_pipe = child.stdout.take();
        let mut err_pipe = child.stderr.take();
        if let Some(ref p) = out_pipe {
            set_pipe_nonblocking(p.as_raw_fd());
        }
        if let Some(ref p) = err_pipe {
            set_pipe_nonblocking(p.as_raw_fd());
        }

        let mut out_buf = Vec::new();
        let mut err_buf = Vec::new();
        let deadline = Instant::now() + Duration::from_millis(timeout_ms.max(100));

        loop {
            let mut pfds = [
                pollfd {
                    fd: out_pipe.as_ref().map(|p| p.as_raw_fd()).unwrap_or(-1),
                    events: POLLIN,
                    revents: 0,
                },
                pollfd {
                    fd: err_pipe.as_ref().map(|p| p.as_raw_fd()).unwrap_or(-1),
                    events: POLLIN,
                    revents: 0,
                },
            ];

            let now = Instant::now();
            if now >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("{bin} timed out after {timeout_ms}ms"));
            }
            let rem_ms = (deadline - now).as_millis().min(50) as c_int;

            if pfds[0].fd >= 0 || pfds[1].fd >= 0 {
                let rc = unsafe { poll(pfds.as_mut_ptr(), 2, rem_ms) };
                if rc < 0 && io::Error::last_os_error().raw_os_error() == Some(EINTR) {
                    continue;
                }
                if let Some(ref mut p) = out_pipe {
                    if (pfds[0].revents & (POLLIN | POLLHUP | POLLERR)) != 0
                        && drain_nonblocking(p, &mut out_buf)
                    {
                        out_pipe = None;
                    }
                }
                if let Some(ref mut p) = err_pipe {
                    if (pfds[1].revents & (POLLIN | POLLHUP | POLLERR)) != 0
                        && drain_stderr_nonblocking(p, &mut err_buf)
                    {
                        err_pipe = None;
                    }
                }
            } else {
                thread::sleep(Duration::from_millis(10));
            }

            if let Ok(Some(status)) = child.try_wait() {
                if let Some(ref mut p) = out_pipe {
                    let _ = drain_nonblocking(p, &mut out_buf);
                }
                if let Some(ref mut p) = err_pipe {
                    let _ = drain_stderr_nonblocking(p, &mut err_buf);
                }
                return Ok(CmdOutput {
                    code: status.code().unwrap_or(-1),
                    stdout: String::from_utf8_lossy(&out_buf).into_owned(),
                    stderr: String::from_utf8_lossy(&err_buf).into_owned(),
                });
            }
        }
    }
}

impl CmdRunner for RealCmdRunner {
    fn run(&self, bin: &str, args: &[&str], timeout_ms: u64) -> Result<CmdOutput, String> {
        Self::exec_inner(bin, args, None, timeout_ms)
    }

    fn run_with_stdin(
        &self,
        bin: &str,
        args: &[&str],
        stdin_data: &str,
        timeout_ms: u64,
    ) -> Result<CmdOutput, String> {
        Self::exec_inner(bin, args, Some(stdin_data), timeout_ms)
    }
}

/// Offline sysroot no-op runner used in isolated unit tests and non-live roots.
pub struct OfflineSysrootRunner {
    pub recorded: Mutex<Vec<(String, Vec<String>)>>,
}

impl OfflineSysrootRunner {
    pub fn new(_root: &Path) -> Self {
        Self {
            recorded: Mutex::new(Vec::new()),
        }
    }

    pub fn commands(&self) -> Vec<(String, Vec<String>)> {
        self.recorded
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
}

impl CmdRunner for OfflineSysrootRunner {
    fn run(&self, bin: &str, args: &[&str], _timeout_ms: u64) -> Result<CmdOutput, String> {
        self.recorded
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push((bin.to_string(), args.iter().map(|s| (*s).to_string()).collect()));
        if bin == "ip" && args.first() == Some(&"-4") && args.get(1) == Some(&"route") {
            return Ok(CmdOutput {
                code: 0,
                stdout: "default via 100.64.0.1 dev pppoe-wan proto static metric 10\n".to_string(),
                stderr: String::new(),
            });
        }
        if bin == "ip" && args.first() == Some(&"-6") && args.get(1) == Some(&"route") {
            return Ok(CmdOutput {
                code: 0,
                stdout: "default via fe80::1 dev pppoe-wan proto ra metric 256\n".to_string(),
                stderr: String::new(),
            });
        }
        if bin == "ip" && args.first() == Some(&"-4") && args.get(2) == Some(&"addr") {
            return Ok(CmdOutput {
                code: 0,
                stdout: "10: pppoe-wan    inet 100.64.10.2/32 scope global pppoe-wan\n".to_string(),
                stderr: String::new(),
            });
        }
        if bin == "ip" && args.first() == Some(&"-6") && args.get(2) == Some(&"addr") {
            return Ok(CmdOutput {
                code: 0,
                stdout: "10: pppoe-wan    inet6 240e:3b0:1234::2/64 scope global dynamic\n"
                    .to_string(),
                stderr: String::new(),
            });
        }
        Ok(CmdOutput {
            code: 0,
            stdout: String::new(),
            stderr: String::new(),
        })
    }
}
