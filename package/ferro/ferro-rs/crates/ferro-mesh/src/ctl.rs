// SPDX-License-Identifier: GPL-2.0-only
//! Cross-platform ZMesh CLI (`zmesh-ctl`) over Unix Domain Socket JSON-RPC 2.0.
//!
//! 100% command & wire parity with `zmesh_ctl_main.c`.

use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::time::Duration;

use ferro_sys::json::JsonWriter;

use crate::ipc::IPC_MAX_RESP;
use crate::ir::{parse_mac, ZMESH_VERSION_STR};

pub const ZMESH_DEFAULT_SOCK_PATH: &str = "/var/run/zmesh/zmeshd.sock";

const CTL_USAGE: &str = "Usage: zmesh-ctl [--sock PATH] <status|dashboard|roam-status|modules|reload-modules|nodes|frames [AL_MAC]|sync [SSID|AL_MAC]|pair [start|stop]|node-action AL_MAC ACTION [EXTRA_JSON]|adopt HOST [--proto PROTO] [--user USER] [--pass PASS] [--port PORT] [--mac AL_MAC] [PROFILE]|roam STA_MAC [DST_BSSID]|--version>\n";

#[derive(Debug, PartialEq, Eq)]
pub enum CtlAction {
    Print(String),
    Rpc { sock: String, payload: String },
}

/// Parses `zmesh-ctl` CLI arguments into either a direct print action or a JSON-RPC payload.
pub fn parse_ctl_args(args: &[String]) -> Result<CtlAction, String> {
    let mut sock = ZMESH_DEFAULT_SOCK_PATH.to_string();
    let mut argi = 1usize;

    if argi + 1 < args.len() && args[argi] == "--sock" {
        sock = args[argi + 1].clone();
        argi += 2;
    }

    if argi >= args.len() || args[argi] == "--help" || args[argi] == "-h" {
        return Ok(CtlAction::Print(CTL_USAGE.to_string()));
    }

    let cmd = args[argi].as_str();
    match cmd {
        "--version" => Ok(CtlAction::Print(format!("zmesh-ctl {ZMESH_VERSION_STR}\n"))),
        "status" => Ok(CtlAction::Rpc {
            sock,
            payload: "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"zmesh.status\"}\n".to_string(),
        }),
        "dashboard" => Ok(CtlAction::Rpc {
            sock,
            payload: "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"zmesh.dashboard\"}\n".to_string(),
        }),
        "roam-status" => Ok(CtlAction::Rpc {
            sock,
            payload: "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"zmesh.roam.status\"}\n"
                .to_string(),
        }),
        "modules" => Ok(CtlAction::Rpc {
            sock,
            payload: "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"zmesh.modules.list\"}\n"
                .to_string(),
        }),
        "reload-modules" => Ok(CtlAction::Rpc {
            sock,
            payload: "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"zmesh.modules.reload\"}\n"
                .to_string(),
        }),
        "nodes" => Ok(CtlAction::Rpc {
            sock,
            payload: "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"zmesh.nodes.list\"}\n".to_string(),
        }),
        "frames" => {
            if let Some(mac) = args.get(argi + 1).filter(|s| !s.is_empty()) {
                let mut w = JsonWriter::with_capacity(128);
                w.begin_obj();
                w.kv_str("jsonrpc", "2.0");
                w.kv_i64("id", 1);
                w.kv_str("method", "zmesh.debug.frames");
                w.key("params");
                w.begin_obj();
                w.kv_str("al_mac", mac);
                w.end_obj();
                w.end_obj();
                let mut payload = w.into_string();
                payload.push('\n');
                Ok(CtlAction::Rpc { sock, payload })
            } else {
                Ok(CtlAction::Rpc {
                    sock,
                    payload: "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"zmesh.debug.frames\"}\n"
                        .to_string(),
                })
            }
        }
        "sync" => {
            let arg = args.get(argi + 1).map(String::as_str).unwrap_or("");
            let key = if parse_mac(arg).is_some() {
                "al_mac"
            } else {
                "ssid"
            };
            let mut w = JsonWriter::with_capacity(128);
            w.begin_obj();
            w.kv_str("jsonrpc", "2.0");
            w.kv_i64("id", 1);
            w.kv_str("method", "zmesh.sync");
            w.key("params");
            w.begin_obj();
            w.kv_str(key, arg);
            w.end_obj();
            w.end_obj();
            let mut payload = w.into_string();
            payload.push('\n');
            Ok(CtlAction::Rpc { sock, payload })
        }
        "adopt" if argi + 1 < args.len() => {
            let host = args[argi + 1].as_str();
            let mut prof = "";
            let mut proto = "";
            let mut user = "";
            let mut pass = "";
            let mut al_mac = "";
            let mut port: i64 = 0;

            let mut k = argi + 2;
            while k < args.len() {
                match args[k].as_str() {
                    "--proto" if k + 1 < args.len() => {
                        k += 1;
                        proto = args[k].as_str();
                    }
                    "--user" if k + 1 < args.len() => {
                        k += 1;
                        user = args[k].as_str();
                    }
                    "--pass" if k + 1 < args.len() => {
                        k += 1;
                        pass = args[k].as_str();
                    }
                    "--mac" if k + 1 < args.len() => {
                        k += 1;
                        al_mac = args[k].as_str();
                    }
                    "--port" if k + 1 < args.len() => {
                        k += 1;
                        port = args[k].parse::<i64>().unwrap_or(0);
                    }
                    other => {
                        if prof.is_empty() {
                            prof = other;
                        }
                    }
                }
                k += 1;
            }

            let mut w = JsonWriter::with_capacity(256);
            w.begin_obj();
            w.kv_str("jsonrpc", "2.0");
            w.kv_i64("id", 1);
            w.kv_str("method", "zmesh.nodes.adopt");
            w.key("params");
            w.begin_obj();
            w.kv_str("host", host);
            w.kv_str("profile", prof);
            w.kv_str("proto", proto);
            w.kv_str("username", user);
            w.kv_str("password", pass);
            w.kv_str("al_mac", al_mac);
            w.kv_i64("port", port);
            w.end_obj();
            w.end_obj();
            let mut payload = w.into_string();
            payload.push('\n');
            Ok(CtlAction::Rpc { sock, payload })
        }
        "pair" => {
            let act = args.get(argi + 1).map(String::as_str).unwrap_or("start");
            let mut w = JsonWriter::with_capacity(128);
            w.begin_obj();
            w.kv_str("jsonrpc", "2.0");
            w.kv_i64("id", 1);
            w.kv_str("method", "zmesh.pair");
            w.key("params");
            w.begin_obj();
            w.kv_str("action", act);
            w.end_obj();
            w.end_obj();
            let mut payload = w.into_string();
            payload.push('\n');
            Ok(CtlAction::Rpc { sock, payload })
        }
        "node-action" if argi + 2 < args.len() => {
            let al_mac = args[argi + 1].as_str();
            let action = args[argi + 2].as_str();
            let extra = args
                .get(argi + 3)
                .map(|s| strip_extra_json_braces(s))
                .unwrap_or("");

            let mut w = JsonWriter::with_capacity(256);
            w.begin_obj();
            w.kv_str("jsonrpc", "2.0");
            w.kv_i64("id", 1);
            w.kv_str("method", "zmesh.node.action");
            w.key("params");
            w.begin_obj();
            w.kv_str("al_mac", al_mac);
            w.kv_str("action", action);
            let mut s = w.into_string();
            if !extra.is_empty() {
                s.push(',');
                s.push_str(extra);
            }
            s.push_str("}}\n");
            Ok(CtlAction::Rpc { sock, payload: s })
        }
        "roam" if argi + 1 < args.len() => {
            let sta = args[argi + 1].as_str();
            let bssid = args.get(argi + 2).map(String::as_str).unwrap_or("");
            let mut w = JsonWriter::with_capacity(160);
            w.begin_obj();
            w.kv_str("jsonrpc", "2.0");
            w.kv_i64("id", 1);
            w.kv_str("method", "zmesh.roam.trigger");
            w.key("params");
            w.begin_obj();
            w.kv_str("sta_mac", sta);
            w.kv_str("dst_bssid", bssid);
            w.end_obj();
            w.end_obj();
            let mut payload = w.into_string();
            payload.push('\n');
            Ok(CtlAction::Rpc { sock, payload })
        }
        other => Err(format!("zmesh-ctl: unknown command '{other}'")),
    }
}

fn strip_extra_json_braces(raw: &str) -> &str {
    let mut s = raw.trim();
    if s.len() >= 2 && s.starts_with('{') && s.ends_with('}') {
        s = s[1..s.len() - 1].trim();
    }
    s
}

/// Sends a single newline-terminated JSON-RPC 2.0 request to `sock_path` and streams the reply to `out`.
pub fn send_rpc_to_writer<W: Write>(
    sock_path: &str,
    payload: &str,
    out: &mut W,
) -> Result<(), (i32, String)> {
    let mut stream = UnixStream::connect(sock_path)
        .map_err(|e| (2, format!("zmesh-ctl: connect {sock_path} failed: {e}")))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    stream
        .write_all(payload.as_bytes())
        .map_err(|e| (3, format!("zmesh-ctl: write error: {e}")))?;

    let mut chunk = [0u8; 8192];
    let mut written = 0usize;
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                let slice = &chunk[..n];
                let _ = out.write_all(slice);
                written += n;
                if slice.contains(&b'\n') || written >= IPC_MAX_RESP * 4 {
                    break;
                }
            }
            Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    let _ = out.flush();
    Ok(())
}

/// Entrypoint for `zmesh-ctl` multicall applet.
pub fn run_ctl(args: &[String]) -> i32 {
    match parse_ctl_args(args) {
        Ok(CtlAction::Print(msg)) => {
            print!("{msg}");
            0
        }
        Ok(CtlAction::Rpc { sock, payload }) => {
            let stdout = io::stdout();
            let mut lock = stdout.lock();
            match send_rpc_to_writer(&sock, &payload, &mut lock) {
                Ok(()) => 0,
                Err((code, msg)) => {
                    eprintln!("{msg}");
                    code
                }
            }
        }
        Err(err) => {
            eprintln!("{err}");
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::thread;

    use ferro_common::json::JsonValue;

    use crate::controller::MeshController;
    use crate::ipc::IpcServer;

    fn sv(xs: &[&str]) -> Vec<String> {
        xs.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn ctl_help_version_and_unknown_command() {
        assert_eq!(run_ctl(&sv(&["zmesh-ctl", "--help"])), 0);
        assert_eq!(run_ctl(&sv(&["zmesh-ctl", "-h"])), 0);
        assert_eq!(run_ctl(&sv(&["zmesh-ctl", "--version"])), 0);
        assert_eq!(run_ctl(&sv(&["zmesh-ctl", "no-such-cmd"])), 1);

        let v = parse_ctl_args(&sv(&["zmesh-ctl", "--version"])).unwrap();
        assert_eq!(v, CtlAction::Print(format!("zmesh-ctl {ZMESH_VERSION_STR}\n")));
    }

    #[test]
    fn ctl_builds_valid_jsonrpc_for_all_subcommands() {
        // sync distinguishes MAC vs SSID
        let CtlAction::Rpc { payload, .. } =
            parse_ctl_args(&sv(&["zmesh-ctl", "sync", "aa:bb:cc:dd:ee:ff"])).unwrap()
        else {
            panic!("expected rpc");
        };
        let v = JsonValue::parse(payload.trim()).unwrap();
        assert_eq!(v.get_str("method"), Some("zmesh.sync"));
        assert_eq!(
            v.get("params").and_then(|p| p.get_str("al_mac")),
            Some("aa:bb:cc:dd:ee:ff")
        );

        let CtlAction::Rpc { payload, .. } =
            parse_ctl_args(&sv(&["zmesh-ctl", "sync", "FerroHome"])).unwrap()
        else {
            panic!("expected rpc");
        };
        let v = JsonValue::parse(payload.trim()).unwrap();
        assert_eq!(
            v.get("params").and_then(|p| p.get_str("ssid")),
            Some("FerroHome")
        );

        // node-action splices EXTRA_JSON with outer braces stripped
        let CtlAction::Rpc { payload, .. } = parse_ctl_args(&sv(&[
            "zmesh-ctl",
            "node-action",
            "02:5a:4d:00:00:01",
            "led",
            " { \"enable\": true } ",
        ]))
        .unwrap() else {
            panic!("expected rpc");
        };
        let v = JsonValue::parse(payload.trim()).unwrap();
        assert_eq!(v.get_str("method"), Some("zmesh.node.action"));
        let p = v.get("params").unwrap();
        assert_eq!(p.get_str("al_mac"), Some("02:5a:4d:00:00:01"));
        assert_eq!(p.get_str("action"), Some("led"));
        assert_eq!(p.get_bool("enable"), Some(true));

        // adopt flags
        let CtlAction::Rpc { payload, sock } = parse_ctl_args(&sv(&[
            "zmesh-ctl",
            "--sock",
            "/tmp/custom.sock",
            "adopt",
            "192.168.1.50",
            "--proto",
            "owrt_ubus",
            "--user",
            "root",
            "--pass",
            "pw",
            "--port",
            "80",
            "--mac",
            "02:5a:4d:00:00:09",
            "generic-owrt",
        ]))
        .unwrap() else {
            panic!("expected rpc");
        };
        assert_eq!(sock, "/tmp/custom.sock");
        let v = JsonValue::parse(payload.trim()).unwrap();
        let p = v.get("params").unwrap();
        assert_eq!(p.get_str("host"), Some("192.168.1.50"));
        assert_eq!(p.get_str("proto"), Some("owrt_ubus"));
        assert_eq!(p.get_str("profile"), Some("generic-owrt"));
        assert_eq!(p.get_i64("port"), Some(80));
    }

    #[test]
    fn ctl_end_to_end_unix_socket_roundtrip() {
        let sock_path = std::env::temp_dir().join(format!(
            "ferro-mesh-ctl-e2e-{}.sock",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&sock_path);

        let srv = IpcServer::bind(&sock_path).unwrap();
        let done = Arc::new(AtomicBool::new(false));
        let done_bg = Arc::clone(&done);
        let handle = thread::spawn(move || {
            let mut ctrl = MeshController::new(PathBuf::from("/nonexistent-ferro-ctl-test"));
            ctrl.state.intent.ssid = "FerroCtlTest".into();
            while !done_bg.load(Ordering::Relaxed) {
                srv.accept_and_serve(&mut ctrl);
                thread::sleep(Duration::from_millis(5));
            }
        });

        let mut out = Vec::new();
        let CtlAction::Rpc { sock, payload } = parse_ctl_args(&sv(&[
            "zmesh-ctl",
            "--sock",
            &sock_path.display().to_string(),
            "status",
        ]))
        .unwrap() else {
            panic!("expected rpc");
        };
        send_rpc_to_writer(&sock, &payload, &mut out).unwrap();
        let resp = String::from_utf8(out).unwrap();
        let v = JsonValue::parse(resp.trim()).unwrap();
        assert_eq!(
            v.get("result").and_then(|r| r.get_str("ssid")),
            Some("FerroCtlTest")
        );

        let mut out2 = Vec::new();
        let CtlAction::Rpc { sock, payload } = parse_ctl_args(&sv(&[
            "zmesh-ctl",
            "--sock",
            &sock_path.display().to_string(),
            "modules",
        ]))
        .unwrap() else {
            panic!("expected rpc");
        };
        send_rpc_to_writer(&sock, &payload, &mut out2).unwrap();
        let resp2 = String::from_utf8(out2).unwrap();
        let v2 = JsonValue::parse(resp2.trim()).unwrap();
        assert!(v2
            .get("result")
            .and_then(|r| r.get_array("modules"))
            .is_some());

        done.store(true, Ordering::Relaxed);
        let _ = handle.join();
        let _ = std::fs::remove_file(&sock_path);
    }
}
