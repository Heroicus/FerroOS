// SPDX-License-Identifier: GPL-2.0-only
//! `MSG_PEEK` zero-replay single-port TLS SNI / SSH / HTTP protocol multiplexer
//! and bounded-stack bidirectional TCP relay.

use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::os::raw::{c_int, c_void};
use std::os::unix::io::AsRawFd;
use std::ptr;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use ferro_sys::libc_ffi::{monotonic_ms, poll, pollfd, recvfrom, POLLERR, POLLHUP, POLLIN};

/// Identical on both Linux (aarch64/x86_64) and macOS.
const MSG_PEEK: c_int = 0x2;
/// Buffer size for `MSG_PEEK` protocol & TLS ClientHello inspection.
/// 2048 bytes covers both classic TLS ClientHello (~300–517 B) and modern PQ hybrid ClientHello.
const PEEK_BUF_LEN: usize = 2048;
const RELAY_BUF_LEN: usize = 8192;
const RELAY_THREAD_STACK_BYTES: usize = 64 * 1024;
const DEFAULT_RELAY_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const DEFAULT_RELAY_WRITE_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeekedProtocol {
    Tls { sni: Option<String> },
    Ssh,
    Http,
    Unknown,
}

/// Non-destructively peek initial protocol bytes from `stream` via `recv(..., MSG_PEEK)`
/// with a bounded `timeout`, leaving the kernel socket receive buffer 100% intact.
pub fn peek_stream(stream: &TcpStream, timeout: Duration) -> io::Result<Vec<u8>> {
    let fd = stream.as_raw_fd();
    let timeout_ms = timeout.as_millis().min(i32::MAX as u128) as u64;
    let deadline = monotonic_ms().saturating_add(timeout_ms);
    let mut buf = [0u8; PEEK_BUF_LEN];

    loop {
        let now = monotonic_ms();
        if now >= deadline && timeout_ms > 0 {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "peek_stream timed out",
            ));
        }
        let rem = if timeout_ms == 0 {
            0
        } else {
            deadline.saturating_sub(now).min(i32::MAX as u64) as c_int
        };
        let mut pfd = pollfd {
            fd,
            events: POLLIN,
            revents: 0,
        };
        let prc = unsafe { poll(&mut pfd, 1, rem) };
        if prc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if prc == 0 {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "peek_stream timed out",
            ));
        }
        if (pfd.revents & (POLLIN | POLLHUP | POLLERR)) == 0 {
            continue;
        }

        let n = unsafe {
            recvfrom(
                fd,
                buf.as_mut_ptr() as *mut c_void,
                buf.len(),
                MSG_PEEK,
                ptr::null_mut(),
                ptr::null_mut(),
            )
        };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            if err.kind() == io::ErrorKind::WouldBlock {
                continue;
            }
            return Err(err);
        }
        let n = n as usize;
        if n == 0 {
            return Ok(Vec::new());
        }

        // If a TLS ClientHello arrived fragmented across TCP segments and we don't yet have
        // the SNI extension, allow one brief grace window for the remainder to arrive in the
        // kernel buffer (MSG_PEEK leaves everything unread).
        if n >= 5 && buf[0] == 0x16 && buf[1] == 0x03 && buf[2] <= 0x04 {
            let rec_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
            let want = (5 + rec_len).min(buf.len());
            if n < want && parse_tls_client_hello_sni(&buf[..n]).is_none() {
                let grace_end = monotonic_ms().saturating_add(80).min(deadline);
                let mut cur_n = n;
                while cur_n < want && monotonic_ms() < grace_end {
                    thread::sleep(Duration::from_millis(5));
                    let m = unsafe {
                        recvfrom(
                            fd,
                            buf.as_mut_ptr() as *mut c_void,
                            buf.len(),
                            MSG_PEEK,
                            ptr::null_mut(),
                            ptr::null_mut(),
                        )
                    };
                    if m > cur_n as isize {
                        cur_n = m as usize;
                        if parse_tls_client_hello_sni(&buf[..cur_n]).is_some() {
                            break;
                        }
                    } else if m <= 0 {
                        break;
                    }
                }
                return Ok(buf[..cur_n].to_vec());
            }
        }

        return Ok(buf[..n].to_vec());
    }
}

/// Complete RFC 5246 / RFC 8446 bounds-checked TLS ClientHello SNI (`host_name`) extractor.
/// Zero panics on arbitrary or truncated network input.
pub fn parse_tls_client_hello_sni(buf: &[u8]) -> Option<String> {
    // TLS record header: type(1) + legacy_version(2) + length(2)
    if buf.len() < 9 {
        return None;
    }
    if buf[0] != 0x16 {
        return None;
    }
    if buf[1] != 0x03 || buf[2] > 0x04 {
        return None;
    }
    let rec_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    let rec_end = buf.len().min(5usize.saturating_add(rec_len));
    if rec_end < 9 {
        return None;
    }

    // Handshake header: msg_type(1) == ClientHello(0x01) + length(3)
    if buf[5] != 0x01 {
        return None;
    }
    let hs_len = ((buf[6] as usize) << 16) | ((buf[7] as usize) << 8) | (buf[8] as usize);
    let hs_end = rec_end.min(9usize.saturating_add(hs_len));
    let mut pos: usize = 9;

    // client_version(2) + random(32)
    if pos.checked_add(34)? > hs_end {
        return None;
    }
    pos += 34;

    // session_id: len(1) + bytes
    if pos >= hs_end {
        return None;
    }
    let sid_len = buf[pos] as usize;
    pos = pos.checked_add(1)?.checked_add(sid_len)?;
    if pos > hs_end {
        return None;
    }

    // cipher_suites: len(2) + bytes
    if pos.checked_add(2)? > hs_end {
        return None;
    }
    let cs_len = u16::from_be_bytes([buf[pos], buf[pos + 1]]) as usize;
    pos = pos.checked_add(2)?.checked_add(cs_len)?;
    if pos > hs_end {
        return None;
    }

    // compression_methods: len(1) + bytes
    if pos >= hs_end {
        return None;
    }
    let cm_len = buf[pos] as usize;
    pos = pos.checked_add(1)?.checked_add(cm_len)?;
    if pos > hs_end {
        return None;
    }

    // extensions: total_len(2) + sequence of (type(2), len(2), data)
    if pos.checked_add(2)? > hs_end {
        return None;
    }
    let ext_total = u16::from_be_bytes([buf[pos], buf[pos + 1]]) as usize;
    pos += 2;
    let ext_end = hs_end.min(pos.saturating_add(ext_total));

    while pos.checked_add(4).map(|e| e <= ext_end).unwrap_or(false) {
        let ext_type = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
        let ext_len = u16::from_be_bytes([buf[pos + 2], buf[pos + 3]]) as usize;
        pos += 4;
        let Some(next_pos) = pos.checked_add(ext_len) else {
            break;
        };
        if next_pos > ext_end {
            break;
        }
        if ext_type == 0x0000 {
            let ext = &buf[pos..next_pos];
            if ext.len() < 2 {
                return None;
            }
            let list_len = u16::from_be_bytes([ext[0], ext[1]]) as usize;
            let list_end = ext.len().min(2usize.saturating_add(list_len));
            let mut sp = 2usize;
            while sp.checked_add(3).map(|e| e <= list_end).unwrap_or(false) {
                let name_type = ext[sp];
                let name_len = u16::from_be_bytes([ext[sp + 1], ext[sp + 2]]) as usize;
                sp += 3;
                let Some(name_end) = sp.checked_add(name_len) else {
                    break;
                };
                if name_end > list_end {
                    break;
                }
                if name_type == 0x00 {
                    let raw_name = &ext[sp..name_end];
                    return validate_sni_hostname(raw_name);
                }
                sp = name_end;
            }
            return None;
        }
        pos = next_pos;
    }

    None
}

fn validate_sni_hostname(raw: &[u8]) -> Option<String> {
    if raw.is_empty() || raw.len() > 253 {
        return None;
    }
    let s = std::str::from_utf8(raw).ok()?;
    let trimmed = s.strip_suffix('.').unwrap_or(s);
    if trimmed.is_empty() || trimmed.len() > 253 {
        return None;
    }
    for label in trimmed.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return None;
        }
    }
    Some(trimmed.to_ascii_lowercase())
}

const HTTP_METHODS: &[&[u8]] = &[
    b"GET ",
    b"POST ",
    b"HEAD ",
    b"PUT ",
    b"DELETE ",
    b"OPTIONS ",
    b"PATCH ",
    b"CONNECT ",
];

/// Classify peeked initial bytes into TLS (with optional SNI), SSH, HTTP, or Unknown.
pub fn classify_peeked(buf: &[u8]) -> PeekedProtocol {
    if buf.len() >= 6
        && buf[0] == 0x16
        && buf[1] == 0x03
        && buf[2] <= 0x04
        && buf[5] == 0x01
    {
        return PeekedProtocol::Tls {
            sni: parse_tls_client_hello_sni(buf),
        };
    }
    if buf.starts_with(b"SSH-") {
        return PeekedProtocol::Ssh;
    }
    if HTTP_METHODS.iter().any(|m| buf.starts_with(m)) {
        return PeekedProtocol::Http;
    }
    PeekedProtocol::Unknown
}

/// Full-duplex bounded-stack bidirectional TCP relay with clean TCP half-close (`Shutdown::Write`)
/// and idle/write timeouts.
///
/// Callback `on_bytes(rx_from_client, tx_to_client)` is invoked incrementally as chunks transfer.
/// Returns `(total_rx_from_client, total_tx_to_client)`.
pub fn relay_bidirectional(
    client: TcpStream,
    upstream: TcpStream,
    on_bytes: impl Fn(u64, u64) + Send + Sync + 'static,
) -> io::Result<(u64, u64)> {
    let _ = client.set_read_timeout(Some(DEFAULT_RELAY_IDLE_TIMEOUT));
    let _ = client.set_write_timeout(Some(DEFAULT_RELAY_WRITE_TIMEOUT));
    let _ = upstream.set_read_timeout(Some(DEFAULT_RELAY_IDLE_TIMEOUT));
    let _ = upstream.set_write_timeout(Some(DEFAULT_RELAY_WRITE_TIMEOUT));

    let mut c_reader = client.try_clone()?;
    let mut c_writer = client;
    let mut u_reader = upstream.try_clone()?;
    let mut u_writer = upstream;

    let cb = Arc::new(on_bytes);
    let cb_down = cb.clone();

    let handle = thread::Builder::new()
        .name("fg-relay".to_string())
        .stack_size(RELAY_THREAD_STACK_BYTES)
        .spawn(move || -> io::Result<u64> {
            let mut total: u64 = 0;
            let mut buf = [0u8; RELAY_BUF_LEN];
            loop {
                match u_reader.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        if let Err(e) = c_writer.write_all(&buf[..n]) {
                            let _ = c_writer.shutdown(Shutdown::Write);
                            return Err(e);
                        }
                        total = total.saturating_add(n as u64);
                        cb_down(0, n as u64);
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => {
                        let _ = c_writer.shutdown(Shutdown::Write);
                        return Err(e);
                    }
                }
            }
            let _ = c_writer.shutdown(Shutdown::Write);
            Ok(total)
        })
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("relay spawn failed: {e}")))?;

    let mut rx_total: u64 = 0;
    let mut buf = [0u8; RELAY_BUF_LEN];
    let mut up_err: Option<io::Error> = None;
    loop {
        match c_reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if let Err(e) = u_writer.write_all(&buf[..n]) {
                    up_err = Some(e);
                    break;
                }
                rx_total = rx_total.saturating_add(n as u64);
                cb(n as u64, 0);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => {
                up_err = Some(e);
                break;
            }
        }
    }
    let _ = u_writer.shutdown(Shutdown::Write);

    let tx_total = match handle.join() {
        Ok(Ok(n)) => n,
        Ok(Err(e)) => {
            if rx_total == 0 && up_err.is_some() {
                return Err(e);
            }
            0
        }
        Err(_) => 0,
    };

    if let Some(e) = up_err {
        // Ignore benign timeouts/resets when traffic already flowed or peer closed cleanly.
        if rx_total == 0
            && tx_total == 0
            && !matches!(
                e.kind(),
                io::ErrorKind::TimedOut
                    | io::ErrorKind::WouldBlock
                    | io::ErrorKind::ConnectionReset
                    | io::ErrorKind::BrokenPipe
            )
        {
            return Err(e);
        }
    }

    Ok((rx_total, tx_total))
}

#[cfg(test)]
pub(crate) fn build_test_client_hello(sni: Option<&str>) -> Vec<u8> {
    let mut body = Vec::new();
    // client_version TLS 1.2
    body.extend_from_slice(&[0x03, 0x03]);
    // 32-byte random
    body.extend_from_slice(&[0xAA; 32]);
    // session_id (0 bytes)
    body.push(0x00);
    // cipher_suites (2 suites = 4 bytes)
    body.extend_from_slice(&[0x00, 0x04, 0x13, 0x01, 0xC0, 0x2F]);
    // compression_methods (1 byte = null)
    body.extend_from_slice(&[0x01, 0x00]);

    let mut exts = Vec::new();
    // Dummy supported_versions extension (0x002b) before SNI to test extension iteration.
    exts.extend_from_slice(&[0x00, 0x2B, 0x00, 0x03, 0x02, 0x03, 0x04]);
    if let Some(host) = sni {
        let hb = host.as_bytes();
        let list_len = (3 + hb.len()) as u16;
        let ext_len = (2 + list_len) as u16;
        exts.extend_from_slice(&0x0000u16.to_be_bytes());
        exts.extend_from_slice(&ext_len.to_be_bytes());
        exts.extend_from_slice(&list_len.to_be_bytes());
        exts.push(0x00); // host_name
        exts.extend_from_slice(&(hb.len() as u16).to_be_bytes());
        exts.extend_from_slice(hb);
    }
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    let hs_len = body.len();
    let mut hs = Vec::with_capacity(4 + hs_len);
    hs.push(0x01); // ClientHello
    hs.push(((hs_len >> 16) & 0xFF) as u8);
    hs.push(((hs_len >> 8) & 0xFF) as u8);
    hs.push((hs_len & 0xFF) as u8);
    hs.extend_from_slice(&body);

    let mut rec = Vec::with_capacity(5 + hs.len());
    rec.extend_from_slice(&[0x16, 0x03, 0x01]);
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicU64, Ordering};

    #[test]
    fn extracts_exact_and_wildcard_sni_from_client_hello() {
        let hello_exact = build_test_client_hello(Some("NAS.Example.COM"));
        assert_eq!(
            classify_peeked(&hello_exact),
            PeekedProtocol::Tls {
                sni: Some("nas.example.com".to_string())
            }
        );

        let hello_sub = build_test_client_hello(Some("app-1.wild.example.com"));
        assert_eq!(
            classify_peeked(&hello_sub),
            PeekedProtocol::Tls {
                sni: Some("app-1.wild.example.com".to_string())
            }
        );

        let hello_none = build_test_client_hello(None);
        assert_eq!(classify_peeked(&hello_none), PeekedProtocol::Tls { sni: None });
    }

    #[test]
    fn classifies_ssh_http_and_malformed_inputs_without_panicking() {
        assert_eq!(
            classify_peeked(b"SSH-2.0-OpenSSH_9.6\r\n"),
            PeekedProtocol::Ssh
        );
        for verb in [
            b"GET / HTTP/1.1\r\n".as_slice(),
            b"POST /api HTTP/1.1\r\n",
            b"HEAD / HTTP/1.1\r\n",
            b"PUT /x HTTP/1.1\r\n",
            b"DELETE /x HTTP/1.1\r\n",
            b"OPTIONS * HTTP/1.1\r\n",
            b"PATCH /x HTTP/1.1\r\n",
            b"CONNECT a:443 HTTP/1.1\r\n",
        ] {
            assert_eq!(classify_peeked(verb), PeekedProtocol::Http);
        }
        assert_eq!(classify_peeked(b""), PeekedProtocol::Unknown);
        assert_eq!(classify_peeked(b"\x00\x01\x02\x03"), PeekedProtocol::Unknown);
        // Truncated ClientHello must not panic.
        let full = build_test_client_hello(Some("safe.example.com"));
        for cut in 0..full.len() {
            let _ = parse_tls_client_hello_sni(&full[..cut]);
            let _ = classify_peeked(&full[..cut]);
        }
        // Invalid hostname in SNI must return None.
        let bad = build_test_client_hello(Some("bad host;rm -rf /"));
        assert_eq!(classify_peeked(&bad), PeekedProtocol::Tls { sni: None });
    }

    #[test]
    fn peek_stream_preserves_kernel_receive_buffer_and_relays_cleanly() {
        let srv = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = srv.local_addr().unwrap();

        let payload = build_test_client_hello(Some("peek.ferro.test"));
        let expected = payload.clone();

        let client_th = thread::spawn(move || {
            let mut c = TcpStream::connect(addr).unwrap();
            c.write_all(&payload).unwrap();
            let mut reply = [0u8; 4];
            c.read_exact(&mut reply).unwrap();
            assert_eq!(&reply, b"ACK!");
        });

        let (mut accepted, _) = srv.accept().unwrap();
        let peeked = peek_stream(&accepted, Duration::from_secs(2)).unwrap();
        assert_eq!(peeked, expected);
        assert_eq!(
            classify_peeked(&peeked),
            PeekedProtocol::Tls {
                sni: Some("peek.ferro.test".to_string())
            }
        );

        // Verify the bytes are still 100% unread in the kernel receive buffer!
        let mut actual = vec![0u8; expected.len()];
        accepted.read_exact(&mut actual).unwrap();
        assert_eq!(actual, expected);
        accepted.write_all(b"ACK!").unwrap();
        client_th.join().unwrap();
    }

    #[test]
    fn relay_bidirectional_transfers_full_duplex_and_counts_bytes() {
        let upstream_srv = TcpListener::bind("127.0.0.1:0").unwrap();
        let up_addr = upstream_srv.local_addr().unwrap();
        let up_th = thread::spawn(move || {
            let (mut s, _) = upstream_srv.accept().unwrap();
            let mut buf = Vec::new();
            s.read_to_end(&mut buf).unwrap();
            assert_eq!(&buf, b"SSH-2.0-OpenSSH_9.6\r\nhello-upstream");
            s.write_all(b"SSH-2.0-Dropbear_2024\r\n").unwrap();
        });

        let mux_srv = TcpListener::bind("127.0.0.1:0").unwrap();
        let mux_addr = mux_srv.local_addr().unwrap();

        let rx_seen = Arc::new(AtomicU64::new(0));
        let tx_seen = Arc::new(AtomicU64::new(0));
        let rx_cb = rx_seen.clone();
        let tx_cb = tx_seen.clone();

        let mux_th = thread::spawn(move || {
            let (cli, _) = mux_srv.accept().unwrap();
            let up = TcpStream::connect(up_addr).unwrap();
            relay_bidirectional(cli, up, move |r, t| {
                rx_cb.fetch_add(r, Ordering::Relaxed);
                tx_cb.fetch_add(t, Ordering::Relaxed);
            })
            .unwrap()
        });

        let mut cli = TcpStream::connect(mux_addr).unwrap();
        cli.write_all(b"SSH-2.0-OpenSSH_9.6\r\nhello-upstream")
            .unwrap();
        cli.shutdown(Shutdown::Write).unwrap();
        let mut got = Vec::new();
        cli.read_to_end(&mut got).unwrap();
        assert_eq!(&got, b"SSH-2.0-Dropbear_2024\r\n");

        let (rx, tx) = mux_th.join().unwrap();
        up_th.join().unwrap();
        assert_eq!(rx, 35);
        assert_eq!(tx, 23);
        assert_eq!(rx_seen.load(Ordering::Relaxed), 35);
        assert_eq!(tx_seen.load(Ordering::Relaxed), 23);
    }
}
