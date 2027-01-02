// SPDX-License-Identifier: GPL-2.0-only
//! Pure-Rust RFC 8555 ACME v2 DNS-01 client & `uhttpd` HTTPS auto-wire.
//!
//! Security & portability invariants:
//! - Zero external crates.io dependencies (`std` + `ferro-common` + `zte-sys` only).
//! - Zero shell-interpreter spawns: invokes `/usr/bin/openssl`, `/usr/bin/curl --config -`,
//!   and `/etc/init.d/uhttpd` directly with explicit argv.
//! - Account & domain private keys are strictly created with mode `0600` via atomic writes.
//! - DNS-01 TXT records are ALWAYS cleaned up via an RAII `Drop` guard, even on failure.

use std::fs;
use std::io::Write;
use std::net::UdpSocket;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU16, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use ferro_common::atomic_io::{ensure_dir, write_atomic};
use ferro_common::flock::FileLock;
use ferro_common::json::JsonValue;
use ferro_common::sha256::sha256_bytes;
use ferro_common::tx::{is_live_openwrt_root, realtime_sec, resolve_sysroot_path};
use ferro_common::uci::UciPackage;
use ferro_sys::libc_ffi::{kill, SIGHUP};

use crate::config::{is_valid_domain_pattern, AcmeConfig, GateConfig};
use crate::dns_providers::{
    self, base64url_encode, utc_ymd_hms_to_unix, CurlTransport, DnsCreds, HttpRequest,
    HttpResponse, HttpTransport,
};

const OPENSSL_BIN: &str = "/usr/bin/openssl";
const UHTTPD_INIT_BIN: &str = "/etc/init.d/uhttpd";
const DEFAULT_DNS_RESOLVERS: &[&str] = &["223.5.5.5:53", "1.1.1.1:53"];
const DEFAULT_PROPAGATION_TIMEOUT: Duration = Duration::from_secs(90);
const DEFAULT_PROPAGATION_POLL: Duration = Duration::from_secs(5);
const MAX_ORDER_POLLS: usize = 30;
const ORDER_POLL_INTERVAL: Duration = Duration::from_secs(2);

static DNS_TX_SEQ: AtomicU16 = AtomicU16::new(0x4100);

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AcmeIssueReport {
    pub ok: bool,
    pub id: String,
    pub expires_at: u64,
    pub message: String,
}

// ============================================================================
// Pure-Rust ASN.1 DER Parsers (P-256 SPKI & ECDSA Signature -> Raw JWS ES256)
// ============================================================================

fn der_read_tlv<'a>(input: &'a [u8], expected_tag: u8) -> Result<(&'a [u8], &'a [u8]), String> {
    if input.len() < 2 {
        return Err("truncated ASN.1 DER element".to_string());
    }
    if input[0] != expected_tag {
        return Err(format!(
            "ASN.1 DER tag mismatch: expected 0x{expected_tag:02x}, got 0x{:02x}",
            input[0]
        ));
    }
    let first_len = input[1];
    let (len, hdr_len) = if first_len < 0x80 {
        (first_len as usize, 2usize)
    } else {
        let num_bytes = (first_len & 0x7f) as usize;
        if num_bytes == 0 || num_bytes > 4 || input.len() < 2 + num_bytes {
            return Err("invalid ASN.1 DER long-form length".to_string());
        }
        let mut l = 0usize;
        for &b in &input[2..2 + num_bytes] {
            l = (l << 8) | (b as usize);
        }
        (l, 2 + num_bytes)
    };

    let end = hdr_len
        .checked_add(len)
        .ok_or_else(|| "ASN.1 DER length overflow".to_string())?;
    if end > input.len() {
        return Err("ASN.1 DER value exceeds buffer".to_string());
    }
    Ok((&input[hdr_len..end], &input[end..]))
}

/// Extract uncompressed P-256 public key coordinates `(X, Y)` from SubjectPublicKeyInfo DER
/// produced by `openssl ec -pubout -outform DER`.
pub fn extract_p256_xy_from_spki_der(der: &[u8]) -> Result<([u8; 32], [u8; 32]), String> {
    let (seq_body, trailing) = der_read_tlv(der, 0x30)?;
    if !trailing.is_empty() {
        return Err("trailing bytes after SPKI SEQUENCE".to_string());
    }
    let (_alg_id, after_alg) = der_read_tlv(seq_body, 0x30)?;
    let (bit_str, after_bs) = der_read_tlv(after_alg, 0x03)?;
    if !after_bs.is_empty() {
        return Err("trailing bytes after SPKI BIT STRING".to_string());
    }
    // 1 byte unused-bits (0x00) + 1 byte uncompressed marker (0x04) + 32-byte X + 32-byte Y
    if bit_str.len() != 66 || bit_str[0] != 0x00 || bit_str[1] != 0x04 {
        return Err(format!(
            "unexpected P-256 SPKI BIT STRING format (len={})",
            bit_str.len()
        ));
    }
    let mut x = [0u8; 32];
    let mut y = [0u8; 32];
    x.copy_from_slice(&bit_str[2..34]);
    y.copy_from_slice(&bit_str[34..66]);
    Ok((x, y))
}

fn copy_der_int_be_32(int_bytes: &[u8], dst: &mut [u8; 32]) -> Result<(), String> {
    if int_bytes.is_empty() {
        return Err("empty ASN.1 INTEGER in ECDSA signature".to_string());
    }
    // Strip ASN.1 sign-extension leading zero bytes
    let mut trimmed = int_bytes;
    while trimmed.len() > 1 && trimmed[0] == 0x00 {
        trimmed = &trimmed[1..];
    }
    if trimmed.len() > 32 {
        return Err(format!(
            "ECDSA P-256 integer exceeds 32 bytes (got {})",
            trimmed.len()
        ));
    }
    dst.fill(0);
    let offset = 32 - trimmed.len();
    dst[offset..].copy_from_slice(trimmed);
    Ok(())
}

/// Convert ASN.1 DER ECDSA signature (`SEQUENCE { INTEGER r, INTEGER s }`)
/// into fixed 64-byte raw `R(32) || S(32)` required by RFC 7515 JWS ES256.
pub fn der_ecdsa_sig_to_raw_p256(der: &[u8]) -> Result<[u8; 64], String> {
    let (seq_body, trailing) = der_read_tlv(der, 0x30)?;
    if !trailing.is_empty() {
        return Err("trailing bytes after ECDSA DER SEQUENCE".to_string());
    }
    let (r_bytes, after_r) = der_read_tlv(seq_body, 0x02)?;
    let (s_bytes, after_s) = der_read_tlv(after_r, 0x02)?;
    if !after_s.is_empty() {
        return Err("trailing bytes after ECDSA DER INTEGER s".to_string());
    }

    let mut r = [0u8; 32];
    let mut s = [0u8; 32];
    copy_der_int_be_32(r_bytes, &mut r)?;
    copy_der_int_be_32(s_bytes, &mut s)?;

    let mut raw = [0u8; 64];
    raw[..32].copy_from_slice(&r);
    raw[32..].copy_from_slice(&s);
    Ok(raw)
}

// ============================================================================
// RFC 7638 JWK Thumbprint, RFC 8555 DNS-01 Digest & ES256 JWS Builder
// ============================================================================

/// Canonical RFC 7638 P-256 JWK JSON (lexicographically ordered keys, zero whitespace).
pub fn canonical_ec_jwk(x: &[u8; 32], y: &[u8; 32]) -> String {
    let x_b64 = base64url_encode(x);
    let y_b64 = base64url_encode(y);
    format!(r#"{{"crv":"P-256","kty":"EC","x":"{x_b64}","y":"{y_b64}"}}"#)
}

/// RFC 7638 JWK SHA-256 thumbprint (`base64url(sha256(canonical_jwk))`).
pub fn jwk_thumbprint(x: &[u8; 32], y: &[u8; 32]) -> String {
    let jwk = canonical_ec_jwk(x, y);
    base64url_encode(&sha256_bytes(jwk.as_bytes()))
}

/// RFC 8555 Section 8.4 DNS-01 TXT value: `base64url(sha256(token + "." + thumbprint))`.
pub fn dns01_txt_value(token: &str, thumbprint: &str) -> String {
    let key_auth = format!("{token}.{thumbprint}");
    base64url_encode(&sha256_bytes(key_auth.as_bytes()))
}

/// Build an RFC 7515 flattened JWS JSON body using a pluggable ES256 DER signer closure.
pub fn build_jws_es256<F>(
    url: &str,
    nonce: &str,
    kid: Option<&str>,
    jwk_xy: Option<(&[u8; 32], &[u8; 32])>,
    payload: Option<&str>,
    sign_der: F,
) -> Result<String, String>
where
    F: FnOnce(&[u8]) -> Result<Vec<u8>, String>,
{
    let protected_val = match (kid, jwk_xy) {
        (Some(k), _) => JsonValue::Object(vec![
            ("alg".to_string(), JsonValue::Str("ES256".to_string())),
            ("kid".to_string(), JsonValue::Str(k.to_string())),
            ("nonce".to_string(), JsonValue::Str(nonce.to_string())),
            ("url".to_string(), JsonValue::Str(url.to_string())),
        ]),
        (None, Some((x, y))) => JsonValue::Object(vec![
            ("alg".to_string(), JsonValue::Str("ES256".to_string())),
            (
                "jwk".to_string(),
                JsonValue::Object(vec![
                    ("crv".to_string(), JsonValue::Str("P-256".to_string())),
                    ("kty".to_string(), JsonValue::Str("EC".to_string())),
                    ("x".to_string(), JsonValue::Str(base64url_encode(x))),
                    ("y".to_string(), JsonValue::Str(base64url_encode(y))),
                ]),
            ),
            ("nonce".to_string(), JsonValue::Str(nonce.to_string())),
            ("url".to_string(), JsonValue::Str(url.to_string())),
        ]),
        (None, None) => return Err("JWS requires either kid or jwk".to_string()),
    };

    let protected_b64 = base64url_encode(protected_val.to_json_string().as_bytes());
    let payload_b64 = match payload {
        Some(p) => base64url_encode(p.as_bytes()),
        None => String::new(), // POST-as-GET (RFC 8555 Section 6.3)
    };
    let signing_input = format!("{protected_b64}.{payload_b64}");
    let sig_der = sign_der(signing_input.as_bytes())?;
    let sig_raw = der_ecdsa_sig_to_raw_p256(&sig_der)?;
    let sig_b64 = base64url_encode(&sig_raw);

    let jws = JsonValue::Object(vec![
        ("protected".to_string(), JsonValue::Str(protected_b64)),
        ("payload".to_string(), JsonValue::Str(payload_b64)),
        ("signature".to_string(), JsonValue::Str(sig_b64)),
    ]);
    Ok(jws.to_json_string())
}

// ============================================================================
// Pure-Rust RFC 1035 UDP DNS TXT Query/Response Codec & Propagation Check
// ============================================================================

/// Encode an RFC 1035 standard recursive UDP DNS query for `QTYPE=TXT (16), QCLASS=IN (1)`.
pub fn build_dns_txt_query(tx_id: u16, fqdn: &str) -> Result<Vec<u8>, String> {
    let clean = fqdn.trim().trim_end_matches('.');
    if clean.is_empty() || clean.len() > 253 {
        return Err(format!("invalid DNS query domain '{fqdn}'"));
    }

    let mut pkt = Vec::with_capacity(32 + clean.len());
    pkt.extend_from_slice(&tx_id.to_be_bytes());
    pkt.extend_from_slice(&0x0100u16.to_be_bytes()); // Standard query, RD=1
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT=0
    pkt.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT=0

    for label in clean.split('.') {
        let bytes = label.as_bytes();
        if bytes.is_empty() || bytes.len() > 63 {
            return Err(format!("invalid DNS label '{label}' in '{fqdn}'"));
        }
        pkt.push(bytes.len() as u8);
        pkt.extend_from_slice(bytes);
    }
    pkt.push(0x00); // root terminator
    pkt.extend_from_slice(&16u16.to_be_bytes()); // QTYPE = TXT
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QCLASS = IN
    Ok(pkt)
}

fn skip_dns_name(pkt: &[u8], mut offset: usize) -> Result<usize, String> {
    let mut jumps = 0usize;
    loop {
        if offset >= pkt.len() {
            return Err("truncated DNS name".to_string());
        }
        let b = pkt[offset];
        if b == 0 {
            return Ok(offset + 1);
        }
        if (b & 0xC0) == 0xC0 {
            if offset + 1 >= pkt.len() {
                return Err("truncated DNS compression pointer".to_string());
            }
            return Ok(offset + 2);
        }
        if (b & 0xC0) != 0 {
            return Err(format!("invalid DNS label prefix 0x{b:02x}"));
        }
        offset += 1 + (b as usize);
        jumps += 1;
        if jumps > 128 {
            return Err("DNS name label limit exceeded".to_string());
        }
    }
}

/// Decode an RFC 1035 DNS response packet and extract all `IN TXT` answer strings.
pub fn parse_dns_txt_response(pkt: &[u8], expected_tx_id: u16) -> Result<Vec<String>, String> {
    if pkt.len() < 12 {
        return Err("DNS response shorter than 12-byte header".to_string());
    }
    let tx_id = u16::from_be_bytes([pkt[0], pkt[1]]);
    if tx_id != expected_tx_id {
        return Err(format!(
            "DNS response tx_id mismatch: expected 0x{expected_tx_id:04x}, got 0x{tx_id:04x}"
        ));
    }
    let flags = u16::from_be_bytes([pkt[2], pkt[3]]);
    if (flags & 0x8000) == 0 {
        return Err("DNS packet is not a response (QR=0)".to_string());
    }
    let rcode = flags & 0x000f;
    if rcode == 3 {
        // NXDOMAIN -> no TXT records yet
        return Ok(Vec::new());
    }
    if rcode != 0 {
        return Err(format!("DNS error RCODE={rcode}"));
    }

    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;

    let mut pos = 12usize;
    for _ in 0..qdcount {
        pos = skip_dns_name(pkt, pos)?;
        if pos + 4 > pkt.len() {
            return Err("truncated DNS question entry".to_string());
        }
        pos += 4; // QTYPE + QCLASS
    }

    let mut txts = Vec::new();
    for _ in 0..ancount {
        pos = skip_dns_name(pkt, pos)?;
        if pos + 10 > pkt.len() {
            return Err("truncated DNS answer header".to_string());
        }
        let rtype = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
        let rclass = u16::from_be_bytes([pkt[pos + 2], pkt[pos + 3]]);
        let rdlen = u16::from_be_bytes([pkt[pos + 8], pkt[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > pkt.len() {
            return Err("truncated DNS answer RDATA".to_string());
        }
        let rdata = &pkt[pos..pos + rdlen];
        pos += rdlen;

        if rtype == 16 && rclass == 1 {
            let mut rpos = 0usize;
            let mut combined = String::new();
            while rpos < rdata.len() {
                let slen = rdata[rpos] as usize;
                rpos += 1;
                if rpos + slen > rdata.len() {
                    return Err("truncated DNS TXT character-string".to_string());
                }
                combined.push_str(&String::from_utf8_lossy(&rdata[rpos..rpos + slen]));
                rpos += slen;
            }
            txts.push(combined);
        }
    }
    Ok(txts)
}

/// Query UDP DNS resolvers directly using RFC 1035 TXT packets (zero external tools).
pub fn query_dns_txt_udp(
    fqdn: &str,
    resolvers: &[&str],
    timeout: Duration,
) -> Result<Vec<String>, String> {
    let mut last_err = "no DNS resolvers provided".to_string();
    for &resolver in resolvers {
        let tx_id = DNS_TX_SEQ.fetch_add(1, Ordering::Relaxed);
        let query = build_dns_txt_query(tx_id, fqdn)?;
        let bind_addr = if resolver.starts_with('[') {
            "[::]:0"
        } else {
            "0.0.0.0:0"
        };
        let sock = match UdpSocket::bind(bind_addr) {
            Ok(s) => s,
            Err(e) => {
                last_err = format!("UDP bind failed: {e}");
                continue;
            }
        };
        let _ = sock.set_read_timeout(Some(timeout));
        let _ = sock.set_write_timeout(Some(timeout));

        if let Err(e) = sock.send_to(&query, resolver) {
            last_err = format!("DNS send to {resolver} failed: {e}");
            continue;
        }
        let mut buf = [0u8; 2048];
        match sock.recv_from(&mut buf) {
            Ok((n, _)) => match parse_dns_txt_response(&buf[..n], tx_id) {
                Ok(records) => return Ok(records),
                Err(e) => last_err = format!("DNS parse from {resolver} failed: {e}"),
            },
            Err(e) => last_err = format!("DNS recv from {resolver} timed out/failed: {e}"),
        }
    }
    Err(last_err)
}

/// Poll public UDP DNS resolvers until `expected_value` propagates for `fqdn`.
pub fn wait_for_dns_txt_propagation(
    fqdn: &str,
    expected_value: &str,
    resolvers: &[&str],
    max_wait: Duration,
    poll_interval: Duration,
) -> Result<(), String> {
    let deadline = Instant::now() + max_wait;
    loop {
        if let Ok(records) = query_dns_txt_udp(fqdn, resolvers, Duration::from_secs(3)) {
            if records.iter().any(|r| r == expected_value) {
                return Ok(());
            }
        }
        let now = Instant::now();
        if now >= deadline {
            return Err(format!(
                "DNS-01 TXT record for '{fqdn}' did not propagate within {}s",
                max_wait.as_secs()
            ));
        }
        let remain = deadline.saturating_duration_since(now);
        thread::sleep(poll_interval.min(remain));
    }
}

// ============================================================================
// OpenSSL P-256 Key, CSR, Signing & Certificate Expiry Helpers (Zero Shell)
// ============================================================================

fn ensure_p256_account_key(key_path: &Path) -> Result<(), String> {
    if key_path.is_file() {
        return Ok(());
    }
    if let Some(parent) = key_path.parent() {
        ensure_dir(parent, 0o700)
            .map_err(|e| format!("failed creating account key dir {}: {e}", parent.display()))?;
    }
    let key_pem = generate_p256_key_pem()?;
    write_atomic(key_path, &key_pem, 0o600)
        .map_err(|e| format!("failed writing account key {}: {e}", key_path.display()))?;
    Ok(())
}

fn generate_p256_key_pem() -> Result<Vec<u8>, String> {
    let output = Command::new(OPENSSL_BIN)
        .args(["ecparam", "-name", "prime256v1", "-genkey", "-noout"])
        .env_remove("LD_PRELOAD")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| format!("failed spawning {OPENSSL_BIN}: {e}"))?;

    if !output.status.success() {
        let err = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(format!("openssl ecparam failed: {err}"));
    }
    let pem_str = String::from_utf8_lossy(&output.stdout);
    if !pem_str.contains("PRIVATE KEY-----") {
        return Err("openssl ecparam did not return PEM private key".to_string());
    }
    Ok(output.stdout)
}

fn extract_p256_xy_from_key_file(key_path: &Path) -> Result<([u8; 32], [u8; 32]), String> {
    let output = Command::new(OPENSSL_BIN)
        .args([
            "ec",
            "-in",
            key_path
                .to_str()
                .ok_or_else(|| "non-UTF8 key path".to_string())?,
            "-pubout",
            "-outform",
            "DER",
        ])
        .env_remove("LD_PRELOAD")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| format!("failed spawning {OPENSSL_BIN} ec: {e}"))?;

    if !output.status.success() {
        let err = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(format!("openssl ec -pubout failed: {err}"));
    }
    extract_p256_xy_from_spki_der(&output.stdout)
}

fn openssl_sign_es256_der(key_path: &Path, input: &[u8]) -> Result<Vec<u8>, String> {
    let mut child = Command::new(OPENSSL_BIN)
        .args([
            "dgst",
            "-sha256",
            "-sign",
            key_path
                .to_str()
                .ok_or_else(|| "non-UTF8 key path".to_string())?,
        ])
        .env_remove("LD_PRELOAD")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed spawning {OPENSSL_BIN} dgst: {e}"))?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(input)
            .map_err(|e| format!("failed writing signing input to openssl: {e}"))?;
    }
    let output = child
        .wait_with_output()
        .map_err(|e| format!("openssl dgst failed: {e}"))?;
    if !output.status.success() {
        let err = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(format!("openssl dgst -sign failed: {err}"));
    }
    Ok(output.stdout)
}

struct TempFileGuard(PathBuf);
impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

/// Generate a fresh P-256 domain key PEM and matching DER CSR covering all `domains`.
fn generate_domain_key_and_csr(
    work_dir: &Path,
    domains: &[String],
) -> Result<(Vec<u8>, Vec<u8>), String> {
    if domains.is_empty() {
        return Err("at least one domain is required for CSR".to_string());
    }
    let mut san_entries = Vec::with_capacity(domains.len());
    for d in domains {
        let clean = d.trim().to_ascii_lowercase();
        if clean == "*" || !is_valid_domain_pattern(&clean) {
            return Err(format!("invalid ACME domain '{d}'"));
        }
        san_entries.push(format!("DNS:{clean}"));
    }
    let cn = domains[0]
        .trim()
        .to_ascii_lowercase()
        .trim_start_matches("*.")
        .to_string();

    ensure_dir(work_dir, 0o700)
        .map_err(|e| format!("failed creating cert dir {}: {e}", work_dir.display()))?;

    let key_pem = generate_p256_key_pem()?;
    let tmp_key_path = work_dir.join(format!(".privkey.{}.tmp", std::process::id()));
    let tmp_cnf_path = work_dir.join(format!(".csr.{}.cnf", std::process::id()));
    write_atomic(&tmp_key_path, &key_pem, 0o600)
        .map_err(|e| format!("failed writing temp domain key: {e}"))?;
    let _key_guard = TempFileGuard(tmp_key_path.clone());

    let cnf = format!(
        "[req]\ndistinguished_name=dn\nreq_extensions=san\nprompt=no\n\
         [dn]\nCN={cn}\n\
         [san]\nsubjectAltName={}\n",
        san_entries.join(",")
    );
    write_atomic(&tmp_cnf_path, cnf.as_bytes(), 0o600)
        .map_err(|e| format!("failed writing temp CSR config: {e}"))?;
    let _cnf_guard = TempFileGuard(tmp_cnf_path.clone());

    let output = Command::new(OPENSSL_BIN)
        .args([
            "req",
            "-new",
            "-sha256",
            "-key",
            tmp_key_path
                .to_str()
                .ok_or_else(|| "non-UTF8 temp key path".to_string())?,
            "-config",
            tmp_cnf_path
                .to_str()
                .ok_or_else(|| "non-UTF8 temp cnf path".to_string())?,
            "-outform",
            "DER",
        ])
        .env_remove("LD_PRELOAD")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| format!("failed spawning {OPENSSL_BIN} req: {e}"))?;

    if !output.status.success() {
        let err = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(format!("openssl req CSR generation failed: {err}"));
    }
    if output.stdout.is_empty() {
        return Err("openssl req returned empty DER CSR".to_string());
    }
    Ok((key_pem, output.stdout))
}

/// Parse OpenSSL `notAfter=Mar 31 05:34:44 2027 GMT` string into Unix epoch seconds.
pub fn parse_openssl_not_after(line: &str) -> Option<u64> {
    let raw = line.trim().strip_prefix("notAfter=").unwrap_or(line.trim());
    let parts: Vec<&str> = raw.split_ascii_whitespace().collect();
    if parts.len() < 4 {
        return None;
    }
    let month = match parts[0] {
        "Jan" => 1,
        "Feb" => 2,
        "Mar" => 3,
        "Apr" => 4,
        "May" => 5,
        "Jun" => 6,
        "Jul" => 7,
        "Aug" => 8,
        "Sep" => 9,
        "Oct" => 10,
        "Nov" => 11,
        "Dec" => 12,
        _ => return None,
    };
    let day: u32 = parts[1].parse().ok()?;
    let hms: Vec<&str> = parts[2].split(':').collect();
    if hms.len() != 3 {
        return None;
    }
    let hour: u32 = hms[0].parse().ok()?;
    let min: u32 = hms[1].parse().ok()?;
    let sec: u32 = hms[2].parse().ok()?;
    let year: i32 = parts[3].parse().ok()?;
    utc_ymd_hms_to_unix(year, month, day, hour, min, sec)
}

fn read_cert_expires_at(cert_path: &Path) -> Option<u64> {
    let output = Command::new(OPENSSL_BIN)
        .args(["x509", "-in", cert_path.to_str()?, "-enddate", "-noout"])
        .env_remove("LD_PRELOAD")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    text.lines().find_map(parse_openssl_not_after)
}

// ============================================================================
// RAII DNS-01 Cleanup Guard (ALWAYS deletes TXT records on Drop!)
// ============================================================================

struct DnsChallengeCleanupGuard<'a> {
    creds: &'a DnsCreds,
    transport: &'a dyn HttpTransport,
    records: Vec<(String, String)>,
}

impl<'a> DnsChallengeCleanupGuard<'a> {
    fn new(creds: &'a DnsCreds, transport: &'a dyn HttpTransport) -> Self {
        Self {
            creds,
            transport,
            records: Vec::new(),
        }
    }

    fn track(&mut self, fqdn: String, value: String) {
        self.records.push((fqdn, value));
    }
}

impl Drop for DnsChallengeCleanupGuard<'_> {
    fn drop(&mut self) {
        for (fqdn, value) in &self.records {
            let _ = dns_providers::delete_txt_record_with(self.creds, fqdn, value, self.transport);
        }
    }
}

// ============================================================================
// RFC 8555 ACME v2 State Machine
// ============================================================================

struct AcmeSession<'a> {
    transport: &'a dyn HttpTransport,
    acct_key_path: PathBuf,
    x: [u8; 32],
    y: [u8; 32],
    nonce: String,
    new_nonce_url: String,
    kid: Option<String>,
}

impl<'a> AcmeSession<'a> {
    fn fetch_nonce(&mut self) -> Result<(), String> {
        let req = HttpRequest {
            method: "HEAD".to_string(),
            url: self.new_nonce_url.clone(),
            headers: Vec::new(),
            body: None,
        };
        let resp = self.transport.send(&req)?;
        if let Some(n) = resp.header("Replay-Nonce") {
            self.nonce = n.to_string();
            return Ok(());
        }
        Err(format!(
            "ACME newNonce did not return Replay-Nonce (HTTP {})",
            resp.status
        ))
    }

    fn post_jws(
        &mut self,
        url: &str,
        payload: Option<&str>,
        accept: Option<&str>,
    ) -> Result<HttpResponse, String> {
        for attempt in 0..2 {
            if self.nonce.is_empty() {
                self.fetch_nonce()?;
            }
            let nonce = self.nonce.clone();
            let key_path = self.acct_key_path.clone();
            let body = build_jws_es256(
                url,
                &nonce,
                self.kid.as_deref(),
                if self.kid.is_none() {
                    Some((&self.x, &self.y))
                } else {
                    None
                },
                payload,
                |signing_input| openssl_sign_es256_der(&key_path, signing_input),
            )?;

            let mut headers = vec![(
                "Content-Type".to_string(),
                "application/jose+json".to_string(),
            )];
            if let Some(acc) = accept {
                headers.push(("Accept".to_string(), acc.to_string()));
            }
            let req = HttpRequest {
                method: "POST".to_string(),
                url: url.to_string(),
                headers,
                body: Some(body),
            };
            let resp = self.transport.send(&req)?;
            if let Some(next_nonce) = resp.header("Replay-Nonce") {
                self.nonce = next_nonce.to_string();
            } else {
                self.nonce.clear();
            }

            // RFC 8555 Section 6.5: retry once on badNonce
            if resp.status == 400
                && attempt == 0
                && resp.body.contains("urn:ietf:params:acme:error:badNonce")
            {
                continue;
            }
            return Ok(resp);
        }
        Err("ACME request failed after badNonce retry".to_string())
    }
}

fn acme_error_detail(resp: &HttpResponse) -> String {
    if let Ok(v) = JsonValue::parse(&resp.body) {
        let typ = v.get_str("type").unwrap_or("acme_error");
        let detail = v.get_str("detail").unwrap_or(&resp.body);
        return format!("HTTP {} [{typ}]: {detail}", resp.status);
    }
    format!("HTTP {}: {}", resp.status, resp.body.trim())
}

struct AcmeExecOptions<'a> {
    acme_transport: &'a dyn HttpTransport,
    dns_transport: &'a dyn HttpTransport,
    dns_resolvers: Option<&'a [&'a str]>,
    propagation_timeout: Duration,
    propagation_poll: Duration,
    order_poll_interval: Duration,
}

fn issue_cert_core(
    acme: &AcmeConfig,
    certs_dir_logical: &str,
    sysroot: Option<&Path>,
    opts: &AcmeExecOptions<'_>,
) -> Result<(u64, PathBuf, PathBuf), String> {
    if acme.domains.is_empty() {
        return Err(format!("acme '{}' has no domains configured", acme.id));
    }
    for d in &acme.domains {
        let clean = d.trim();
        if clean == "*" || !is_valid_domain_pattern(clean) {
            return Err(format!("acme '{}' invalid domain '{d}'", acme.id));
        }
    }

    let creds = dns_providers::resolve_credentials(
        &acme.dns_provider,
        &acme.ddns_section,
        &acme.api_id,
        &acme.api_secret,
        &acme.zone,
        sysroot,
    )?;

    let certs_root = resolve_sysroot_path(sysroot, certs_dir_logical);
    let acct_key_path = certs_root
        .join("_accounts")
        .join(format!("{}.key", acme.ca.as_str()));
    ensure_p256_account_key(&acct_key_path)?;
    let (x, y) = extract_p256_xy_from_key_file(&acct_key_path)?;
    let thumbprint = jwk_thumbprint(&x, &y);

    // 1. GET ACME directory
    let dir_resp = opts.acme_transport.send(&HttpRequest {
        method: "GET".to_string(),
        url: acme.ca.directory_url().to_string(),
        headers: Vec::new(),
        body: None,
    })?;
    if !(200..300).contains(&dir_resp.status) {
        return Err(format!(
            "ACME directory fetch failed: {}",
            acme_error_detail(&dir_resp)
        ));
    }
    let dir_json = JsonValue::parse(&dir_resp.body)
        .map_err(|e| format!("ACME directory invalid JSON: {e}"))?;
    let new_nonce_url = dir_json
        .get_str("newNonce")
        .ok_or_else(|| "ACME directory missing newNonce".to_string())?
        .to_string();
    let new_account_url = dir_json
        .get_str("newAccount")
        .ok_or_else(|| "ACME directory missing newAccount".to_string())?
        .to_string();
    let new_order_url = dir_json
        .get_str("newOrder")
        .ok_or_else(|| "ACME directory missing newOrder".to_string())?
        .to_string();

    let mut session = AcmeSession {
        transport: opts.acme_transport,
        acct_key_path,
        x,
        y,
        nonce: String::new(),
        new_nonce_url,
        kid: None,
    };

    // 2. HEAD newNonce
    session.fetch_nonce()?;

    // 3. POST newAccount
    let mut acct_fields = vec![("termsOfServiceAgreed".to_string(), JsonValue::Bool(true))];
    if !acme.email.trim().is_empty() {
        acct_fields.push((
            "contact".to_string(),
            JsonValue::Array(vec![JsonValue::Str(format!(
                "mailto:{}",
                acme.email.trim()
            ))]),
        ));
    }
    let acct_payload = JsonValue::Object(acct_fields).to_json_string();
    let acct_resp = session.post_jws(&new_account_url, Some(&acct_payload), None)?;
    if !(200..300).contains(&acct_resp.status) {
        return Err(format!(
            "ACME newAccount failed: {}",
            acme_error_detail(&acct_resp)
        ));
    }
    let kid = acct_resp
        .header("Location")
        .ok_or_else(|| "ACME newAccount missing Location (kid) header".to_string())?
        .to_string();
    session.kid = Some(kid);

    // 4. POST newOrder (deduplicate & lowercase domains)
    let mut norm_domains: Vec<String> = Vec::with_capacity(acme.domains.len());
    for d in &acme.domains {
        let clean = d.trim().to_ascii_lowercase();
        if !norm_domains.contains(&clean) {
            norm_domains.push(clean);
        }
    }
    let idents: Vec<JsonValue> = norm_domains
        .iter()
        .map(|d| {
            JsonValue::Object(vec![
                ("type".to_string(), JsonValue::Str("dns".to_string())),
                ("value".to_string(), JsonValue::Str(d.clone())),
            ])
        })
        .collect();
    let order_payload = JsonValue::Object(vec![(
        "identifiers".to_string(),
        JsonValue::Array(idents),
    )])
    .to_json_string();
    let order_resp = session.post_jws(&new_order_url, Some(&order_payload), None)?;
    if !(200..300).contains(&order_resp.status) {
        return Err(format!(
            "ACME newOrder failed: {}",
            acme_error_detail(&order_resp)
        ));
    }
    let order_url = order_resp
        .header("Location")
        .ok_or_else(|| "ACME newOrder missing Location header".to_string())?
        .to_string();
    let mut order_json = JsonValue::parse(&order_resp.body)
        .map_err(|e| format!("ACME newOrder invalid JSON: {e}"))?;
    let finalize_url = order_json
        .get_str("finalize")
        .ok_or_else(|| "ACME order missing finalize URL".to_string())?
        .to_string();
    let authz_urls: Vec<String> = order_json
        .get_array("authorizations")
        .ok_or_else(|| "ACME order missing authorizations array".to_string())?
        .iter()
        .filter_map(|v| v.as_str().map(str::to_string))
        .collect();

    // 5. Provision DNS-01 challenges under RAII cleanup guard
    let mut cleanup_guard = DnsChallengeCleanupGuard::new(&creds, opts.dns_transport);
    let mut pending_challenges: Vec<(String, String, String)> = Vec::new();

    for authz_url in &authz_urls {
        let a_resp = session.post_jws(authz_url, None, None)?;
        if !(200..300).contains(&a_resp.status) {
            return Err(format!(
                "ACME authz fetch failed: {}",
                acme_error_detail(&a_resp)
            ));
        }
        let a_json = JsonValue::parse(&a_resp.body)
            .map_err(|e| format!("ACME authz invalid JSON: {e}"))?;
        if a_json.get_str("status") == Some("valid") {
            continue;
        }
        let ident_val = a_json
            .get("identifier")
            .and_then(|i| i.get_str("value"))
            .ok_or_else(|| "ACME authz missing identifier.value".to_string())?;
        let base_domain = ident_val.trim().trim_start_matches("*.").to_ascii_lowercase();
        let challenge_fqdn = format!("_acme-challenge.{base_domain}");

        let dns01 = a_json
            .get_array("challenges")
            .and_then(|chs| chs.iter().find(|c| c.get_str("type") == Some("dns-01")))
            .ok_or_else(|| format!("ACME authz for '{ident_val}' has no dns-01 challenge"))?;
        let chal_url = dns01
            .get_str("url")
            .ok_or_else(|| "dns-01 challenge missing url".to_string())?
            .to_string();
        let token = dns01
            .get_str("token")
            .ok_or_else(|| "dns-01 challenge missing token".to_string())?;
        let txt_val = dns01_txt_value(token, &thumbprint);

        dns_providers::upsert_txt_record_with(&creds, &challenge_fqdn, &txt_val, opts.dns_transport)?;
        cleanup_guard.track(challenge_fqdn.clone(), txt_val.clone());
        pending_challenges.push((chal_url, challenge_fqdn, txt_val));
    }

    // 6. Wait for DNS TXT propagation
    if let Some(resolvers) = opts.dns_resolvers {
        for (_, fqdn, txt_val) in &pending_challenges {
            wait_for_dns_txt_propagation(
                fqdn,
                txt_val,
                resolvers,
                opts.propagation_timeout,
                opts.propagation_poll,
            )?;
        }
    }

    // 7. Notify ACME server to validate each dns-01 challenge
    for (chal_url, _, _) in &pending_challenges {
        let c_resp = session.post_jws(chal_url, Some("{}"), None)?;
        if !(200..300).contains(&c_resp.status) {
            return Err(format!(
                "ACME challenge trigger failed: {}",
                acme_error_detail(&c_resp)
            ));
        }
    }

    // 8. Poll order until ready / valid
    let mut order_status = order_json.get_str("status").unwrap_or("pending").to_string();
    for _ in 0..MAX_ORDER_POLLS {
        if order_status == "ready" || order_status == "valid" {
            break;
        }
        if order_status == "invalid" {
            return Err("ACME order transitioned to invalid during DNS-01 validation".to_string());
        }
        if !opts.order_poll_interval.is_zero() {
            thread::sleep(opts.order_poll_interval);
        }
        let poll_resp = session.post_jws(&order_url, None, None)?;
        if !(200..300).contains(&poll_resp.status) {
            return Err(format!(
                "ACME order poll failed: {}",
                acme_error_detail(&poll_resp)
            ));
        }
        order_json = JsonValue::parse(&poll_resp.body)
            .map_err(|e| format!("ACME order poll invalid JSON: {e}"))?;
        order_status = order_json.get_str("status").unwrap_or("invalid").to_string();
    }
    if order_status != "ready" && order_status != "valid" {
        return Err(format!(
            "ACME order did not become ready (status='{order_status}')"
        ));
    }

    // Cleanup DNS TXT records as soon as order is ready/valid (Drop also guarantees cleanup on error)
    drop(cleanup_guard);

    // 9. Generate domain key + CSR & finalize order
    let cert_dir = certs_root.join(&acme.id);
    let (domain_key_pem, csr_der) = generate_domain_key_and_csr(&cert_dir, &acme.domains)?;

    if order_status == "ready" {
        let fin_payload = JsonValue::Object(vec![(
            "csr".to_string(),
            JsonValue::Str(base64url_encode(&csr_der)),
        )])
        .to_json_string();
        let fin_resp = session.post_jws(&finalize_url, Some(&fin_payload), None)?;
        if !(200..300).contains(&fin_resp.status) {
            return Err(format!(
                "ACME finalize failed: {}",
                acme_error_detail(&fin_resp)
            ));
        }
        order_json = JsonValue::parse(&fin_resp.body)
            .map_err(|e| format!("ACME finalize invalid JSON: {e}"))?;
        order_status = order_json.get_str("status").unwrap_or("processing").to_string();
    }

    for _ in 0..MAX_ORDER_POLLS {
        if order_status == "valid" {
            break;
        }
        if order_status == "invalid" {
            return Err("ACME order became invalid during finalization".to_string());
        }
        if !opts.order_poll_interval.is_zero() {
            thread::sleep(opts.order_poll_interval);
        }
        let poll_resp = session.post_jws(&order_url, None, None)?;
        if !(200..300).contains(&poll_resp.status) {
            return Err(format!(
                "ACME finalize poll failed: {}",
                acme_error_detail(&poll_resp)
            ));
        }
        order_json = JsonValue::parse(&poll_resp.body)
            .map_err(|e| format!("ACME finalize poll invalid JSON: {e}"))?;
        order_status = order_json.get_str("status").unwrap_or("invalid").to_string();
    }
    if order_status != "valid" {
        return Err(format!(
            "ACME order did not become valid (status='{order_status}')"
        ));
    }

    // 10. Download PEM certificate chain
    let cert_url = order_json
        .get_str("certificate")
        .ok_or_else(|| "ACME valid order missing certificate URL".to_string())?;
    let cert_resp = session.post_jws(
        cert_url,
        None,
        Some("application/pem-certificate-chain"),
    )?;
    if !(200..300).contains(&cert_resp.status) {
        return Err(format!(
            "ACME certificate download failed: {}",
            acme_error_detail(&cert_resp)
        ));
    }
    if !cert_resp.body.contains("-----BEGIN CERTIFICATE-----") {
        return Err("ACME certificate response did not contain PEM certificate".to_string());
    }

    // 11. Atomically persist privkey.pem (0600) and fullchain.pem (0644)
    let privkey_path = cert_dir.join("privkey.pem");
    let fullchain_path = cert_dir.join("fullchain.pem");
    write_atomic(&privkey_path, &domain_key_pem, 0o600)
        .map_err(|e| format!("failed saving {}: {e}", privkey_path.display()))?;
    write_atomic(&fullchain_path, cert_resp.body.as_bytes(), 0o644)
        .map_err(|e| format!("failed saving {}: {e}", fullchain_path.display()))?;

    let now = realtime_sec();
    let expires_at = read_cert_expires_at(&fullchain_path).unwrap_or(now + 90 * 86_400);
    Ok((expires_at, fullchain_path, privkey_path))
}

fn apply_cert_to_uhttpd_with<F>(
    certs_dir_logical: &str,
    id: &str,
    sysroot: Option<&Path>,
    mut reload_uhttpd: F,
) -> Result<(), String>
where
    F: FnMut(),
{
    let root = sysroot.unwrap_or_else(|| Path::new("/"));
    let base = certs_dir_logical.trim_end_matches('/');
    let cert_logical = format!("{base}/{id}/fullchain.pem");
    let key_logical = format!("{base}/{id}/privkey.pem");

    let mut pkg = UciPackage::load_or_empty(root, "uhttpd")
        .map_err(|e| format!("failed loading uhttpd UCI: {e}"))?;
    pkg.ensure_named_section("uhttpd", "main");
    pkg.set("main", "cert", &cert_logical);
    pkg.set("main", "key", &key_logical);
    pkg.save_if_dirty()
        .map_err(|e| format!("failed saving uhttpd UCI: {e}"))?;

    // Always trigger reload on issuance/renewal even when UCI paths are unchanged,
    // so uhttpd loads the newly overwritten certificate files from disk into memory.
    reload_uhttpd();
    Ok(())
}

/// Atomically wire `<certs_dir>/<id>/{fullchain.pem,privkey.pem}` into `<sysroot>/etc/config/uhttpd`
/// `main.cert` / `main.key` and unconditionally reload `/etc/init.d/uhttpd` on live OpenWrt systems.
pub fn apply_cert_to_uhttpd(
    certs_dir_logical: &str,
    id: &str,
    sysroot: Option<&Path>,
) -> Result<(), String> {
    apply_cert_to_uhttpd_with(certs_dir_logical, id, sysroot, || {
        if is_live_openwrt_root(sysroot) && Path::new(UHTTPD_INIT_BIN).exists() {
            let _ = Command::new(UHTTPD_INIT_BIN)
                .arg("reload")
                .env_remove("LD_PRELOAD")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    })
}

/// Send `SIGHUP` to any live `ferro-gate daemon` process by scanning `/proc/<pid>/cmdline` (zero shell).
fn sighup_ferro_gate_daemon(sysroot: Option<&Path>) {
    if !is_live_openwrt_root(sysroot) {
        return;
    }
    let my_pid = std::process::id();
    let Ok(entries) = fs::read_dir("/proc") else {
        return;
    };
    for entry in entries.flatten() {
        let fname = entry.file_name();
        let Some(pid_str) = fname.to_str() else {
            continue;
        };
        let Ok(pid) = pid_str.parse::<u32>() else {
            continue;
        };
        if pid <= 1 || pid == my_pid {
            continue;
        }
        let pdir = entry.path();
        if let Ok(st) = fs::read_to_string(pdir.join("stat")) {
            if let Some(rp) = st.rfind(')') {
                if matches!(st[rp + 1..].trim_start().as_bytes().first(), Some(b'Z' | b'X' | b'x')) {
                    continue;
                }
            }
        }
        let Ok(cmdline) = fs::read(pdir.join("cmdline")) else {
            continue;
        };
        let args: Vec<&[u8]> = cmdline.split(|&b| b == 0).filter(|a| !a.is_empty()).collect();
        let arg0_base = args
            .first()
            .map(|a| a.rsplit(|&b| b == b'/').next().unwrap_or(a))
            .unwrap_or(&[]);
        let is_gate_daemon = (args.len() >= 2
            && arg0_base == b"ferro-gate"
            && args[1] == b"daemon")
            || (args.len() >= 3
                && matches!(arg0_base, b"ferro-core" | b"zte-core" | b"zwrt-core")
                && args[1] == b"ferro-gate"
                && args[2] == b"daemon");
        if is_gate_daemon {
            unsafe {
                let _ = kill(pid as i32, SIGHUP);
            }
        }
    }
}

fn persist_acme_status_locked(
    id: &str,
    sysroot: Option<&Path>,
    issued: Option<(u64, u64)>,
    last_error: &str,
) -> Result<(), String> {
    let lock_path = resolve_sysroot_path(sysroot, crate::stun::GATE_UCI_LOCK_PATH);
    let _lock = FileLock::lock(&lock_path)
        .map_err(|e| format!("failed acquiring gate UCI lock {}: {e}", lock_path.display()))?;
    // Re-load fresh config inside lock so concurrent UI edits during ACME issuance are never clobbered.
    let mut fresh = GateConfig::load(sysroot)?;
    if let Some(entry) = fresh.acme.iter_mut().find(|a| a.id == id) {
        if let Some((last_issued_at, expires_at)) = issued {
            entry.last_issued_at = last_issued_at;
            entry.expires_at = expires_at;
        }
        entry.last_error = last_error.to_string();
        fresh.save(sysroot)?;
    }
    Ok(())
}

fn issue_cert_with_opts(
    id: &str,
    sysroot: Option<&Path>,
    opts: &AcmeExecOptions<'_>,
) -> Result<AcmeIssueReport, String> {
    let cfg = GateConfig::load(sysroot)?;
    let acme_snapshot = cfg
        .acme
        .iter()
        .find(|a| a.id == id)
        .cloned()
        .ok_or_else(|| format!("acme certificate '{}' not found in configuration", id))?;
    let certs_dir = cfg.global.certs_dir.clone();

    match issue_cert_core(&acme_snapshot, &certs_dir, sysroot, opts) {
        Ok((expires_at, _fullchain, _privkey)) => {
            let now = realtime_sec();
            persist_acme_status_locked(id, sysroot, Some((now, expires_at)), "")?;

            sighup_ferro_gate_daemon(sysroot);
            if acme_snapshot.apply_to_uhttpd {
                apply_cert_to_uhttpd(&certs_dir, &acme_snapshot.id, sysroot)?;
            }

            Ok(AcmeIssueReport {
                ok: true,
                id: id.to_string(),
                expires_at,
                message: format!(
                    "issued certificate for {}",
                    acme_snapshot.domains.join(", ")
                ),
            })
        }
        Err(err) => {
            let _ = persist_acme_status_locked(id, sysroot, None, &err);
            Err(err)
        }
    }
}

/// Issue or renew ACME certificate `id` via DNS-01 challenge.
pub fn issue_cert(id: &str, sysroot: Option<&Path>) -> Result<AcmeIssueReport, String> {
    let transport = CurlTransport::new(30);
    let opts = AcmeExecOptions {
        acme_transport: &transport,
        dns_transport: &transport,
        dns_resolvers: Some(DEFAULT_DNS_RESOLVERS),
        propagation_timeout: DEFAULT_PROPAGATION_TIMEOUT,
        propagation_poll: DEFAULT_PROPAGATION_POLL,
        order_poll_interval: ORDER_POLL_INTERVAL,
    };
    issue_cert_with_opts(id, sysroot, &opts)
}

/// Check whether an ACME entry is due for renewal (missing files, expired, or within `renew_before_days`).
pub fn is_acme_cert_due(acme: &AcmeConfig, certs_dir: &str, sysroot: Option<&Path>, now: u64) -> bool {
    if !acme.enabled {
        return false;
    }
    let cert_dir = resolve_sysroot_path(sysroot, certs_dir).join(&acme.id);
    if !cert_dir.join("fullchain.pem").is_file() || !cert_dir.join("privkey.pem").is_file() {
        return true;
    }
    if acme.expires_at == 0 {
        return true;
    }
    let window = (acme.renew_before_days.max(1) as u64).saturating_mul(86_400);
    now.saturating_add(window) >= acme.expires_at
}

/// Renew all enabled ACME certificates that are missing or within their renewal window.
pub fn renew_all_due(sysroot: Option<&Path>) -> Vec<AcmeIssueReport> {
    let Ok(cfg) = GateConfig::load(sysroot) else {
        return Vec::new();
    };
    let now = realtime_sec();
    let due_ids: Vec<String> = cfg
        .acme
        .iter()
        .filter(|a| is_acme_cert_due(a, &cfg.global.certs_dir, sysroot, now))
        .map(|a| a.id.clone())
        .collect();

    let mut reports = Vec::with_capacity(due_ids.len());
    for id in due_ids {
        match issue_cert(&id, sysroot) {
            Ok(rep) => reports.push(rep),
            Err(err) => reports.push(AcmeIssueReport {
                ok: false,
                id,
                expires_at: 0,
                message: err,
            }),
        }
    }
    reports
}

/// Verify DNS provider credentials configured on ACME entry `id`.
pub fn test_dns_for_acme(id: &str, sysroot: Option<&Path>) -> Result<String, String> {
    let cfg = GateConfig::load(sysroot)?;
    let acme = cfg
        .acme
        .iter()
        .find(|a| a.id == id)
        .ok_or_else(|| format!("acme certificate '{}' not found", id))?;
    let creds = dns_providers::resolve_credentials(
        &acme.dns_provider,
        &acme.ddns_section,
        &acme.api_id,
        &acme.api_secret,
        &acme.zone,
        sysroot,
    )?;
    dns_providers::test_credentials(&creds)?;
    Ok(format!("DNS provider '{}' credentials verified", creds.provider))
}

/// CLI entrypoint for `ferro-gate acme <issue|renew|renew-all|test-dns> [id]`.
pub fn run_acme_cli(args: &[String], sysroot: Option<&Path>) -> i32 {
    let cmd = args.first().map(String::as_str).unwrap_or("help");
    match cmd {
        "issue" | "renew" => {
            let Some(id) = args.get(1).map(String::as_str).filter(|s| !s.is_empty()) else {
                eprintln!("Usage: ferro-gate acme {cmd} <id>");
                return 2;
            };
            match issue_cert(id, sysroot) {
                Ok(rep) => {
                    println!(
                        "acme {cmd} ok: id={} expires_at={} {}",
                        rep.id, rep.expires_at, rep.message
                    );
                    0
                }
                Err(e) => {
                    eprintln!("acme {cmd} failed for '{id}': {e}");
                    1
                }
            }
        }
        "renew-all" => {
            let reports = renew_all_due(sysroot);
            let mut failed = 0usize;
            for rep in &reports {
                if rep.ok {
                    println!(
                        "acme renew ok: id={} expires_at={} {}",
                        rep.id, rep.expires_at, rep.message
                    );
                } else {
                    failed += 1;
                    eprintln!("acme renew failed: id={} {}", rep.id, rep.message);
                }
            }
            if failed == 0 {
                0
            } else {
                1
            }
        }
        "test-dns" => {
            let Some(id) = args.get(1).map(String::as_str).filter(|s| !s.is_empty()) else {
                eprintln!("Usage: ferro-gate acme test-dns <id>");
                return 2;
            };
            match test_dns_for_acme(id, sysroot) {
                Ok(msg) => {
                    println!("acme test-dns ok: id={id} {msg}");
                    0
                }
                Err(e) => {
                    eprintln!("acme test-dns failed for '{id}': {e}");
                    1
                }
            }
        }
        _ => {
            eprintln!("Usage: ferro-gate acme <issue|renew|renew-all|test-dns> [id]");
            2
        }
    }
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::AcmeCa;
    use std::cell::RefCell;
    use std::collections::VecDeque;
    use std::sync::atomic::AtomicU64;

    static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    fn make_test_sysroot(tag: &str) -> PathBuf {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "ferro-gate-acme-{tag}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("etc/config")).unwrap();
        dir
    }

    #[test]
    fn der_ecdsa_sig_to_raw_handles_leading_zero_and_short_padding() {
        // r: 33 bytes (leading 0x00 sign pad + 32 bytes starting with 0x80)
        // s: 30 bytes (needs 2 bytes left-padding with 0x00)
        let mut r_val = vec![0x00u8, 0x81];
        r_val.extend_from_slice(&[0xAAu8; 31]);
        let s_val = vec![0x55u8; 30];

        let mut seq = Vec::new();
        seq.push(0x02);
        seq.push(r_val.len() as u8);
        seq.extend_from_slice(&r_val);
        seq.push(0x02);
        seq.push(s_val.len() as u8);
        seq.extend_from_slice(&s_val);

        let mut der = vec![0x30, seq.len() as u8];
        der.extend_from_slice(&seq);

        let raw = der_ecdsa_sig_to_raw_p256(&der).unwrap();
        assert_eq!(raw[0], 0x81);
        assert!(raw[1..32].iter().all(|&b| b == 0xAA));
        assert_eq!(&raw[32..34], &[0x00, 0x00]);
        assert!(raw[34..64].iter().all(|&b| b == 0x55));

        // Reject oversized integer (>32 bytes after stripping leading zero)
        let bad_r = vec![0x7fu8; 33];
        let mut bad_seq = vec![0x02, 33];
        bad_seq.extend_from_slice(&bad_r);
        bad_seq.extend_from_slice(&[0x02, 1, 0x01]);
        let mut bad_der = vec![0x30, bad_seq.len() as u8];
        bad_der.extend_from_slice(&bad_seq);
        assert!(der_ecdsa_sig_to_raw_p256(&bad_der).is_err());
    }

    #[test]
    fn jwk_thumbprint_dns01_digest_and_openssl_p256_roundtrip() {
        let root = make_test_sysroot("jwk");
        let key_path = root.join("acct.key");
        ensure_p256_account_key(&key_path).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let (x, y) = extract_p256_xy_from_key_file(&key_path).unwrap();
        let jwk = canonical_ec_jwk(&x, &y);
        assert!(jwk.starts_with(r#"{"crv":"P-256","kty":"EC","x":""#));
        assert!(!jwk.contains(' '));

        let tp = jwk_thumbprint(&x, &y);
        assert_eq!(tp.len(), 43); // 32 bytes SHA-256 -> 43 base64url chars
        let txt = dns01_txt_value("evaGxfADs6pSRb2LAv9IZf17Dt3juxGJ-PCt92wr-oA", &tp);
        assert_eq!(txt.len(), 43);

        // Verify JWS build with real OpenSSL ES256 signing produces valid 64-byte raw signature (86 b64url chars)
        let jws_str = build_jws_es256(
            "https://acme.example/new-acct",
            "nonce-1",
            None,
            Some((&x, &y)),
            Some(r#"{"termsOfServiceAgreed":true}"#),
            |data| openssl_sign_es256_der(&key_path, data),
        )
        .unwrap();
        let jws_json = JsonValue::parse(&jws_str).unwrap();
        assert_eq!(jws_json.get_str("signature").unwrap().len(), 86);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn rfc1035_dns_txt_query_and_response_codec_with_udp_loopback() {
        let tx_id = 0xBEEF;
        let query = build_dns_txt_query(tx_id, "_acme-challenge.nas.example.com").unwrap();
        assert_eq!(&query[0..2], &tx_id.to_be_bytes());
        assert_eq!(&query[query.len() - 4..], &[0x00, 16, 0x00, 1]);

        // Craft RFC 1035 response with compression pointer (0xC0 0x0C) and 2-chunk TXT RDATA
        let mut resp = Vec::new();
        resp.extend_from_slice(&tx_id.to_be_bytes());
        resp.extend_from_slice(&0x8180u16.to_be_bytes()); // QR=1, RD=1, RA=1, NOERROR
        resp.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
        resp.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT=1
        resp.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
        resp.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT=0
        resp.extend_from_slice(&query[12..]); // echo question
        // Answer: compressed pointer to offset 12
        resp.extend_from_slice(&[0xC0, 0x0C]);
        resp.extend_from_slice(&16u16.to_be_bytes()); // TXT
        resp.extend_from_slice(&1u16.to_be_bytes()); // IN
        resp.extend_from_slice(&60u32.to_be_bytes()); // TTL
        let part1 = b"hello-";
        let part2 = b"acme-txt";
        let rdlen = (1 + part1.len() + 1 + part2.len()) as u16;
        resp.extend_from_slice(&rdlen.to_be_bytes());
        resp.push(part1.len() as u8);
        resp.extend_from_slice(part1);
        resp.push(part2.len() as u8);
        resp.extend_from_slice(part2);

        let parsed = parse_dns_txt_response(&resp, tx_id).unwrap();
        assert_eq!(parsed, vec!["hello-acme-txt".to_string()]);

        // Loopback UDP responder end-to-end test
        let srv = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = srv.local_addr().unwrap();
        let handle = thread::spawn(move || {
            let mut buf = [0u8; 512];
            let (n, peer) = srv.recv_from(&mut buf).unwrap();
            let req_tx = [buf[0], buf[1]];
            let mut out = Vec::new();
            out.extend_from_slice(&req_tx);
            out.extend_from_slice(&0x8180u16.to_be_bytes());
            out.extend_from_slice(&1u16.to_be_bytes());
            out.extend_from_slice(&1u16.to_be_bytes());
            out.extend_from_slice(&[0, 0, 0, 0]);
            out.extend_from_slice(&buf[12..n]);
            out.extend_from_slice(&[0xC0, 0x0C, 0, 16, 0, 1, 0, 0, 0, 30]);
            let val = b"verified-loopback-token";
            out.extend_from_slice(&((val.len() + 1) as u16).to_be_bytes());
            out.push(val.len() as u8);
            out.extend_from_slice(val);
            srv.send_to(&out, peer).unwrap();
        });

        let resolver_str = addr.to_string();
        let res = query_dns_txt_udp(
            "_acme-challenge.example.com",
            &[resolver_str.as_str()],
            Duration::from_secs(2),
        )
        .unwrap();
        handle.join().unwrap();
        assert_eq!(res, vec!["verified-loopback-token".to_string()]);
    }

    struct QueueTransport {
        requests: RefCell<Vec<HttpRequest>>,
        responses: RefCell<VecDeque<HttpResponse>>,
    }

    impl QueueTransport {
        fn new(resps: Vec<HttpResponse>) -> Self {
            Self {
                requests: RefCell::new(Vec::new()),
                responses: RefCell::new(resps.into_iter().collect()),
            }
        }
    }

    impl HttpTransport for QueueTransport {
        fn send(&self, req: &HttpRequest) -> Result<HttpResponse, String> {
            self.requests.borrow_mut().push(req.clone());
            self.responses
                .borrow_mut()
                .pop_front()
                .ok_or_else(|| format!("unexpected request to {}", req.url))
        }
    }

    fn resp_with_headers(status: u16, headers: &[(&str, &str)], body: &str) -> HttpResponse {
        HttpResponse {
            status,
            headers: headers
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            body: body.to_string(),
        }
    }

    #[test]
    fn full_mock_acme_dns01_issuance_cleanup_and_uhttpd_autowire() {
        let root = make_test_sysroot("full_issue");
        let mut cfg = GateConfig::default();
        cfg.acme.push(AcmeConfig {
            id: "home_tls".to_string(),
            name: "Home Wildcard".to_string(),
            enabled: true,
            domains: vec!["example.com".to_string(), "*.example.com".to_string()],
            ca: AcmeCa::LetsEncryptStaging,
            email: "ops@example.com".to_string(),
            dns_provider: "cloudflare".to_string(),
            api_id: "Bearer".to_string(),
            api_secret: "cf_test_secret".to_string(),
            zone: "example.com".to_string(),
            apply_to_uhttpd: true,
            ..AcmeConfig::default()
        });
        cfg.save(Some(&root)).unwrap();

        // Generate a real self-signed PEM cert to serve as mock CA certificate download
        let tmp_cert_key = root.join("ca_tmp.key");
        let tmp_cert_pem = root.join("ca_tmp.crt");
        ensure_p256_account_key(&tmp_cert_key).unwrap();
        let st = Command::new(OPENSSL_BIN)
            .args([
                "req",
                "-new",
                "-x509",
                "-key",
                tmp_cert_key.to_str().unwrap(),
                "-out",
                tmp_cert_pem.to_str().unwrap(),
                "-days",
                "90",
                "-subj",
                "/CN=example.com",
            ])
            .status()
            .unwrap();
        assert!(st.success());
        let cert_pem_body = fs::read_to_string(&tmp_cert_pem).unwrap();

        // Pre-compute expected DNS-01 values? No need — mock Cloudflare delete echoes any created value!
        // Use a small dynamic Cloudflare mock so delete matches exact token value created.
        struct CfStatefulMock {
            records: RefCell<Vec<(String, String)>>,
            deletes: RefCell<usize>,
        }
        impl HttpTransport for CfStatefulMock {
            fn send(&self, req: &HttpRequest) -> Result<HttpResponse, String> {
                if req.method == "GET" && req.url.contains("/zones?name=") {
                    return Ok(resp_with_headers(
                        200,
                        &[],
                        r#"{"success":true,"result":[{"id":"z1"}]}"#,
                    ));
                }
                if req.method == "GET" && req.url.contains("/dns_records") {
                    let items: Vec<JsonValue> = self
                        .records
                        .borrow()
                        .iter()
                        .map(|(id, content)| {
                            JsonValue::Object(vec![
                                ("id".to_string(), JsonValue::Str(id.clone())),
                                (
                                    "name".to_string(),
                                    JsonValue::Str("_acme-challenge.example.com".to_string()),
                                ),
                                ("type".to_string(), JsonValue::Str("TXT".to_string())),
                                ("content".to_string(), JsonValue::Str(content.clone())),
                            ])
                        })
                        .collect();
                    let body = JsonValue::Object(vec![
                        ("success".to_string(), JsonValue::Bool(true)),
                        ("result".to_string(), JsonValue::Array(items)),
                    ])
                    .to_json_string();
                    return Ok(resp_with_headers(200, &[], &body));
                }
                if req.method == "POST" && req.url.contains("/dns_records") {
                    let v = JsonValue::parse(req.body.as_deref().unwrap()).unwrap();
                    let content = v.get_str("content").unwrap().to_string();
                    let id = format!("r{}", self.records.borrow().len() + 1);
                    self.records.borrow_mut().push((id.clone(), content));
                    return Ok(resp_with_headers(
                        200,
                        &[],
                        &format!(r#"{{"success":true,"result":{{"id":"{id}"}}}}"#),
                    ));
                }
                if req.method == "DELETE" && req.url.contains("/dns_records/") {
                    let del_id = req.url.rsplit('/').next().unwrap();
                    self.records.borrow_mut().retain(|(id, _)| id != del_id);
                    *self.deletes.borrow_mut() += 1;
                    return Ok(resp_with_headers(200, &[], r#"{"success":true}"#));
                }
                Err(format!("unexpected CF req: {} {}", req.method, req.url))
            }
        }

        let acme_mock = QueueTransport::new(vec![
            // 1. GET directory
            resp_with_headers(
                200,
                &[],
                r#"{"newNonce":"https://ca/nonce","newAccount":"https://ca/acct","newOrder":"https://ca/order"}"#,
            ),
            // 2. HEAD newNonce
            resp_with_headers(200, &[("Replay-Nonce", "n1")], ""),
            // 3. POST newAccount
            resp_with_headers(
                201,
                &[("Replay-Nonce", "n2"), ("Location", "https://ca/acct/42")],
                r#"{"status":"valid"}"#,
            ),
            // 4. POST newOrder
            resp_with_headers(
                201,
                &[("Replay-Nonce", "n3"), ("Location", "https://ca/order/99")],
                r#"{"status":"pending","authorizations":["https://ca/authz/1","https://ca/authz/2"],"finalize":"https://ca/order/99/finalize"}"#,
            ),
            // 5. POST-as-GET authz 1 (apex)
            resp_with_headers(
                200,
                &[("Replay-Nonce", "n4")],
                r#"{"status":"pending","identifier":{"type":"dns","value":"example.com"},"challenges":[{"type":"dns-01","url":"https://ca/chal/1","token":"tok-apex"}]}"#,
            ),
            // 6. POST-as-GET authz 2 (wildcard)
            resp_with_headers(
                200,
                &[("Replay-Nonce", "n5")],
                r#"{"status":"pending","identifier":{"type":"dns","value":"example.com"},"wildcard":true,"challenges":[{"type":"dns-01","url":"https://ca/chal/2","token":"tok-wild"}]}"#,
            ),
            // 7. POST challenge 1 & 2
            resp_with_headers(200, &[("Replay-Nonce", "n6")], r#"{"status":"pending"}"#),
            resp_with_headers(200, &[("Replay-Nonce", "n7")], r#"{"status":"pending"}"#),
            // 8. Poll order -> ready
            resp_with_headers(200, &[("Replay-Nonce", "n8")], r#"{"status":"ready"}"#),
            // 9. POST finalize -> valid with certificate URL
            resp_with_headers(
                200,
                &[("Replay-Nonce", "n9")],
                r#"{"status":"valid","certificate":"https://ca/cert/99"}"#,
            ),
            // 10. Download PEM chain
            resp_with_headers(200, &[("Replay-Nonce", "n10")], &cert_pem_body),
        ]);
        let cf_mock = CfStatefulMock {
            records: RefCell::new(Vec::new()),
            deletes: RefCell::new(0),
        };

        let opts = AcmeExecOptions {
            acme_transport: &acme_mock,
            dns_transport: &cf_mock,
            dns_resolvers: None, // skip external DNS wait in offline unit test
            propagation_timeout: Duration::from_secs(1),
            propagation_poll: Duration::from_millis(10),
            order_poll_interval: Duration::ZERO,
        };

        let rep = issue_cert_with_opts("home_tls", Some(&root), &opts).unwrap();
        assert!(rep.ok);
        assert_eq!(rep.id, "home_tls");
        assert!(rep.expires_at > realtime_sec());

        // Both wildcard + apex TXT records were created AND deleted cleanly!
        assert_eq!(*cf_mock.deletes.borrow(), 2);
        assert!(cf_mock.records.borrow().is_empty());

        // Cert & key files exist with strict permissions
        let fullchain = root.join("etc/ferro-gate/certs/home_tls/fullchain.pem");
        let privkey = root.join("etc/ferro-gate/certs/home_tls/privkey.pem");
        assert!(fullchain.is_file());
        assert!(privkey.is_file());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&privkey).unwrap().permissions().mode() & 0o777,
                0o600
            );
            assert_eq!(
                fs::metadata(&fullchain).unwrap().permissions().mode() & 0o777,
                0o644
            );
        }

        // uhttpd UCI auto-wired cleanly
        let uhttpd = UciPackage::load(&root, "uhttpd").unwrap();
        assert_eq!(
            uhttpd.get("main", "cert"),
            Some("/etc/ferro-gate/certs/home_tls/fullchain.pem")
        );
        assert_eq!(
            uhttpd.get("main", "key"),
            Some("/etc/ferro-gate/certs/home_tls/privkey.pem")
        );

        // GateConfig updated with last_issued_at / expires_at and cleared last_error
        let reloaded = GateConfig::load(Some(&root)).unwrap();
        assert_eq!(reloaded.acme[0].expires_at, rep.expires_at);
        assert!(reloaded.acme[0].last_error.is_empty());
        assert!(!is_acme_cert_due(
            &reloaded.acme[0],
            &reloaded.global.certs_dir,
            Some(&root),
            realtime_sec()
        ));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn cleanup_guard_deletes_txt_record_even_when_acme_order_fails() {
        let root = make_test_sysroot("cleanup_fail");
        let mut cfg = GateConfig::default();
        cfg.acme.push(AcmeConfig {
            id: "fail_cert".to_string(),
            enabled: true,
            domains: vec!["broken.example.com".to_string()],
            ca: AcmeCa::LetsEncryptStaging,
            dns_provider: "cloudflare".to_string(),
            api_id: "Bearer".to_string(),
            api_secret: "tok".to_string(),
            zone: "example.com".to_string(),
            ..AcmeConfig::default()
        });
        cfg.save(Some(&root)).unwrap();

        let acme_mock = QueueTransport::new(vec![
            resp_with_headers(
                200,
                &[],
                r#"{"newNonce":"https://ca/n","newAccount":"https://ca/a","newOrder":"https://ca/o"}"#,
            ),
            resp_with_headers(200, &[("Replay-Nonce", "n1")], ""),
            resp_with_headers(201, &[("Replay-Nonce", "n2"), ("Location", "https://ca/a/1")], "{}"),
            resp_with_headers(
                201,
                &[("Replay-Nonce", "n3"), ("Location", "https://ca/o/1")],
                r#"{"status":"pending","authorizations":["https://ca/az/1"],"finalize":"https://ca/fin"}"#,
            ),
            resp_with_headers(
                200,
                &[("Replay-Nonce", "n4")],
                r#"{"status":"pending","identifier":{"type":"dns","value":"broken.example.com"},"challenges":[{"type":"dns-01","url":"https://ca/c/1","token":"tok-fail"}]}"#,
            ),
            // Trigger challenge fails with 400!
            resp_with_headers(
                400,
                &[("Replay-Nonce", "n5")],
                r#"{"type":"urn:ietf:params:acme:error:dns","detail":"NXDOMAIN"}"#,
            ),
        ]);

        let dns_deletes = RefCell::new(0usize);
        struct TrackingDns<'a> {
            stored: RefCell<Option<String>>,
            deletes: &'a RefCell<usize>,
        }
        impl HttpTransport for TrackingDns<'_> {
            fn send(&self, req: &HttpRequest) -> Result<HttpResponse, String> {
                if req.method == "GET" && req.url.contains("/zones?name=") {
                    return Ok(resp_with_headers(
                        200,
                        &[],
                        r#"{"success":true,"result":[{"id":"z1"}]}"#,
                    ));
                }
                if req.method == "GET" {
                    let body = if let Some(ref val) = *self.stored.borrow() {
                        format!(
                            r#"{{"success":true,"result":[{{"id":"r1","name":"_acme-challenge.broken.example.com","type":"TXT","content":"{val}"}}]}}"#
                        )
                    } else {
                        r#"{"success":true,"result":[]}"#.to_string()
                    };
                    return Ok(resp_with_headers(200, &[], &body));
                }
                if req.method == "POST" {
                    let v = JsonValue::parse(req.body.as_deref().unwrap()).unwrap();
                    *self.stored.borrow_mut() = Some(v.get_str("content").unwrap().to_string());
                    return Ok(resp_with_headers(200, &[], r#"{"success":true,"result":{"id":"r1"}}"#));
                }
                if req.method == "DELETE" {
                    *self.deletes.borrow_mut() += 1;
                    *self.stored.borrow_mut() = None;
                    return Ok(resp_with_headers(200, &[], r#"{"success":true}"#));
                }
                Err("unexpected".to_string())
            }
        }
        let dns_mock = TrackingDns {
            stored: RefCell::new(None),
            deletes: &dns_deletes,
        };

        let opts = AcmeExecOptions {
            acme_transport: &acme_mock,
            dns_transport: &dns_mock,
            dns_resolvers: None,
            propagation_timeout: Duration::from_secs(1),
            propagation_poll: Duration::from_millis(10),
            order_poll_interval: Duration::ZERO,
        };

        let err = issue_cert_with_opts("fail_cert", Some(&root), &opts).unwrap_err();
        assert!(err.contains("NXDOMAIN"));
        assert_eq!(*dns_deletes.borrow(), 1); // RAII Drop guard cleaned up TXT!

        let reloaded = GateConfig::load(Some(&root)).unwrap();
        assert!(reloaded.acme[0].last_error.contains("NXDOMAIN"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn parse_openssl_not_after_formats() {
        let ts = parse_openssl_not_after("notAfter=Mar 31 05:34:44 2027 GMT\n").unwrap();
        assert_eq!(ts, utc_ymd_hms_to_unix(2027, 3, 31, 5, 34, 44).unwrap());
        let ts2 = parse_openssl_not_after("notAfter=Dec  5 23:59:59 2028 GMT").unwrap();
        assert_eq!(ts2, utc_ymd_hms_to_unix(2028, 12, 5, 23, 59, 59).unwrap());
        assert!(parse_openssl_not_after("invalid").is_none());
    }

    #[test]
    fn acme_session_retries_once_on_bad_nonce_and_cli_usage() {
        let root = make_test_sysroot("bad_nonce");
        let key_path = root.join("acct.key");
        ensure_p256_account_key(&key_path).unwrap();
        let (x, y) = extract_p256_xy_from_key_file(&key_path).unwrap();

        let mock = QueueTransport::new(vec![
            resp_with_headers(
                400,
                &[("Replay-Nonce", "fresh-nonce")],
                r#"{"type":"urn:ietf:params:acme:error:badNonce","detail":"JWS has an invalid anti-replay nonce"}"#,
            ),
            resp_with_headers(200, &[("Replay-Nonce", "n3")], r#"{"status":"ready"}"#),
        ]);
        let mut session = AcmeSession {
            transport: &mock,
            acct_key_path: key_path,
            x,
            y,
            nonce: "stale-nonce".to_string(),
            new_nonce_url: "https://ca/new-nonce".to_string(),
            kid: Some("https://ca/acct/1".to_string()),
        };

        let resp = session.post_jws("https://ca/order/1", None, None).unwrap();
        assert_eq!(resp.status, 200);
        assert_eq!(session.nonce, "n3");
        assert_eq!(mock.requests.borrow().len(), 2);

        // CLI usage & missing profile exit codes
        assert_eq!(run_acme_cli(&[], Some(&root)), 2);
        assert_eq!(run_acme_cli(&["issue".to_string()], Some(&root)), 2);
        assert_eq!(
            run_acme_cli(&["issue".to_string(), "missing".to_string()], Some(&root)),
            1
        );
        assert_eq!(run_acme_cli(&["renew-all".to_string()], Some(&root)), 0);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn apply_cert_to_uhttpd_reloads_even_when_paths_unchanged() {
        let root = make_test_sysroot("uhttpd_reload_unchanged");
        let mut reloads = 0usize;

        // First call writes cert/key into uhttpd UCI and reloads
        apply_cert_to_uhttpd_with("/etc/ferro-gate/certs", "home_tls", Some(&root), || {
            reloads += 1;
        })
        .unwrap();
        assert_eq!(reloads, 1);

        // Second call (renewal at identical path) has dirty == false, MUST STILL invoke reload!
        apply_cert_to_uhttpd_with("/etc/ferro-gate/certs", "home_tls", Some(&root), || {
            reloads += 1;
        })
        .unwrap();
        assert_eq!(reloads, 2);

        let uhttpd = UciPackage::load(&root, "uhttpd").unwrap();
        assert_eq!(
            uhttpd.get("main", "cert"),
            Some("/etc/ferro-gate/certs/home_tls/fullchain.pem")
        );
        assert_eq!(
            uhttpd.get("main", "key"),
            Some("/etc/ferro-gate/certs/home_tls/privkey.pem")
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn persist_acme_status_locked_preserves_concurrent_config_edits() {
        let root = make_test_sysroot("acme_lock");
        let mut cfg = GateConfig::default();
        cfg.acme.push(AcmeConfig {
            id: "cert1".to_string(),
            domains: vec!["a.example.com".to_string()],
            ..AcmeConfig::default()
        });
        cfg.save(Some(&root)).unwrap();

        // Simulate concurrent UI edit adding a listener before ACME persists status
        let mut concurrent = GateConfig::load(Some(&root)).unwrap();
        concurrent.listeners.push(crate::config::ListenerConfig {
            id: "ui_added".to_string(),
            port: 9443,
            ..crate::config::ListenerConfig::default()
        });
        concurrent.save(Some(&root)).unwrap();

        persist_acme_status_locked("cert1", Some(&root), Some((1_700_000_000, 1_707_776_000)), "")
            .unwrap();

        let final_cfg = GateConfig::load(Some(&root)).unwrap();
        assert_eq!(final_cfg.listeners.len(), 1);
        assert_eq!(final_cfg.listeners[0].id, "ui_added");
        assert_eq!(final_cfg.acme[0].last_issued_at, 1_700_000_000);
        assert_eq!(final_cfg.acme[0].expires_at, 1_707_776_000);

        let _ = fs::remove_dir_all(&root);
    }
}
