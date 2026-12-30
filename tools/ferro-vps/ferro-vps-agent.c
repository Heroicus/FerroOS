/* SPDX-License-Identifier: GPL-2.0-only
 * ferro-vps-agent — Zero-dependency C99 authenticated endpoint roaming & keepalive
 * daemon for FerroOS zero-CPU NPU hardware tunnels (FOU / GUE / IPv6 4in6).
 *
 * Matches `crates/ferro-npu-proxy/src/heartbeat.rs` 80-byte "FNPU" v1 wire format
 * byte-for-byte:
 *   [0..4]   magic "FNPU"
 *   [4]      version = 1
 *   [5]      op (1=UPDATE, 2=PING, 0x81=ACK_OK, 0x82=ACK_ERR)
 *   [6]      carrier (1=FOU, 2=GUE, 3=IP6TNL)
 *   [7]      flags (bit0=client_v6, bit1=client_v4)
 *   [8..12]  tunnel_id (be32)
 *   [12..14] data_port (be16)
 *   [14..16] reserved (0)
 *   [16..24] timestamp_sec (be64, ±60s anti-replay)
 *   [24..32] nonce (be64, 64-entry dedup ring)
 *   [32..48] client_ip (16B IPv6 or IPv4-mapped ::ffff:a.b.c.d)
 *   [48..80] HMAC-SHA256(psk, packet[0..48])
 *
 * Security invariants:
 * - Zero shell execution: invokes `/sbin/ip` or `/usr/sbin/ip` directly via fork+execv.
 * - Reads PSK exclusively from `FERRO_VPS_PSK` env var or `--psk-file` (never argv!).
 * - Strict constant-time HMAC-SHA256 verification + ±60s clock window + nonce ring.
 */

#define _POSIX_C_SOURCE 200809L

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define WIRE_LEN            80
#define SIGNED_PREFIX_LEN   48
#define WIRE_VERSION        1
#define OP_UPDATE           1
#define OP_PING             2
#define OP_ACK_OK           0x81
#define OP_ACK_ERR          0x82
#define CARRIER_FOU         1
#define CARRIER_GUE         2
#define CARRIER_IP6TNL      3
#define FLAG_CLIENT_V6      (1u << 0)
#define FLAG_CLIENT_V4      (1u << 1)
#define FLAG_USE_OBS_PORT   (1u << 2)
#define ANTI_REPLAY_SEC     60
#define NONCE_RING_SIZE     64
#define MAX_PSK_LEN         256

static volatile sig_atomic_t g_stop = 0;

static void on_signal(int sig) {
    (void)sig;
    g_stop = 1;
}

/* ---------- Portable FIPS 180-4 SHA-256 & RFC 2104 HMAC-SHA256 ---------- */

static const uint32_t SHA256_K[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
    0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
    0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
    0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
    0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
    0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
    0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
    0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
    0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

typedef struct {
    uint32_t state[8];
    uint8_t  buf[64];
    size_t   buf_len;
    uint64_t total_len;
} sha256_ctx_t;

static inline uint32_t ror32(uint32_t x, unsigned n) {
    return (x >> n) | (x << (32u - n));
}

static uint32_t load_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  |  (uint32_t)p[3];
}

static uint64_t load_be64(const uint8_t *p) {
    return ((uint64_t)load_be32(p) << 32) | (uint64_t)load_be32(p + 4);
}

static void store_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)(v);
}

static void store_be64(uint8_t *p, uint64_t v) {
    store_be32(p, (uint32_t)(v >> 32));
    store_be32(p + 4, (uint32_t)(v));
}

static void sha256_compress(sha256_ctx_t *ctx, const uint8_t block[64]) {
    uint32_t w[64];
    for (int i = 0; i < 16; i++) {
        w[i] = load_be32(block + i * 4);
    }
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = ror32(w[i - 15], 7) ^ ror32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = ror32(w[i - 2], 17) ^ ror32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    uint32_t a = ctx->state[0], b = ctx->state[1], c = ctx->state[2], d = ctx->state[3];
    uint32_t e = ctx->state[4], f = ctx->state[5], g = ctx->state[6], h = ctx->state[7];
    for (int i = 0; i < 64; i++) {
        uint32_t s1 = ror32(e, 6) ^ ror32(e, 11) ^ ror32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + s1 + ch + SHA256_K[i] + w[i];
        uint32_t s0 = ror32(a, 2) ^ ror32(a, 13) ^ ror32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = s0 + maj;

        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }

    ctx->state[0] += a; ctx->state[1] += b; ctx->state[2] += c; ctx->state[3] += d;
    ctx->state[4] += e; ctx->state[5] += f; ctx->state[6] += g; ctx->state[7] += h;
}

static void sha256_init(sha256_ctx_t *ctx) {
    ctx->state[0] = 0x6a09e667u; ctx->state[1] = 0xbb67ae85u;
    ctx->state[2] = 0x3c6ef372u; ctx->state[3] = 0xa54ff53au;
    ctx->state[4] = 0x510e527fu; ctx->state[5] = 0x9b05688cu;
    ctx->state[6] = 0x1f83d9abu; ctx->state[7] = 0x5be0cd19u;
    ctx->buf_len = 0;
    ctx->total_len = 0;
}

static void sha256_update(sha256_ctx_t *ctx, const uint8_t *data, size_t len) {
    ctx->total_len += len;
    if (ctx->buf_len > 0) {
        size_t take = 64 - ctx->buf_len;
        if (len < take) take = len;
        memcpy(ctx->buf + ctx->buf_len, data, take);
        ctx->buf_len += take;
        data += take;
        len -= take;
        if (ctx->buf_len == 64) {
            sha256_compress(ctx, ctx->buf);
            ctx->buf_len = 0;
        }
    }
    while (len >= 64) {
        sha256_compress(ctx, data);
        data += 64;
        len -= 64;
    }
    if (len > 0) {
        memcpy(ctx->buf, data, len);
        ctx->buf_len = len;
    }
}

static void sha256_final(sha256_ctx_t *ctx, uint8_t out[32]) {
    uint64_t bit_len = ctx->total_len * 8u;
    ctx->buf[ctx->buf_len++] = 0x80u;
    if (ctx->buf_len > 56) {
        memset(ctx->buf + ctx->buf_len, 0, 64 - ctx->buf_len);
        sha256_compress(ctx, ctx->buf);
        ctx->buf_len = 0;
    }
    memset(ctx->buf + ctx->buf_len, 0, 56 - ctx->buf_len);
    store_be64(ctx->buf + 56, bit_len);
    sha256_compress(ctx, ctx->buf);
    for (int i = 0; i < 8; i++) {
        store_be32(out + i * 4, ctx->state[i]);
    }
}

static void hmac_sha256(const uint8_t *key, size_t key_len,
                        const uint8_t *msg, size_t msg_len,
                        uint8_t out[32]) {
    uint8_t k_block[64];
    memset(k_block, 0, sizeof(k_block));
    if (key_len > 64) {
        sha256_ctx_t h;
        sha256_init(&h);
        sha256_update(&h, key, key_len);
        sha256_final(&h, k_block);
    } else if (key_len > 0) {
        memcpy(k_block, key, key_len);
    }

    uint8_t ipad[64], opad[64];
    for (int i = 0; i < 64; i++) {
        ipad[i] = k_block[i] ^ 0x36u;
        opad[i] = k_block[i] ^ 0x5cu;
    }

    uint8_t inner_digest[32];
    sha256_ctx_t hi;
    sha256_init(&hi);
    sha256_update(&hi, ipad, 64);
    sha256_update(&hi, msg, msg_len);
    sha256_final(&hi, inner_digest);

    sha256_ctx_t ho;
    sha256_init(&ho);
    sha256_update(&ho, opad, 64);
    sha256_update(&ho, inner_digest, 32);
    sha256_final(&ho, out);
}

static bool ct_eq_32(const uint8_t a[32], const uint8_t b[32]) {
    uint8_t diff = 0;
    for (int i = 0; i < 32; i++) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return diff == 0;
}

/* ---------- Safe subprocess exec (ZERO shell invocation) ---------- */

static const char *find_ip_bin(void) {
    if (access("/sbin/ip", X_OK) == 0) return "/sbin/ip";
    if (access("/usr/sbin/ip", X_OK) == 0) return "/usr/sbin/ip";
    if (access("/bin/ip", X_OK) == 0) return "/bin/ip";
    return "/sbin/ip";
}

static int exec_ip(char *const argv[]) {
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        execv(argv[0], argv);
        _exit(127);
    }
    int status = 0;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) return -1;
    }
    return (WIFEXITED(status) && WEXITSTATUS(status) == 0) ? 0 : -1;
}

static bool valid_ifname(const char *s) {
    size_t n = strlen(s);
    if (n == 0 || n > 15 || s[0] == '-') return false;
    for (size_t i = 0; i < n; i++) {
        char c = s[i];
        bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                  (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.';
        if (!ok) return false;
    }
    return true;
}

/* ---------- Nonce dedup ring ---------- */

typedef struct {
    uint64_t nonces[NONCE_RING_SIZE];
    size_t   pos;
    size_t   count;
} nonce_ring_t;

static bool nonce_seen_or_insert(nonce_ring_t *r, uint64_t nonce) {
    for (size_t i = 0; i < r->count; i++) {
        if (r->nonces[i] == nonce) return true;
    }
    r->nonces[r->pos] = nonce;
    r->pos = (r->pos + 1u) % NONCE_RING_SIZE;
    if (r->count < NONCE_RING_SIZE) r->count++;
    return false;
}

/* Validate remote IPv6 peer for `ip -6 tunnel change <dev> remote <ip>`:
 * rejects ::, ::1, fe80::/10, fec0::/10, ff00::/8, ::ffff:0:0/96, ::/96,
 * non-global/non-ULA prefixes, and local == remote self-loops. */
static bool valid_ip6tnl_remote(const struct in6_addr *addr,
                                const struct in6_addr *self_v6,
                                bool has_self_v6) {
    if (IN6_IS_ADDR_UNSPECIFIED(addr) || IN6_IS_ADDR_LOOPBACK(addr) ||
        IN6_IS_ADDR_LINKLOCAL(addr) || IN6_IS_ADDR_SITELOCAL(addr) ||
        IN6_IS_ADDR_MULTICAST(addr) || IN6_IS_ADDR_V4MAPPED(addr) ||
        IN6_IS_ADDR_V4COMPAT(addr)) {
        return false;
    }
    if (has_self_v6 && memcmp(addr, self_v6, sizeof(*addr)) == 0) {
        return false;
    }
    uint8_t b0 = addr->s6_addr[0];
    /* Allow Global Unicast (2000::/3) or ULA (fc00::/7) only. */
    return ((b0 & 0xe0u) == 0x20u) || ((b0 & 0xfeu) == 0xfcu);
}

/* ---------- Self-test (RFC 4231 HMAC + nonce ring + IPv6 remote validator) ---------- */

static int run_self_test(void) {
    static const uint8_t expected[32] = {
        0x5b, 0xdc, 0xc1, 0x46, 0xbf, 0x60, 0x75, 0x4e,
        0x6a, 0x04, 0x24, 0x26, 0x08, 0x95, 0x75, 0xc7,
        0x5a, 0x00, 0x3f, 0x08, 0x9d, 0x27, 0x39, 0x83,
        0x9d, 0xec, 0x58, 0xb9, 0x64, 0xec, 0x38, 0x43
    };
    uint8_t got[32];
    hmac_sha256((const uint8_t *)"Jefe", 4,
                (const uint8_t *)"what do ya want for nothing?", 28, got);
    if (!ct_eq_32(got, expected)) {
        fprintf(stderr, "self-test FAILED: RFC 4231 HMAC-SHA256 mismatch\n");
        return 1;
    }
    nonce_ring_t ring;
    memset(&ring, 0, sizeof(ring));
    if (nonce_seen_or_insert(&ring, 42) || !nonce_seen_or_insert(&ring, 42)) {
        fprintf(stderr, "self-test FAILED: nonce ring\n");
        return 1;
    }
    struct in6_addr self6, probe6;
    inet_pton(AF_INET6, "2001:db8:cafe::1", &self6);
    const char *bad_v6[] = {
        "::", "::1", "fe80::1", "ff02::1", "::ffff:203.0.113.5", "2001:db8:cafe::1"
    };
    for (size_t i = 0; i < sizeof(bad_v6) / sizeof(bad_v6[0]); i++) {
        inet_pton(AF_INET6, bad_v6[i], &probe6);
        if (valid_ip6tnl_remote(&probe6, &self6, true)) {
            fprintf(stderr, "self-test FAILED: accepted forbidden ip6tnl remote %s\n", bad_v6[i]);
            return 1;
        }
    }
    inet_pton(AF_INET6, "2001:db8:1234::99", &probe6);
    if (!valid_ip6tnl_remote(&probe6, &self6, true)) {
        fprintf(stderr, "self-test FAILED: rejected valid global IPv6 remote\n");
        return 1;
    }
    printf("ferro-vps-agent self-test OK (RFC4231 HMAC-SHA256 + nonce ring + ip6tnl validator)\n");
    return 0;
}

static bool load_psk_file(const char *path, char *out, size_t cap) {
    FILE *f = fopen(path, "r");
    if (!f) return false;
    if (!fgets(out, (int)cap, f)) {
        fclose(f);
        return false;
    }
    fclose(f);
    size_t n = strlen(out);
    while (n > 0 && (out[n - 1] == '\n' || out[n - 1] == '\r' || out[n - 1] == ' ')) {
        out[--n] = '\0';
    }
    return n > 0;
}

int main(int argc, char **argv) {
    const char *bind_ip = "0.0.0.0";
    uint16_t ctrl_port = 51821;
    uint16_t data_port = 51820;
    const char *dev = "npu0";
    const char *mode_str = "fou";
    const char *psk_file = NULL;
    const char *local_v6_str = NULL;
    bool dry_run = false;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--self-test") == 0) {
            return run_self_test();
        } else if (strcmp(argv[i], "--dry-run") == 0) {
            dry_run = true;
        } else if (strcmp(argv[i], "--bind") == 0 && i + 1 < argc) {
            bind_ip = argv[++i];
        } else if (strcmp(argv[i], "--ctrl-port") == 0 && i + 1 < argc) {
            ctrl_port = (uint16_t)atoi(argv[++i]);
        } else if (strcmp(argv[i], "--data-port") == 0 && i + 1 < argc) {
            data_port = (uint16_t)atoi(argv[++i]);
        } else if (strcmp(argv[i], "--dev") == 0 && i + 1 < argc) {
            dev = argv[++i];
        } else if (strcmp(argv[i], "--mode") == 0 && i + 1 < argc) {
            mode_str = argv[++i];
        } else if (strcmp(argv[i], "--psk-file") == 0 && i + 1 < argc) {
            psk_file = argv[++i];
        } else if (strcmp(argv[i], "--local-v6") == 0 && i + 1 < argc) {
            local_v6_str = argv[++i];
        } else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            printf("Usage: ferro-vps-agent [--bind IP] [--ctrl-port 51821] [--data-port 51820] "
                   "[--dev npu0] [--mode fou|gue|ip6tnl] [--local-v6 IP] [--psk-file PATH] [--dry-run] [--self-test]\n");
            return 0;
        }
    }

    struct in6_addr self_v6;
    bool has_self_v6 = false;
    memset(&self_v6, 0, sizeof(self_v6));
    if (local_v6_str && local_v6_str[0] != '\0') {
        if (inet_pton(AF_INET6, local_v6_str, &self_v6) != 1) {
            fprintf(stderr, "invalid --local-v6 '%s'\n", local_v6_str);
            return 2;
        }
        has_self_v6 = true;
    }

    if (!valid_ifname(dev)) {
        fprintf(stderr, "invalid --dev '%s'\n", dev);
        return 2;
    }

    uint8_t expected_carrier = CARRIER_FOU;
    if (strcmp(mode_str, "gue") == 0) expected_carrier = CARRIER_GUE;
    else if (strcmp(mode_str, "ip6tnl") == 0) expected_carrier = CARRIER_IP6TNL;
    else if (strcmp(mode_str, "fou") != 0) {
        fprintf(stderr, "invalid --mode '%s' (expected fou|gue|ip6tnl)\n", mode_str);
        return 2;
    }

    char psk[MAX_PSK_LEN + 1];
    memset(psk, 0, sizeof(psk));
    const char *env_psk = getenv("FERRO_VPS_PSK");
    if (env_psk && env_psk[0] != '\0') {
        snprintf(psk, sizeof(psk), "%s", env_psk);
    } else if (psk_file) {
        if (!load_psk_file(psk_file, psk, sizeof(psk))) {
            fprintf(stderr, "failed reading PSK from %s\n", psk_file);
            return 2;
        }
    } else {
        fprintf(stderr, "FERRO_VPS_PSK env var or --psk-file is required\n");
        return 2;
    }
    size_t psk_len = strlen(psk);

    bool is_v6 = strchr(bind_ip, ':') != NULL;
    int fd = socket(is_v6 ? AF_INET6 : AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) {
        perror("socket");
        return 1;
    }
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

    if (is_v6) {
        /* Enable dual-stack reception on `--bind ::` so IPv4-mapped clients work seamlessly. */
        int zero = 0;
        (void)setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &zero, sizeof(zero));
        struct sockaddr_in6 sa;
        memset(&sa, 0, sizeof(sa));
        sa.sin6_family = AF_INET6;
        sa.sin6_port = htons(ctrl_port);
        if (inet_pton(AF_INET6, bind_ip, &sa.sin6_addr) != 1) {
            fprintf(stderr, "invalid IPv6 bind address '%s'\n", bind_ip);
            close(fd);
            return 2;
        }
        if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
            perror("bind6");
            close(fd);
            return 1;
        }
    } else {
        struct sockaddr_in sa;
        memset(&sa, 0, sizeof(sa));
        sa.sin_family = AF_INET;
        sa.sin_port = htons(ctrl_port);
        if (inet_pton(AF_INET, bind_ip, &sa.sin_addr) != 1) {
            fprintf(stderr, "invalid IPv4 bind address '%s'\n", bind_ip);
            close(fd);
            return 2;
        }
        if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
            perror("bind4");
            close(fd);
            return 1;
        }
    }

    struct sigaction sa_sig;
    memset(&sa_sig, 0, sizeof(sa_sig));
    sa_sig.sa_handler = on_signal;
    sigemptyset(&sa_sig.sa_mask);
    sa_sig.sa_flags = 0; /* Do NOT set SA_RESTART so SIGTERM interrupts recvfrom() */
    sigaction(SIGINT, &sa_sig, NULL);
    sigaction(SIGTERM, &sa_sig, NULL);

    fprintf(stdout, "ferro-vps-agent listening on %s:%u (dev=%s mode=%s data_port=%u dry_run=%d)\n",
            bind_ip, ctrl_port, dev, mode_str, data_port, dry_run ? 1 : 0);
    fflush(stdout);

    nonce_ring_t ring;
    memset(&ring, 0, sizeof(ring));
    char last_remote_ip[INET6_ADDRSTRLEN] = "";
    uint16_t last_remote_port = 0;
    const char *ip_bin = find_ip_bin();

    while (!g_stop) {
        uint8_t buf[128];
        struct sockaddr_storage peer;
        socklen_t peer_len = sizeof(peer);
        ssize_t n = recvfrom(fd, buf, sizeof(buf), 0, (struct sockaddr *)&peer, &peer_len);
        if (n < 0) {
            if (errno == EINTR) {
                if (g_stop) break;
                continue;
            }
            break;
        }
        if (n != WIRE_LEN) continue;
        if (memcmp(buf, "FNPU", 4) != 0 || buf[4] != WIRE_VERSION) continue;

        uint8_t expect_mac[32];
        hmac_sha256((const uint8_t *)psk, psk_len, buf, SIGNED_PREFIX_LEN, expect_mac);
        if (!ct_eq_32(expect_mac, buf + SIGNED_PREFIX_LEN)) {
            continue;
        }

        uint8_t op = buf[5];
        uint8_t carrier = buf[6];
        uint8_t flags = buf[7];
        uint32_t tunnel_id = load_be32(buf + 8);
        uint16_t req_data_port = (uint16_t)(((uint16_t)buf[12] << 8) | buf[13]);
        uint64_t ts = load_be64(buf + 16);
        uint64_t nonce = load_be64(buf + 24);
        uint64_t now = (uint64_t)time(NULL);
        uint64_t delta = (now >= ts) ? (now - ts) : (ts - now);
        if (delta > ANTI_REPLAY_SEC) continue;
        if (nonce_seen_or_insert(&ring, nonce)) continue;

        char obs_ip[INET6_ADDRSTRLEN] = "";
        uint16_t obs_port = 0;
        uint8_t ack_ip_bytes[16];
        memset(ack_ip_bytes, 0, sizeof(ack_ip_bytes));
        uint8_t ack_flags = 0;
        bool peer_is_v4 = false;
        struct in6_addr peer_v6;
        memset(&peer_v6, 0, sizeof(peer_v6));

        if (peer.ss_family == AF_INET) {
            const struct sockaddr_in *p4 = (const struct sockaddr_in *)&peer;
            inet_ntop(AF_INET, &p4->sin_addr, obs_ip, sizeof(obs_ip));
            obs_port = ntohs(p4->sin_port);
            peer_is_v4 = true;
            ack_flags = FLAG_CLIENT_V4;
            ack_ip_bytes[10] = 0xff;
            ack_ip_bytes[11] = 0xff;
            memcpy(ack_ip_bytes + 12, &p4->sin_addr, 4);
        } else if (peer.ss_family == AF_INET6) {
            const struct sockaddr_in6 *p6 = (const struct sockaddr_in6 *)&peer;
            obs_port = ntohs(p6->sin6_port);
            if (IN6_IS_ADDR_V4MAPPED(&p6->sin6_addr)) {
                struct in_addr v4;
                memcpy(&v4, &p6->sin6_addr.s6_addr[12], 4);
                inet_ntop(AF_INET, &v4, obs_ip, sizeof(obs_ip));
                peer_is_v4 = true;
                ack_flags = FLAG_CLIENT_V4;
                ack_ip_bytes[10] = 0xff;
                ack_ip_bytes[11] = 0xff;
                memcpy(ack_ip_bytes + 12, &v4, 4);
            } else {
                inet_ntop(AF_INET6, &p6->sin6_addr, obs_ip, sizeof(obs_ip));
                peer_v6 = p6->sin6_addr;
                ack_flags = FLAG_CLIENT_V6;
                memcpy(ack_ip_bytes, &p6->sin6_addr, 16);
            }
        }

        uint8_t ack_op = OP_ACK_OK;
        if (op == OP_UPDATE && carrier == expected_carrier) {
            char target_ip[INET6_ADDRSTRLEN] = "";
            uint16_t target_port =
                ((flags & FLAG_USE_OBS_PORT) != 0 || req_data_port == 0) ? obs_port : req_data_port;

            if (carrier == CARRIER_IP6TNL) {
                struct in6_addr cand_v6;
                bool has_cand = false;
                if ((flags & FLAG_CLIENT_V6) != 0) {
                    memcpy(&cand_v6, buf + 32, 16);
                    has_cand = true;
                } else if (!peer_is_v4 && peer.ss_family == AF_INET6) {
                    cand_v6 = peer_v6;
                    has_cand = true;
                }
                if (!has_cand || !valid_ip6tnl_remote(&cand_v6, &self_v6, has_self_v6)) {
                    ack_op = OP_ACK_ERR;
                } else {
                    inet_ntop(AF_INET6, &cand_v6, target_ip, sizeof(target_ip));
                    if (target_ip[0] != '\0' && strcmp(target_ip, last_remote_ip) != 0) {
                        if (dry_run) {
                            fprintf(stdout, "[dry-run] ip -6 tunnel change %s remote %s\n", dev, target_ip);
                            fflush(stdout);
                            snprintf(last_remote_ip, sizeof(last_remote_ip), "%s", target_ip);
                        } else {
                            char *args[] = {
                                (char *)ip_bin, "-6", "tunnel", "change",
                                (char *)dev, "remote", target_ip, NULL
                            };
                            if (exec_ip(args) == 0) {
                                snprintf(last_remote_ip, sizeof(last_remote_ip), "%s", target_ip);
                                fprintf(stdout, "updated ip6tnl %s remote -> %s\n", dev, target_ip);
                                fflush(stdout);
                            } else {
                                ack_op = OP_ACK_ERR;
                            }
                        }
                    }
                }
            } else {
                /* FOU / GUE: trust observed UDP source IP (and obs_port when CGNAT-remapped!). */
                if (!peer_is_v4) {
                    ack_op = OP_ACK_ERR;
                } else {
                    snprintf(target_ip, sizeof(target_ip), "%s", obs_ip);
                    if (target_port == 0) target_port = data_port;
                    if (strcmp(target_ip, last_remote_ip) != 0 || target_port != last_remote_port) {
                        char sport_s[16], dport_s[16];
                        snprintf(sport_s, sizeof(sport_s), "%u", data_port);
                        snprintf(dport_s, sizeof(dport_s), "%u", target_port);
                        const char *enc = (carrier == CARRIER_GUE) ? "gue" : "fou";
                        if (dry_run) {
                            fprintf(stdout,
                                    "[dry-run] ip link set dev %s type ipip remote %s encap %s encap-sport %s encap-dport %s encap-nocsum\n",
                                    dev, target_ip, enc, sport_s, dport_s);
                            fflush(stdout);
                            snprintf(last_remote_ip, sizeof(last_remote_ip), "%s", target_ip);
                            last_remote_port = target_port;
                        } else {
                            char *args[] = {
                                (char *)ip_bin, "link", "set", "dev", (char *)dev,
                                "type", "ipip", "remote", target_ip,
                                "encap", (char *)enc,
                                "encap-sport", sport_s,
                                "encap-dport", dport_s,
                                "encap-nocsum", NULL
                            };
                            if (exec_ip(args) == 0) {
                                snprintf(last_remote_ip, sizeof(last_remote_ip), "%s", target_ip);
                                last_remote_port = target_port;
                                fprintf(stdout, "updated %s %s remote -> %s:%u\n",
                                        enc, dev, target_ip, target_port);
                                fflush(stdout);
                            } else {
                                ack_op = OP_ACK_ERR;
                            }
                        }
                    }
                }
            }
        } else if (op != OP_PING && op != OP_UPDATE) {
            ack_op = OP_ACK_ERR;
        }

        uint8_t reply[WIRE_LEN];
        memset(reply, 0, sizeof(reply));
        memcpy(reply, "FNPU", 4);
        reply[4] = WIRE_VERSION;
        reply[5] = ack_op;
        reply[6] = expected_carrier;
        reply[7] = ack_flags;
        store_be32(reply + 8, tunnel_id);
        reply[12] = (uint8_t)(obs_port >> 8);
        reply[13] = (uint8_t)(obs_port & 0xffu);
        store_be64(reply + 16, now);
        store_be64(reply + 24, nonce);
        memcpy(reply + 32, ack_ip_bytes, 16);
        hmac_sha256((const uint8_t *)psk, psk_len, reply, SIGNED_PREFIX_LEN,
                    reply + SIGNED_PREFIX_LEN);
        (void)sendto(fd, reply, sizeof(reply), 0, (struct sockaddr *)&peer, peer_len);
    }

    close(fd);
    return 0;
}
