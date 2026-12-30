# FerroOS Phase 2 — ZX279133 `IDM ↔ BTTL SEC` Zero-Copy UDP-GCM Fastpath Spec

> **Status**: Implementation-ready architecture & register specification (target: Phase 2 after Phase 1 `ip6tnl` / PPU `FOU/GUE` live silicon benchmark).
> **Scope**: Encrypted + obfuscated arbitrary-port UDP tunnel under `dev npu0`, reusing Phase 1 control plane (`ferro-npu-proxy` + `ferro-vps-agent` + Split-Brain Clash DNS/`nftset`) with zero userspace data-plane copies and zero `sk_buff`/netfilter/XFRM overhead on the hot path.

---

## 1. Silicon Boundary & Architectural Motivation

Verified by ZX279133 DTS (`zx279133.dtsi:372-400`), kernel driver (`257`/`258`/`259`/`261`), and OEM `ipsec.ko`/`np.ko`/`plat_132.ko` decompilation:

1. **No Hardware `PPU/NP ↔ BTTL SEC` Direct Ring**:
   - `ipsec: crypto@12000000` (16 MiB) + `trng@13000000` is a standalone **non-coherent** AXI lookaside engine with a private 2 MiB DDR ring (`0x8f800000` on G100S) and 4 CPU-driven FIFO pairs (`ctrl` at `bttl + 0x500000`, `fifo` at `bttl + 0x580000`).
   - On `secmon`-enabled G100S silicon, PD1..PD3 are unavailable, so kernel Crypto API and userspace `/dev/zx279133-sec` share **1Q-Mux PD0** (`CPU_NUM=1`, 1,020 enc + 1,020 dec inflight slots).
   - OEM `np.ko` has zero BTTL SEC MMIO wiring; PPU traps ESP/AH to CPU (`NPU_MCODE.md:110`).
2. **Why Standard Linux `xfrm0` Caps Out Early**:
   - Full `napi_build_skb` + bridge + `nftables` + policy route + XFRM ESP + `esp_output` per packet.
   - Non-coherent `DMA_FROM_DEVICE` `DC CIVAC` safety (`zx_can_zerocopy_dst_hw()`, `258:206-220`) requires 64B start & length alignment. Standard `sk_buff` ESP payloads fail this check → ~100% hit `gcm_half_src_zc` (1.4 KB `memcpy_to_sglist()` back into `skb` on every packet).
   - Pre-fix `coal_ticks = 16` (~23–80 ns at `sec_wclk` ≤200 MHz / `ipsec_wclk` 688.128 MHz) defeated hardware IRQ coalescing (fixed to OEM `coal_pkts = 64`, `coal_ticks = 40000` in `257`).
3. **OEM Blueprint (`plat_132.ko:cpu_net_rx` + `ipsec.ko:ipsec_tx` / `ipsec_poll`)**:
   - Intercept matched packets on raw **IDM RX frames** *before* `napi_build_skb()`.
   - Run **in-place BTTL SEC DMA** (`src_phys == dst_phys`) on a 64B-aligned, exclusively owned buffer (zero payload `memcpy`, zero `skb_shared_info` clobber risk).
   - Drain completions in **NAPI** (`coal_pkts = 64`, `coal_ticks = 40000`) and batch-submit up to 32–64 completed frames into IDM TX with **one TX doorbell**.

---

## 2. Wire Format & UDP Stealth / Obfuscation

Designed to look like ordinary high-entropy UDP traffic (arbitrary configurable port, e.g., UDP `443` or dynamic ephemeral port negotiated by `ferro-vps-agent`), NAT/CGNAT-friendly, and 100% aligned for single-pass BTTL SEC AES-128-GCM.

### 2.1 Packet Layout on Wire

```text
+--------------------+---------------+-------------------+---------------------------------+---------------+
| Outer L2 (+VLAN/   | Outer IPv4/6  | Outer UDP (8B)    | Ferro-SEC Header (16B, AAD)     | Ciphertext    |
| PPPoE)             | (20B / 40B)   | sport/dport/len   | [4B ver|fl|kid|rsv][4B spi]     | (inner IPv4/6)|
|                    |               | csum=0 (IPv4)     | [8B seq64 (big-endian)]         | + 16B GCM ICV |
+--------------------+---------------+-------------------+---------------------------------+---------------+
                                                         |<-- 16B AAD (in ctxStatic+192) ->|<-- in-place ->|
```

| Field | Offset (from UDP payload) | Size | Semantics |
| --- | --- | --- | --- |
| `hdr_word0` | `+0` | 4 B | `ver[31:28]=0x1`, `flags[27:24]` (`bit0`: obfuscated hdr, `bit1`: keepalive/control), `key_id[23:16]` (`0` or `1`), `pad_len[15:8]` (optional random tail pad `0..63B`), `inner_proto[7:0]` (`4`=IPv4, `41`=IPv6) |
| `spi` | `+4` | 4 B | Session / tunnel identifier negotiated by `ferro-vps-agent` (supports CGNAT port roam without dropping SA) |
| `seq64` | `+8` | 8 B | Strictly monotonic 64-bit packet sequence number (anti-replay + explicit 8B IV suffix) |
| `payload` | `+16` | `N` B | Encrypted inner IPv4/IPv6 packet (+ optional `pad_len` random bytes) |
| `icv` | `+16 + N` | 16 B | AES-128-GCM authentication tag |

### 2.2 Nonce / IV Construction (RFC 4106 / NIST SP 800-38D Safe)

- **12-byte GCM IV** = `salt[4]` (derived per direction `TX`/`RX` from session PSK via HKDF-SHA256) `||` `seq64[8]`.
- Different `salt` per direction (`router->vps` vs `vps->router`) guarantees nonce uniqueness even when both directions start `seq64 = 1`.
- Hard rekey ceiling at `seq64 >= 2^31` or 1 hour (whichever comes first), well below AES-GCM invocation limits.

### 2.3 Header Obfuscation (Zero Extra BTTL Pass)

- To eliminate static DPI fingerprints (`ver=0x1`, fixed `spi`, monotonic `seq64`) without adding a second crypto pass:
  - Derive a 16-byte `hdr_mask_key` per SA epoch.
  - On TX (after GCM encrypt produces 16B `icv`): XOR the 16B wire header bytes `[0..15]` with `mask16 = SipHash/ChaCha-quarterround(hdr_mask_key, icv[0..15])` (16 bytes of XOR on CPU takes <15 ns, **zero extra DMA**!).
  - On RX (before BTTL SEC decrypt): compute `mask16` from trailing 16B `icv[0..15]`, XOR bytes `[0..15]` back in-place to recover plaintext `hdr_word0 || spi || seq64`, validate `spi`/`key_id`/anti-replay window, then pass plaintext 16B header as AAD to BTTL SEC.
  - Wire appearance: **100% uniformly random UDP payload** with zero fixed magic bytes, zero plaintext SPI, and zero visible sequence counter.

### 2.4 Checksum & MTU / MSS Budget

- **Outer IPv4**: Set `uh->check = 0` (RFC 6935/6936) and compute 20B IPv4 header checksum incrementally (or 10-insn `ip_fast_csum()`), completely avoiding `skb_checksum_help()` (note `zx279133_tx_csum_supported()` at `330:3947-3968` only offloads IPv4 TCP and disables on `pon`).
- **Outer IPv6**: RFC 6936 permits `uh->check = 0` for tunnel encapsulators when inner packets carry integrity protection (GCM 16B ICV strictly supersedes UDP 16-bit checksum); negotiate `ipv6_udp_zero_csum` flag in `ferro-vps-agent` (`IPV6_NO_CHECK6_TX/RX` on VPS socket) so outer IPv6 also avoids 1.5 KB SW checksum.
- **Overhead & MTU** (zero fragmentation over 1492B PPPoE WAN):
  - Outer IPv4: `20 (IP) + 8 (UDP) + 16 (Hdr) + 16 (ICV) = 60 B` → `npu0 MTU = 1432` (PPPoE) / `1440` (IPoE), TCP MSS clamp `1372` / `1380`.
  - Outer IPv6: `40 (IPv6) + 8 (UDP) + 16 (Hdr) + 16 (ICV) = 80 B` → `npu0 MTU = 1412` (PPPoE) / `1420` (IPoE), TCP MSS clamp `1352` / `1360`.

---

## 3. 64B-Aligned Zero-Copy `page_pool` Buffer Contract (`100% zc_inplace`)

Why `258`'s `gcm_half_src_zc` copy happened on `xfrm0`: `zx_can_zerocopy_dst_hw()` (`258:206-220`) rejects any caller buffer whose start VA or length is not 64B-aligned, because `dma_unmap_single(DMA_FROM_DEVICE)` issues `DC CIVAC` across whole 64B cache lines and would clobber adjacent `skb_shared_info` or sibling fragments.

In Phase 2, **the fastpath owns the entire `page_pool` 4 KiB page** (already allocated by `zx279133-idm.c` for IDM RX):

```text
Offset within 4 KiB IDM page_pool page (64B-aligned base = page_va):
  [0x000 .. 0x03F] (64B)  : Fastpath descriptor / metadata scratch (CPU-only, never DMA'd)
  [0x040 .. 0x0FF] (192B) : L2/VLAN/PPPoE + Outer IP(40B) + UDP(8B) + Ferro-SEC Hdr(16B) headroom
  [0x100 .. 0x6FF] (1536B): Payload + 16B GCM ICV  <-- START = page_va + 0x100 (256B aligned!)
  [0x700 .. 0x73F] (64B)  : Dedicated 64B DMA tail guard (never holds skb_shared_info!)
```

1. **IDM RX alignment**: Program/offset inner IP payload start at `page_va + 0x100` (or verify `(va & 63) == 0`; on unaligned frames from Wi-Fi/LAN whose Ethernet header is 14B, either set IDM RX `NET_IP_ALIGN` offset so inner L3 starts at `0x100` — i.e., L2 starts at `0x100 - 14 = 0xF2` — so **inner IP payload starts at exact 64B boundary `0x100` with ZERO copy!**).
2. **Tail alignment**: Round the DMA invalidation span up via `dma_span = ALIGN(pay_out_len, 64)`. Because `[0x700..0x73F]` is an unused 64B guard (no `skb_shared_info` on this page), `DC CIVAC` on `[0x100 .. 0x100 + dma_span)` is **100% memory-safe**!
3. **Cache Maintenance Budget Per Packet (Non-Coherent BTTL SEC + CCI-Coherent IDM)**:
   - Because `plat_132.ko.c:23585` (`nppt_idm_cci_enable`) enables hardware CCI coherency for IDM DMA on ZX279133, **IDM RX and IDM TX require ZERO CPU cache flushes** when CCI snoop is active!
   - Only BTTL SEC (non-coherent) needs:
     - Pre-SEC: `dma_sync_single_for_device(sec_dev, dma_pay, pay_in_len, DMA_TO_DEVICE)` (clean payload).
     - Post-SEC: `dma_sync_single_for_cpu(sec_dev, dma_pay, ALIGN(pay_out_len, 64), DMA_FROM_DEVICE)` (invalidate ciphertext + 16B ICV; CPU only reads the 16B ICV for header obfuscation mask, leaving ciphertext lines cold while IDM TX reads straight from DDR/CCI!).
   - **Total payload `memcpy` count: ZERO (`0`)**.

---

## 4. Register-Level BTTL SEC PD0 Submission & NAPI Completion

### 4.1 Verified Hardware Registers (`bttl = 0x12000000`, `ctrl = bttl + 0x500000`, `fifo = bttl + 0x580000`)

| Register | Offset | Value / Semantics (Verified in `257` & OEM `ipsec.ko.c`) |
| --- | --- | --- |
| `ZX_CTRL_COAL_PKTS_ENC/DEC` | `ctrl + 0x028 / 0x02c` | **`64` (`0x40`)** — OEM `ipsec.ko.c:1272-1273` |
| `ZX_CTRL_COAL_TICKS_ENC/DEC` | `ctrl + 0x030 / 0x034` | **`40000` (`0x9c40`)** — OEM `ipsec.ko.c:1274-1275` (~58–200 µs) |
| `ZX_FIFO_PUSH_ENC(0) / DEC(0)` | `fifo + 0x000 / 0x010` | Write 32-bit physical address of 128B PD slot (`ring_phys + idx * 128`) |
| `ZX_CTRL_DB_ENC(0) / DEC(0)` | `ctrl + 0x080 / 0x090` | Write **batch count `N`** (`1..64`) ONCE per NAPI poll batch (amortizes MMIO + `wmb()`) |
| `ZX_CTRL_DONE_ENC(0) / DEC(0)` | `ctrl + 0x0e0 / 0x0f0` | Read completed descriptor count on PD0 |
| `ZX_FIFO_POP_ENC(0) / DEC(0)` | `fifo + 0x020 / 0x030` | Pop completed `pd_phys` |
| `ZX_CTRL_ACK_ENC(0) / DEC(0)` | `ctrl + 0x0a0 / 0x0b0` | Write `1` per popped entry |
| `ZX_PD_STATUS_OFFSET` | `PD + 0x1e` (BE16) | `0xffff` = OK; `(st & 0xefff) == 0x0102` = GCM ICV mismatch (`-EBADMSG`) |

### 4.2 Direct In-Kernel Fastpath Hook (Coexisting Cleanly with Crypto API & 1Q-Mux PD0)

Rather than bypassing `zx279133-ipsec.c` with a conflicting MMIO driver, expose a lightweight **in-kernel direct batch API** from `zx279133-ipsec.c` sharing PD0 slots `0..2047`:

```c
struct zx_sec_direct_sa {
    u8  key[16];          /* AES-128-GCM key */
    u8  salt[4];          /* 4B per-direction nonce salt */
    u8  hdr_mask_key[16]; /* 16B wire header obfuscation key */
    u32 spi;
    u8  key_id;
    u16 ctx_static_slot;  /* Dedicated resident ctxStatic slot (key written ONCE on rekey!) */
};

struct zx_sec_direct_op {
    struct page *page;    /* Owned IDM page_pool page */
    dma_addr_t   dma_pay; /* 64B-aligned payload VA+0x100 */
    u16          pay_len; /* Inner IP len (enc) or ciphertext+16B ICV (dec) */
    u8           dir;     /* 0=ENC, 1=DEC */
    u8           aad[16]; /* Plaintext Ferro-SEC header -> staged into ctxStatic+192 or inline */
    u8           iv[12];  /* salt[4] || seq64[8] */
    void        *cb_ctx;  /* Fastpath TX/RX queue metadata */
};

int zx_ipsec_direct_submit_batch(struct zx_sec_direct_sa *sa,
                                 struct zx_sec_direct_op *ops,
                                 unsigned int nr_ops,
                                 zx_sec_direct_cb_t done_cb);
```

Key wins over Linux Crypto API (`aead_request` + `scatterlist`):
1. **Zero `aead_request` / `scatterlist` / `sk_buff` allocation** per packet.
2. **Resident `ctxStatic` key**: AES-128 key + round keys written to `ring_virt + ZX_CTX_STATIC_OFFSET + slot * 320` **once at SA creation/rekey**, not copied per packet.
3. **Batch doorbell**: IDM RX NAPI (`zx279133_idm_rx_poll_group`, budget 64) collects up to `N` matched `npu0` frames → submits all `N` descriptors to `ZX_FIFO_PUSH_ENC(0)` with a **single `writel(N, ZX_CTRL_DB_ENC(0))`**!
4. **NAPI completion + batched IDM TX**: Replace `done_tasklet` for direct-SA completions (or run inside a dedicated `napi_struct` with weight 64, mirroring OEM `ipsec.ko:ipsec_poll`):
   - Drain up to 64 completed `pd_phys` entries per poll.
   - Verify `PD + 0x1e == 0xffff` (drop on ICV fail, increment counter).
   - TX direction: apply 16B `hdr_mask_key` XOR using completed `icv`, prepend pre-baked L2(+VLAN/+PPPoE)+Outer IP+UDP template (total copy ≤ 62 bytes), fill IP/UDP lengths + incremental IPv4 header checksum, push all `M` frames into IDM TX ring, ring **ONE IDM TX doorbell** (`zx279133_idm_tx_batch()`).
   - RX direction: strip outer L2+IP+UDP+16B header, lookup inner 5-tuple fast-forward table (populated from Linux `nf_flow_table` / conntrack, matching OEM `ipsec.ko:find_dn_entry`) → push directly to LAN IDM TX or **Wi-Fi 7 WOE TX (`D-16a`)**; on miss (first packet / TCP SYN/FIN/RST / router-local DNS), call `napi_build_skb()` and hand to `netif_receive_skb()` cleanly!

---

## 5. Anti-Replay, Dual-Slot Key Rotation & Control Plane (`ferro-vps-agent`)

### 5.1 Anti-Replay Window (RFC 6479 Bitmask)

- Per-SA RX state maintains `u64 seq_max` + `unsigned long bitmap[BITS_TO_LONGS(1024)]` (128 bytes, matching `xfrm0` `replay_window=1024` for Wi-Fi 7 AMPDU + multi-queue reordering).
- Pre-check **before** BTTL SEC submission (reject stale/duplicate `seq64` in O(1) without wasting a BTTL descriptor); **commit** bit into `bitmap` ONLY **after** BTTL SEC returns `ZX_PD_STATUS_OK` (`0xffff`) so spoofed packets cannot shift the window!

### 5.2 Seamless Dual-Slot Key Rotation (`key_id ∈ {0, 1}`)

Reuse `ferro-vps-agent`'s authenticated UDP/HTTPS control channel (HMAC-SHA256 + timestamp anti-replay PSK from Phase 1 `#1873`):
1. **Epoch `K` active (`key_id = 0`)**: Both peers encrypt with slot `0` and accept decrypt on slots `{0, 1}`.
2. **Rekey trigger** (every 30 min or `2^30` packets): Router initiates ephemeral X25519 ECDH (authenticated by PSK HMAC-SHA256) with `ferro-vps-agent` → derives fresh `(tx_key, rx_key, tx_salt, rx_salt, hdr_mask_key)` for slot `1` (PFS!).
3. **Commit handshake**:
   - Step A: Both sides install slot `1` RX SA first (zero packet loss during cutover).
   - Step B: Both sides flip TX active slot `0 -> 1` and keep slot `0` RX alive for a 30s drain grace period.
   - Step C: After 30s, `memzero_explicit()` slot `0` keys & `ctxStatic` slot.
4. **CGNAT / PPPoE Roam**: Because `spi` + valid GCM ICV authenticate every data packet, VPS dynamically updates peer `(remote_ip, remote_port)` on authenticated packet receipt or heartbeat in `< 10 ms`.

### 5.3 VPS Side Peer Architecture

- **Primary (10+ Gbps capable)**: Compact **eBPF/XDP (`XDP_DRV`)** or **Rust/C `AF_XDP` / `recvmmsg`+`sendmmsg` AES-NI** daemon (`ferro-vps-sec`) attaching to VPS NIC / `tun` (`npu0`), sharing the exact same 16B header + AES-128-GCM + dual-slot key table from `ferro-vps-agent` (on x86_64/ARMv8 VPS with AES-NI/CE, single-core AES-128-GCM exceeds 4–8 Gbps).

---

## 6. Fallback Ladder & Live Silicon Acceptance Gates

### 6.1 Multi-Tier Fallback Ladder (Driven by `ferro-npu-proxy` `WatchMachine`)

1. **Tier 1 (Default)**: `npu0` Phase 2 `IDM ↔ BTTL SEC` obfuscated UDP-GCM (estimated **700–1,000+ Mbps @ 35–55% CPU** on G100S 2× A53 @ 1.2 GHz).
2. **Tier 2 (UDP-Blocked / Heavy-DPI Fallback)**: Lightweight Rust **kTLS 1.3 AES-128-GCM + `splice()`** proxy on TCP/443 (uses `258` + `coal_ticks=40000`, estimated **250–450 Mbps**; zero Go runtime overhead).
3. **Tier 3 (Degraded Fail-Open)**: Direct WAN (`DegradedBypass` blackhole/fail-open per `ferro-ipsec` supervisor).

### 6.2 Live G100S A/B Benchmark & Acceptance Gates

Before coding Phase 2, run the following live A/B baseline on G100S (`192.168.10.1`):

1. **Baseline BTTL SEC HW ceiling (pure PD0)**:
   ```sh
   cat /sys/kernel/debug/zx279133-ipsec/bench
   ```
   Record 1408B `aes-128-gcm [gcm(aes)]` (`q=32` and `q=128`) Mbps & kpps.
2. **Coalescing A/B on existing `xfrm0`** (`coal_ticks=16` vs OEM `coal_ticks=40000`, `coal_pkts=64`):
   ```sh
   # Under steady iperf3 upload over xfrm0:
   zx-sec-ctl diag 5
   ```
   **Pass criteria for Phase 1.5 coalescing fix**:
   - `coal_pkts/ticks : 64 / 40000` confirmed active after boot (no fallback to `coal_pkts=1`).
   - `pd0_hw_fifo` `irqs/s` drops by **≥ 8×** at 38–150 Mbps (`pkts/irq` rises from `~1` to `>= 8..64`).
   - Single-packet ping RTT delta `< 0.5 ms` (timer bounded at `58–200 us`).
   - `Errors = 0`, `Fallbacks = 0`.
3. **Phase 2 Direct Fastpath Gate (post-implementation)**:
   - `gcm_dma_paths`: **`zc_inpl >= 99%`**, `half_src == 0`, `kmalloc == 0`.
   - Zero `sk_buff` allocations on established `npu0` flows.
   - Bidirectional `Wi-Fi 7 WOE / 2.5G LAN ↔ npu0 ↔ PON ↔ VPS` sustained throughput **≥ 600 Mbps** at **≤ 55% total CPU** with `0` packet loss / `0` ICV errors across a live `key_id 0 -> 1` rekey rotation.
