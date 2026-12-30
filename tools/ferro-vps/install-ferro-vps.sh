#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# FerroOS Zero-CPU NPU Hardware Tunnel — One-Command Ubuntu/Debian VPS Installer
#
# Sets up:
#   1. Native Linux kernel tunnel (`fou` UDP 28B, `gue` UDP 32B, or `ip6tnl` 4in6 40B)
#      with full 1:1 NAT cloud VPS support (`WAN_LOCAL_V4` vs `PUBLIC_V4`)
#   2. `nftables` WAN masquerade + TCP MSS clamp + clean DNS DNAT on 10.251.0.1:53
#      + IPv6 proto 4 (`ipencap`) / UDP input acceptance
#   3. Zero-dependency `ferro-vps-agent` (HMAC-SHA256 authenticated PPPoE/CGNAT roaming)
#   4. Prints a ready-to-paste `ferro-npu://<base64url-json>` URI for FerroOS Web UI!
set -euo pipefail

MODE="fou"
DATA_PORT="51820"
CTRL_PORT="51821"
DEV="npu0"
TUN_LOCAL="10.251.0.1/30"
TUN_ROUTER="10.251.0.2/30"
TUN_PEER_IP="10.251.0.1"
UPSTREAM_DNS="1.1.1.1"
NODE_NAME=""
PSK=""
TUNNEL_ID="1"
SERVER_V4=""
SERVER_V6=""
HOME_INIT_REMOTE=""
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

usage() {
  cat <<'EOF'
Usage: sudo bash install-ferro-vps.sh [options]
  --mode fou|gue|ip6tnl     Carrier mode (default: fou — NAT/CGNAT-friendly UDP 28B)
  --port <UDP>              FOU/GUE tunnel UDP data port (default: 51820)
  --ctrl-port <UDP>         Authenticated roaming heartbeat UDP port (default: 51821)
  --psk <SECRET>            HMAC-SHA256 pre-shared key (auto-generated if omitted)
  --name <LABEL>            Display label for FerroOS Web UI (default: hostname)
  --dev <IFNAME>            Kernel tunnel interface name matching ^npu[0-9]{1,2}$ (default: npu0)
  --dns <IP>                Clean overseas DNS target for 10.251.0.1:53 (default: 1.1.1.1)
  --server-v4 <IP>          Public IPv4 for ferro-npu:// URI (required on 1:1 NAT cloud VPS)
  --server-v6 <IP>          Public IPv6 for ferro-npu:// URI
  --tunnel-id <N>           Tunnel session ID uint32 (default: 1)
EOF
}

is_valid_ipv4() {
  local ip="$1"
  [[ "$ip" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || return 1
  local IFS='.'
  local -a octets
  read -r -a octets <<<"$ip"
  for o in "${octets[@]}"; do
    (( 10#$o >= 0 && 10#$o <= 255 )) || return 1
  done
  return 0
}

is_private_or_cgnat_v4() {
  local ip="$1"
  [[ "$ip" =~ ^10\. ]] && return 0
  [[ "$ip" =~ ^192\.168\. ]] && return 0
  [[ "$ip" =~ ^172\.(1[6-9]|2[0-9]|3[0-1])\. ]] && return 0
  [[ "$ip" =~ ^100\.(6[4-9]|[7-9][0-9]|1[0-1][0-9]|12[0-7])\. ]] && return 0
  return 1
}

is_valid_ipv6() {
  local ip="$1"
  [[ "$ip" == *:* && "$ip" =~ ^[0-9a-fA-F:]+$ && ${#ip} -le 45 ]]
}

json_esc() {
  local s="$1"
  s="${s//\\/\\\\}"
  s="${s//\"/\\\"}"
  printf '%s' "$s"
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --mode) MODE="${2,,}"; shift 2 ;;
    --port) DATA_PORT="$2"; shift 2 ;;
    --ctrl-port) CTRL_PORT="$2"; shift 2 ;;
    --psk) PSK="$2"; shift 2 ;;
    --name) NODE_NAME="$2"; shift 2 ;;
    --dev) DEV="$2"; shift 2 ;;
    --dns) UPSTREAM_DNS="$2"; shift 2 ;;
    --server-v4) SERVER_V4="$2"; shift 2 ;;
    --server-v6) SERVER_V6="$2"; shift 2 ;;
    --tunnel-id) TUNNEL_ID="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage; exit 2 ;;
  esac
done

if [[ $EUID -ne 0 ]]; then
  echo "ERROR: please run as root (sudo bash install-ferro-vps.sh ...)" >&2
  exit 1
fi

case "$MODE" in
  fou|gue|ip6tnl) ;;
  *) echo "ERROR: --mode must be fou, gue, or ip6tnl (got '$MODE')" >&2; exit 2 ;;
esac

if [[ ! "$DATA_PORT" =~ ^[0-9]+$ ]] || (( 10#$DATA_PORT < 1 || 10#$DATA_PORT > 65535 )); then
  echo "ERROR: invalid --port '$DATA_PORT'" >&2; exit 2
fi
if [[ ! "$CTRL_PORT" =~ ^[0-9]+$ ]] || (( 10#$CTRL_PORT < 1 || 10#$CTRL_PORT > 65535 )); then
  echo "ERROR: invalid --ctrl-port '$CTRL_PORT'" >&2; exit 2
fi
if [[ ! "$DEV" =~ ^npu[0-9]{1,2}$ ]]; then
  echo "ERROR: invalid --dev '$DEV' (must match ^npu[0-9]{1,2}$)" >&2; exit 2
fi
if ! is_valid_ipv4 "$UPSTREAM_DNS"; then
  echo "ERROR: invalid --dns '$UPSTREAM_DNS' (must be valid IPv4 address)" >&2; exit 2
fi
if [[ ! "$TUNNEL_ID" =~ ^[0-9]+$ ]] || (( 10#$TUNNEL_ID < 0 || 10#$TUNNEL_ID > 4294967295 )); then
  echo "ERROR: invalid --tunnel-id '$TUNNEL_ID' (must be uint32 0..4294967295)" >&2; exit 2
fi
if [[ -n "$SERVER_V4" ]] && ! is_valid_ipv4 "$SERVER_V4"; then
  echo "ERROR: invalid --server-v4 '$SERVER_V4'" >&2; exit 2
fi
if [[ -n "$SERVER_V6" ]] && ! is_valid_ipv6 "$SERVER_V6"; then
  echo "ERROR: invalid --server-v6 '$SERVER_V6'" >&2; exit 2
fi

if [[ -z "$NODE_NAME" ]]; then
  NODE_NAME="$(hostname -s 2>/dev/null || echo ferro-vps)"
fi
if (( ${#NODE_NAME} > 64 )) || [[ "$NODE_NAME" =~ [[:cntrl:]\"\'\`\$\\\;] ]]; then
  echo "ERROR: --name contains disallowed characters or exceeds 64 chars" >&2; exit 2
fi

if [[ -z "$PSK" ]]; then
  PSK="$(od -An -tx1 -N24 /dev/urandom | tr -d ' \n')"
fi
if (( ${#PSK} == 0 || ${#PSK} > 256 )) || [[ "$PSK" =~ [[:space:][:cntrl:]\"\'\`\$\\\;] ]]; then
  echo "ERROR: --psk must be 1..256 printable non-whitespace safe chars" >&2; exit 2
fi

WAN_DEV="$(ip -4 route show default | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')"
if [[ -z "$WAN_DEV" ]]; then
  WAN_DEV="$(ip -6 route show default | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')"
fi
if [[ -z "$WAN_DEV" ]]; then
  echo "ERROR: could not detect default egress NIC" >&2
  exit 1
fi

# Detect local NIC addresses separately from public NAT addresses (1:1 NAT cloud VPS safe!).
WAN_LOCAL_V4="$(ip -4 -o addr show dev "$WAN_DEV" scope global | awk '{split($4,a,"/"); print a[1]; exit}' || true)"
WAN_LOCAL_V6="$(ip -6 -o addr show dev "$WAN_DEV" scope global -deprecated -tentative | awk '{split($4,a,"/"); print a[1]; exit}' || true)"

PUBLIC_V4="${SERVER_V4:-$WAN_LOCAL_V4}"
PUBLIC_V6="${SERVER_V6:-$WAN_LOCAL_V6}"

if [[ "$MODE" == "ip6tnl" && ( -z "$WAN_LOCAL_V6" || -z "$PUBLIC_V6" ) ]]; then
  echo "ERROR: --mode ip6tnl requires a global IPv6 address on ${WAN_DEV} (or pass --server-v6)" >&2
  exit 1
fi
if [[ ("$MODE" == "fou" || "$MODE" == "gue") && ( -z "$WAN_LOCAL_V4" || -z "$PUBLIC_V4" ) ]]; then
  echo "ERROR: --mode $MODE requires an IPv4 address on ${WAN_DEV} (and --server-v4 if behind 1:1 NAT)" >&2
  exit 1
fi
if [[ ("$MODE" == "fou" || "$MODE" == "gue") && -z "$SERVER_V4" ]] && is_private_or_cgnat_v4 "$WAN_LOCAL_V4"; then
  echo "WARNING: detected private/RFC1918 NIC IP ${WAN_LOCAL_V4} (1:1 NAT cloud VPS)." >&2
  echo "         Tunnel binds local=${WAN_LOCAL_V4}, but re-run with --server-v4 <PUBLIC_IP> so ferro-npu:// uses your public IP!" >&2
fi

echo "[1/5] Installing prerequisites (iproute2, nftables, gcc)..."
if command -v apt-get >/dev/null 2>&1; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  apt-get install -y -qq iproute2 nftables gcc >/dev/null
fi

echo "[2/5] Building & self-testing ferro-vps-agent..."
install -d -m 0755 /etc/ferro-vps /usr/local/lib/ferro-vps
AGENT_SRC="${SCRIPT_DIR}/ferro-vps-agent.c"
if [[ ! -f "$AGENT_SRC" ]]; then
  echo "ERROR: ferro-vps-agent.c not found beside installer (${AGENT_SRC})" >&2
  exit 1
fi
gcc -O2 -std=c99 -Wall -Wextra -Werror -o /usr/local/bin/ferro-vps-agent "$AGENT_SRC"
chmod 0755 /usr/local/bin/ferro-vps-agent
/usr/local/bin/ferro-vps-agent --self-test

umask 077
printf 'FERRO_VPS_PSK=%s\n' "$PSK" >/etc/ferro-vps/agent.env
chmod 0600 /etc/ferro-vps/agent.env
umask 022

AGENT_EXTRA_ARGS=""
if [[ "$MODE" == "ip6tnl" ]]; then
  MTU="1420"
  MSS="1380"
  BIND_ADDR="::"
  # Never set local == remote self-loop; use RFC 3849 documentation placeholder until OP_UPDATE.
  if [[ "$WAN_LOCAL_V6" == "2001:db8::1" ]]; then
    HOME_INIT_REMOTE="2001:db8::2"
  else
    HOME_INIT_REMOTE="2001:db8::1"
  fi
  AGENT_EXTRA_ARGS="--local-v6 ${WAN_LOCAL_V6}"
else
  MTU="1400"
  MSS="1360"
  BIND_ADDR="0.0.0.0"
  HOME_INIT_REMOTE="192.0.2.1"
fi

echo "[3/5] Configuring sysctl & kernel tunnel bringup script (/usr/local/lib/ferro-vps/tunnel-up.sh)..."
cat >/etc/sysctl.d/99-ferro-vps.conf <<'EOF'
net.ipv4.ip_forward = 1
net.ipv6.conf.all.forwarding = 1
net.ipv4.conf.all.rp_filter = 0
net.ipv4.conf.default.rp_filter = 0
net.core.rmem_max = 8388608
net.core.wmem_max = 8388608
EOF
sysctl --system >/dev/null 2>&1 || sysctl -p /etc/sysctl.d/99-ferro-vps.conf >/dev/null

cat >/usr/local/lib/ferro-vps/tunnel-up.sh <<EOF
#!/usr/bin/env bash
set -euo pipefail
ip link del "${DEV}" 2>/dev/null || true
ip fou del port "${DATA_PORT}" 2>/dev/null || true
if [[ "${MODE}" == "ip6tnl" ]]; then
  modprobe ip6_tunnel || true
  ip -6 tunnel add "${DEV}" mode ipip6 local "${WAN_LOCAL_V6}" remote "${HOME_INIT_REMOTE}" encaplimit none ttl 64
elif [[ "${MODE}" == "gue" ]]; then
  modprobe ipip || true
  modprobe fou || true
  ip fou add port "${DATA_PORT}" gue
  ip link add "${DEV}" type ipip local "${WAN_LOCAL_V4}" remote "${HOME_INIT_REMOTE}" ttl 64 \\
    encap gue encap-sport "${DATA_PORT}" encap-dport "${DATA_PORT}" encap-nocsum
else
  modprobe ipip || true
  modprobe fou || true
  ip fou add port "${DATA_PORT}" ipproto 4
  ip link add "${DEV}" type ipip local "${WAN_LOCAL_V4}" remote "${HOME_INIT_REMOTE}" ttl 64 \\
    encap fou encap-sport "${DATA_PORT}" encap-dport "${DATA_PORT}" encap-nocsum
fi
ip link set "${DEV}" mtu "${MTU}" up
ip addr replace "${TUN_LOCAL}" dev "${DEV}"
sysctl -w "net.ipv4.conf.${DEV}.rp_filter=0" >/dev/null 2>&1 || true
EOF
chmod 0755 /usr/local/lib/ferro-vps/tunnel-up.sh

echo "[4/5] Configuring nftables NAT + TCP MSS clamp + clean DNS DNAT (${TUN_PEER_IP}:53 -> ${UPSTREAM_DNS}:53)..."
cat >/etc/ferro-vps/ferro-vps.nft <<EOF
#!/usr/sbin/nft -f
table inet ferro_vps
delete table inet ferro_vps

table inet ferro_vps {
    chain input {
        type filter hook input priority filter; policy accept;
        udp dport { ${DATA_PORT}, ${CTRL_PORT} } counter accept comment "ferro-vps-udp"
        meta nfproto ipv6 meta l4proto 4 counter accept comment "ferro-vps-ip6tnl"
        iifname "${DEV}" counter accept
    }

    chain forward {
        type filter hook forward priority filter; policy accept;
        iifname "${DEV}" tcp flags syn tcp option maxseg size set ${MSS}
        oifname "${DEV}" tcp flags syn tcp option maxseg size set ${MSS}
        iifname "${DEV}" oifname "${WAN_DEV}" counter accept
        iifname "${WAN_DEV}" oifname "${DEV}" ct state established,related counter accept
    }

    chain prerouting {
        type nat hook prerouting priority dstnat; policy accept;
        iifname "${DEV}" ip daddr ${TUN_PEER_IP} udp dport 53 dnat ip to ${UPSTREAM_DNS}:53
        iifname "${DEV}" ip daddr ${TUN_PEER_IP} tcp dport 53 dnat ip to ${UPSTREAM_DNS}:53
    }

    chain postrouting {
        type nat hook postrouting priority srcnat; policy accept;
        iifname "${DEV}" oifname "${WAN_DEV}" masquerade
    }
}
EOF
chmod 0644 /etc/ferro-vps/ferro-vps.nft

/usr/local/lib/ferro-vps/tunnel-up.sh
nft -c -f /etc/ferro-vps/ferro-vps.nft
nft -f /etc/ferro-vps/ferro-vps.nft

echo "[5/5] Installing systemd services (ferro-vps-tunnel + ferro-vps-agent)..."
cat >/etc/systemd/system/ferro-vps-tunnel.service <<EOF
[Unit]
Description=FerroOS NPU Zero-CPU Kernel Tunnel (${DEV}, ${MODE})
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/lib/ferro-vps/tunnel-up.sh
ExecStartPost=/usr/sbin/nft -f /etc/ferro-vps/ferro-vps.nft
ExecStop=/bin/sh -c '/sbin/ip link del ${DEV} 2>/dev/null || true; /sbin/ip fou del port ${DATA_PORT} 2>/dev/null || true'

[Install]
WantedBy=multi-user.target
EOF

cat >/etc/systemd/system/ferro-vps-agent.service <<EOF
[Unit]
Description=FerroOS VPS Authenticated Roaming & Heartbeat Agent
After=ferro-vps-tunnel.service
Requires=ferro-vps-tunnel.service

[Service]
Type=simple
EnvironmentFile=/etc/ferro-vps/agent.env
ExecStart=/usr/local/bin/ferro-vps-agent --bind ${BIND_ADDR} --ctrl-port ${CTRL_PORT} --data-port ${DATA_PORT} --dev ${DEV} --mode ${MODE} ${AGENT_EXTRA_ARGS}
Restart=always
RestartSec=2

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now ferro-vps-tunnel.service ferro-vps-agent.service

# Generate ready-to-paste ferro-npu://<base64url-json> URI (with safe JSON escaping)
ESC_NAME="$(json_esc "$NODE_NAME")"
ESC_PSK="$(json_esc "$PSK")"
JSON_PAYLOAD="{\"v\":1,\"name\":\"${ESC_NAME}\",\"carrier\":\"${MODE}\",\"server_v4\":\"${PUBLIC_V4}\",\"server_v6\":\"${PUBLIC_V6}\",\"udp_port\":${DATA_PORT},\"ctrl_port\":${CTRL_PORT},\"tunnel_id\":${TUNNEL_ID},\"tunnel_v4\":\"${TUN_ROUTER}\",\"vps_dns\":\"${TUN_PEER_IP}\",\"mtu\":${MTU},\"mss\":${MSS},\"psk\":\"${ESC_PSK}\"}"
B64_URI="$(printf '%s' "$JSON_PAYLOAD" | base64 | tr -d '\n' | tr '+/' '-_' | tr -d '=')"

echo ""
echo "========================================================================"
echo "  FerroOS NPU Zero-CPU VPS Endpoint Ready! (mode=${MODE}, dev=${DEV})"
echo "  Local NIC: ${WAN_LOCAL_V4:-none} / ${WAN_LOCAL_V6:-none} | Public URI: ${PUBLIC_V4:-none} / ${PUBLIC_V6:-none}"
echo "  Data UDP : ${DATA_PORT} | Ctrl UDP : ${CTRL_PORT} | Clean DNS : ${TUN_PEER_IP}:53"
echo "------------------------------------------------------------------------"
echo "  Paste this URI into FerroOS Web UI -> 安全与代理 -> NPU 硬件隧道:"
echo ""
echo "  ferro-npu://${B64_URI}"
echo "========================================================================"
