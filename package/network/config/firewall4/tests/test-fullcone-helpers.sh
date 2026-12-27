#!/bin/sh
# SPDX-License-Identifier: ISC
# Render with the prepared firewall4 test mocks; no ubus or nft calls.
# Usage: sh test-fullcone-helpers.sh <prepared-source> [ucode]
set -eu
src="${1:?prepared firewall4 source required}"
ucode="${2:-ucode}"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
cd "$src"
mkdir -p "$work/files/uci" "$work/files/fs"
echo 0x1103 > "$work/files/fs/open~_sys_class_net_testwan_flags.txt"
echo yes > "$work/files/fs/open~_sys_class_net_testwan.txt"
cat > "$work/in" <<'UC'
{%
	include("./root/usr/share/firewall4/main.uc", {
		getenv: (varname) => varname == 'ACTION' ? 'print' : null
	})
%}
UC

check() {
	if [ "$2" != "$3" ]; then
		echo "FAIL fullcone=$fullcone xfrm=$xfrm: $1 got $2, expected $3" >&2
		exit 1
	fi
}

for fullcone in 0 2; do
	for xfrm in 0 1; do
		cat > "$work/files/uci/firewall.json" <<-JSON
		{
			"defaults": [{ "fullcone": "$fullcone", "flow_offloading": "1",
				"flow_offloading_hw": "0", "flow_offloading_xfrm": "$xfrm" }],
			"zone": [
				{ "name": "lan", "device": [ "br-lan" ] },
				{ "name": "wan", "device": [ "testwan" ], "masq": "1" }
			]
		}
		JSON
		"$ucode" -S -T, -L./tests/lib -L./root/usr/share/ucode \
			-D MOCK_SEARCH_PATH='["'"$work"'/files", "./tests/mocks"]' \
			-l mocklib -l fw4 - < "$work/in" > "$work/out" 2> "$work/err" || {
				cat "$work/err" >&2
				exit 1
			}
		check fullcone "$(grep -c 'masquerade fullcone' "$work/out")" "$((fullcone / 2))"
		check helper_lan "$(grep -c 'jump helper_lan' "$work/out")" 1
		check ftp "$(sed -n '/chain helper_lan {/,/}/p' "$work/out" | grep -c 'tcp dport 21 ct helper set "ftp"')" 1
		check helper_wan "$(grep -c 'helper_wan' "$work/out")" 0
		check offload "$(grep -c 'flow offload @ft' "$work/out")" "$((2 + 4 * xfrm))"
		check xfrm "$(grep -Ec '[io]ifname "xfrm\*".*flow offload @ft' "$work/out")" "$((4 * xfrm))"
		awk '/ct mark 0x5300fffe counter drop/ { deny=1 }
		     /flow offload @ft/ && !deny { exit 1 }' "$work/out"
		echo "PASS fullcone=$fullcone xfrm=$xfrm"
	done
done
