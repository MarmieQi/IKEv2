#!/bin/bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
source "$ROOT/scripts/lib/runtime-config.sh"
source "$ROOT/scripts/lib/network-config.sh"
source "$ROOT/scripts/lib/pptp.sh"

# 1. Default disabled state leaves PPTP empty.
declare -A raw=([VPN_DOMAIN]=vpn.example.com [VPN_MODE]=nat)
declare -A cfg=()
network_config_resolve raw cfg
[[ "${cfg[pptp_enabled]}" == false && -z "${cfg[pptp_pool]}" ]] || {
    echo 'FAIL: PPTP should be disabled by default' >&2; exit 1
}

# 2. NAT mode with PPTP enabled uses default 10.67.0.0/24 and reserves .1 as localip.
raw=([VPN_DOMAIN]=vpn.example.com [VPN_MODE]=nat [PPTP_ENABLED]=true)
network_config_resolve raw cfg
[[ "${cfg[pptp_enabled]}" == true && "${cfg[pptp_pool]}" == 10.67.0.0/24 && "${cfg[pptp_local_ip]}" == 10.67.0.1 ]] || {
    echo "FAIL: unexpected NAT PPTP config: pool=${cfg[pptp_pool]} local=${cfg[pptp_local_ip]}" >&2; exit 1
}

# 3. Overlapping NAT pool must fail.
raw=([VPN_DOMAIN]=vpn.example.com [VPN_MODE]=nat [NAT_POOL]=10.66.0.0/24 [PPTP_ENABLED]=true [PPTP_NAT_POOL]=10.66.0.128/25)
if network_config_resolve raw cfg 2>/dev/null; then
    echo 'FAIL: overlapping PPTP NAT pool should fail' >&2; exit 1
fi

# 4. Proxy ARP mode requires non-overlapping PPTP_PROXYARP_POOL inside LAN and outside gateway.
raw=([VPN_DOMAIN]=vpn.example.com [VPN_MODE]=proxyarp [PROXYARP_POOL]=192.168.0.201-192.168.0.210 [PPTP_ENABLED]=true)
if network_config_resolve raw cfg 2>/dev/null; then
    echo 'FAIL: missing PPTP_PROXYARP_POOL should fail' >&2; exit 1
fi
raw=([VPN_DOMAIN]=vpn.example.com [VPN_MODE]=proxyarp [PROXYARP_POOL]=192.168.0.201-192.168.0.210 [PROXYARP_GATEWAY]=192.168.0.4 [PPTP_ENABLED]=true [PPTP_PROXYARP_POOL]=192.168.0.211-192.168.0.220)
network_config_resolve raw cfg
[[ "${cfg[pptp_pool]}" == 192.168.0.211-192.168.0.220 ]] || {
    echo 'FAIL: valid PPTP Proxy ARP config failed' >&2; exit 1
}

# 5. Config rendering verifies security baseline and hooks without touching /etc.
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/dict"
touch "$tmp/dict/dictionary"
pptp_find_dictionary() { printf '%s\n' "$tmp/dict/dictionary"; }
PPTP_RADIUS_SECRET_FILE="$tmp/secret"
PPTP_RADIUS_CONFIG_FILE="$tmp/radiusclient.conf"
PPTP_RADIUS_SERVERS_FILE="$tmp/servers"
PPTP_CONF_FILE="$tmp/pptpd.conf"
PPTP_OPTIONS_FILE="$tmp/options.pptpd"
PPTP_IP_UP_HOOK="$tmp/ip-up"
PPTP_IP_DOWN_HOOK="$tmp/ip-down"
PPTP_STRONGSWAN_IGNORE_FILE="$tmp/ikev2-pptp-ignore.conf"
cfg[pptp_local_ip]=192.168.0.10
pptp_prepare_config cfg managed
grep -q '^delegate$' "$PPTP_CONF_FILE"
grep -q '^192.168.0.10:$' "$PPTP_OPTIONS_FILE"
grep -q '^require-mschap-v2$' "$PPTP_OPTIONS_FILE"
grep -q '^require-mppe-128$' "$PPTP_OPTIONS_FILE"
grep -q '^proxyarp$' "$PPTP_OPTIONS_FILE"
grep -q '^plugin radius.so$' "$PPTP_OPTIONS_FILE"
grep -q 'interfaces_ignore = ppp0, ppp1' "$PPTP_STRONGSWAN_IGNORE_FILE"
[[ -x "$PPTP_IP_UP_HOOK" && -x "$PPTP_IP_DOWN_HOOK" ]]
echo 'PASS: tests/pptp.sh'
