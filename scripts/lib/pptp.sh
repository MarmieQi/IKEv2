#!/bin/bash
# PPTP (pptpd + pppd via loopback RADIUS) configuration and lifecycle module.
PPTP_RADIUS_SECRET_FILE="${PPTP_RADIUS_SECRET_FILE:-/run/pptp-radius.secret}"
PPTP_RADIUS_CONFIG_FILE="${PPTP_RADIUS_CONFIG_FILE:-/run/pptp-radiusclient.conf}"
PPTP_RADIUS_SERVERS_FILE="${PPTP_RADIUS_SERVERS_FILE:-/run/pptp-radius-servers}"
PPTP_CONF_FILE="${PPTP_CONF_FILE:-/etc/pptpd.conf}"
PPTP_OPTIONS_FILE="${PPTP_OPTIONS_FILE:-/etc/ppp/options.pptpd}"
PPTP_IP_UP_HOOK="${PPTP_IP_UP_HOOK:-/etc/ppp/ip-up.d/99-ikev2-manager}"
PPTP_IP_DOWN_HOOK="${PPTP_IP_DOWN_HOOK:-/etc/ppp/ip-down.d/99-ikev2-manager}"
PPTP_STRONGSWAN_IGNORE_FILE="${PPTP_STRONGSWAN_IGNORE_FILE:-/etc/strongswan.d/ikev2-pptp-ignore.conf}"

pptp_preflight() {
    command -v pptpd >/dev/null 2>&1 || { echo '错误: 镜像缺少 pptpd' >&2; return 1; }
    command -v pppd >/dev/null 2>&1 || { echo '错误: 镜像缺少 pppd' >&2; return 1; }
    for module in ppp_generic ppp_mppe nf_conntrack_pptp; do
        modprobe "$module" 2>/dev/null || true
    done
    if [[ ! -c /dev/ppp ]]; then
        mknod /dev/ppp c 108 0 2>/dev/null || true
    fi
    [[ -c /dev/ppp ]] || { echo '错误: 宿主机不支持 /dev/ppp，无法启用 PPTP' >&2; return 1; }
}

pptp_find_dictionary() {
    local candidate
    for candidate in /etc/ppp/radius/dictionary /etc/radiusclient/dictionary /usr/share/ppp/radius/dictionary; do
        if [[ -f "$candidate" ]]; then
            printf '%s\n' "$candidate"
            return 0
        fi
    done
    return 1
}

pptp_prepare_config() (
    umask 077
    local -n config="$1"
    local account_mode="${2:-managed}"
    local secret dictionary dns_item
    local -a dns_items=()

    secret="$(openssl rand -hex 24)" || { echo '错误: 生成 PPTP RADIUS 密钥失败' >&2; return 1; }
    printf '%s\n' "$secret" > "$PPTP_RADIUS_SECRET_FILE"
    chmod 600 "$PPTP_RADIUS_SECRET_FILE"

    dictionary="$(pptp_find_dictionary)" || { echo '错误: 找不到 ppp RADIUS 字典文件' >&2; return 1; }
    printf '127.0.0.1 %s\n' "$secret" > "$PPTP_RADIUS_SERVERS_FILE"
    chmod 600 "$PPTP_RADIUS_SERVERS_FILE"

    local mapfile='/etc/ppp/radius/port-id-map'
    if [[ ! -f "$mapfile" ]]; then
        mapfile='/run/pptp-port-id-map'
        printf '/dev/pts/ 1\n' > "$mapfile"
        chmod 600 "$mapfile"
    fi

    cat > "$PPTP_RADIUS_CONFIG_FILE" <<EOF
auth_order radius
login_tries 4
login_timeout 60
nologin /etc/nologin
authserver 127.0.0.1:1812
acctserver 127.0.0.1:1812
servers $PPTP_RADIUS_SERVERS_FILE
dictionary $dictionary
seqfile /run/pptp-radius.seq
mapfile $mapfile
default_realm
radius_timeout 5
radius_retries 3
bindaddr 127.0.0.1
EOF
    chmod 600 "$PPTP_RADIUS_CONFIG_FILE"

    cat > "$PPTP_CONF_FILE" <<EOF
option $PPTP_OPTIONS_FILE
delegate
EOF
    chmod 600 "$PPTP_CONF_FILE"

    {
        cat <<EOF
name pptpd
${config[pptp_local_ip]}:
refuse-pap
refuse-chap
refuse-mschap
require-mschap-v2
require-mppe-128
lock
nobsdcomp
novj
novjccomp
logfile /proc/1/fd/1
mtu 1396
mru 1396
lcp-echo-failure 6
lcp-echo-interval 10
plugin radius.so
radius-config-file $PPTP_RADIUS_CONFIG_FILE
EOF
        IFS=, read -r -a dns_items <<< "${config[dns]}"
        for dns_item in "${dns_items[@]}"; do
            [[ -n "$dns_item" ]] && printf 'ms-dns %s\n' "$dns_item"
        done
        if [[ "${config[mode]}" == proxyarp ]]; then
            printf 'proxyarp\n'
        fi
    } > "$PPTP_OPTIONS_FILE"
    chmod 600 "$PPTP_OPTIONS_FILE"

    local proxyarp_iface="${config[pptp_proxyarp_iface]:-}"
    if [[ "$account_mode" == managed || -n "$proxyarp_iface" ]]; then
        mkdir -p "$(dirname "$PPTP_IP_UP_HOOK")" "$(dirname "$PPTP_IP_DOWN_HOOK")"
        cat > "$PPTP_IP_UP_HOOK" <<EOF
#!/bin/bash
set -euo pipefail
export IFNAME="\${1:-\${PPP_IFACE:-}}" IPLOCAL="\${4:-\${PPP_LOCAL:-}}" IPREMOTE="\${5:-\${PPP_REMOTE:-}}" PEER_ADDR="\${6:-\${PPP_IPPARAM:-}}"
if [[ -n '$proxyarp_iface' && -n "\$IPREMOTE" ]]; then
    ip -4 neigh replace proxy "\$IPREMOTE" dev '$proxyarp_iface' 2>>/proc/1/fd/2 || true
fi
if [[ '$account_mode' == managed ]]; then
    /usr/local/bin/ikev2-manager hook pptp-up 2>>/proc/1/fd/2
fi
EOF
        cat > "$PPTP_IP_DOWN_HOOK" <<EOF
#!/bin/bash
set -euo pipefail
export IFNAME="\${1:-\${PPP_IFACE:-}}" IPLOCAL="\${4:-\${PPP_LOCAL:-}}" IPREMOTE="\${5:-\${PPP_REMOTE:-}}" PEER_ADDR="\${6:-\${PPP_IPPARAM:-}}"
if [[ -n '$proxyarp_iface' && -n "\$IPREMOTE" ]]; then
    ip -4 neigh del proxy "\$IPREMOTE" dev '$proxyarp_iface' 2>/dev/null || true
fi
if [[ '$account_mode' == managed ]]; then
    /usr/local/bin/ikev2-manager hook pptp-down 2>>/proc/1/fd/2 || true
fi
EOF
        chmod 755 "$PPTP_IP_UP_HOOK" "$PPTP_IP_DOWN_HOOK"
    else
        rm -f "$PPTP_IP_UP_HOOK" "$PPTP_IP_DOWN_HOOK"
    fi

    # strongSwan interfaces_ignore requires explicit names (no wildcards).
    # Ignoring ppp0..ppp63 prevents PPTP churn from triggering MOBIKE updates on IKEv2 clients.
    local ignore_list='' i
    for ((i=0; i<64; i++)); do
        ignore_list+="${ignore_list:+, }ppp$i"
    done
    mkdir -p "$(dirname "$PPTP_STRONGSWAN_IGNORE_FILE")"
    printf 'charon {\n    interfaces_ignore = %s\n}\n' "$ignore_list" > "$PPTP_STRONGSWAN_IGNORE_FILE"
    chmod 644 "$PPTP_STRONGSWAN_IGNORE_FILE"
)

pptp_wait_ready() {
    local pid="$1" timeout="${2:-15}" elapsed=0
    while (( elapsed < timeout )); do
        kill -0 "$pid" 2>/dev/null || { echo '错误: pptpd 启动失败并提前退出' >&2; return 1; }
        # 0x06BB == 1723, state 0A == TCP_LISTEN
        if awk '$4 == "0A" && $2 ~ /:06BB$/ {found=1} END {exit !found}' /proc/net/tcp 2>/dev/null; then
            return 0
        fi
        sleep 1
        elapsed=$((elapsed + 1))
    done
    echo '错误: 等待 pptpd 监听 TCP 1723 超时' >&2
    return 1
}

pptp_stop() {
    local pid="${1:-}"
    if [[ -n "$pid" ]]; then
        kill "$pid" 2>/dev/null || true
        wait "$pid" 2>/dev/null || true
    fi
    pkill -TERM -f "pppd.*options\.pptpd" 2>/dev/null || true
    printf '%s\n' 'add table ip ikev2_pptp_guard' 'delete table ip ikev2_pptp_guard' | nft -f - 2>/dev/null || true
    rm -f "$PPTP_RADIUS_SECRET_FILE" "$PPTP_RADIUS_CONFIG_FILE" "$PPTP_RADIUS_SERVERS_FILE" \
        /run/pptp-radius.seq /run/pptp-port-id-map "$PPTP_IP_UP_HOOK" "$PPTP_IP_DOWN_HOOK" \
        "$PPTP_STRONGSWAN_IGNORE_FILE"
}
