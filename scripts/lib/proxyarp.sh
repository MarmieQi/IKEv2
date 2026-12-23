#!/bin/bash
# Proxy ARP configuration and optional next-hop routing. No side effects on source.
source "$(dirname "${BASH_SOURCE[0]}")/ipv4.sh"
# Reserve this table/protocol pair for this module; never flush host routing tables.
PROXYARP_ROUTE_TABLE=20162
PROXYARP_ROUTE_PROTOCOL=186
PROXYARP_BYPASS_PRIORITY=218
PROXYARP_RULE_PRIORITY=219
PROXYARP_GATEWAY_WAIT_SECONDS=180

proxyarp_error() {
    echo "错误: Proxy ARP: $*" >&2
    return 1
}

proxyarp_gateway_direct_iface() {
    local gateway="$1" route iface
    route="$(ip -4 route get "$gateway" 2>/dev/null)" || return 1
    [[ " $route " != *' via '* && " $route " != *' local '* && " $route " != *' broadcast '* ]] || return 1
    iface="$(awk '{for(i=1;i<=NF;i++) if($i=="dev") {print $(i+1); exit}}' <<< "$route")"
    [[ -n "$iface" && "$iface" != lo ]] || return 1
    printf '%s\n' "$iface"
}

proxyarp_neigh_confirmed() {
    local gateway="$1" iface="$2" neigh
    neigh="$(ip -4 neigh show to "$gateway" dev "$iface" 2>/dev/null || true)"
    [[ "$neigh" == *' lladdr '* && "$neigh" =~ (REACHABLE|DELAY|PERMANENT)([[:space:]]|$) ]]
}

proxyarp_gateway_reachable() {
    local gateway="$1" iface
    iface="$(proxyarp_gateway_direct_iface "$gateway")" || return 1
    if proxyarp_neigh_confirmed "$gateway" "$iface"; then
        return 0
    fi
    if command -v ping >/dev/null 2>&1; then
        ping -c 1 -W 1 -I "$iface" "$gateway" >/dev/null 2>&1 && return 0
    else
        # Fallback when iputils-ping is unavailable: send one UDP packet to trigger ARP.
        timeout 1 bash -c 'exec 3<>"/dev/udp/$1/1" && printf "\0" >&3' _ "$gateway" 2>/dev/null || true
    fi
    proxyarp_neigh_confirmed "$gateway" "$iface"
}

proxyarp_gateway_wait_ready() {
    local gateway="$1" timeout="${2:-$PROXYARP_GATEWAY_WAIT_SECONDS}" deadline attempt_start iface
    [[ -n "$gateway" ]] || return 0
    [[ "$timeout" =~ ^[0-9]+$ ]] || { proxyarp_error "无效的网关等待秒数: $timeout"; return 1; }
    (( timeout > 0 )) || return 0
    if proxyarp_gateway_reachable "$gateway"; then
        return 0
    fi
    echo "等待 Proxy ARP 网关 $gateway 就绪（最多 ${timeout}s）..."
    deadline=$((SECONDS + timeout))
    while (( SECONDS < deadline )); do
        attempt_start=$SECONDS
        if proxyarp_gateway_reachable "$gateway"; then
            iface="$(proxyarp_gateway_direct_iface "$gateway" 2>/dev/null || true)"
            echo "Proxy ARP 网关 $gateway 已就绪${iface:+ (网卡: $iface)}"
            return 0
        fi
        if (( SECONDS == attempt_start )); then
            sleep 1
        fi
    done
    echo "警告: 等待 Proxy ARP 网关 $gateway 就绪超时 (${timeout}s)，将继续启动" >&2
    return 0
}

proxyarp_configure_farp() {
    local mode="$1" enabled=no
    if [[ "$mode" == proxyarp ]]; then
        [[ -f /usr/lib/ipsec/plugins/libstrongswan-farp.so ]] || \
            { proxyarp_error '缺少 farp 插件，请重新构建镜像'; return 1; }
        enabled=yes
    fi
    # Included by the existing strongswan.conf after the packaged plugin defaults.
    # Documentation uses dotted option paths, but the file parser requires
    # nested sections (notably the Debian 12 strongSwan 5.9.8 parser).
    cat > /etc/strongswan.d/ikev2-farp.conf <<EOF
charon {
    plugins {
        farp {
            load = $enabled
        }
    }
}
EOF
}

proxyarp_gateway_cleanup() {
    # Both selectors are required: leave unrelated rules and routes untouched.
    ip -4 rule flush table main protocol "$PROXYARP_ROUTE_PROTOCOL" || return 1
    ip -4 rule flush table "$PROXYARP_ROUTE_TABLE" protocol "$PROXYARP_ROUTE_PROTOCOL" || return 1
    # An unused table does not exist yet; ip route flush would fail on first boot.
    if [[ -n "$(ip -4 route show table "$PROXYARP_ROUTE_TABLE" proto "$PROXYARP_ROUTE_PROTOCOL" 2>/dev/null)" ]]; then
        ip -4 route flush table "$PROXYARP_ROUTE_TABLE" proto "$PROXYARP_ROUTE_PROTOCOL"
    fi
}

proxyarp_gateway_apply() {
    local pool="$1" lan="$2" gateway="$3" extra_pool="${4:-}"
    local bounds first last lan_first lan_last gateway_number route iface prefix existing local_ip local_number prio default_route default_gw item_pool
    [[ -n "$gateway" ]] || return 0

    bounds="$(ipv4_pool_bounds "$pool")" || \
        { proxyarp_error "无效或未对齐的地址池: $pool"; return 1; }
    read -r first last <<< "$bounds"
    [[ "$lan" == */* ]] && bounds="$(ipv4_pool_bounds "$lan")" || \
        { proxyarp_error "LAN 必须是对齐的 IPv4 CIDR: $lan"; return 1; }
    read -r lan_first lan_last <<< "$bounds"
    (( first > lan_first && last < lan_last )) || \
        { proxyarp_error '地址池必须完全位于 LAN 内，且不能包含 LAN 网络地址或广播地址'; return 1; }
    gateway_number="$(ipv4_number "$gateway")" || \
        { proxyarp_error "无效网关: $gateway"; return 1; }
    (( gateway_number > lan_first && gateway_number < lan_last &&
        (gateway_number < first || gateway_number > last) )) || \
        { proxyarp_error '网关必须是同 LAN 的可用地址，且不能位于 VPN 地址池内'; return 1; }
    if [[ -n "$extra_pool" ]]; then
        local extra_bounds extra_first extra_last
        extra_bounds="$(ipv4_pool_bounds "$extra_pool")" || \
            { proxyarp_error "无效或未对齐的扩展地址池: $extra_pool"; return 1; }
        read -r extra_first extra_last <<< "$extra_bounds"
        (( extra_first > lan_first && extra_last < lan_last )) || \
            { proxyarp_error '扩展地址池必须完全位于 LAN 内，且不能包含 LAN 网络地址或广播地址'; return 1; }
        (( gateway_number < extra_first || gateway_number > extra_last )) || \
            { proxyarp_error '网关不能位于扩展地址池内'; return 1; }
    fi

    while IFS= read -r local_ip; do
        local_number="$(ipv4_number "$local_ip")" || return 1
        (( local_number < first || local_number > last )) || \
            { proxyarp_error "地址池包含宿主机地址 $local_ip"; return 1; }
    done < <(ip -o -4 addr show | awk '{split($4, address, "/"); print address[1]}')

    route="$(ip -4 route get "$gateway")" || return 1
    # A directly attached unicast next hop is required. Do not force onlink.
    [[ " $route " != *' via '* && " $route " != *' local '* && " $route " != *' broadcast '* ]] || \
        { proxyarp_error '网关必须直接连接，且不能是宿主机自身地址'; return 1; }
    iface="$(awk '{for(i=1;i<=NF;i++) if($i=="dev") {print $(i+1); exit}}' <<< "$route")"
    [[ -n "$iface" && "$iface" != lo ]] || \
        { proxyarp_error '无法识别网关所在 LAN 网卡'; return 1; }

    existing="$(ip -4 rule show)" || return 1
    for prio in "$PROXYARP_BYPASS_PRIORITY" "$PROXYARP_RULE_PRIORITY"; do
        if awk -v priority="$prio:" '$1 == priority {found=1} END {exit !found}' <<< "$existing"; then
            proxyarp_error "规则优先级 $prio 已被占用"
            return 1
        fi
    done
    existing="$(ip -4 rule show table "$PROXYARP_ROUTE_TABLE")" || return 1
    [[ -z "$existing" ]] || { proxyarp_error '专用路由表已被其他规则引用'; return 1; }
    existing="$(ip -4 route show table "$PROXYARP_ROUTE_TABLE" 2>/dev/null || true)"
    [[ -z "$existing" ]] || { proxyarp_error '专用路由表已被其他路由占用'; return 1; }

    # Same-interface forwarding must not teach clients to bypass the VPN gateway.
    sysctl -w net.ipv4.conf.all.send_redirects=0 || return 1
    # Slash notation also supports interface names containing dots (e.g. VLANs).
    sysctl -w "net/ipv4/conf/$iface/send_redirects=0" || return 1

    default_route="$(ip -4 route get 1.1.1.1 2>/dev/null || true)"
    default_gw="$(awk '{for(i=1;i<=NF;i++) if($i=="via") {print $(i+1); exit}}' <<< "$default_route")"
    if [[ "$default_gw" == "$gateway" ]]; then
        echo "Proxy ARP 网关: $gateway 与宿主机默认网关一致，跳过策略路由"
        return 0
    fi

    ip -4 route add table "$PROXYARP_ROUTE_TABLE" "$lan" dev "$iface" scope link proto "$PROXYARP_ROUTE_PROTOCOL" || return 1
    ip -4 route add table "$PROXYARP_ROUTE_TABLE" default via "$gateway" dev "$iface" proto "$PROXYARP_ROUTE_PROTOCOL" || return 1
    # Priority 218 preserves host local/Docker bridge routes in main while suppressing
    # default (0.0.0.0/0) so internet traffic falls through to table 20162 at 219.
    # Priority 219 precedes strongSwan's default rule at 220, while local delivery
    # remains first. Source matching leaves host traffic and outer IKE untouched.
    for item_pool in "$pool" ${extra_pool:+"$extra_pool"}; do
        while IFS= read -r prefix; do
            ip -4 rule add priority "$PROXYARP_BYPASS_PRIORITY" from "$prefix" \
                table main suppress_prefixlength 0 protocol "$PROXYARP_ROUTE_PROTOCOL" || return 1
            ip -4 rule add priority "$PROXYARP_RULE_PRIORITY" from "$prefix" \
                table "$PROXYARP_ROUTE_TABLE" protocol "$PROXYARP_ROUTE_PROTOCOL" || return 1
        done < <(ipv4_pool_prefixes "$item_pool")
    done
    echo "Proxy ARP 网关: $gateway (LAN 网卡: $iface, 路由表: $PROXYARP_ROUTE_TABLE)"
}
