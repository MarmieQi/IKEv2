#!/bin/bash
set -euo pipefail

for module in runtime-config network-config certificates users strongswan proxyarp firewall diagnostics daemon pptp; do
    source "/usr/local/lib/ikev2/$module.sh"
done

configure_ike_capacity "${IKEV2_BLOCK_THRESHOLD:-5}" /etc/strongswan.d/ikev2-capacity.conf
IPSEC_PID=''
MANAGER_PID=''
PPTPD_PID=''
PPTP_AUTH_PID=''
cleanup() {
    local status=$?
    trap - EXIT TERM INT
    rm -f /run/ikev2.ready
    pptp_stop "$PPTPD_PID"
    if [[ -n "$PPTP_AUTH_PID" ]]; then
        kill "$PPTP_AUTH_PID" 2>/dev/null || true
        wait "$PPTP_AUTH_PID" 2>/dev/null || true
    fi
    daemon_stop "$IPSEC_PID"
    if [[ -n "$MANAGER_PID" ]]; then
        kill "$MANAGER_PID" 2>/dev/null || true
        wait "$MANAGER_PID" 2>/dev/null || true
        printf '%s\n' 'add table ip ikev2_account_policy' 'delete table ip ikev2_account_policy' | nft -f - ||
            echo '错误: 账号限速规则清理未完成' >&2
        diagnostics_cleanup || echo '诊断表清理失败' >&2
        rm -f /run/ikev2-policy.sock
    fi
    firewall_cleanup || echo '错误: 项目防火墙清理未完成' >&2
    proxyarp_gateway_cleanup || echo '错误: 项目策略路由清理未完成' >&2
    exit "$status"
}
trap cleanup EXIT
trap 'exit 143' TERM
trap 'exit 130' INT
rm -f /run/ikev2.ready

declare -A RAW=() CONFIG=()
declare -a USER_NAMES=() USER_HASHES=()
ACCOUNT_MODE="${IKEV2_ACCOUNT_MODE:-managed}"
config_file="${IKEV2_CONFIG_FILE:-/run/ikev2-config/.env}"
case "$ACCOUNT_MODE" in
    file) runtime_config_load "$config_file" RAW ;;
    managed)
        saved_settings="$(ikev2-manager check "$config_file")"
        while IFS= read -r setting; do
            key="${setting%%=*}"
            runtime_config_key_known "$key" || exit 1
            RAW["$key"]="${setting#*=}"
        done <<< "$saved_settings"
        ;;
    *) echo '错误: IKEV2_ACCOUNT_MODE 只能是 file 或 managed' >&2; exit 1 ;;
esac
network_config_resolve RAW CONFIG
if [[ "$ACCOUNT_MODE" == managed ]]; then
    pool_config="$(ikev2-manager pool-config "${CONFIG[pool]}" "${CONFIG[dns]}")"
    CONFIG[pool_names]="${pool_config%%$'\n'*}"
    CONFIG[pool_sections]="${pool_config#*$'\n'}"
fi
CERT_PATH="/ssl/${CONFIG[cert_file]}"
KEY_PATH="/ssl/${CONFIG[key_file]}"

# Validate local inputs before waiting on host network readiness or mutating state.
certificates_validate "$CERT_PATH" "$KEY_PATH" "${CONFIG[domain]}"
if [[ "$ACCOUNT_MODE" == file ]]; then
    users_validate /etc/ikev2/users.txt
fi
firewall_preflight
if [[ "${CONFIG[pptp_enabled]}" == true ]]; then
    pptp_preflight
fi
if [[ "${CONFIG[mode]}" == proxyarp && -n "${CONFIG[gateway]}" ]]; then
    proxyarp_gateway_wait_ready "${CONFIG[gateway]}" "${IKEV2_GATEWAY_WAIT_SECONDS:-}"
fi
network_host_validate CONFIG
PUBLIC_IFACE="$(network_public_iface)"
certificates_prepare "$CERT_PATH" "$KEY_PATH" /etc/swanctl
if [[ "$ACCOUNT_MODE" == file ]]; then
    users_load /etc/ikev2/users.txt USER_NAMES USER_HASHES
else
    rm -f /run/ikev2-policy.sock
    cat > /etc/strongswan.d/ikev2-account-policy.conf <<'EOF'
charon {
    half_open_timeout = 30
    plugins {
        ext-auth {
            load = yes
            script = /usr/local/bin/ikev2-manager hook admit
        }
        updown {
            load = yes
        }
    }
}
EOF
fi
generate_swanctl_config /etc/swanctl/swanctl.conf CONFIG USER_NAMES USER_HASHES "$ACCOUNT_MODE"
proxyarp_configure_farp "${CONFIG[mode]}"
if [[ "${CONFIG[pptp_enabled]}" == true ]]; then
    CONFIG[pptp_proxyarp_iface]=''
    if [[ "${CONFIG[mode]}" == proxyarp && -n "${CONFIG[gateway]}" ]]; then
        CONFIG[pptp_proxyarp_iface]="$(proxyarp_gateway_direct_iface "${CONFIG[gateway]}" 2>/dev/null || true)"
    fi
    pptp_prepare_config CONFIG "$ACCOUNT_MODE"
else
    rm -f "$PPTP_STRONGSWAN_IGNORE_FILE"
fi

for module in xfrm_user xfrm_interface esp4 esp6 xfrm_algo; do modprobe "$module" || true; done
ip xfrm state >/dev/null
sysctl -w net.ipv4.ip_forward=1

# Recover owned resources from abrupt termination or a changed configuration.
proxyarp_gateway_cleanup
firewall_apply CONFIG "$PUBLIC_IFACE"
if [[ "${CONFIG[mode]}" == proxyarp ]]; then
    proxyarp_gateway_apply "${CONFIG[pool]}" "${CONFIG[lan]}" "${CONFIG[gateway]}" "${CONFIG[pptp_pool]}"
    if [[ -n "${CONFIG[gateway]}" && "${CONFIG[routes]}" != 0.0.0.0/0 ]]; then
        echo '提示: 网关仅影响已进入 VPN 的流量；全局上网需配置 VPN_ROUTES 和客户端全隧道'
    fi
fi
printf '运行模式: %s\nVPN_POOL: %s\nVPN_DNS: %s\nVPN_LOCAL_TS: %s\n公网网卡: %s\n' \
    "${CONFIG[mode]}" "${CONFIG[pool]}" "${CONFIG[dns]}" "${CONFIG[routes]}" "$PUBLIC_IFACE"
if [[ "${CONFIG[pptp_enabled]}" == true ]]; then
    printf 'PPTP: 已启用\nPPTP_POOL: %s\nPPTP_LOCAL_IP: %s\n' \
        "${CONFIG[pptp_pool]}" "${CONFIG[pptp_local_ip]}"
fi

ipsec start --nofork &
IPSEC_PID=$!
daemon_wait_ready "$IPSEC_PID" 30
swanctl --load-all
swanctl --list-conns
if [[ "$ACCOUNT_MODE" == managed ]]; then
    diagnostics_apply /usr/local/lib/ikev2/diagnostics.nft "${CONFIG[pptp_enabled]}" || echo '诊断计数不可用' >&2
    # Open the private account file before setpriv drops DAC capabilities.
    setpriv --bounding-set=-all,+net_admin,+kill --no-new-privs ikev2-manager serve \
        "${CONFIG[pool]}" "$saved_settings" < /etc/ikev2/users.txt &
    MANAGER_PID=$!
    if [[ "${CONFIG[pptp_enabled]}" == true ]]; then
        pptpd --fg --conf "$PPTP_CONF_FILE" &
        PPTPD_PID=$!
        pptp_wait_ready "$PPTPD_PID" 15
        wait -n "$IPSEC_PID" "$MANAGER_PID" "$PPTPD_PID"
    else
        wait -n "$IPSEC_PID" "$MANAGER_PID"
    fi
else
    if [[ "${CONFIG[pptp_enabled]}" == true ]]; then
        ikev2-manager pptp-auth "${CONFIG[pptp_pool]}" "${CONFIG[mode]}" \
            "$PPTP_RADIUS_SECRET_FILE" /etc/ikev2/users.txt &
        PPTP_AUTH_PID=$!
        pptpd --fg --conf "$PPTP_CONF_FILE" &
        PPTPD_PID=$!
        pptp_wait_ready "$PPTPD_PID" 15
        touch /run/ikev2.ready
        echo 'IKEv2 + PPTP 已就绪'
        wait -n "$IPSEC_PID" "$PPTP_AUTH_PID" "$PPTPD_PID"
    else
        touch /run/ikev2.ready
        echo 'IKEv2 已就绪'
        wait "$IPSEC_PID"
    fi
fi
