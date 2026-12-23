#!/bin/bash
# Never replace a host table unless it carries our private marker chain.
diagnostics_cleanup() {
    if nft list chain ip ikev2_diagnostics ikev2_diagnostics_owner_v1 >/dev/null 2>&1; then
        nft delete table ip ikev2_diagnostics
    fi
}

diagnostics_apply() {
    diagnostics_cleanup || return 1
    nft -f "$1" || return 1
    if [[ "${2:-false}" == true ]]; then
        nft -f - <<'EOF'
add counter ip ikev2_diagnostics rx1723
add counter ip ikev2_diagnostics tx1723
add counter ip ikev2_diagnostics rxGre
add counter ip ikev2_diagnostics txGre
add rule ip ikev2_diagnostics ingress_local tcp dport 1723 counter name rx1723
add rule ip ikev2_diagnostics ingress_local ip protocol gre counter name rxGre
add rule ip ikev2_diagnostics egress_local tcp sport 1723 counter name tx1723
add rule ip ikev2_diagnostics egress_local ip protocol gre counter name txGre
EOF
    fi
}
