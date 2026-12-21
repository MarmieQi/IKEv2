#!/bin/bash
# Never replace a host table unless it carries our private marker chain.
diagnostics_cleanup() {
    if nft list chain ip ikev2_diagnostics ikev2_diagnostics_owner_v1 >/dev/null 2>&1; then
        nft delete table ip ikev2_diagnostics
    fi
}

diagnostics_apply() {
    diagnostics_cleanup || return 1
    nft -f "$1"
}
