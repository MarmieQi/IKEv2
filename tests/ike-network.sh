#!/bin/bash
# Two real charon instances. All sockets, keys and interfaces are disposable.
set -euo pipefail
if [[ ${1:-} != --isolated ]]; then
    exec unshare -mnpf --mount-proc bash "$0" --isolated
fi
[[ $$ == 1 ]] || exit 1
[[ ${IKE_SOAK_SECONDS:-0} =~ ^[0-9]+$ ]] || exit 1
mount -t tmpfs tmpfs /run
umask 077
source tests/lib/double-nat.sh
source scripts/lib/users.sh
source scripts/lib/strongswan.sh
ip link set lo up
node 1 ip link set lo up
ip addr add 172.27.1.1/32 dev lo
nsenter -t "${pid[1]}" -n unshare -m bash -c 'mount -t tmpfs tmpfs /run; echo $$ > /run/client-pid; exec sleep infinity' &
client_job=$!
for attempt in {1..100}; do
    [[ -e /proc/$client_job/root/run/client-pid ]] && break
    sleep .02
done
client() { nsenter -t "$client_job" -m -n "$@"; }
client test -f /run/client-pid
export STRONGSWAN_CONF=/run/strongswan.conf SWANCTL_DIR=/run/vpn
dirs=(/run/vpn/{x509,x509ca,x509ocsp,x509aa,x509ac,x509crl,pubkey,rsa,ecdsa,bliss,pkcs8,pkcs12,private})
mkdir -p "${dirs[@]}"
client mkdir -p "${dirs[@]}"
cat >/run/strongswan.conf <<'CFG'
charon {
    load = random nonce aes sha2 sha1 md5 hmac gmp openssl pem x509 pubkey pkcs1 pkcs8 constraints kernel-netlink socket-default vici eap-identity eap-mschapv2 counters kdf
    fragment_size = 576
}
CFG
client tee /run/strongswan.conf </run/strongswan.conf >/dev/null
openssl req -new -x509 -nodes -newkey rsa:2048 -days 2 -subj /CN=vpn.test \
    -addext 'subjectAltName=DNS:vpn.test' -keyout /run/vpn/private/server.pem -out /run/vpn/x509/cert.pem 2>/run/openssl.log
client tee /run/vpn/x509ca/root.pem </run/vpn/x509/cert.pem >/dev/null
declare -A CONFIG=([domain]=vpn.test [pool]=10.66.0.0/24 [dns]=1.1.1.1 [routes]=172.27.1.1/32)
declare -a names=() hashes=()
echo 'alice:DemoPass123' >/run/users
users_load /run/users names hashes
generate_swanctl_config /run/vpn/swanctl.conf CONFIG names hashes file
client tee /run/vpn/swanctl.conf >/dev/null <<'CFG'
connections {
    test {
        version = 2
        remote_addrs = 10.0.3.2
        vips = 0.0.0.0
        local {
            auth = eap-mschapv2
            id = alice
            eap_id = alice
        }
        remote {
            auth = pubkey
            id = vpn.test
        }
        children {
            tunnel {
                remote_ts = 172.27.1.1/32
            }
        }
    }
}
secrets {
    eap-user {
        id = alice
        secret = DemoPass123
    }
}
CFG
if [[ ${IKE_ACCELERATE:-no} == yes ]]; then
    # Test-only client timers exercise automatic renewals without touching server policy.
    client sed -i '/version = 2/a\            rekey_time = 35s\n            rand_time = 0s
        /remote_ts =/a\                rekey_time = 15s\n                rand_time = 0s' /run/vpn/swanctl.conf
fi
trap 'tail -30 /run/server.log /run/client.log >&2' ERR
/usr/lib/ipsec/charon >/run/server.log 2>&1 &
client /usr/lib/ipsec/charon >/run/client.log 2>&1 &
for attempt in {1..100}; do
    [[ -S /run/charon.vici ]] && client test -S /run/charon.vici && break
    sleep .05
done
swanctl --load-all --file /run/vpn/swanctl.conf
client swanctl --load-all --file /run/vpn/swanctl.conf
check_tunnel() {
    local vip
    vip=$(client ip -o -4 addr show | awk '/inet 10\.66\./{split($4,a,"/");print a[1];exit}')
    [[ -n "$vip" ]]
    client ping -c 2 -i .15 -W 2 -I "$vip" -s 900 172.27.1.1
    swanctl --list-sas | grep 'INSTALLED, TUNNEL-in-UDP' >/dev/null
}
for mtu in ${IKE_TEST_MTUS:-1500 1492 1400 1280 1200}; do
    node 1 ip link set a1 mtu "$mtu"
    node 2 ip link set b1 mtu "$mtu"
    node 1 tc qdisc replace dev a1 root netem delay 50ms 10ms
    echo "Testing MTU $mtu"
    # Lose the first initial request deterministically, not random CI failures.
    if [[ "$mtu" == 1200 ]]; then
        node 2 nft -f - <<'DROP'
table ip loss {
    chain forward {
        type filter hook forward priority -5; policy accept;
        udp dport 500 numgen inc mod 1000 0 counter drop
    }
}
DROP
    fi
    start=$SECONDS
    client swanctl --initiate --child tunnel --timeout 30
    echo "Established MTU=$mtu elapsed=$((SECONDS-start))s"
    if [[ "$mtu" == 1200 ]]; then
        node 2 nft list table ip loss | grep 'counter packets 1 ' >/dev/null
        node 2 nft delete table ip loss
    fi
    check_tunnel
    client swanctl --rekey --child tunnel
    sleep 1
    check_tunnel
    client swanctl --rekey --ike test
    sleep 1
    check_tunnel
    until_time=$((SECONDS+${IKE_SOAK_SECONDS:-0}))
    while ((SECONDS < until_time)); do
        remaining=$((until_time-SECONDS))
        sleep "$((remaining>10 ? 10 : remaining))"
        check_tunnel
    done
    if [[ -n ${IKE_DIAG_TEST_BIN:-} ]]; then
        IKE_TEST_SOCKET=/run/charon.vici "$IKE_DIAG_TEST_BIN" -test.run TestLiveDaemon -test.v
    fi
    client swanctl --terminate --ike test --timeout 15
done
stats=$(swanctl --counters --raw)
echo "$stats"
grep -Eq 'ike-rekey-resp=[1-9]' <<<"$stats"
grep -Eq 'child-rekey=[1-9]' <<<"$stats"
if [[ ${IKE_ACCELERATE:-no} == yes ]]; then
    grep -Eq 'ike-rekey-resp=([2-9]|[1-9][0-9]+) ' <<<"$stats"
    grep -Eq 'child-rekey=([2-9]|[1-9][0-9]+) ' <<<"$stats"
fi
echo 'PASS: EAP-MSCHAPv2, NAT-T, encrypted ping and client rekeys'
