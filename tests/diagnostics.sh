#!/bin/bash
# Run each network in its own namespace. PID namespace teardown removes all peers.
set -euo pipefail
if [[ "${1:-}" != --isolated ]]; then
    exec unshare --net --pid --fork --mount-proc bash "$0" --isolated
fi
[[ $$ == 1 ]] || exit 1
source scripts/lib/strongswan.sh
for n in 5 12 30; do
    configure_ike_capacity "$n" /dev/stdout | grep -q "block_threshold = $n$"
done
for n in 0 4 31 abc '5#'; do
    if configure_ike_capacity "$n" /dev/null 2>/dev/null; then exit 1; fi
done
source tests/lib/double-nat.sh
source scripts/lib/diagnostics.sh
nft add table ip ikev2_diagnostics
nft add chain ip ikev2_diagnostics foreign_chain
if diagnostics_apply scripts/lib/diagnostics.nft 2>/dev/null; then exit 1; fi
diagnostics_cleanup
nft list chain ip ikev2_diagnostics foreign_chain >/dev/null
nft delete table ip ikev2_diagnostics
diagnostics_apply scripts/lib/diagnostics.nft
diagnostics_apply scripts/lib/diagnostics.nft
# Resolve neighbors before dropping UDP so that the loss targets the datagram.
node 1 ping -c 1 -W 2 10.0.3.2 >/dev/null
node 1 tc qdisc add dev a1 root netem loss 100%
node 1 python3 -c 'import socket; socket.socket(2,2).sendto(bytes(32),("10.0.3.2",500))'
node 1 tc qdisc del dev a1 root
python3 - <<'PY' &
import socket
for port,count in [(500,2),(4500,3)]:
    with socket.socket(2,2) as s:
        s.bind(("10.0.3.2",port))
        s.settimeout(4)
        for i in range(count):
            data,peer=s.recvfrom(100)
            assert peer[0]=="10.0.3.1"
            s.sendto(data,peer)
PY
server=$!
for port in 500 4500; do
    for attempt in {1..100}; do
        ss -lun | grep -q "10.0.3.2:$port " && break
        sleep .02
    done
    node 1 python3 - "$port" <<'PY'
import socket,sys
p=int(sys.argv[1])
s=socket.socket(2,2)
s.settimeout(2)
for data in ([bytes(32)]*2 if p==500 else [bytes(32),b"x"*32,b"x"]):
    s.sendto(data,("10.0.3.2",p))
    assert s.recv(100)==data
PY
done
wait "$server"
nft -j list table ip ikev2_diagnostics | python3 -c '
import json,sys
c={x["counter"]["name"]:x["counter"]["packets"] for x in json.load(sys.stdin)["nftables"] if "counter" in x}
assert c==dict(rx500=2,tx500=2,rx4500=3,tx4500=3,ikeIn=1,ikeOut=1),c'
echo "PASS: double NAT, dropped first packet, retries and UDP counters"
