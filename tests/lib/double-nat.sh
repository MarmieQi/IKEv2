# Client -> two masquerading routers -> local diagnostic endpoint.
for i in 1 2 3; do
    unshare -n sleep infinity &
    pid[$i]=$!
    for attempt in {1..100}; do
        [[ /proc/${pid[$i]}/ns/net -ef /proc/self/ns/net ]] || break
        sleep .01
    done
    [[ ! /proc/${pid[$i]}/ns/net -ef /proc/self/ns/net ]] || exit 1
done
node() { local n=$1; shift; nsenter -t "${pid[$n]}" -n "$@"; }
for i in 1 2 3; do
    ip link add a$i type veth peer name b$i
    ip link set a$i netns "${pid[$i]}"
    node "$i" ip addr add 10.0.$i.1/24 dev a$i
    node "$i" ip link set a$i up
    node "$i" ip route add default via 10.0.$i.2
    if ((i<3)); then
        next=$((i+1))
        ip link set b$i netns "${pid[$next]}"
        node "$next" ip addr add 10.0.$i.2/24 dev b$i
        node "$next" ip link set b$i up
        node "$next" sysctl -qw net.ipv4.ip_forward=1
        node "$next" iptables -t nat -A POSTROUTING -o a$next -j MASQUERADE
    else
        ip addr add 10.0.$i.2/24 dev b$i
        ip link set b$i up
    fi
done
