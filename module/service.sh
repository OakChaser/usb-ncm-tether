#!/system/bin/sh
MODDIR=${0%/*}
RUN="$MODDIR/run"
BIN="$MODDIR/bin/dhcp_usb0"
LOG="$RUN/daemon.log"
IFNAME=usb0
SUBNET=192.168.233.0/24
SERVER_IP=192.168.233.1
DNS_LIST=223.5.5.5,119.29.29.29
PATH=/data/adb/magisk:/system/bin:/system/xbin:/vendor/bin:/sbin:/product/bin
export PATH

mkdir -p "$RUN"
echo $$ > "$RUN/service.pid"

log() {
    echo "$(date '+%Y-%m-%d %H:%M:%S') $*" >> "$LOG"
}

rotate_log() {
    sz=$(wc -c < "$LOG" 2>/dev/null || echo 0)
    if [ "${sz:-0}" -gt 262144 ]; then
        tail -n 500 "$LOG" > "$LOG.tmp" 2>/dev/null && mv "$LOG.tmp" "$LOG"
    fi
}

get_upstream() {
    ip route show table all 2>/dev/null | awk '
        /^default via/ {
            for (i = 1; i <= NF; i++) {
                if ($i == "dev" && $(i + 1) ~ /^rmnet_data[0-9]+$/) {
                    print $(i + 1)
                    exit
                }
            }
        }'
}

get_table_id() {
    awk -v n="$1" '$2 == n { print $1; exit }' /data/misc/net/rt_tables 2>/dev/null
}

last_ifindex=""
last_rule_upstream=""
last_usb_try=0

ensure_usb_composition() {
    cur=$(getprop sys.usb.config 2>/dev/null)
    st=$(getprop sys.usb.state 2>/dev/null)
    if [ "$cur" = "ncm,adb" ] && [ "$st" = "ncm,adb" ]; then
        return 0
    fi
    now=$(date +%s)
    if [ $((now - last_usb_try)) -lt 15 ]; then
        return 1
    fi
    last_usb_try=$now
    ctrl=$(getprop sys.usb.controller 2>/dev/null)
    if [ -z "$ctrl" ] || [ "$(getprop sys.usb.configfs 2>/dev/null)" != "1" ]; then
        return 1
    fi
    log "switching usb composition from '$cur' (state '$st') to ncm,adb"
    setprop sys.usb.config none
    sleep 2
    setprop sys.usb.config ncm,adb
    i=0
    while [ $i -lt 16 ] && [ "$(getprop sys.usb.state 2>/dev/null)" != "ncm,adb" ]; do
        sleep 0.5
        i=$((i + 1))
    done
    st2=$(getprop sys.usb.state 2>/dev/null)
    if [ "$st2" != "ncm,adb" ]; then
        log "ncm switch failed (state '$st2'), falling back to adb"
        setprop sys.usb.config adb
        sleep 2
        return 1
    fi
    log "usb composition is now ncm,adb"
    return 0
}

dhcp_alive() {
    pid=$(cat "$RUN/dhcp.pid" 2>/dev/null)
    [ -n "$pid" ] || return 1
    [ -r "/proc/$pid/cmdline" ] || return 1
    tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null | grep -q dhcp_usb0 || return 1
    return 0
}

ensure_dhcp() {
    idx=$1
    need=0
    if ! dhcp_alive; then
        need=1
    elif [ "$(cat "$RUN/dhcp_ifindex" 2>/dev/null)" != "$idx" ]; then
        need=1
    fi
    if [ "$need" = "1" ]; then
        old=$(cat "$RUN/dhcp.pid" 2>/dev/null)
        if [ -n "$old" ]; then
            kill "$old" 2>/dev/null
        fi
        rm -f "$RUN/dhcp.pid"
        setsid "$BIN" -iface "$IFNAME" -server "$SERVER_IP" \
            -mask 255.255.255.0 -router "$SERVER_IP" -dns "$DNS_LIST" \
            -pool-start 192.168.233.20 -pool-end 192.168.233.250 -lease 3600 \
            -pidfile "$RUN/dhcp.pid" >> "$RUN/dhcp.log" 2>&1 < /dev/null &
        echo "$idx" > "$RUN/dhcp_ifindex"
        log "started dhcp server on $IFNAME (ifindex $idx)"
    fi
}

ensure_network() {
    [ -e "/sys/class/net/$IFNAME" ] || return 1
    idx=$(cat "/sys/class/net/$IFNAME/ifindex" 2>/dev/null)
    [ -n "$idx" ] || return 1
    up=$(get_upstream)
    [ -n "$up" ] || up="$last_rule_upstream"
    [ -n "$up" ] || return 1
    tid=$(get_table_id "$up")
    [ -n "$tid" ] || tid="$up"

    ip link set "$IFNAME" up 2>/dev/null
    if ! ip -4 addr show dev "$IFNAME" 2>/dev/null | grep -q "192.168.233.1/24"; then
        ip addr replace 192.168.233.1/24 dev "$IFNAME" 2>/dev/null
        log "assigned 192.168.233.1/24 to $IFNAME"
    fi
    if ! ip route show table 120 2>/dev/null | grep -q "192.168.233.0/24 dev $IFNAME"; then
        ip route replace 192.168.233.0/24 dev "$IFNAME" scope link table 120 2>/dev/null
    fi
    if ! ip route show table 120 2>/dev/null | grep -q "255.255.255.255 dev $IFNAME"; then
        ip route replace 255.255.255.255/32 dev "$IFNAME" scope link table 120 2>/dev/null
    fi

    if ! ip rule 2>/dev/null | grep -q "^20400:.*to 255.255.255.255 lookup 120"; then
        ip rule add priority 20400 to 255.255.255.255 lookup 120 2>/dev/null
    fi
    if ! ip rule 2>/dev/null | grep -q "^20500:.*to 192.168.233.0/24 lookup 120"; then
        ip rule add priority 20500 to 192.168.233.0/24 lookup 120 2>/dev/null
    fi
    if [ "$idx" != "$last_ifindex" ] || [ "$up" != "$last_rule_upstream" ] || ! ip rule 2>/dev/null | grep -q "^21500:.*iif $IFNAME "; then
        while ip rule del priority 21500 2>/dev/null; do :; done
        out=$(ip rule add priority 21500 iif "$IFNAME" lookup "$tid" 2>&1)
        rc=$?
        if [ "$rc" = "0" ]; then
            last_ifindex="$idx"
            last_rule_upstream="$up"
            log "routing configured: ifindex=$idx upstream=$up table=$tid"
        else
            log "failed to add usb rule: ifindex=$idx upstream=$up table=$tid rc=$rc out=$out"
        fi
    fi

    iptables -C FORWARD -i "$IFNAME" -j ACCEPT 2>/dev/null || iptables -I FORWARD 1 -i "$IFNAME" -j ACCEPT 2>/dev/null
    iptables -C FORWARD -o "$IFNAME" -m state --state RELATED,ESTABLISHED -j ACCEPT 2>/dev/null || iptables -I FORWARD 1 -o "$IFNAME" -m state --state RELATED,ESTABLISHED -j ACCEPT 2>/dev/null
    iptables -t nat -C POSTROUTING -s "$SUBNET" ! -o "$IFNAME" -j MASQUERADE 2>/dev/null || iptables -t nat -I POSTROUTING 1 -s "$SUBNET" ! -o "$IFNAME" -j MASQUERADE 2>/dev/null

    ensure_dhcp "$idx"
    return 0
}

log "daemon starting (module $MODDIR)"
while [ "$(getprop sys.boot_completed 2>/dev/null)" != "1" ]; do
    sleep 2
done
sleep 5
log "boot completed, entering main loop"

n=0
while true; do
    fwd=""
    read fwd < /proc/sys/net/ipv4/ip_forward 2>/dev/null
    [ "$fwd" = "1" ] || echo 1 > /proc/sys/net/ipv4/ip_forward 2>/dev/null
    devfwd=""
    read devfwd < /proc/sys/net/ipv4/conf/all/forwarding 2>/dev/null
    [ "$devfwd" = "1" ] || echo 1 > /proc/sys/net/ipv4/conf/all/forwarding 2>/dev/null
    usbfwd=""
    read usbfwd < "/proc/sys/net/ipv4/conf/$IFNAME/forwarding" 2>/dev/null
    if [ -n "$usbfwd" ] && [ "$usbfwd" != "1" ]; then
        echo 1 > "/proc/sys/net/ipv4/conf/$IFNAME/forwarding" 2>/dev/null
    fi

    n=$((n + 1))
    if [ $((n % 4)) -eq 0 ]; then
        if ensure_usb_composition; then
            ensure_network
        fi
    fi
    if [ $((n % 400)) -eq 0 ]; then
        rotate_log
    fi
    sleep 0.5
done
