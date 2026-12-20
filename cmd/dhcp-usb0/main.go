package main

import (
	"encoding/binary"
	"flag"
	"fmt"
	"hash/fnv"
	"net"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	dhcpDiscover = 1
	dhcpOffer    = 2
	dhcpRequest  = 3
	dhcpDecline  = 4
	dhcpAck      = 5
	dhcpNak      = 6
	dhcpRelease  = 7
	dhcpInform   = 8
)

var (
	ifaceName = flag.String("iface", "usb0", "interface name")
	serverIP  = flag.String("server", "192.168.233.1", "server IP")
	maskIP    = flag.String("mask", "255.255.255.0", "netmask")
	routerIP  = flag.String("router", "192.168.233.1", "router IP")
	dnsList   = flag.String("dns", "223.5.5.5,119.29.29.29", "comma separated DNS servers")
	poolStart = flag.String("pool-start", "192.168.233.20", "pool start")
	poolEnd   = flag.String("pool-end", "192.168.233.250", "pool end")
	leaseSec  = flag.Uint("lease", 3600, "lease seconds")
	pidFile   = flag.String("pidfile", "", "pid file path")
)

var (
	srvIP    net.IP
	srvMask  net.IP
	srvRoute net.IP
	srvDNS   []net.IP
	poolLo   uint32
	poolHi   uint32

	mu     sync.Mutex
	leases = map[[6]byte]uint32{}
)

func htons(v uint16) uint16 { return v<<8 | v>>8 }

func checksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i : i+2]))
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

func ip4(s string) net.IP {
	ip := net.ParseIP(s).To4()
	if ip == nil {
		fmt.Fprintf(os.Stderr, "bad IPv4: %s\n", s)
		os.Exit(2)
	}
	return ip
}

func ipToU32(ip net.IP) uint32 { return binary.BigEndian.Uint32(ip.To4()) }
func u32ToIP(v uint32) net.IP {
	b := make(net.IP, 4)
	binary.BigEndian.PutUint32(b, v)
	return b
}

func pickIP(mac [6]byte, requested uint32) (uint32, bool) {
	mu.Lock()
	defer mu.Unlock()
	if cur, ok := leases[mac]; ok {
		if requested == 0 || requested == cur {
			return cur, true
		}
	}
	if requested >= poolLo && requested <= poolHi {
		used := false
		for m, ip := range leases {
			if m != mac && ip == requested {
				used = true
				break
			}
		}
		if !used {
			leases[mac] = requested
			return requested, true
		}
	}
	if cur, ok := leases[mac]; ok {
		return cur, true
	}
	h := fnv.New32a()
	h.Write(mac[:])
	start := h.Sum32() % (poolHi - poolLo + 1)
	for i := uint32(0); i <= poolHi-poolLo; i++ {
		cand := poolLo + (start+i)%(poolHi-poolLo+1)
		used := false
		for _, ip := range leases {
			if ip == cand {
				used = true
				break
			}
		}
		if !used {
			leases[mac] = cand
			return cand, true
		}
	}
	return 0, false
}

func releaseIP(mac [6]byte) {
	mu.Lock()
	delete(leases, mac)
	mu.Unlock()
}

type dhcpReq struct {
	xid       uint32
	flags     uint16
	ciaddr   net.IP
	giaddr   net.IP
	chaddr   [16]byte
	mac       [6]byte
	msgType   byte
	requested uint32
	hasReq    bool
	serverID  net.IP
	hostname  string
}

func parseDHCP(p []byte) (*dhcpReq, error) {
	if len(p) < 240 {
		return nil, fmt.Errorf("short dhcp %d", len(p))
	}
	if p[0] != 1 || p[1] != 1 || p[2] != 6 {
		return nil, fmt.Errorf("not bootrequest htype=%d hlen=%d", p[1], p[2])
	}
	if p[236] != 99 || p[237] != 130 || p[238] != 83 || p[239] != 99 {
		return nil, fmt.Errorf("bad magic")
	}
	r := &dhcpReq{}
	r.xid = binary.BigEndian.Uint32(p[4:8])
	r.flags = binary.BigEndian.Uint16(p[10:12])
	r.ciaddr = net.IP(append([]byte(nil), p[12:16]...))
	r.giaddr = net.IP(append([]byte(nil), p[24:28]...))
	copy(r.chaddr[:], p[28:44])
	copy(r.mac[:], p[28:34])
	i := 240
	for i < len(p) {
		code := p[i]
		if code == 0 {
			i++
			continue
		}
		if code == 255 {
			break
		}
		if i+1 >= len(p) {
			break
		}
		l := int(p[i+1])
		if i+2+l > len(p) {
			break
		}
		val := p[i+2 : i+2+l]
		switch code {
		case 53:
			if l >= 1 {
				r.msgType = val[0]
			}
		case 50:
			if l == 4 {
				r.requested = binary.BigEndian.Uint32(val)
				r.hasReq = true
			}
		case 54:
			if l == 4 {
				r.serverID = net.IP(append([]byte(nil), val...))
			}
		case 12:
			r.hostname = string(val)
		}
		i += 2 + l
	}
	if r.msgType == 0 {
		return nil, fmt.Errorf("no msg type")
	}
	return r, nil
}

func appendOpt(b []byte, code byte, data []byte) []byte {
	b = append(b, code, byte(len(data)))
	return append(b, data...)
}

func buildReply(r *dhcpReq, msgType byte, yiaddr net.IP, server net.IP, broadcast bool) []byte {
	b := make([]byte, 240)
	b[0] = 2
	b[1] = 1
	b[2] = 6
	binary.BigEndian.PutUint32(b[4:8], r.xid)
	flags := r.flags
	if broadcast {
		flags |= 0x8000
	}
	binary.BigEndian.PutUint16(b[10:12], flags)
	copy(b[16:20], yiaddr.To4())
	copy(b[24:28], r.giaddr.To4())
	copy(b[28:44], r.chaddr[:])
	copy(b[236:240], []byte{99, 130, 83, 99})
	opts := make([]byte, 0, 64)
	opts = appendOpt(opts, 53, []byte{msgType})
	if msgType != dhcpNak {
		opts = appendOpt(opts, 54, server.To4())
		lease := make([]byte, 4)
		binary.BigEndian.PutUint32(lease, uint32(*leaseSec))
		opts = appendOpt(opts, 51, lease)
		t1 := uint32(*leaseSec) / 2
		t2 := uint32(*leaseSec) * 7 / 8
		tb := make([]byte, 4)
		binary.BigEndian.PutUint32(tb, t1)
		opts = appendOpt(opts, 58, tb)
		binary.BigEndian.PutUint32(tb, t2)
		opts = appendOpt(opts, 59, tb)
		opts = appendOpt(opts, 1, srvMask.To4())
		opts = appendOpt(opts, 3, srvRoute.To4())
		dnsBytes := make([]byte, 0, 8)
		for _, d := range srvDNS {
			dnsBytes = append(dnsBytes, d.To4()...)
		}
		opts = appendOpt(opts, 6, dnsBytes)
		bc := make([]byte, 4)
		binary.BigEndian.PutUint32(bc, (ipToU32(server)&ipToU32(srvMask))|^ipToU32(srvMask))
		opts = appendOpt(opts, 28, bc)
		if *leaseSec > 0 {
			opts = appendOpt(opts, 43, []byte("ANDROID_METERED"))
		}
	}
	opts = append(opts, 255)
	b = append(b, opts...)
	if len(b) < 300 {
		b = append(b, make([]byte, 300-len(b))...)
	}
	return b
}

func main() {
	flag.Parse()
	srvIP = ip4(*serverIP)
	srvMask = ip4(*maskIP)
	srvRoute = ip4(*routerIP)
	for _, s := range strings.Split(*dnsList, ",") {
		if s = strings.TrimSpace(s); s != "" {
			srvDNS = append(srvDNS, ip4(s))
		}
	}
	poolLo = ipToU32(ip4(*poolStart))
	poolHi = ipToU32(ip4(*poolEnd))
	if poolHi < poolLo {
		fmt.Fprintln(os.Stderr, "bad pool")
		os.Exit(2)
	}

	ifc, err := net.InterfaceByName(*ifaceName)
	if err != nil {
		fmt.Fprintf(os.Stderr, "interface: %v\n", err)
		os.Exit(1)
	}
	if len(ifc.HardwareAddr) != 6 {
		fmt.Fprintln(os.Stderr, "bad hw addr")
		os.Exit(1)
	}
	var srcMAC [6]byte
	copy(srcMAC[:], ifc.HardwareAddr)

	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, int(htons(syscall.ETH_P_IP)))
	if err != nil {
		var st syscall.Errno
		for e := err; e != nil; {
			if se, ok := e.(syscall.Errno); ok {
				st = se
				break
			}
			break
		}
		fmt.Fprintf(os.Stderr, "packet socket: %v (errno %d)\n", err, st)
		os.Exit(1)
	}
	defer syscall.Close(fd)
	ll := &syscall.SockaddrLinklayer{Protocol: htons(syscall.ETH_P_IP), Ifindex: ifc.Index}
	if err := syscall.Bind(fd, ll); err != nil {
		fmt.Fprintf(os.Stderr, "bind: %v\n", err)
		os.Exit(1)
	}
	if *pidFile != "" {
		_ = os.WriteFile(*pidFile, []byte(fmt.Sprintf("%d\n", os.Getpid())), 0644)
	}
	fmt.Printf("%s dhcp server on %s (%s) server=%s pool=%s-%s\n", time.Now().Format(time.RFC3339), *ifaceName, net.HardwareAddr(srcMAC[:]).String(), srvIP, u32ToIP(poolLo), u32ToIP(poolHi))
	os.Stdout.Sync()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sig
		os.Exit(0)
	}()

	buf := make([]byte, 4096)
	for {
		n, from, err := syscall.Recvfrom(fd, buf, 0)
		if err != nil {
			if err == syscall.EINTR {
				continue
			}
			fmt.Fprintf(os.Stderr, "recv: %v\n", err)
			time.Sleep(100 * time.Millisecond)
			continue
		}
		sall, ok := from.(*syscall.SockaddrLinklayer)
		if ok && sall.Pkttype == syscall.PACKET_OUTGOING {
			continue
		}
		if n < 14+20+8+240 {
			continue
		}
		if buf[12] != 0x08 || buf[13] != 0x00 {
			continue
		}
		ip := buf[14:n]
		ihl := int(ip[0]&0x0f) * 4
		if ihl < 20 || len(ip) < ihl+8 {
			continue
		}
		if ip[9] != 17 {
			continue
		}
		ipTotal := int(binary.BigEndian.Uint16(ip[2:4]))
		if ipTotal > len(ip) {
			continue
		}
		udp := ip[ihl:ipTotal]
		sport := binary.BigEndian.Uint16(udp[0:2])
		dport := binary.BigEndian.Uint16(udp[2:4])
		if dport != 67 {
			continue
		}
		udpLen := int(binary.BigEndian.Uint16(udp[4:6]))
		if udpLen < 8+240 || udpLen > len(udp) {
			continue
		}
		payload := udp[8:udpLen]
		req, err := parseDHCP(payload)
		if err != nil {
			continue
		}
		if sport != 68 && sport != 67 {
			continue
		}
		clientMAC := net.HardwareAddr(req.mac[:]).String()
		switch req.msgType {
		case dhcpDiscover:
			offered, ok := pickIP(req.mac, req.requested)
			if !ok {
				fmt.Printf("DISCOVER from %s xid=%08x: pool full\n", clientMAC, req.xid)
				continue
			}
			fmt.Printf("DISCOVER from %s xid=%08x -> OFFER %s\n", clientMAC, req.xid, u32ToIP(offered))
			sendReply(fd, ifc, srcMAC, req, dhcpOffer, u32ToIP(offered))
		case dhcpRequest:
			target := uint32(0)
			if req.hasReq {
				target = req.requested
			} else if req.ciaddr != nil && !req.ciaddr.Equal(net.IPv4zero) {
				target = ipToU32(req.ciaddr)
			}
			if target < poolLo || target > poolHi {
				fmt.Printf("REQUEST from %s xid=%08x: invalid requested %s -> NAK\n", clientMAC, req.xid, u32ToIP(target))
				sendReply(fd, ifc, srcMAC, req, dhcpNak, net.IPv4zero)
				continue
			}
			got, ok := pickIP(req.mac, target)
			if !ok || got != target {
				fmt.Printf("REQUEST from %s xid=%08x: %s unavailable -> NAK\n", clientMAC, req.xid, u32ToIP(target))
				sendReply(fd, ifc, srcMAC, req, dhcpNak, net.IPv4zero)
				continue
			}
			fmt.Printf("REQUEST from %s xid=%08x -> ACK %s\n", clientMAC, req.xid, u32ToIP(got))
			sendReply(fd, ifc, srcMAC, req, dhcpAck, u32ToIP(got))
		case dhcpInform:
			fmt.Printf("INFORM from %s xid=%08x -> ACK\n", clientMAC, req.xid)
			sendReply(fd, ifc, srcMAC, req, dhcpAck, net.IPv4zero)
		case dhcpRelease:
			fmt.Printf("RELEASE from %s\n", clientMAC)
			releaseIP(req.mac)
		case dhcpDecline:
			fmt.Printf("DECLINE from %s\n", clientMAC)
			releaseIP(req.mac)
		default:
			fmt.Printf("msg type %d from %s ignored\n", req.msgType, clientMAC)
		}
	}
}

func sendReply(fd int, ifc *net.Interface, srcMAC [6]byte, req *dhcpReq, msgType byte, yi net.IP) {
	unicast := false
	if (msgType == dhcpAck || msgType == dhcpNak) && req.ciaddr != nil && !req.ciaddr.Equal(net.IPv4zero) {
		unicast = true
	}
	broadcast := !unicast
	var dstMAC [6]byte
	var dstIP net.IP
	if unicast {
		dstMAC = req.mac
		dstIP = req.ciaddr
	} else {
		for i := range dstMAC {
			dstMAC[i] = 0xff
		}
		dstIP = net.IPv4bcast
	}
	d := buildReply(req, msgType, yi, srvIP, broadcast)
	udpLen := 8 + len(d)
	ipLen := 20 + udpLen
	frame := make([]byte, 14+ipLen)
	copy(frame[0:6], dstMAC[:])
	copy(frame[6:12], srcMAC[:])
	frame[12] = 0x08
	frame[13] = 0x00
	ip := frame[14 : 14+ipLen]
	ip[0] = 0x45
	ip[1] = 0
	binary.BigEndian.PutUint16(ip[2:4], uint16(ipLen))
	binary.BigEndian.PutUint16(ip[4:6], 0)
	binary.BigEndian.PutUint16(ip[6:8], 0x4000)
	ip[8] = 64
	ip[9] = 17
	copy(ip[12:16], srvIP.To4())
	copy(ip[16:20], dstIP.To4())
	binary.BigEndian.PutUint16(ip[10:12], checksum(ip[:20]))
	udp := ip[20:]
	binary.BigEndian.PutUint16(udp[0:2], 67)
	binary.BigEndian.PutUint16(udp[2:4], 68)
	binary.BigEndian.PutUint16(udp[4:6], uint16(udpLen))
	copy(udp[8:], d)
	udp[6] = 0
	udp[7] = 0
	pseudo := make([]byte, 12+udpLen)
	copy(pseudo[0:4], srvIP.To4())
	copy(pseudo[4:8], dstIP.To4())
	pseudo[8] = 0
	pseudo[9] = 17
	binary.BigEndian.PutUint16(pseudo[10:12], uint16(udpLen))
	copy(pseudo[12:], udp)
	cs := checksum(pseudo)
	if cs == 0 {
		cs = 0xffff
	}
	binary.BigEndian.PutUint16(udp[6:8], cs)
	var llAddr [8]byte
	copy(llAddr[:], dstMAC[:])
	sa := &syscall.SockaddrLinklayer{
		Protocol: htons(syscall.ETH_P_IP),
		Ifindex:  ifc.Index,
		Halen:    6,
		Addr:     llAddr,
	}
	if err := syscall.Sendto(fd, frame, 0, sa); err != nil {
		fmt.Fprintf(os.Stderr, "send: %v\n", err)
	}
}
