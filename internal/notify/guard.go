package notify

// Outbound guard: no channel may reach a cloud metadata endpoint or a
// link-local address, however the address is written and whatever DNS
// answers. LAN and loopback relays stay allowed: a self-hosted receiver
// on the same network is a normal setup. The check runs when a channel
// is saved, again when a request is built, and once more at dial time
// on the addresses DNS actually returned, so a name that resolves to a
// metadata address (or changes its answer between save and send) is
// refused as well.

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// metadataIPs are metadata addresses that are not link-local, so the
// link-local check alone would let them through.
var metadataIPs = []netip.Addr{
	netip.MustParseAddr("100.100.100.200"), // Alibaba Cloud
	netip.MustParseAddr("fd00:ec2::254"),   // Amazon EC2 over IPv6
}

// blockedIP reports whether ip must never be dialled for a channel.
func blockedIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() {
		return true
	}
	for _, m := range metadataIPs {
		if ip == m {
			return true
		}
	}
	return false
}

// parseNumericIP reads the inet_aton spellings of an IPv4 address that
// some resolvers still accept: one to four parts, each decimal, octal
// (leading 0) or hex (leading 0x), the last part covering the bytes
// that are left. ok is false when host is not written that way at all;
// a host that is written that way but out of range returns an error,
// so it is refused instead of being handed to the resolver.
func parseNumericIP(host string) (ip netip.Addr, ok bool, err error) {
	parts := strings.Split(host, ".")
	if len(parts) > 4 {
		return ip, false, nil
	}
	vals := make([]uint64, len(parts))
	for i, p := range parts {
		if p == "" {
			return ip, false, nil
		}
		base := 10
		digits := p
		switch {
		case len(p) > 2 && (p[:2] == "0x" || p[:2] == "0X"):
			base, digits = 16, p[2:]
		case len(p) > 1 && p[0] == '0':
			base, digits = 8, p[1:]
		}
		v, e := strconv.ParseUint(digits, base, 64)
		if e != nil {
			// A part that is plainly a number in some base but does not
			// parse (08, 0xzz) is a malformed address, not a name.
			if isNumericPart(p) {
				return ip, true, fmt.Errorf("invalid numeric address %q", host)
			}
			return ip, false, nil
		}
		vals[i] = v
	}
	// Every part but the last is one byte; the last covers the rest.
	for i, v := range vals {
		bits := uint(8)
		if i == len(vals)-1 {
			bits = uint(8 * (5 - len(vals)))
		}
		if v >= 1<<bits {
			return ip, true, fmt.Errorf("invalid numeric address %q", host)
		}
	}
	var b [4]byte
	for i, v := range vals[:len(vals)-1] {
		b[i] = byte(v)
	}
	last := vals[len(vals)-1]
	for i := 3; i >= len(vals)-1; i-- {
		b[i] = byte(last)
		last >>= 8
	}
	return netip.AddrFrom4(b), true, nil
}

// isNumericPart reports whether a part is written as a number that
// failed to parse (08, 0xzz), as opposed to a name: hex letters count
// only after 0x, so a host called "a" or "f.example" stays a name.
func isNumericPart(p string) bool {
	if len(p) > 2 && (p[:2] == "0x" || p[:2] == "0X") {
		for _, c := range p[2:] {
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z') {
				return false
			}
		}
		return true
	}
	for _, c := range p {
		if c < '0' || c > '9' {
			return false
		}
	}
	return p != ""
}

// checkHost refuses a host that names a metadata service or a blocked
// address, in any spelling: with a zone, IPv4-mapped, numeric, or with
// extra trailing dots. An empty label inside the name is refused too:
// resolvers disagree about it, which is exactly how a check is bypassed.
func checkHost(host string) error {
	h := strings.ToLower(strings.TrimRight(host, "."))
	if h == "" {
		return fmt.Errorf("missing host")
	}
	if strings.HasPrefix(h, ".") || strings.Contains(h, "..") {
		return fmt.Errorf("invalid host %q", host)
	}
	if h == "metadata.google.internal" || h == "metadata.goog" || strings.HasSuffix(h, ".metadata.google.internal") {
		return fmt.Errorf("cannot target cloud metadata host %q", host)
	}
	bare := h
	if i := strings.IndexByte(bare, '%'); i >= 0 { // IPv6 zone: fe80::1%eth0
		bare = bare[:i]
	}
	if ip, err := netip.ParseAddr(bare); err == nil {
		if blockedIP(ip) {
			return fmt.Errorf("cannot target link-local or cloud metadata address %s", ip.Unmap())
		}
		return nil
	}
	if ip, ok, err := parseNumericIP(bare); err != nil {
		return err
	} else if ok && blockedIP(ip) {
		return fmt.Errorf("cannot target link-local or cloud metadata address %s", ip)
	}
	return nil
}

// checkOutboundURL is the save-time and send-time check for every
// address a channel sends to, whichever channel it is.
func checkOutboundURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid URL: %v", err)
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https":
	default:
		return fmt.Errorf("URL must start with http:// or https://")
	}
	if u.Hostname() == "" {
		return fmt.Errorf("URL must include a host")
	}
	return checkHost(u.Hostname())
}

// lookupIP is the resolver the dial guard uses; tests replace it.
var lookupIP = func(ctx context.Context, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

// guardedDialContext dials only addresses that pass the guard. A name
// is resolved here and the connection goes to one of the checked
// addresses, so the answer cannot change between check and dial.
// When a proxy is in use the transport dials the proxy instead, and
// this guard then covers the proxy's own address; the target name is
// resolved by the proxy, beyond reach of a local check.
func guardedDialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	if err := checkHost(host); err != nil {
		return nil, &failure{msg: err.Error(), permanent: true}
	}
	d := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}
	bare := host
	zone := ""
	if i := strings.IndexByte(bare, '%'); i >= 0 {
		bare, zone = bare[:i], bare[i+1:]
	}
	if ip, err := netip.ParseAddr(bare); err == nil {
		return d.DialContext(ctx, network, net.JoinHostPort(ip.WithZone(zone).String(), port))
	}
	if ip, ok, _ := parseNumericIP(strings.ToLower(strings.TrimRight(bare, "."))); ok { // checkHost above already refused a malformed numeric spelling
		// Dial the address that was checked, not the spelling the
		// resolver might read differently.
		return d.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
	}
	ips, err := lookupIP(ctx, host)
	if err != nil {
		return nil, err
	}
	var allowed []netip.Addr
	for _, ip := range ips {
		if blockedIP(ip) {
			continue
		}
		if network == "tcp4" && !ip.Unmap().Is4() || network == "tcp6" && ip.Unmap().Is4() {
			continue
		}
		allowed = append(allowed, ip)
	}
	if len(allowed) == 0 {
		return nil, &failure{msg: fmt.Sprintf("host %q resolves only to link-local or cloud metadata addresses", host), permanent: true}
	}
	// Race the addresses like the standard dialer does, so a dead IPv6
	// answer does not hold up a working IPv4 one until the timeout.
	type result struct {
		conn net.Conn
		err  error
	}
	results := make(chan result, len(allowed))
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	for _, ip := range allowed {
		go func(ip netip.Addr) {
			conn, err := d.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			results <- result{conn, err}
		}(ip)
	}
	var lastErr error
	for done := range allowed {
		r := <-results
		if r.err == nil {
			cancel()
			go func() { // close any connection that still wins its race
				for range len(allowed) - done - 1 {
					if late := <-results; late.conn != nil {
						_ = late.conn.Close() // a losing connection is discarded either way
					}
				}
			}()
			return r.conn, nil
		}
		lastErr = r.err
	}
	return nil, lastErr
}
