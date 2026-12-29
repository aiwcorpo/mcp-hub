// Package netguard controls where the hub connects to. A host is resolved
// once, every resulting address is judged, and the connection is made to the
// judged address, so a name that resolves differently a moment later (DNS
// rebinding) cannot steer the dial.
//
// Refused: unspecified, multicast and broadcast addresses, the cloud metadata
// addresses, loopback, link-local, and the networks of the hub's own
// interfaces. Metadata, unspecified, multicast and broadcast are never
// allowed. Loopback, link-local and own networks can be allowed for a host
// name, an address or a network listed by the deployment.
package netguard

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"
)

// Classes of refused addresses.
const (
	ClassUnspecified = "unspecified"
	ClassMulticast   = "multicast"
	ClassBroadcast   = "broadcast"
	ClassMetadata    = "metadata"
	ClassLoopback    = "loopback"
	ClassLinkLocal   = "link-local"
	ClassOwnNetwork  = "own-network"
)

const (
	dialTimeout  = 10 * time.Second
	maxRedirects = 5
)

// ErrCrossOrigin is returned for a redirect to another scheme, host or port.
var ErrCrossOrigin = errors.New("redirect to another origin refused")

// Refusal says that an address of a host may not be connected to.
type Refusal struct {
	Host  string
	Addr  netip.Addr
	Class string
}

func (r *Refusal) Error() string {
	return fmt.Sprintf("address %s of %s is refused (%s)", r.Addr, r.Host, r.Class)
}

// Allowable reports whether the deployment can allow the address, which it
// cannot for the classes that no server legitimately uses.
func (r *Refusal) Allowable() bool {
	return r.Class == ClassLoopback || r.Class == ClassOwnNetwork || r.Class == ClassLinkLocal
}

// Options configure a Policy.
type Options struct {
	// Allow lists host names, addresses and networks (CIDR) that may sit in
	// loopback, link-local or the own networks. A name matches the host as
	// written in the URL; an address or network matches the resolved address.
	Allow []string
	// Own returns the networks of the hub itself. Nil means the networks of
	// its interfaces.
	Own func() []netip.Prefix
	// Resolve looks a name up. Nil means the system resolver.
	Resolve func(ctx context.Context, host string) ([]netip.Addr, error)
	// RootCAs verifies the certificates of the peers. Nil means the system
	// roots.
	RootCAs *x509.CertPool
}

// Policy judges and dials addresses. It is safe for concurrent use.
type Policy struct {
	hosts    map[string]struct{}
	networks []netip.Prefix
	own      func() []netip.Prefix
	resolve  func(ctx context.Context, host string) ([]netip.Addr, error)
	roots    *x509.CertPool
}

// ParseAllow checks the entries of Options.Allow.
func ParseAllow(entries []string) (hosts []string, networks []netip.Prefix, err error) {
	for _, e := range entries {
		e = strings.TrimSpace(e)
		switch {
		case e == "":
		case strings.Contains(e, "/"):
			p, perr := netip.ParsePrefix(e)
			if perr != nil {
				return nil, nil, fmt.Errorf("%q is not a network in CIDR notation", e)
			}
			networks = append(networks, p.Masked())
		default:
			if a, aerr := netip.ParseAddr(e); aerr == nil {
				networks = append(networks, netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen()))
			} else if strings.ContainsAny(e, " \t:@") {
				return nil, nil, fmt.Errorf("%q is not a host name, address or network", e)
			} else {
				hosts = append(hosts, strings.ToLower(strings.TrimSuffix(e, ".")))
			}
		}
	}
	return hosts, networks, nil
}

// New builds a Policy. With no options it refuses everything listed in the
// package comment and allows nothing.
func New(o Options) (*Policy, error) {
	hosts, networks, err := ParseAllow(o.Allow)
	if err != nil {
		return nil, err
	}
	p := &Policy{hosts: map[string]struct{}{}, networks: networks, own: o.Own, resolve: o.Resolve, roots: o.RootCAs}
	for _, h := range hosts {
		p.hosts[h] = struct{}{}
	}
	if p.own == nil {
		p.own = interfaceNetworks
	}
	if p.resolve == nil {
		p.resolve = func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		}
	}
	return p, nil
}

func interfaceNetworks() []netip.Prefix {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	var out []netip.Prefix
	for _, a := range addrs {
		n, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		ip, ok := netip.AddrFromSlice(n.IP)
		if !ok {
			continue
		}
		ones, _ := n.Mask.Size()
		ip = ip.Unmap()
		if ip.Is4() && ones > 32 {
			ones -= 96
		}
		if p, err := ip.Prefix(ones); err == nil {
			out = append(out, p)
		}
	}
	return out
}

var metadataAddrs = []netip.Addr{
	netip.MustParseAddr("169.254.169.254"),
	netip.MustParseAddr("fd00:ec2::254"),
	netip.MustParseAddr("100.100.100.200"),
	netip.MustParseAddr("192.0.0.192"),
}

func isMetadata(a netip.Addr) bool {
	for _, m := range metadataAddrs {
		if a == m {
			return true
		}
	}
	return false
}

var (
	nat64 = netip.MustParsePrefix("64:ff9b::/96")
	v4Net = netip.MustParsePrefix("0.0.0.0/8")
)

// canonical returns the IPv4 address that an IPv6 address carries (mapped,
// compatible, NAT64, 6to4), so that ::ffff:127.0.0.1 is judged as 127.0.0.1.
func canonical(a netip.Addr) netip.Addr {
	a = a.Unmap().WithZone("")
	if !a.Is6() {
		return a
	}
	b := a.As16()
	switch {
	case nat64.Contains(a):
		return netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]})
	case b[0] == 0x20 && b[1] == 0x02:
		return netip.AddrFrom4([4]byte{b[2], b[3], b[4], b[5]})
	case a != netip.IPv6Unspecified() && a != netip.IPv6Loopback() && allZero(b[:12]):
		return netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]})
	}
	return a
}

func allZero(b []byte) bool {
	for _, x := range b {
		if x != 0 {
			return false
		}
	}
	return true
}

// classify returns the class of a refused address, or "" for a usable one.
func (p *Policy) classify(a netip.Addr, own []netip.Prefix) string {
	switch {
	case isMetadata(a):
		return ClassMetadata
	case a.IsUnspecified() || v4Net.Contains(a):
		return ClassUnspecified
	case a.IsMulticast():
		return ClassMulticast
	case a == netip.AddrFrom4([4]byte{255, 255, 255, 255}):
		return ClassBroadcast
	case a.IsLoopback():
		return ClassLoopback
	case a.IsLinkLocalUnicast():
		return ClassLinkLocal
	}
	for _, n := range own {
		if n.Contains(a) {
			return ClassOwnNetwork
		}
	}
	return ""
}

func (p *Policy) allowed(host string, a netip.Addr) bool {
	if _, ok := p.hosts[strings.ToLower(strings.TrimSuffix(host, "."))]; ok {
		return true
	}
	for _, n := range p.networks {
		if n.Contains(a) {
			return true
		}
	}
	return false
}

// Judge returns a *Refusal when the address of host is not allowed.
func (p *Policy) Judge(host string, a netip.Addr) error {
	return p.judge(host, a, p.own())
}

func (p *Policy) judge(host string, a netip.Addr, own []netip.Prefix) error {
	a = canonical(a)
	class := p.classify(a, own)
	if class == "" {
		return nil
	}
	r := &Refusal{Host: host, Addr: a, Class: class}
	if r.Allowable() && p.allowed(host, a) {
		return nil
	}
	return r
}

// Resolve looks the host up once and returns its addresses, all of them
// judged. One refused address refuses the host, because the connection may be
// made to any of them. A host that is an address is judged without a lookup.
func (p *Policy) Resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	host = strings.TrimSuffix(strings.TrimPrefix(strings.TrimSuffix(host, "]"), "["), ".")
	if host == "" {
		return nil, errors.New("empty host")
	}
	addrs, err := p.lookup(ctx, host)
	if err != nil {
		return nil, err
	}
	own := p.own()
	for _, a := range addrs {
		if err := p.judge(host, a, own); err != nil {
			return nil, err
		}
	}
	out := make([]netip.Addr, len(addrs))
	for i, a := range addrs {
		out[i] = canonicalForDial(a)
	}
	return out, nil
}

// canonicalForDial keeps the address as resolved except for the mapped form,
// which is dialed as plain IPv4.
func canonicalForDial(a netip.Addr) netip.Addr { return a.Unmap() }

func (p *Policy) lookup(ctx context.Context, host string) ([]netip.Addr, error) {
	if a, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{a}, nil
	}
	addrs, err := p.resolve(ctx, host)
	if err != nil {
		return nil, err
	}
	if len(addrs) == 0 {
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	return addrs, nil
}

// Check is Resolve without the addresses.
func (p *Policy) Check(ctx context.Context, host string) error {
	_, err := p.Resolve(ctx, host)
	return err
}

// DialContext resolves the host of addr, judges the addresses and connects to
// one of them. It fits http.Transport.DialContext.
func (p *Policy) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if !strings.HasPrefix(network, "tcp") {
		return nil, fmt.Errorf("network %q is not allowed", network)
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	addrs, err := p.Resolve(ctx, host)
	if err != nil {
		return nil, err
	}
	d := net.Dialer{Timeout: dialTimeout, KeepAlive: 30 * time.Second}
	var last error
	for _, a := range addrs {
		conn, err := d.DialContext(ctx, network, net.JoinHostPort(a.String(), port))
		if err == nil {
			return conn, nil
		}
		last = err
		if ctx.Err() != nil {
			break
		}
	}
	return nil, last
}

// Transport returns an HTTP transport that dials through the policy and
// ignores proxy settings of the environment, which would hide the real peer.
func (p *Policy) Transport() *http.Transport {
	return &http.Transport{
		DialContext:           p.DialContext,
		TLSClientConfig:       &tls.Config{RootCAs: p.roots, MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:   10 * time.Second,
		ForceAttemptHTTP2:     true,
		MaxIdleConnsPerHost:   16,
		IdleConnTimeout:       90 * time.Second,
		DisableCompression:    true,
		ExpectContinueTimeout: time.Second,
	}
}

// RootCAs returns the roots that Transport verifies peers with; nil means the
// system roots.
func (p *Policy) RootCAs() *x509.CertPool { return p.roots }

// Client returns an HTTP client over Transport that follows redirects only
// within one origin. A zero timeout means none, for streams.
func (p *Policy) Client(timeout time.Duration) *http.Client {
	return &http.Client{Transport: p.Transport(), Timeout: timeout, CheckRedirect: SameOriginRedirect}
}

// SameOriginRedirect is an http.Client.CheckRedirect that refuses redirects to
// another origin, and loops.
func SameOriginRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= maxRedirects {
		return errors.New("too many redirects")
	}
	first := via[0].URL
	if !strings.EqualFold(req.URL.Scheme, first.Scheme) || !strings.EqualFold(req.URL.Hostname(), first.Hostname()) || port(req.URL.Scheme, req.URL.Port()) != port(first.Scheme, first.Port()) {
		return ErrCrossOrigin
	}
	return nil
}

func port(scheme, p string) string {
	if p != "" {
		return p
	}
	if strings.EqualFold(scheme, "https") {
		return "443"
	}
	return "80"
}
