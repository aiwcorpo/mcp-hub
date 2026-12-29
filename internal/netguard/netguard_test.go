package netguard_test

import (
	"context"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"

	"github.com/aiwcorpo/mcp-hub/internal/netguard"
)

func policy(t *testing.T, o netguard.Options) *netguard.Policy {
	t.Helper()
	if o.Own == nil {
		o.Own = func() []netip.Prefix { return []netip.Prefix{netip.MustParsePrefix("172.20.0.0/16")} }
	}
	p, err := netguard.New(o)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestClasses(t *testing.T) {
	p := policy(t, netguard.Options{})
	cases := []struct{ addr, class string }{
		{"127.0.0.1", netguard.ClassLoopback},
		{"127.8.8.8", netguard.ClassLoopback},
		{"::1", netguard.ClassLoopback},
		{"::ffff:127.0.0.1", netguard.ClassLoopback},
		{"64:ff9b::7f00:1", netguard.ClassLoopback},
		{"::7f00:1", netguard.ClassLoopback},
		{"2002:7f00:1::", netguard.ClassLoopback},
		{"169.254.169.254", netguard.ClassMetadata},
		{"::ffff:169.254.169.254", netguard.ClassMetadata},
		{"fd00:ec2::254", netguard.ClassMetadata},
		{"100.100.100.200", netguard.ClassMetadata},
		{"192.0.0.192", netguard.ClassMetadata},
		{"169.254.1.1", netguard.ClassLinkLocal},
		{"fe80::1", netguard.ClassLinkLocal},
		{"0.0.0.0", netguard.ClassUnspecified},
		{"0.1.2.3", netguard.ClassUnspecified},
		{"::", netguard.ClassUnspecified},
		{"224.0.0.1", netguard.ClassMulticast},
		{"ff02::1", netguard.ClassMulticast},
		{"255.255.255.255", netguard.ClassBroadcast},
		{"172.20.4.5", netguard.ClassOwnNetwork},
		{"10.1.2.3", ""},
		{"93.184.216.34", ""},
		{"2606:2800:220:1::1", ""},
	}
	for _, c := range cases {
		err := p.Judge("h.test", netip.MustParseAddr(c.addr))
		var r *netguard.Refusal
		switch {
		case c.class == "" && err != nil:
			t.Errorf("%s refused: %v", c.addr, err)
		case c.class != "" && !errors.As(err, &r):
			t.Errorf("%s allowed, want %s", c.addr, c.class)
		case c.class != "" && r.Class != c.class:
			t.Errorf("%s class %s, want %s", c.addr, r.Class, c.class)
		}
	}
}

func TestAllowList(t *testing.T) {
	p := policy(t, netguard.Options{Allow: []string{"Sample", "172.20.9.0/24", "127.0.0.1"}})
	for _, c := range []struct {
		host, addr string
		ok         bool
	}{
		{"sample", "172.20.0.7", true},
		{"SAMPLE.", "127.0.0.1", true},
		{"other", "172.20.0.7", false},
		{"other", "172.20.9.7", true},
		{"127.0.0.1", "127.0.0.1", true},
		{"127.0.0.2", "127.0.0.2", false},
		{"sample", "169.254.169.254", false},
		{"172.20.9.7", "224.0.0.1", false},
		{"172.20.9.7", "0.0.0.0", false},
	} {
		if err := p.Judge(c.host, netip.MustParseAddr(c.addr)); (err == nil) != c.ok {
			t.Errorf("%s -> %s: err = %v, want ok = %v", c.host, c.addr, err, c.ok)
		}
	}
	for _, bad := range []string{"1.2.3.4/99", "a b", "http://x"} {
		if _, err := netguard.New(netguard.Options{Allow: []string{bad}}); err == nil {
			t.Errorf("allow entry %q accepted", bad)
		}
	}
}

func TestResolveJudgesEveryAddress(t *testing.T) {
	resolve := func(_ context.Context, host string) ([]netip.Addr, error) {
		switch host {
		case "mixed.test":
			return []netip.Addr{netip.MustParseAddr("93.184.216.34"), netip.MustParseAddr("127.0.0.1")}, nil
		case "empty.test":
			return nil, nil
		}
		return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
	}
	p := policy(t, netguard.Options{Resolve: resolve})
	if _, err := p.Resolve(context.Background(), "mixed.test"); err == nil {
		t.Error("a host with one loopback address was accepted")
	}
	var dnsErr *net.DNSError
	if _, err := p.Resolve(context.Background(), "empty.test"); !errors.As(err, &dnsErr) {
		t.Errorf("empty answer: %v", err)
	}
	got, err := p.Resolve(context.Background(), "ok.test")
	if err != nil || len(got) != 1 {
		t.Fatalf("ok.test: %v %v", got, err)
	}
	if _, err := p.Resolve(context.Background(), "[::1]"); err == nil {
		t.Error("bracketed loopback accepted")
	}
}

func TestDialUsesTheCheckedAddress(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("hi")) }))
	defer srv.Close()
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())

	lookups := 0
	resolve := func(context.Context, string) ([]netip.Addr, error) {
		lookups++
		if lookups == 1 {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		}
		return []netip.Addr{netip.MustParseAddr("169.254.169.254")}, nil
	}
	p := policy(t, netguard.Options{Allow: []string{"rebind.test"}, Resolve: resolve})
	conn, err := p.DialContext(context.Background(), "tcp", net.JoinHostPort("rebind.test", port))
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if lookups != 1 {
		t.Errorf("lookups = %d, want 1 per dial", lookups)
	}
	if _, err := p.DialContext(context.Background(), "tcp", net.JoinHostPort("rebind.test", port)); err == nil {
		t.Error("second dial reached a metadata address")
	}

	strict := policy(t, netguard.Options{})
	_, err = strict.DialContext(context.Background(), "tcp", srv.Listener.Addr().String())
	var r *netguard.Refusal
	if !errors.As(err, &r) || r.Class != netguard.ClassLoopback {
		t.Errorf("loopback dial: %v", err)
	}
	if _, err := strict.DialContext(context.Background(), "udp", "127.0.0.1:53"); err == nil {
		t.Error("udp accepted")
	}
}

func TestClientRefusesCrossOriginRedirect(t *testing.T) {
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("secret")) }))
	defer other.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/same":
			http.Redirect(w, r, "/done", http.StatusFound)
		case "/done":
			_, _ = w.Write([]byte("done"))
		case "/loop":
			http.Redirect(w, r, "/loop", http.StatusFound)
		default:
			http.Redirect(w, r, other.URL, http.StatusFound)
		}
	}))
	defer srv.Close()

	p := policy(t, netguard.Options{Allow: []string{"127.0.0.0/8"}})
	c := p.Client(0)
	resp, err := c.Get(srv.URL + "/same")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Errorf("same-origin redirect = %d", resp.StatusCode)
	}
	if _, err := c.Get(srv.URL + "/away"); !errors.Is(err, netguard.ErrCrossOrigin) {
		t.Errorf("cross-origin redirect: %v", err)
	}
	if _, err := c.Get(srv.URL + "/loop"); err == nil {
		t.Error("redirect loop followed")
	}
}

func TestTransportTrustsRootCAs(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) }))
	defer srv.Close()

	system := policy(t, netguard.Options{Allow: []string{"127.0.0.0/8"}})
	if _, err := system.Client(0).Get(srv.URL); err == nil {
		t.Fatal("a certificate outside the system roots was accepted")
	}

	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	extra := policy(t, netguard.Options{Allow: []string{"127.0.0.0/8"}, RootCAs: roots})
	if extra.RootCAs() != roots {
		t.Fatal("RootCAs does not return the configured pool")
	}
	resp, err := extra.Client(0).Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
}
