package netguard_test

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"github.com/aiwcorpo/mcp-hub/internal/netguard"
)

// spellings writes one IPv4 address in the IPv6 forms that carry it: mapped,
// compatible, NAT64 and 6to4, each also with a zone and in brackets.
func spellings(v4 netip.Addr) []string {
	b := v4.As4()
	hex := fmt.Sprintf("%02x%02x:%02x%02x", b[0], b[1], b[2], b[3])
	forms := []string{
		v4.String(), v4.String() + ".",
		"::ffff:" + v4.String(), "::ffff:" + hex, "::FFFF:" + strings.ToUpper(hex),
		"64:ff9b::" + v4.String(), "64:ff9b::" + hex,
		"2002:" + hex + "::", "2002:" + hex + ":1:2:3:4:5",
	}
	// The compatible form of 0.0.0.0 and 0.0.0.1 is :: and ::1, which are
	// IPv6 addresses of their own.
	if b[0] != 0 || b[1] != 0 || b[2] != 0 || b[3] > 1 {
		forms = append(forms, "::"+v4.String(), "::"+hex)
	}
	out := forms
	for _, s := range forms {
		if strings.Contains(s, ":") {
			out = append(out, "["+s+"]", s+"%eth0", "["+s+"%25eth0]")
		}
	}
	return out
}

func refusalClass(err error) string {
	var r *netguard.Refusal
	if errors.As(err, &r) {
		return r.Class
	}
	return ""
}

// An address that is refused must stay refused however it is written, and
// what no deployment may allow stays refused whatever the allow list says.
func FuzzJudgeSpellings(f *testing.F) {
	for _, s := range []string{
		"127.0.0.1", "169.254.169.254", "10.0.0.5", "172.20.1.1", "0.0.0.0", "255.255.255.255",
		"224.0.0.1", "100.100.100.200", "192.0.0.192", "8.8.8.8", "203.0.113.7", "::1", "fe80::1",
		"fd00:ec2::254", "ff02::1", "2001:db8::1", "::ffff:127.0.0.1", "64:ff9b::a9fe:a9fe", "2002:7f00:1::",
	} {
		a := netip.MustParseAddr(s)
		f.Add(a.AsSlice(), "hub.internal")
	}
	own := func() []netip.Prefix { return []netip.Prefix{netip.MustParsePrefix("172.20.0.0/16")} }
	strict, err := netguard.New(netguard.Options{Own: own, Resolve: noLookup})
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, raw []byte, host string) {
		a, ok := netip.AddrFromSlice(raw)
		if !ok {
			return
		}
		ctx := context.Background()

		// Allowing a host name and every network unlocks only the classes
		// a deployment may allow.
		open, err := netguard.New(netguard.Options{Own: own, Resolve: noLookup, Allow: []string{"0.0.0.0/0", "::/0", host}})
		if err != nil {
			open, _ = netguard.New(netguard.Options{Own: own, Resolve: noLookup, Allow: []string{"0.0.0.0/0", "::/0"}})
		}
		strictErr := strict.Judge(host, a)
		if openErr := open.Judge(host, a); strictErr != nil {
			var r *netguard.Refusal
			if !errors.As(strictErr, &r) {
				t.Fatalf("Judge(%s) = %v, not a refusal", a, strictErr)
			}
			if !r.Allowable() && openErr == nil {
				t.Fatalf("%s (%s) is allowed by an allow list", a, r.Class)
			}
		}

		v4 := a.Unmap()
		if !v4.Is4() {
			return
		}
		want := refusalClass(strict.Judge("", v4))
		for _, s := range spellings(v4) {
			lit := strings.Trim(s, "[]")
			lit = strings.Replace(lit, "%25", "%", 1)
			if p, err := netip.ParseAddr(lit); err == nil {
				if got := refusalClass(strict.Judge("", p)); got != want {
					t.Fatalf("Judge(%s) = %q, Judge(%s) = %q", s, got, v4, want)
				}
			}
			addrs, err := strict.Resolve(ctx, s)
			if got := refusalClass(err); got != want || (want == "" && (err != nil || len(addrs) != 1)) {
				t.Fatalf("Resolve(%q) = %v, %v; want class %q", s, addrs, err, want)
			}
		}
	})
}

func noLookup(_ context.Context, host string) ([]netip.Addr, error) {
	return nil, fmt.Errorf("lookup %s: no resolver in this test", host)
}
