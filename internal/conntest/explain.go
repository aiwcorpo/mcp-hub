package conntest

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"syscall"

	"github.com/aiwcorpo/mcp-hub/internal/intermediary"
	"github.com/aiwcorpo/mcp-hub/internal/netguard"
)

// Explain says in words what went wrong, for an administrator who has no
// access to the logs of the hub.
func Explain(err error) string {
	var (
		refusal *netguard.Refusal
		fetch   *intermediary.FetchError
		dns     *net.DNSError
		unknown x509.UnknownAuthorityError
		host    x509.HostnameError
		invalid x509.CertificateInvalidError
		record  tls.RecordHeaderError
		nerr    net.Error
	)
	switch {
	case errors.As(err, &fetch):
		return explainFetch(fetch)
	case errors.As(err, &refusal):
		msg := fmt.Sprintf("the hub refuses to connect to %s: its address %s is refused (%s)", refusal.Host, refusal.Addr, refusal.Class)
		if refusal.Allowable() {
			msg += ". If the server really lives there, list the host in MCP_HUB_UPSTREAM_ALLOW"
		}
		return msg
	case errors.Is(err, netguard.ErrCrossOrigin):
		return "the server redirected the hub to another origin, which the hub does not follow"
	case errors.As(err, &dns):
		switch {
		case dns.IsNotFound:
			return fmt.Sprintf("the name %s does not exist in DNS as seen from the hub", dns.Name)
		case dns.IsTimeout:
			return "the DNS server did not answer in time"
		}
		return "DNS lookup failed: " + dns.Error()
	case errors.As(err, &unknown):
		return "the certificate is signed by an authority that the hub does not trust (self-signed certificate or private CA)"
	case errors.As(err, &host):
		return "the certificate is not valid for the name in the URL: " + host.Error()
	case errors.As(err, &invalid):
		if invalid.Reason == x509.Expired {
			return "the certificate has expired or is not valid yet"
		}
		return "the certificate is not acceptable: " + invalid.Error()
	case errors.As(err, &record):
		return "the port does not speak TLS, use an http URL or the TLS port"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "the connection was refused, nothing listens on that address and port"
	case errors.Is(err, context.DeadlineExceeded):
		return "no answer in time"
	case errors.As(err, &nerr) && nerr.Timeout():
		return "no answer in time"
	}
	var uerr *url.Error
	if errors.As(err, &uerr) {
		return uerr.Err.Error()
	}
	return err.Error()
}

func explainFetch(e *intermediary.FetchError) string {
	switch e.Kind {
	case intermediary.KindRejected:
		msg := fmt.Sprintf("the token endpoint answered %d", e.Status)
		if e.Detail != "" {
			msg += " (" + e.Detail + ")"
		}
		switch {
		case e.Status == 401 || e.Detail == "invalid_client":
			return msg + ", check the client id and the client secret"
		case e.Detail == "invalid_scope" || e.Detail == "invalid_target":
			return msg + ", check the scope and the audience"
		case e.Status == 404:
			return msg + ", check the token URL"
		}
		return msg
	case intermediary.KindInvalid:
		return "the token endpoint answered, but not with an OAuth token response: " + e.Detail
	}
	return "the token endpoint could not be reached: " + Explain(e.Err)
}

func plural(n int, one, many string) string {
	if n == 1 {
		return fmt.Sprintf("%d %s", n, one)
	}
	return fmt.Sprintf("%d %s", n, many)
}

func joinAddrs[T fmt.Stringer](addrs []T) string {
	parts := make([]string, len(addrs))
	for i, a := range addrs {
		parts[i] = a.String()
	}
	return strings.Join(parts, ", ")
}
