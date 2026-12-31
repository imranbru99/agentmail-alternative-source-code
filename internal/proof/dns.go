// Package proof checks where a mail comes from (SPF, DKIM, DMARC) and signs outgoing mail with DKIM.
package proof

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"time"
)

// Results of a check, in the words of the standards.
const (
	Pass      = "pass"
	Fail      = "fail"
	SoftFail  = "softfail"
	Neutral   = "neutral"
	None      = "none"
	TempError = "temperror"
	PermError = "permerror"
)

// ErrNone means that the name or the record does not exist.
var ErrNone = errors.New("no such record")

// Resolver answers DNS questions. A missing record is ErrNone, everything else is a temporary fault.
type Resolver interface {
	TXT(ctx context.Context, name string) ([]string, error)
	MX(ctx context.Context, name string) ([]string, error)
	IP(ctx context.Context, name string) ([]netip.Addr, error)
}

// DNS asks real name servers.
type DNS struct{ r *net.Resolver }

// NewDNS uses the name server at addr (host:port), or that of the system when addr is empty.
func NewDNS(addr string) *DNS {
	r := &net.Resolver{PreferGo: true}
	if addr != "" {
		r.Dial = func(ctx context.Context, network, _ string) (net.Conn, error) {
			d := net.Dialer{Timeout: 4 * time.Second}
			return d.DialContext(ctx, network, addr)
		}
	}
	return &DNS{r}
}

func dnsErr(err error) error {
	var e *net.DNSError
	if errors.As(err, &e) && e.IsNotFound {
		return ErrNone
	}
	return err
}

func full(name string) string { return strings.TrimSuffix(name, ".") + "." }

// TXT returns the text records of a name.
func (d *DNS) TXT(ctx context.Context, name string) ([]string, error) {
	ctx, stop := context.WithTimeout(ctx, 6*time.Second)
	defer stop()
	v, err := d.r.LookupTXT(ctx, full(name))
	return v, dnsErr(err)
}

// MX returns the mail servers of a name, the preferred ones first.
func (d *DNS) MX(ctx context.Context, name string) ([]string, error) {
	ctx, stop := context.WithTimeout(ctx, 6*time.Second)
	defer stop()
	v, err := d.r.LookupMX(ctx, full(name))
	out := []string{}
	for _, m := range v {
		if h := strings.ToLower(strings.TrimSuffix(m.Host, ".")); h != "" {
			out = append(out, h)
		}
	}
	if len(out) > 0 {
		return out, nil
	}
	if err == nil {
		err = ErrNone
	}
	return out, dnsErr(err)
}

// IP returns the addresses of a name.
func (d *DNS) IP(ctx context.Context, name string) ([]netip.Addr, error) {
	ctx, stop := context.WithTimeout(ctx, 6*time.Second)
	defer stop()
	v, err := d.r.LookupNetIP(ctx, "ip", full(name))
	return v, dnsErr(err)
}
