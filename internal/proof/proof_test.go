package proof

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"
)

type fake map[string][]string

func (f fake) TXT(_ context.Context, n string) ([]string, error) { return f.get("TXT " + n) }
func (f fake) MX(_ context.Context, n string) ([]string, error)  { return f.get("MX " + n) }
func (f fake) IP(_ context.Context, n string) ([]netip.Addr, error) {
	v, err := f.get("IP " + n)
	out := []netip.Addr{}
	for _, x := range v {
		out = append(out, netip.MustParseAddr(x))
	}
	return out, err
}
func (f fake) get(k string) ([]string, error) {
	v, ok := f[strings.TrimSuffix(k, ".")]
	if !ok {
		return nil, ErrNone
	}
	if len(v) == 1 && v[0] == "down" {
		return nil, errors.New("timeout")
	}
	return v, nil
}

func TestSPF(t *testing.T) {
	loop := "v=spf1 include:loop.test -all"
	r := fake{"TXT a.test": {"v=spf1 ip4:192.0.2.0/24 ip6:2001:db8::/32 include:b.test -all"}, "TXT b.test": {"v=spf1 a:mail.b.test ~all"}, "IP mail.b.test": {"198.51.100.7"}, "TXT loop.test": {loop},
		"TXT two.test": {"v=spf1 -all", "v=spf1 +all"}, "TXT mx.test": {"v=spf1 mx ?all"}, "MX mx.test": {"m.mx.test"}, "IP m.mx.test": {"203.0.113.4"}, "TXT red.test": {"v=spf1 redirect=a.test"}, "TXT down.test": {"down"}, "TXT odd.test": {"v=spf1 nonsense -all"}}
	for _, c := range [][3]string{{"192.0.2.9", "a.test", Pass}, {"2001:db8::1", "a.test", Pass}, {"::ffff:192.0.2.9", "a.test", Pass}, {"198.51.100.7", "a.test", Pass}, {"203.0.113.4", "a.test", Fail}, {"203.0.113.4", "b.test", SoftFail}, {"203.0.113.4", "mx.test", Pass}, {"203.0.113.5", "mx.test", Neutral}, {"192.0.2.9", "red.test", Pass}, {"192.0.2.9", "none.test", None}, {"192.0.2.9", "two.test", PermError}, {"192.0.2.9", "loop.test", PermError}, {"192.0.2.9", "down.test", TempError}, {"192.0.2.9", "odd.test", PermError}} {
		if got := SPF(context.Background(), r, netip.MustParseAddr(c[0]), "x@"+c[1], "helo.test"); got != c[2] {
			t.Errorf("%s from %s: %s, not %s", c[1], c[0], got, c[2])
		}
	}
}

func TestDKIMandDMARC(t *testing.T) {
	private, public, err := NewKey()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1800000000, 0)
	msg := []byte("From: Jana <jana@a.test>\r\nTo: b@b.test\r\nSubject: A  long\r\n subject\r\nDate: Mon, 02 Jan 2006 15:04:05 +0000\r\nMessage-ID: <1@a.test>\r\n\r\nHello  \r\n\r\nWorld\r\n\r\n\r\n")
	out, err := Sign(msg, "a.test", "pb1", private, now)
	if err != nil {
		t.Fatal(err)
	}
	r := fake{"TXT pb1._domainkey.a.test": {"v=DKIM1; k=rsa; p=" + public}, "TXT _dmarc.a.test": {"v=DMARC1; p=reject"}, "TXT a.test": {"v=spf1 ip4:192.0.2.1 -all"}, "TXT evil.test": {"v=spf1 +all"}}
	check := func(m []byte) string {
		v := Verify(context.Background(), r, m, now)
		if len(v) == 0 {
			return None
		}
		return v[0].Result
	}
	if got := check(out); got != Pass {
		t.Fatalf("own signature: %s", got)
	}
	if got := check(bytes.Replace(out, []byte("Subject: A  long\r\n subject"), []byte("SUBJECT: A long subject"), 1)); got != Pass {
		t.Errorf("folding must not matter: %s", got)
	}
	for name, m := range map[string][]byte{
		"body":           bytes.Replace(out, []byte("World"), []byte("w0rld"), 1),
		"subject":        bytes.Replace(out, []byte("long"), []byte("lang"), 1),
		"second subject": bytes.Replace(out, []byte("From: Jana"), []byte("Subject: other\r\nFrom: Jana"), 1),
		"second from":    append([]byte("From: ceo@bank.test\r\n"), out...),
	} {
		if got := check(m); got == Pass {
			t.Errorf("a changed %s passes", name)
		}
	}
	at, evil := netip.MustParseAddr("203.0.113.9"), netip.MustParseAddr("203.0.113.66")
	for name, c := range map[string]struct {
		m        []byte
		ip       netip.Addr
		mailFrom string
		want     string
	}{
		"signed":                   {out, at, "x@relay.test", "proven"},
		"right server":             {msg, netip.MustParseAddr("192.0.2.1"), "jana@a.test", "proven"},
		"another envelope is fine": {msg, evil, "x@evil.test", "forged"},
		"nothing":                  {msg, evil, "jana@a.test", "forged"},
	} {
		if got := Check(context.Background(), r, c.m, c.ip, c.mailFrom, "h.test", "a.test", now); got.Verdict != c.want || !got.Checked || got.Say == "" {
			t.Errorf("%s: %+v", name, got)
		}
	}
	if got := Check(context.Background(), r, msg, evil, "x@none.test", "h.test", "none.test", now); got.Verdict != "unproven" {
		t.Errorf("a domain without rules: %+v", got)
	}
	r["TXT _dmarc.a.test"] = []string{"down"}
	if got := Check(context.Background(), r, msg, evil, "x@evil.test", "h.test", "a.test", now); got.Verdict == "proven" {
		t.Errorf("without DNS nothing is proven: %+v", got)
	}
}
