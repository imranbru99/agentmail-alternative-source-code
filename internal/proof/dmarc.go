package proof

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"time"

	"golang.org/x/net/publicsuffix"
)

// Report is what could be found out about the origin of a mail.
type Report struct {
	Checked   bool        `json:"checked"`
	IP        string      `json:"ip"`
	SPF       string      `json:"spf"`
	SPFDomain string      `json:"spf_domain"`
	DKIM      []Signature `json:"dkim"`
	DMARC     string      `json:"dmarc"`
	Policy    string      `json:"policy"`  // what the domain wants to happen: none, quarantine or reject
	Verdict   string      `json:"verdict"` // proven, forged, unproven or unknown
	Say       string      `json:"say"`
}

// Org is the registered domain, for example example.co.uk.
func Org(d string) string {
	if o, err := publicsuffix.EffectiveTLDPlusOne(d); err == nil {
		return o
	}
	return d
}

func aligned(a, from string, strict bool) bool {
	return a != "" && (a == from || !strict && Org(a) == Org(from))
}

// Check looks at the connection, the signatures and the policy of the domain in the From line.
func Check(ctx context.Context, r Resolver, msg []byte, ip netip.Addr, mailFrom, helo, from string, now time.Time) Report {
	ctx, stop := context.WithTimeout(ctx, 20*time.Second)
	defer stop()
	rep := Report{Checked: true, IP: ip.Unmap().String(), SPF: SPF(ctx, r, ip, mailFrom, helo), DKIM: Verify(ctx, r, msg, now), DMARC: None, Policy: "none"}
	rep.SPFDomain = strings.ToLower(mailFrom[strings.LastIndexByte(mailFrom, '@')+1:])
	if mailFrom == "" {
		rep.SPFDomain = strings.ToLower(helo)
	}
	if from == "" {
		rep.Verdict, rep.Say = "forged", "The message does not say who sent it."
		return rep
	}
	rec, sub, err := policy(ctx, r, from)
	strictD, strictS := rec["adkim"] == "s", rec["aspf"] == "s"
	good, soft := rep.SPF == Pass && aligned(rep.SPFDomain, from, strictS), rep.SPF == TempError
	for _, s := range rep.DKIM {
		good = good || s.Result == Pass && aligned(s.Domain, from, strictD)
		soft = soft || s.Result == TempError
	}
	if rec != nil {
		rep.Policy = strings.ToLower(rec["p"])
		if sp := strings.ToLower(rec["sp"]); sub && sp != "" {
			rep.Policy = sp
		}
		if rep.Policy != "reject" && rep.Policy != "quarantine" {
			rep.Policy = "none"
		}
	}
	switch {
	case good:
		rep.Verdict, rep.Say = "proven", "The message really comes from "+from+"."
		if rec != nil {
			rep.DMARC = Pass
		}
	case soft || err != nil:
		rep.DMARC, rep.Verdict, rep.Say = TempError, "unknown", "A name server did not answer, so the sender could not be checked."
	case rec != nil:
		rep.DMARC, rep.Verdict, rep.Say = Fail, "forged", "The domain "+from+" publishes how to recognise its mail, and this message does not fit."
	default:
		rep.Verdict, rep.Say = "unproven", "Nothing proves that this message comes from "+from+". Anybody can write such a sender."
	}
	return rep
}

func policy(ctx context.Context, r Resolver, from string) (rec map[string]string, sub bool, err error) {
	for i, d := range []string{from, Org(from)} {
		if i == 1 && d == from {
			break
		}
		ts, e := r.TXT(ctx, "_dmarc."+d)
		if e != nil && !errors.Is(e, ErrNone) {
			return nil, false, e
		}
		n := 0
		for _, t := range ts {
			if m := tags(t); strings.HasPrefix(strings.TrimSpace(t), "v=DMARC1") && m["p"] != "" {
				rec = m
				n++
			}
		}
		if n == 1 {
			return rec, i == 1, nil
		}
		rec = nil
	}
	return nil, false, nil
}
