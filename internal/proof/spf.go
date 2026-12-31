package proof

import (
	"context"
	"errors"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

type spf struct {
	r            Resolver
	ip           netip.Addr
	sender, helo string
	looks, voids int
}

// SPF tells whether an address may send for a domain (RFC 7208).
func SPF(ctx context.Context, r Resolver, ip netip.Addr, sender, helo string) string {
	domain := sender[strings.LastIndexByte(sender, '@')+1:]
	if sender == "" {
		domain, sender = helo, "postmaster@"+helo
	}
	if !strings.Contains(domain, ".") {
		return None
	}
	s := &spf{r: r, ip: ip.Unmap(), sender: sender, helo: helo}
	return s.check(ctx, strings.ToLower(domain), 0)
}

func (s *spf) look() bool {
	s.looks++
	return s.looks <= 10
}

// void counts answers without a record. Two are allowed.
func (s *spf) void(err error) (stop string) {
	if errors.Is(err, ErrNone) {
		if s.voids++; s.voids > 2 {
			return PermError
		}
		return ""
	}
	if err != nil {
		return TempError
	}
	return ""
}

func (s *spf) check(ctx context.Context, domain string, depth int) string {
	if depth > 10 {
		return PermError
	}
	ts, err := s.r.TXT(ctx, domain)
	if errors.Is(err, ErrNone) {
		return None
	}
	if err != nil {
		return TempError
	}
	rec := ""
	for _, t := range ts {
		if l := strings.ToLower(t); l == "v=spf1" || strings.HasPrefix(l, "v=spf1 ") {
			if rec != "" {
				return PermError
			}
			rec = t
		}
	}
	if rec == "" {
		return None
	}
	redirect := ""
	for _, t := range strings.Fields(rec)[1:] {
		if k, v, ok := strings.Cut(t, "="); ok && regexp.MustCompile(`^[A-Za-z][A-Za-z0-9._-]*$`).MatchString(k) {
			if strings.EqualFold(k, "redirect") {
				redirect = v
			}
			continue
		}
		res := Pass
		switch t[0] {
		case '+':
			t = t[1:]
		case '-':
			res, t = Fail, t[1:]
		case '~':
			res, t = SoftFail, t[1:]
		case '?':
			res, t = Neutral, t[1:]
		}
		hit, bad := s.match(ctx, t, domain, depth)
		if bad != "" {
			return bad
		}
		if hit {
			return res
		}
	}
	if redirect != "" {
		if !s.look() {
			return PermError
		}
		d, ok := s.macro(redirect, domain)
		if !ok {
			return PermError
		}
		if v := s.check(ctx, d, depth+1); v != None {
			return v
		}
		return PermError
	}
	return Neutral
}

func (s *spf) match(ctx context.Context, t, domain string, depth int) (bool, string) {
	name, arg := t, ""
	if i := strings.IndexAny(t, ":/"); i >= 0 {
		name, arg = t[:i], t[i:]
	}
	name = strings.ToLower(name)
	if name == "ip4" || name == "ip6" {
		v := strings.TrimPrefix(arg, ":")
		if !strings.Contains(v, "/") {
			if a, err := netip.ParseAddr(v); err == nil && a.Is4() == (name == "ip4") {
				return a == s.ip, ""
			}
			return false, PermError
		}
		p, err := netip.ParsePrefix(v)
		if err != nil || p.Addr().Is4() != (name == "ip4") {
			return false, PermError
		}
		return p.Contains(s.ip), ""
	}
	if name == "all" {
		if arg != "" {
			return false, PermError
		}
		return true, ""
	}
	four, six := 32, 128
	if i := strings.IndexByte(arg, '/'); i >= 0 && (name == "a" || name == "mx") {
		c := arg[i+1:]
		arg = arg[:i]
		a, b, both := strings.Cut(c, "//")
		if strings.HasPrefix(c, "/") {
			a, b, both = "", c[1:], true
		}
		for _, x := range []struct {
			s string
			n *int
		}{{a, &four}, {b, &six}} {
			if x.s != "" {
				n, err := strconv.Atoi(x.s)
				if err != nil || n < 0 || n > *x.n {
					return false, PermError
				}
				*x.n = n
			}
		}
		if both && b == "" {
			return false, PermError
		}
	}
	target := domain
	if strings.HasPrefix(arg, ":") {
		d, ok := s.macro(arg[1:], domain)
		if !ok || d == "" {
			return false, PermError
		}
		target = d
	} else if arg != "" || name == "include" || name == "exists" {
		return false, PermError
	}
	in := func(as []netip.Addr) bool {
		for _, a := range as {
			a = a.Unmap()
			n := six
			if a.Is4() {
				n = four
			}
			if p, err := a.Prefix(n); err == nil && a.Is4() == s.ip.Is4() && p.Contains(s.ip) {
				return true
			}
		}
		return false
	}
	switch name {
	case "include", "a", "mx", "exists", "ptr":
		if !s.look() {
			return false, PermError
		}
	default:
		return false, PermError
	}
	switch name {
	case "include":
		switch s.check(ctx, target, depth+1) {
		case Pass:
			return true, ""
		case TempError:
			return false, TempError
		case PermError, None:
			return false, PermError
		}
	case "a":
		as, err := s.r.IP(ctx, target)
		if bad := s.void(err); bad != "" {
			return false, bad
		}
		return in(as), ""
	case "exists":
		as, err := s.r.IP(ctx, target)
		if bad := s.void(err); bad != "" {
			return false, bad
		}
		return len(as) > 0, ""
	case "mx":
		ms, err := s.r.MX(ctx, target)
		if bad := s.void(err); bad != "" {
			return false, bad
		}
		if len(ms) > 10 {
			return false, PermError
		}
		for _, m := range ms {
			as, err := s.r.IP(ctx, m)
			if bad := s.void(err); bad != "" {
				return false, bad
			}
			if in(as) {
				return true, ""
			}
		}
	}
	return false, "" // ptr is outdated and never matches here
}

var macro = regexp.MustCompile(`%(?:\{([slodiphcrtvSLODIPHCRTV])(\d*)(r?)([.+,/_=-]*)\}|%|_|-|.?)`)

func (s *spf) macro(v, domain string) (string, bool) {
	ok := true
	out := macro.ReplaceAllStringFunc(v, func(m string) string {
		switch m {
		case "%%":
			return "%"
		case "%_":
			return " "
		case "%-":
			return "%20"
		}
		g := macro.FindStringSubmatch(m)
		if g[1] == "" {
			ok = false
			return ""
		}
		at := strings.LastIndexByte(s.sender, '@')
		x := ""
		switch strings.ToLower(g[1]) {
		case "s":
			x = s.sender
		case "l":
			x = s.sender[:at]
		case "o":
			x = s.sender[at+1:]
		case "d":
			x = domain
		case "h":
			x = s.helo
		case "v":
			x = "in-addr"
			if !s.ip.Is4() {
				x = "ip6"
			}
		case "i":
			x = s.ip.String()
			if !s.ip.Is4() {
				b := []string{}
				for _, c := range strings.ReplaceAll(s.ip.StringExpanded(), ":", "") {
					b = append(b, string(c))
				}
				x = strings.Join(b, ".")
			}
		default:
			ok = false
			return ""
		}
		cut := g[4]
		if cut == "" {
			cut = "."
		}
		ps := strings.FieldsFunc(x, func(r rune) bool { return strings.ContainsRune(cut, r) })
		if g[3] != "" {
			for i, j := 0, len(ps)-1; i < j; i, j = i+1, j-1 {
				ps[i], ps[j] = ps[j], ps[i]
			}
		}
		if n, _ := strconv.Atoi(g[2]); n > 0 && n < len(ps) {
			ps = ps[len(ps)-n:]
		}
		return strings.Join(ps, ".")
	})
	for len(out) > 253 {
		_, rest, more := strings.Cut(out, ".")
		if !more {
			return "", false
		}
		out = rest
	}
	return strings.ToLower(strings.TrimSuffix(out, ".")), ok
}
