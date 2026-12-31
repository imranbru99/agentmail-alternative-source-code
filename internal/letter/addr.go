package letter

import (
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"golang.org/x/net/idna"
)

// Addr is a name with an address.
type Addr struct {
	Name  string `json:"name"`
	Email string `json:"email"`
}

// Addresses reads a list of addresses. The structure is read first and the names are decoded afterwards, so that an
// encoded name cannot smuggle in an address. Entries without a usable address are left out.
func Addresses(s string) []Addr {
	out := []Addr{}
	for _, one := range splitList(s) {
		name, email := "", strings.TrimSpace(one)
		if i := lastOutside(one, '<'); i >= 0 {
			name, email = one[:i], one[i+1:]
			if j := strings.IndexByte(email, '>'); j >= 0 {
				email = email[:j]
			}
		}
		if e, ok := Normal(strings.TrimSpace(email)); ok {
			name = strings.TrimSpace(name)
			if len(name) > 1 && name[0] == '"' && name[len(name)-1] == '"' {
				name = strings.NewReplacer(`\\`, `\`, `\"`, `"`).Replace(name[1 : len(name)-1])
			}
			out = append(out, Addr{Line(Words(name), 200), e})
		}
		if len(out) >= 200 {
			break
		}
	}
	return out
}

func splitList(s string) []string {
	out, quote, angle, depth := []string{}, false, false, 0
	var b strings.Builder
	push := func() {
		if t := strings.TrimSpace(b.String()); t != "" {
			out = append(out, t)
		}
		b.Reset()
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '\\' && i+1 < len(s) && (quote || depth > 0):
			if depth == 0 {
				b.WriteByte(c)
				b.WriteByte(s[i+1])
			}
			i++
			continue
		case c == '"' && depth == 0:
			quote = !quote
		case quote:
		case c == '(':
			depth++
			continue
		case c == ')' && depth > 0:
			depth--
			continue
		case depth > 0:
			continue
		case c == '<':
			angle = true
		case c == '>':
			angle = false
		case (c == ',' || c == ';') && !angle:
			push()
			continue
		case c == ':' && !angle: // the name of a group
			b.Reset()
			continue
		}
		if depth == 0 {
			b.WriteByte(c)
		}
	}
	push()
	return out
}

func lastOutside(s string, c byte) int {
	quote, at := false, -1
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && quote {
			i++
		} else if s[i] == '"' {
			quote = !quote
		} else if s[i] == c && !quote {
			at = i
		}
	}
	return at
}

var (
	local = regexp.MustCompile(`^[a-z0-9!#$%&'*+/=?^_{|}~-]+(\.[a-z0-9!#$%&'*+/=?^_{|}~-]+)*$`)
	label = regexp.MustCompile(`^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9])?$`)
)

// Domain returns the ASCII form of a domain name in small letters.
func Domain(s string) (string, bool) {
	s = strings.TrimSuffix(strings.TrimSpace(s), ".")
	if len(s) > 1000 {
		return "", false
	}
	if a, err := idna.Lookup.ToASCII(s); err == nil {
		s = a
	} else if strings.IndexFunc(s, func(r rune) bool { return r > 127 }) >= 0 {
		return "", false
	}
	s = strings.ToLower(s)
	ls := strings.Split(s, ".")
	if len(s) > 253 || len(ls) < 2 || slices.ContainsFunc(ls, func(l string) bool { return !label.MatchString(l) }) {
		return "", false
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return "", false
	}
	return s, true
}

// Normal checks an address and returns it in small letters with an ASCII domain. Quoted names, spaces, control
// characters and letters outside of ASCII before the @ are refused, because they cannot be sent safely.
func Normal(s string) (string, bool) {
	at := strings.LastIndexByte(s, '@')
	if at < 1 || at > 64 || len(s) > 1000 {
		return "", false
	}
	for i := 0; i < len(s); i++ {
		if s[i] <= ' ' || s[i] == 0x7f {
			return "", false
		}
	}
	l := strings.ToLower(s[:at])
	d, ok := Domain(s[at+1:])
	if !ok || !local.MatchString(l) || len(l)+len(d) > 253 {
		return "", false
	}
	return l + "@" + d, true
}

// Host is the part after the @.
func Host(email string) string { return email[strings.LastIndexByte(email, '@')+1:] }

// Readable shows an ASCII domain with its real letters, if it has any.
func Readable(domain string) string {
	if u, err := idna.Display.ToUnicode(domain); err == nil {
		return u
	}
	return domain
}

var alike = map[rune]string{'а': "a", 'е': "e", 'о': "o", 'р': "p", 'с': "c", 'у': "y", 'х': "x", 'і': "i", 'ј': "j", 'ѕ': "s", 'ԁ': "d", 'һ': "h", 'ո': "n", 'ν': "v", 'ο': "o", 'α': "a", 'ι': "i", 'κ': "k", 'ρ': "p", 'τ': "t", 'υ': "u", 'ⅼ': "l", 'ı': "i", 'ɡ': "g", 'ʟ': "l", '0': "o", '1': "l", '3': "e", '5': "s", 'ß': "b", 'ł': "l", 'ø': "o", 'đ': "d"}

// skeleton is how a name looks at a glance.
func skeleton(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if t, ok := alike[r]; ok {
			b.WriteString(t)
			continue
		}
		b.WriteRune(base(r))
	}
	return strings.NewReplacer("rn", "m", "vv", "w", "cl", "d", "i", "l").Replace(b.String())
}

// near tells whether two words differ in one letter or in the order of two.
func near(a, b string) bool {
	x, y := []rune(a), []rune(b)
	if len(x) > len(y) {
		x, y = y, x
	}
	if len(y)-len(x) > 1 {
		return false
	}
	i := 0
	for i < len(x) && x[i] == y[i] {
		i++
	}
	if len(x) < len(y) {
		return string(x[i:]) == string(y[i+1:])
	}
	if i == len(x) {
		return false
	}
	return string(x[i+1:]) == string(y[i+1:]) || i+1 < len(x) && x[i] == y[i+1] && x[i+1] == y[i] && string(x[i+2:]) == string(y[i+2:])
}

// Lookalike compares a domain with known ones and returns the one it could be mistaken for.
func Lookalike(domain string, known []string) string {
	if slices.Contains(known, domain) {
		return ""
	}
	me := Readable(domain)
	for _, k := range known {
		kk := Readable(k)
		if strings.HasSuffix(domain, "."+k) || strings.HasSuffix(k, "."+domain) {
			continue
		}
		if skeleton(me) == skeleton(kk) || len([]rune(kk)) >= 8 && near(me, kk) {
			return k
		}
	}
	return ""
}

// Mixed tells whether a domain mixes alphabets within one label, for example Latin and Cyrillic.
func Mixed(domain string) bool {
	for l := range strings.SplitSeq(Readable(domain), ".") {
		seen := 0
		for _, t := range []*unicode.RangeTable{unicode.Latin, unicode.Cyrillic, unicode.Greek, unicode.Armenian} {
			if strings.IndexFunc(l, func(r rune) bool { return unicode.Is(t, r) }) >= 0 {
				seen++
			}
		}
		if seen > 1 {
			return true
		}
	}
	return false
}

var addrIn = regexp.MustCompile(`(?i)[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}`)

// NameHidesAddress returns the other address that a display name pretends to be.
func (a Addr) NameHidesAddress() string {
	for _, m := range addrIn.FindAllString(a.Name, 5) {
		if n, ok := Normal(m); ok && n != a.Email {
			return n
		}
	}
	return ""
}

func (a Addr) String() string {
	if a.Name == "" {
		return a.Email
	}
	if strings.ContainsAny(a.Name, "\"\\,;:<>()@") {
		return quoted(a.Name) + " <" + a.Email + ">"
	}
	return a.Name + " <" + a.Email + ">"
}
