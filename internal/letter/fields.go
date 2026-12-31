package letter

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Found is a value read from a text. Start and End count characters (Unicode code points) of that text.
type Found struct {
	Kind  string `json:"kind"`
	Label string `json:"label"`
	Text  string `json:"text"`  // exactly as it stands there
	Value string `json:"value"` // in a form for programs
	Start int    `json:"start"`
	End   int    `json:"end"`
	Doubt string `json:"doubt,omitempty"`
}

// Reader is an own rule of a workspace: what stands behind a word, or what matches a pattern.
type Reader struct {
	Label, After string
	Pattern      *regexp.Regexp
}

const num = `(\d{1,3}(?:[.,' \x{00a0}\x{202f}]\d{3})+(?:[.,]\d{1,2})?|\d+(?:[.,]\d{1,2})?)`

var (
	codeNear = regexp.MustCompile(`(?i)\b(?:code|passcode|pin|otp|one-time password|verification|einmalcode|bestätigungscode|código|codice)\b[^\n]{0,60}?[\s:]\n{0,2}\s*([0-9]{3}[ -][0-9]{3}|[0-9]{4,8}|[A-Z0-9]{2,5}-[A-Z0-9]{2,5}|[A-Z0-9]{5,10})\b`)
	codeThen = regexp.MustCompile(`(?i)\b([0-9]{4,8})\b (?:is|ist) (?:your|the|ihr|dein)\b[^\n]{0,40}\b(?:code|pin|passcode)\b`)
	moneyA   = regexp.MustCompile(`(?i)(€|\$|£|¥|₹|\b(?:EUR|USD|GBP|CHF|JPY|INR|SEK|NOK|DKK|PLN|CAD|AUD|BDT|CZK)\b)\s?` + num)
	moneyB   = regexp.MustCompile(`(?i)` + num + `\s?(€|\$|£|\b(?:EUR|USD|GBP|CHF|JPY|INR|SEK|NOK|DKK|PLN|CAD|AUD|BDT|CZK|euros?|dollars?)\b)`)
	dateISO  = regexp.MustCompile(`\b(\d{4})-(\d{2})-(\d{2})\b`)
	dateDot  = regexp.MustCompile(`\b(\d{1,2})\.(\d{1,2})\.(\d{4})\b`)
	dateSl   = regexp.MustCompile(`\b(\d{1,2})/(\d{1,2})/(\d{4})\b`)
	months   = `(January|February|March|April|May|June|July|August|September|October|November|December|Jan|Feb|Mar|Apr|Jun|Jul|Aug|Sept|Sep|Oct|Nov|Dec)`
	dateDM   = regexp.MustCompile(`(?i)\b(\d{1,2})(?:st|nd|rd|th)?\.? (?:of )?` + months + `\.?,? (\d{4})\b`)
	dateMD   = regexp.MustCompile(`(?i)\b` + months + `\.? (\d{1,2})(?:st|nd|rd|th)?,? (\d{4})\b`)
	orderNo  = regexp.MustCompile(`(?i)\b(order|invoice|purchase order|PO|booking|reservation|ticket|case|quote|offer|reference|ref|customer|shipment|tracking|bestellung|rechnung|auftrag)(?:\s*(?:number|no|nr|nummer|id|code)\b)?\.?\s*[:#]?\s*#?\s*([A-Z0-9][A-Z0-9/_-]*[0-9][A-Z0-9/_-]*)`)
	hasDigit = regexp.MustCompile(`\d`)
	money    = map[string]string{"€": "EUR", "$": "USD", "£": "GBP", "¥": "JPY", "₹": "INR", "EURO": "EUR", "EUROS": "EUR", "DOLLAR": "USD", "DOLLARS": "USD"}
)

// Cents reads an amount written in any of the usual ways. The second value is false when it could mean two things.
func Cents(s string) (int64, bool, bool) {
	s = strings.NewReplacer(" ", "", "\u00a0", "", "\u202f", "", "'", "").Replace(s)
	sure := true
	dec := ""
	i := strings.LastIndexAny(s, ".,")
	if i >= 0 {
		tail := s[i+1:]
		other := strings.ContainsAny(s[:i], ".,")
		if len(tail) == 3 {
			if !other {
				sure = false // 1.234 can be one thousand or one and a bit
			}
		} else {
			dec, s = tail, s[:i]
		}
	}
	n, err := strconv.ParseInt(strings.NewReplacer(".", "", ",", "").Replace(s), 10, 64)
	if err != nil || n > 1e14 {
		return 0, false, false
	}
	for len(dec) < 2 {
		dec += "0"
	}
	c, _ := strconv.ParseInt(dec[:2], 10, 64)
	return n*100 + c, sure, true
}

func day(y, m, d int) string {
	t := time.Date(y, time.Month(m), d, 0, 0, 0, 0, time.UTC)
	if y < 1900 || y > 2200 || t.Day() != d || int(t.Month()) != m {
		return ""
	}
	return t.Format("2006-01-02")
}

func atoi(s string) int { n, _ := strconv.Atoi(s); return n }

// Read finds codes, amounts, dates and order numbers in a text by rules. It does not understand the text.
func Read(text string, own []Reader) []Found {
	if len(text) > 200000 {
		text = strings.ToValidUTF8(text[:200000], "")
	}
	out := []Found{}
	taken := [][2]int{}
	add := func(kind, label, value, doubt string, a, b int) {
		if len(out) >= 100 || value == "" || slices.ContainsFunc(taken, func(t [2]int) bool { return a < t[1] && t[0] < b }) {
			return
		}
		taken = append(taken, [2]int{a, b})
		s := utf8.RuneCountInString(text[:a])
		out = append(out, Found{kind, label, text[a:b], value, s, s + utf8.RuneCountInString(text[a:b]), doubt})
	}
	for _, r := range own {
		if r.Pattern != nil {
			for _, m := range r.Pattern.FindAllStringSubmatchIndex(text, 10) {
				a, b := m[0], m[1]
				if len(m) > 3 && m[2] >= 0 {
					a, b = m[2], m[3]
				}
				if b > a && b-a <= 300 {
					add("own", r.Label, strings.TrimSpace(text[a:b]), "", a, b)
				}
			}
			continue
		}
		if r.After == "" {
			continue
		}
		for _, m := range regexp.MustCompile(`(?i)`+regexp.QuoteMeta(r.After)).FindAllStringIndex(text, 10) {
			a := m[1]
			for a < len(text) && strings.IndexByte(" \t:=#", text[a]) >= 0 {
				a++
			}
			b := a
			for b < len(text) && text[b] != '\n' && b-a < 200 {
				b++
			}
			for b < len(text) && !utf8.RuneStart(text[b]) {
				b++
			}
			for b > a && strings.IndexByte(" \t.,;", text[b-1]) >= 0 {
				b--
			}
			if b > a {
				add("own", r.Label, text[a:b], "", a, b)
			}
		}
	}
	for _, re := range []*regexp.Regexp{codeThen, codeNear} {
		for _, m := range re.FindAllStringSubmatchIndex(text, 5) {
			if v := text[m[2]:m[3]]; hasDigit.MatchString(v) {
				add("code", "Code", strings.NewReplacer(" ", "", "-", "").Replace(v), "", m[2], m[3])
			}
		}
	}
	for _, m := range orderNo.FindAllStringSubmatchIndex(text, 20) {
		if v := text[m[4]:m[5]]; len(v) >= 3 && dateISO.FindString(v) == "" {
			w := strings.ToLower(text[m[2]:m[3]])
			add("number", strings.ToUpper(w[:1])+w[1:]+" number", v, "", m[4], m[5])
		}
	}
	dates := func(re *regexp.Regexp, f func(g []string) (string, string)) {
		for _, m := range re.FindAllStringSubmatchIndex(text, 30) {
			g := []string{}
			for i := 0; i < len(m); i += 2 {
				g = append(g, text[m[i]:m[i+1]])
			}
			v, doubt := f(g)
			add("date", "Date", v, doubt, m[0], m[1])
		}
	}
	month := func(s string) int {
		return strings.Index("janfebmaraprmayjunjulaugsepoctnovdec", strings.ToLower(s[:3]))/3 + 1
	}
	dates(dateISO, func(g []string) (string, string) { return day(atoi(g[1]), atoi(g[2]), atoi(g[3])), "" })
	dates(dateDot, func(g []string) (string, string) { return day(atoi(g[3]), atoi(g[2]), atoi(g[1])), "" })
	dates(dateDM, func(g []string) (string, string) { return day(atoi(g[3]), month(g[2]), atoi(g[1])), "" })
	dates(dateMD, func(g []string) (string, string) { return day(atoi(g[3]), month(g[1]), atoi(g[2])), "" })
	dates(dateSl, func(g []string) (string, string) {
		a, b, y := atoi(g[1]), atoi(g[2]), atoi(g[3])
		x, z := day(y, b, a), day(y, a, b) // day first, month first
		switch {
		case x != "" && z != "" && x != z:
			return x, "Day and month may be the other way round: " + z
		case x != "":
			return x, ""
		}
		return z, ""
	})
	for i, re := range []*regexp.Regexp{moneyA, moneyB} {
		for _, m := range re.FindAllStringSubmatchIndex(text, 50) {
			cur, n := text[m[2]:m[3]], text[m[4]:m[5]]
			if i == 1 {
				cur, n = n, cur
			}
			c, sure, ok := Cents(n)
			if !ok {
				continue
			}
			cur = strings.ToUpper(cur)
			if x := money[cur]; x != "" {
				cur = x
			}
			doubt := ""
			if !sure {
				doubt = "The separator may stand for thousands or for decimals"
			}
			add("amount", "Amount", fmt.Sprintf("%d.%02d %s", c/100, c%100, cur), doubt, m[0], m[1])
		}
	}
	slices.SortFunc(out, func(a, b Found) int { return a.Start - b.Start })
	return out
}
