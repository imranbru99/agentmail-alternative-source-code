// Package letter reads and writes mail: broken headers, strange character sets, nested parts, replies with quoted text.
// It treats every byte as written by a stranger.
package letter

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"mime"
	"net/mail"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/encoding/htmlindex"
)

// Limits for one message. What goes beyond is left out and noted.
const (
	maxHeader = 256 << 10
	maxFields = 1000
	maxDepth  = 10
	maxParts  = 200
	maxText   = 2 << 20
)

// Field is one header line, unfolded.
type Field struct{ Name, Value string }

// Header keeps the order and the repetitions of the original.
type Header []Field

// Get returns the first field with a name.
func (h Header) Get(name string) string {
	for _, f := range h {
		if strings.EqualFold(f.Name, name) {
			return f.Value
		}
	}
	return ""
}

// Count tells how often a field occurs.
func (h Header) Count(name string) int {
	n := 0
	for _, f := range h {
		if strings.EqualFold(f.Name, name) {
			n++
		}
	}
	return n
}

// Part is a file in a message.
type Part struct {
	N                    int
	Name, Type, Real, ID string // Type is what the sender says, Real is what the first bytes look like
	Size                 int
	SHA                  string
	Data                 []byte `json:"-"`
	Danger               []string
}

// Link is an address in the HTML part.
type Link struct {
	Shown, Goes string
	Differs     bool // the shown text names another host
}

// Letter is a message taken apart.
type Letter struct {
	Hidden                bool // the HTML part held text that a reader would not see
	Header                Header
	From, ReplyTo, To, Cc []Addr
	Subject, MessageID    string
	Date                  time.Time
	InReplyTo, References []string
	Text                  string // the whole text, from the HTML part if there is no other
	HTML                  string
	Parts                 []Part
	Links                 []Link
	Remote                int    // pictures and other things from outside, never loaded
	Auto                  string // why it looks like an automatic message
	Hops, Received        int
	Notes                 []string
	Report                *Report
}

func (l *Letter) note(f string, a ...any) {
	if s := fmt.Sprintf(f, a...); len(l.Notes) < 20 && !slices.Contains(l.Notes, s) {
		l.Notes = append(l.Notes, s)
	}
}

// Cut separates header and body of a raw message or part.
func Cut(raw []byte) (head, body []byte) {
	for i := 0; i < len(raw); {
		j := bytes.IndexByte(raw[i:], '\n')
		if j < 0 {
			return raw, nil
		}
		if l := raw[i : i+j]; len(l) == 0 || len(l) == 1 && l[0] == '\r' {
			return raw[:i], raw[i+j+1:]
		}
		i += j + 1
	}
	return raw, nil
}

func parseHeader(head []byte, note func(string, ...any)) Header {
	if len(head) > maxHeader {
		head = head[:maxHeader]
		note("The header is longer than %d KB. The rest of it was not read.", maxHeader>>10)
	}
	h, odd := Header{}, false
	var last strings.Builder
	name := ""
	flush := func() {
		if name != "" {
			h = append(h, Field{name, strings.TrimSpace(last.String())})
		}
		name = ""
		last.Reset()
	}
	for len(head) > 0 {
		var line []byte
		if i := bytes.IndexByte(head, '\n'); i >= 0 {
			line, head = head[:i], head[i+1:]
		} else {
			line, head = head, nil
		}
		line = bytes.TrimSuffix(line, []byte("\r"))
		if len(line) > 0 && (line[0] == ' ' || line[0] == '\t') {
			if name != "" {
				last.WriteByte(' ')
				last.Write(bytes.TrimLeft(line, " \t"))
			}
			continue
		}
		flush()
		if len(h) >= maxFields {
			note("There are more than %d header lines. The rest was not read.", maxFields)
			return h
		}
		k, v, ok := bytes.Cut(line, []byte(":"))
		k = bytes.TrimRight(k, " \t")
		if !ok || len(k) == 0 || bytes.ContainsFunc(k, func(r rune) bool { return r <= ' ' || r > '~' }) {
			odd = odd || len(line) > 0 && !bytes.HasPrefix(line, []byte("From "))
			continue
		}
		name = string(k)
		last.Write(v)
	}
	flush()
	if odd {
		note("Some header lines are broken and were skipped.")
	}
	return h
}

// decode turns bytes in a named character set into text.
func decode(b []byte, charset string) (string, bool) {
	charset = strings.ToLower(strings.Trim(charset, " \"'"))
	if charset == "" || charset == "us-ascii" || charset == "ascii" || charset == "utf-8" || charset == "utf8" {
		if utf8.Valid(b) {
			return string(b), true
		}
		e, _ := htmlindex.Get("windows-1252")
		s, _ := e.NewDecoder().Bytes(b)
		return string(s), false
	}
	e, err := htmlindex.Get(charset)
	if err != nil {
		s, _ := decode(b, "")
		return s, false
	}
	s, err := e.NewDecoder().Bytes(b)
	return strings.ToValidUTF8(string(s), "\uFFFD"), err == nil && !bytes.ContainsRune(s, '\uFFFD')
}

var word = regexp.MustCompile(`=\?([A-Za-z0-9_.:*-]{1,60})\?([bBqQ])\?([^?\s]*)\?=`)

// Words decodes encoded words. Neighbours in the same character set are joined first, because some programs split a
// letter between two words.
func Words(s string) string {
	ms := word.FindAllStringSubmatchIndex(s, -1)
	if ms == nil {
		t, _ := decode([]byte(s), "")
		return t
	}
	var out strings.Builder
	pos, set := 0, ""
	var buf []byte
	flush := func() {
		if len(buf) > 0 {
			t, _ := decode(buf, set)
			out.WriteString(t)
			buf = nil
		}
	}
	for _, m := range ms {
		between := s[pos:m[0]]
		cs, _, _ := strings.Cut(strings.ToLower(s[m[2]:m[3]]), "*")
		if pos == 0 || strings.TrimSpace(between) != "" {
			flush()
			t, _ := decode([]byte(between), "")
			out.WriteString(t)
		} else if cs != set {
			flush()
		}
		set = cs
		if text := s[m[6]:m[7]]; strings.EqualFold(s[m[4]:m[5]], "b") {
			buf = append(buf, unbase([]byte(text))...)
		} else {
			buf = append(buf, unquote([]byte(strings.ReplaceAll(text, "_", " ")))...)
		}
		pos = m[1]
	}
	flush()
	t, _ := decode([]byte(s[pos:]), "")
	out.WriteString(t)
	return out.String()
}

// unbase decodes base64 and forgives foreign characters and a missing end.
func unbase(b []byte) []byte {
	c := make([]byte, 0, len(b))
	for _, x := range b {
		if x >= 'A' && x <= 'Z' || x >= 'a' && x <= 'z' || x >= '0' && x <= '9' || x == '+' || x == '/' {
			c = append(c, x)
		}
	}
	if len(c)%4 == 1 {
		c = c[:len(c)-1]
	}
	out := make([]byte, base64.RawStdEncoding.DecodedLen(len(c)))
	n, _ := base64.RawStdEncoding.Decode(out, c)
	return out[:n]
}

// unquote decodes quoted-printable and leaves broken sequences as they are.
func unquote(b []byte) []byte {
	hx := func(c byte) int { return strings.IndexByte("0123456789ABCDEF", byte(unicode.ToUpper(rune(c)))) }
	out := make([]byte, 0, len(b))
	for i := 0; i < len(b); i++ {
		if b[i] != '=' {
			out = append(out, b[i])
			continue
		}
		if i+2 < len(b) && hx(b[i+1]) >= 0 && hx(b[i+2]) >= 0 {
			out = append(out, byte(hx(b[i+1])<<4|hx(b[i+2])))
			i += 2
			continue
		}
		j := i + 1
		for j < len(b) && (b[j] == ' ' || b[j] == '\t' || b[j] == '\r') {
			j++
		}
		if j < len(b) && b[j] == '\n' || j == len(b) {
			i = j
			continue
		}
		out = append(out, '=')
	}
	return out
}

// hiddenRune tells characters that change or hide what a person sees: controls, direction marks, invisible letters.
func hiddenRune(r rune) bool {
	return r < 32 && r != '\n' && r != '\t' || r >= 0x7f && r < 0xa0 || r >= 0x200b && r <= 0x200f || r >= 0x202a && r <= 0x202e || r >= 0x2060 && r <= 0x206f || r == 0xfeff || r == 0xad || r == 0x61c || r == 0x180e || r >= 0xe0000 && r <= 0xe0fff
}

// Plain removes hidden characters and tells how many there were. Joiners that some scripts and emoji need stay.
func Plain(s string) (string, int) {
	n := 0
	rs := []rune(strings.NewReplacer("\r\n", "\n", "\r", "\n", "\u2028", "\n", "\u2029", "\n").Replace(strings.ToValidUTF8(s, "\uFFFD")))
	out := rs[:0:len(rs)]
	for i, r := range rs {
		if hiddenRune(r) {
			if (r == 0x200d || r == 0x200c) && i > 0 && i+1 < len(rs) && rs[i-1] > 0x2ff && rs[i+1] > 0x2ff {
				out = append(out, r)
				continue
			}
			if r > 32 && r != 0xad && r != 0xfeff {
				n++
			}
			continue
		}
		out = append(out, r)
	}
	return string(out), n
}

// Line makes one clean line of at most n characters.
func Line(s string, n int) string {
	s, _ = Plain(s)
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > n {
		s = strings.TrimSpace(string(r[:n-1])) + "…"
	}
	return s
}

var ident = regexp.MustCompile(`<[^<>\s]{1,300}>`)

func idents(s string) []string {
	out := []string{}
	for _, m := range ident.FindAllString(s, 200) {
		if m = strings.Trim(m, "<>"); !slices.Contains(out, m) {
			out = append(out, m)
		}
	}
	return out
}

// Parse reads a raw message. It never fails: what cannot be read is noted.
func Parse(raw []byte) *Letter {
	l := &Letter{}
	head, body := Cut(raw)
	l.Header = parseHeader(head, l.note)
	h := l.Header
	l.Subject = Line(Words(h.Get("Subject")), 500)
	for _, f := range []string{"From", "Subject", "Date", "Message-ID", "To"} {
		if h.Count(f) > 1 {
			l.note("The line “%s” is there more than once. The first one counts.", f)
		}
	}
	l.From, l.To, l.Cc, l.ReplyTo = Addresses(h.Get("From")), Addresses(h.Get("To")), Addresses(h.Get("Cc")), Addresses(h.Get("Reply-To"))
	if len(l.From) != 1 {
		l.note("The message names %d senders instead of one.", len(l.From))
	}
	if t, err := mail.ParseDate(h.Get("Date")); err == nil && t.Year() > 1970 && t.Year() < 9999 {
		l.Date = t
	}
	if ids := idents(h.Get("Message-ID")); len(ids) > 0 {
		l.MessageID = ids[0]
	}
	l.InReplyTo, l.References = idents(h.Get("In-Reply-To")), idents(h.Get("References"))
	l.Received = h.Count("Received")
	_, _ = fmt.Sscanf(h.Get(HopHeader), "%d", &l.Hops)
	l.Hops = min(max(l.Hops, 0), 1000)
	l.Auto = automatic(h)

	w := &walker{l: l}
	w.part(h, body, 0, true)
	l.Text, l.HTML = w.text.String(), strings.ReplaceAll(w.html.String(), "\x00", "")
	if l.HTML != "" {
		text, links, remote, hidden := FromHTML(l.HTML)
		l.Links, l.Remote = links, remote
		if hidden {
			l.Hidden = true
		}
		if strings.TrimSpace(l.Text) == "" {
			l.Text = text
		} else if missing(text, l.Text) {
			l.note("The plain text and the HTML part say different things. The plain text is shown.")
		}
	}
	var n int
	if l.Text, n = Plain(l.Text); n > 0 {
		l.note("%d invisible characters were left out.", n)
	}
	if len(l.Text) > maxText {
		l.Text = strings.ToValidUTF8(l.Text[:maxText], "")
		l.note("The text is very long. Only the beginning is shown.")
	}
	if w.total > maxParts {
		l.note("There are more than %d parts. The rest was not read.", maxParts)
	}
	if w.report != nil {
		l.Report = w.report
		if l.Auto == "" {
			l.Auto = "It is a report about the delivery of a mail."
		}
	}
	return l
}

// missing tells whether the two versions of a text have little in common.
func missing(html, text string) bool {
	words := func(s string) map[string]bool {
		m := map[string]bool{}
		for _, w := range strings.FieldsFunc(strings.ToLower(s), func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsNumber(r) }) {
			if utf8.RuneCountInString(w) > 2 && len(m) < 5000 {
				m[w] = true
			}
		}
		return m
	}
	a, b := words(html), words(text)
	if len(a) < 5 {
		return false
	}
	n := 0
	for w := range a {
		if b[w] {
			n++
		}
	}
	return n*2 < len(a)
}

func automatic(h Header) string {
	if v := strings.ToLower(strings.TrimSpace(h.Get("Auto-Submitted"))); v != "" && v != "no" && (v != "auto-generated" || h.Count(HopHeader) == 0) { // programs that count their steps are stopped by the count
		return "It says that a program sent it (Auto-Submitted)."
	}
	switch strings.ToLower(strings.TrimSpace(h.Get("Precedence"))) {
	case "bulk", "junk", "list", "auto_reply":
		return "It says that it is a mass or automatic message (Precedence)."
	}
	switch {
	case h.Get("List-Id") != "" || h.Get("List-Unsubscribe") != "":
		return "It comes from a mailing list."
	case h.Get("X-Auto-Response-Suppress") != "" || h.Get("X-Autoreply") != "" || h.Get("X-Autorespond") != "":
		return "It says that it is an automatic answer."
	case strings.TrimSpace(h.Get("Return-Path")) == "<>":
		return "It has no return address."
	}
	return ""
}

type walker struct {
	l          *Letter
	text, html strings.Builder
	total      int
	report     *Report
}

func (w *walker) part(h Header, body []byte, depth int, first bool) {
	if w.total++; w.total > maxParts {
		return
	}
	ct := h.Get("Content-Type")
	mt, params, err := mime.ParseMediaType(ct)
	if err != nil && mt == "" {
		mt, _, _ = strings.Cut(strings.ToLower(ct), ";")
		if mt = strings.TrimSpace(mt); !strings.Contains(mt, "/") {
			mt = "text/plain"
		}
		if ct != "" {
			w.l.note("A Content-Type line is broken.")
		}
	}
	if params == nil {
		params = map[string]string{}
	}
	if kind, ok := strings.CutPrefix(mt, "multipart/"); ok {
		b := params["boundary"]
		if b == "" {
			if m := regexp.MustCompile(`(?i)boundary\s*=\s*"?([^";\s]+)`).FindStringSubmatch(ct); m != nil {
				b = m[1]
			}
		}
		if b == "" || len(b) > 200 {
			w.l.note("A part has no usable border. It is shown as text.")
			w.text.Write(body[:min(len(body), maxText)])
			return
		}
		if depth >= maxDepth {
			w.l.note("Parts are nested more than %d deep. The inner ones were not read.", maxDepth)
			return
		}
		ps, closed := pieces(body, b)
		if !closed {
			w.l.note("The end of a part is missing. The message may be cut off.")
		}
		for _, p := range ps {
			ph, pb := Cut(p)
			hd := parseHeader(ph, w.l.note)
			if len(hd) == 0 && pb == nil {
				pb = p
			}
			if kind == "report" && strings.HasPrefix(strings.ToLower(hd.Get("Content-Type")), "message/delivery-status") {
				w.report = parseReport(transfer(hd, pb))
			}
			w.part(hd, pb, depth+1, false)
		}
		if w.report != nil && kind == "report" {
			for _, p := range ps { // the original or its header tells which message it was about
				ph, pb := Cut(p)
				if t := strings.ToLower(parseHeader(ph, w.l.note).Get("Content-Type")); strings.HasPrefix(t, "message/rfc822") || strings.HasPrefix(t, "text/rfc822-headers") {
					ih, _ := Cut(bytes.TrimLeft(pb, "\r\n"))
					if ids := idents(parseHeader(ih, w.l.note).Get("Message-ID")); len(ids) > 0 {
						w.report.MessageID = ids[0]
					}
				}
			}
		}
		return
	}
	data := transfer(h, body)
	disp, dp, _ := mime.ParseMediaType(h.Get("Content-Disposition"))
	name := dp["filename"]
	if name == "" {
		name = params["name"]
	}
	if name = Line(Words(name), 200); name == "" && disp == "attachment" {
		name = "without-name"
	}
	isText := (mt == "text/plain" || mt == "text/html") && disp != "attachment" && name == ""
	if isText {
		s, good := decode(data, params["charset"])
		if !good {
			w.l.note("The character set “%s” does not fit the text. Some letters may be wrong.", Line(params["charset"], 40))
		}
		to := &w.text
		if mt == "text/html" {
			to = &w.html
		}
		if to.Len() < maxText {
			if to.Len() > 0 {
				to.WriteString("\n")
			}
			to.WriteString(s)
		}
		return
	}
	if first && ct == "" {
		s, _ := decode(data, "")
		w.text.WriteString(s)
		return
	}
	sum := sha256.Sum256(data)
	p := Part{N: len(w.l.Parts) + 1, Name: name, Type: Line(mt, 100), Real: sniff(data), Size: len(data), SHA: hex.EncodeToString(sum[:]), Data: data, ID: strings.Trim(Line(h.Get("Content-ID"), 200), "<>")}
	p.Danger = Dangers(name, mt, data)
	p.Name = SafeName(p.Name) // programs may use the name as it is
	w.l.Parts = append(w.l.Parts, p)
}

func transfer(h Header, body []byte) []byte {
	switch strings.ToLower(strings.TrimSpace(h.Get("Content-Transfer-Encoding"))) {
	case "base64":
		return unbase(body)
	case "quoted-printable":
		return unquote(body)
	}
	return body
}

// pieces cuts a multipart body at its border lines.
func pieces(body []byte, border string) ([][]byte, bool) {
	out, mark, start := [][]byte{}, []byte("--"+border), -1
	for i := 0; i <= len(body); {
		end := len(body)
		if j := bytes.IndexByte(body[i:], '\n'); j >= 0 {
			end = i + j + 1
		}
		line := bytes.TrimRight(body[i:end], " \t\r\n")
		if bytes.HasPrefix(line, mark) {
			rest := string(line[len(mark):])
			if rest == "" || rest == "--" {
				if start >= 0 {
					p := bytes.TrimSuffix(bytes.TrimSuffix(body[start:i], []byte("\n")), []byte("\r"))
					out = append(out, p)
				}
				start = end
				if rest == "--" {
					return out, true
				}
				if len(out) > maxParts {
					return out, true
				}
			}
		}
		if end == len(body) {
			break
		}
		i = end
	}
	if start >= 0 && start < len(body) {
		out = append(out, body[start:])
	}
	return out, false
}

// Copy reads at most n bytes and tells whether there was more.
func Copy(r io.Reader, n int64) ([]byte, bool, error) {
	b, err := io.ReadAll(io.LimitReader(r, n+1))
	if int64(len(b)) > n {
		return b[:n], true, err
	}
	return b, false, err
}
