package letter

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"mime"
	"mime/quotedprintable"
	"strings"
	"time"
)

// HopHeader counts how often programs have answered each other in a row.
const HopHeader = "X-Pillarbox-Hops"

// File is an attachment of an outgoing mail.
type File struct {
	Name, Type string
	Data       []byte
}

// Out is an outgoing mail.
type Out struct {
	From               Addr
	To, Cc             []Addr
	Subject, Text      string
	HTML               string // already cleaned
	MessageID, ReplyTo string // ReplyTo is the Message-ID that is answered
	References         []string
	Date               time.Time
	Hops               int
	Program            bool // written by a program, said openly in the header
	Files              []File
}

func random(n int) string { b := make([]byte, n); _, _ = rand.Read(b); return hex.EncodeToString(b) }

// NewID makes a Message-ID that nobody can guess.
func NewID(domain string) string { return random(16) + "@" + domain }

// phrase writes a name for an address line. Everything but plain letters is encoded.
func phrase(s string) string {
	s = Line(s, 150)
	plain, ascii := s != "", true
	for _, r := range s {
		ascii = ascii && r < 127
		plain = plain && (r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == ' ')
	}
	if plain {
		return s
	}
	if ascii { // the encoder leaves plain text as it is, so signs like commas need quotation marks
		return quoted(s)
	}
	return mime.BEncoding.Encode("utf-8", s)
}

func quoted(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(strings.ReplaceAll(s, "=?", "= ?")) + `"`
}

func list(as []Addr) string {
	out := []string{}
	for _, a := range as {
		if p := phrase(a.Name); a.Name != "" && p != "" {
			out = append(out, p+" <"+a.Email+">")
		} else {
			out = append(out, "<"+a.Email+">")
		}
	}
	return strings.Join(out, ",\r\n ")
}

func subject(s string) string {
	s = Line(s, 400)
	for _, r := range s {
		if r > '~' || r < ' ' {
			return strings.ReplaceAll(mime.BEncoding.Encode("utf-8", s), "?= =?", "?=\r\n =?")
		}
	}
	return fold(strings.ReplaceAll(s, "=?", "= ?"))
}

// fold breaks a long line at spaces.
func fold(s string) string {
	var b strings.Builder
	n := 10
	for i, w := range strings.Split(s, " ") {
		if i > 0 {
			if n+len(w) > 74 && w != "" {
				b.WriteString("\r\n ")
				n = 1
			} else {
				b.WriteByte(' ')
				n++
			}
		}
		b.WriteString(w)
		n += len(w)
	}
	return b.String()
}

func qp(s string) []byte {
	var b bytes.Buffer
	w := quotedprintable.NewWriter(&b)
	_, _ = w.Write([]byte(strings.ReplaceAll(strings.ReplaceAll(s, "\r\n", "\n"), "\n", "\r\n")))
	_ = w.Close()
	return b.Bytes()
}

// Build writes the message. All lines end with CR LF and are shorter than 998 characters.
func (o Out) Build() []byte {
	var b bytes.Buffer
	line := func(k, v string) { fmt.Fprintf(&b, "%s: %s\r\n", k, v) }
	line("Date", o.Date.Format("Mon, 02 Jan 2006 15:04:05 -0700"))
	line("From", list([]Addr{o.From}))
	line("To", list(o.To))
	if len(o.Cc) > 0 {
		line("Cc", list(o.Cc))
	}
	line("Subject", subject(o.Subject))
	line("Message-ID", "<"+o.MessageID+">")
	if o.ReplyTo != "" {
		line("In-Reply-To", "<"+o.ReplyTo+">")
	}
	if rs := o.References; len(rs) > 0 {
		if len(rs) > 20 {
			rs = append([]string{rs[0]}, rs[len(rs)-19:]...)
		}
		line("References", "<"+strings.Join(rs, ">\r\n <")+">")
	}
	if o.Program {
		line("Auto-Submitted", "auto-generated")
	}
	if o.Hops > 0 || o.Program {
		line(HopHeader, fmt.Sprint(o.Hops))
	}
	line("MIME-Version", "1.0")
	border := "=_" + random(16)
	text := func(kind, s string) {
		fmt.Fprintf(&b, "Content-Type: text/%s; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n", kind)
		b.Write(qp(s))
		b.WriteString("\r\n")
	}
	body := func() {
		if o.HTML == "" {
			text("plain", o.Text)
			return
		}
		in := "=_" + random(16)
		fmt.Fprintf(&b, "Content-Type: multipart/alternative; boundary=\"%s\"\r\n\r\n--%s\r\n", in, in)
		text("plain", o.Text)
		fmt.Fprintf(&b, "--%s\r\n", in)
		text("html", o.HTML)
		fmt.Fprintf(&b, "--%s--\r\n", in)
	}
	if len(o.Files) == 0 {
		body()
		return b.Bytes()
	}
	fmt.Fprintf(&b, "Content-Type: multipart/mixed; boundary=\"%s\"\r\n\r\n--%s\r\n", border, border)
	body()
	for _, f := range o.Files {
		t := f.Type
		if mt, _, err := mime.ParseMediaType(t); err != nil || !strings.Contains(mt, "/") || strings.HasPrefix(mt, "multipart/") || strings.HasPrefix(mt, "message/") {
			t = "application/octet-stream"
		} else {
			t = mt
		}
		name := SafeName(f.Name)
		fmt.Fprintf(&b, "--%s\r\nContent-Type: %s\r\nContent-Transfer-Encoding: base64\r\n%s\r\n\r\n", border, t, "Content-Disposition: "+strings.ReplaceAll(mime.FormatMediaType("attachment", map[string]string{"filename": name}), "; ", ";\r\n "))
		e := base64.StdEncoding.EncodeToString(f.Data)
		for len(e) > 76 {
			b.WriteString(e[:76] + "\r\n")
			e = e[76:]
		}
		b.WriteString(e + "\r\n")
	}
	fmt.Fprintf(&b, "--%s--\r\n", border)
	return b.Bytes()
}
