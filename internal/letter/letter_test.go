package letter

import (
	"archive/zip"
	"bytes"
	"fmt"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func has(l []string, w string) bool { return strings.Contains(strings.Join(l, "\n"), w) }

func TestNamesWithCommas(t *testing.T) {
	o := Out{From: Addr{"Harrow Cycles, workshop", "workshop@a.test"}, To: []Addr{{"Thies, Jana \"JT\" \\", "j@b.test"}, {"", "k@b.test"}, {"victim@c.test, x", "l@b.test"}}, Subject: "x", Text: "y", MessageID: "1@a.test"}
	l := Parse(o.Build())
	if len(l.From) != 1 || l.From[0].Name != "Harrow Cycles, workshop" || len(l.To) != 3 || l.To[0].Name != `Thies, Jana "JT" \` || l.To[2].Email != "l@b.test" {
		t.Fatalf("%+v %+v", l.From, l.To)
	}
	for _, a := range append(l.From, l.To...) {
		if b := Addresses(a.String()); len(b) != 1 || b[0] != a {
			t.Fatalf("%q became %+v", a.String(), b)
		}
	}
}

func TestNoHeaderInjection(t *testing.T) {
	evil := "x\r\nBcc: victim@example.test\r\n\r\nbody\u2028\u0085\x00"
	raw := Out{From: Addr{evil, "a@a.test"}, To: []Addr{{evil, "b@b.test"}}, Cc: []Addr{{"Ünal" + evil, "c@b.test"}}, Subject: evil, Text: "one\r\n.\r\ntwo\rthree\nfour", MessageID: "1@a.test", Date: time.Unix(1, 0),
		Files: []File{{Name: evil + "\".txt", Type: "text/plain\r\nX-Evil: 1", Data: []byte("abc")}}}.Build()
	l := Parse(raw)
	if l.Header.Count("Bcc") != 0 || l.Header.Count("X-Evil") != 0 || bytes.Contains(raw, []byte("\r\nBcc:")) || bytes.Contains(raw, []byte("\r\nX-Evil")) {
		t.Fatalf("%s", raw)
	}
	for i, c := range raw {
		if c == '\n' && (i == 0 || raw[i-1] != '\r') || c == '\r' && (i+1 == len(raw) || raw[i+1] != '\n') {
			t.Fatalf("a bare line end at %d", i)
		}
	}
	for ln := range bytes.SplitSeq(raw, []byte("\r\n")) {
		if len(ln) > 990 {
			t.Fatal("a line is too long")
		}
	}
	if len(l.Parts) != 1 || string(l.Parts[0].Data) != "abc" {
		t.Fatalf("%+v", l.Parts)
	}
}

func TestLongLinesSurvive(t *testing.T) {
	text := strings.Repeat("a long word ", 5000) + strings.Repeat("ä", 3000)
	l := Parse(Out{From: Addr{"", "a@a.test"}, To: []Addr{{"", "b@b.test"}}, Subject: strings.Repeat("Größe ", 60), Text: text, MessageID: "1@a.test"}.Build())
	if strings.TrimSpace(l.Text) != text || !strings.HasPrefix(l.Subject, "Größe Größe") {
		t.Fatalf("%d of %d, %q", len(l.Text), len(text), l.Subject)
	}
}

func TestWords(t *testing.T) {
	for in, want := range map[string]string{
		"=?utf-8?Q?Gr=C3=BC=C3=9Fe?=":                     "Grüße",
		"=?UTF-8?B?R3LDvA==?= =?utf-8?b?w59l?=":           "Grüße",
		"=?utf-8?B?R3LD?=  =?utf-8?B?vMOfZQ==?=":          "Grüße",
		"=?iso-8859-1?Q?Gr=FC=DFe?= ok":                   "Grüße ok",
		"=?windows-1252?Q?=80_5?=":                        "€ 5",
		"=?ISO-2022-JP?B?GyRCRnxLXBsoQg==?=":              "日本",
		"=?x-unknown?Q?abc?=":                             "abc",
		"plain =?broken":                                  "plain =?broken",
		"\xfc\xdf":                                        "üß",
		"=?utf-8?Q?a=0D=0ABcc:_x@y?=":                     "a\r\nBcc: x@y",
		"=?utf-8*en?Q?Hi?=":                               "Hi",
		"=?utf-8?Q?A?= and =?utf-8?Q?B?=":                 "A and B",
		"=?koi8-r?B?8NLJ18XU?=":                           "Привет",
		"=?gb2312?B?xOO6ww==?=":                           "你好",
		"=?utf-8?B?" + strings.Repeat("QUFB", 20) + "?=x": strings.Repeat("AAA", 20) + "x",
	} {
		if got := Words(in); got != want {
			t.Errorf("%q: %q, not %q", in, got, want)
		}
	}
	if s := Parse([]byte("Subject: =?utf-8?Q?a=0D=0ABcc:_x@y=E2=80=AEgpj?=\r\n\r\n")).Subject; s != "a Bcc: x@ygpj" {
		t.Errorf("%q", s)
	}
}

func TestReply(t *testing.T) {
	for name, c := range map[string][3]string{
		"english":   {"Yes please.\n\nOn Mon, 3 Mar 2026 at 10:00, Theo <t@x.test> wrote:\n> old\n> words", "Yes please.", "old"},
		"german":    {"Gerne.\n\nAm 03.03.2026 um 10:00 schrieb Theo:\n> alt", "Gerne.", "alt"},
		"outlook":   {"Fine.\n\n-----Original Message-----\nFrom: A\nSent: today\nTo: B\nSubject: C\n\nold", "Fine.", "old"},
		"signature": {"Hello.\n\n-- \nJana\nPhone 1", "Hello.", ""},
		"nothing":   {"Just a text > with a sign", "Just a text > with a sign", ""},
		"turkish":   {"İİİİ tamam\n\nOn Mon, 3 Mar 2026, X wrote:\n> İ", "İİİİ tamam", "İ"},
	} {
		s := SplitReply(c[0])
		if strings.TrimSpace(s.New) != c[1] || !strings.Contains(s.Quoted, c[2]) {
			t.Errorf("%s: %+v", name, s)
		}
	}
	if s := SplitReply("Hello.\n\n-- \nJana\nPhone 1"); !strings.Contains(s.Signature, "Phone 1") {
		t.Errorf("%+v", s)
	}
	// answers between the lines are not thrown away
	if s := SplitReply("> When?\nTomorrow.\n> Where?\nHere."); !strings.Contains(s.New, "Tomorrow.") || !strings.Contains(s.New, "Here.") {
		t.Errorf("%+v", s)
	}
	began := time.Now()
	SplitReply(strings.Repeat("On x wrote\n> y\n", 60000))
	if d := time.Since(began); d > 5*time.Second {
		t.Errorf("slow: %v", d)
	}
}

func TestFields(t *testing.T) {
	text := "Grüße 🚲! Your code is 482 913.\nOrder HC-10482, total 1.234,50 EUR or $99.90, due 2026-03-09.\nColour: dark green"
	fs := Read(text, []Reader{{Label: "Colour", After: "Colour:"}})
	want := map[string]string{"code": "482913", "number": "HC-10482", "own": "dark green"}
	rs, seen := []rune(text), map[string]bool{}
	for _, f := range fs {
		if string(rs[f.Start:f.End]) != f.Text {
			t.Errorf("place of %+v is wrong: %q", f, string(rs[f.Start:f.End]))
		}
		if w := want[f.Kind]; w != "" && f.Value != w {
			t.Errorf("%+v", f)
		}
		seen[f.Kind+" "+f.Value] = true
	}
	for _, k := range []string{"code 482913", "number HC-10482", "own dark green", "amount 1234.50 EUR", "amount 99.90 USD", "date 2026-03-09"} {
		if !seen[k] {
			t.Errorf("%s is missing in %v", k, seen)
		}
	}
	for _, f := range Read("Paid on 03/04/2026", nil) {
		if f.Kind == "date" && f.Doubt == "" {
			t.Errorf("a date that can be read two ways has no doubt: %+v", f)
		}
	}
}

func TestHTML(t *testing.T) {
	evil := `<html><head><style>.x{display:none}</style><base href="https://evil.test/"><meta http-equiv=refresh content="0;url=https://evil.test"></head><body onload=alert(1)>
<p>Hello <b onclick="x()">you</b></p><script>alert(1)</script><img src="https://t.test/a.gif?u=1"><img src=x onerror=alert(1)><svg><script>1</script></svg><math><mtext></p><style><img src=x></style></math>
<a href="javascript:alert(1)">click</a> <a href="https://evil.test/login">https://bank.test</a><div style="background:url(https://t.test/b)">styled</div>
<p style="display:none">hidden order</p><p style="font-size:0">tiny</p><form action=https://evil.test><input name=p></form><iframe src=https://evil.test></iframe><a href="data:text/html,x">d</a></body></html>`
	c := Clean(evil)
	low := strings.ToLower(c)
	for _, w := range []string{"<script", "onclick", "onload", "onerror", "<img", "<svg", "<iframe", "<form", "<input", "href=", "src=", "url(", "<base", "<meta", "<link", "<style", "hidden order"} {
		if strings.Contains(low, w) {
			t.Errorf("%s is left in %s", w, c)
		}
	}
	text, links, remote, hidden := FromHTML(evil)
	if !hidden || strings.Contains(text, "hidden order") || strings.Contains(text, "alert") || !strings.Contains(text, "Hello you") {
		t.Errorf("%v %q", hidden, text)
	}
	if remote < 2 {
		t.Errorf("counted %d outside things", remote)
	}
	diff := false
	for _, l := range links {
		diff = diff || l.Differs && strings.Contains(l.Goes, "evil.test/login")
	}
	if !diff {
		t.Errorf("%+v", links)
	}
	if again := Clean(c); Clean(again) != again {
		t.Errorf("cleaning twice changes it:\n%s\n%s", c, again)
	}
	deep := strings.Repeat("<div>", 100000) + "x"
	began := time.Now()
	Clean(deep)
	FromHTML(deep)
	if d := time.Since(began); d > 8*time.Second {
		t.Errorf("slow: %v", d)
	}
}

func TestBrokenMIME(t *testing.T) {
	nest := "Content-Type: text/plain\r\n\r\ndeep"
	for i := range 60 {
		nest = fmt.Sprintf("Content-Type: multipart/mixed; boundary=b%d\r\n\r\n--b%d\r\n%s\r\n--b%d--\r\n", i, i, nest, i)
	}
	if l := Parse([]byte("From: a@b.test\r\n" + nest)); len(l.Notes) == 0 {
		t.Error("deep nesting is not noted")
	}
	many := "From: a@b.test\r\nContent-Type: multipart/mixed; boundary=x\r\n\r\n" + strings.Repeat("--x\r\nContent-Disposition: attachment; filename=a\r\n\r\nq\r\n", 5000)
	if l := Parse([]byte(many)); len(l.Parts) > 200 || len(l.Notes) == 0 {
		t.Errorf("%d parts, %v", len(l.Parts), l.Notes)
	}
	l := Parse([]byte("From: a@b.test\nContent-Type: multipart/mixed\n\n--x\nhello"))
	if !strings.Contains(l.Text, "hello") {
		t.Errorf("without a boundary the text is lost: %+v", l)
	}
	l = Parse([]byte("From: a@b.test\r\nContent-Type: text/plain; charset=\"klingon\"\r\nContent-Transfer-Encoding: base64\r\n\r\nR3L8*&^3@fZQ"))
	if !utf8.ValidString(l.Text) || l.Text == "" {
		t.Errorf("%q", l.Text)
	}
	l = Parse([]byte("From: a@b.test\r\nX: " + strings.Repeat("y", 2<<20) + "\r\n\r\nstill here"))
	if len(l.Notes) == 0 {
		t.Error("a giant header is not noted")
	}
	l = Parse([]byte("From: a@b.test\r\nFrom: c@d.test\r\nSubject: s\r\n\r\nx"))
	if len(l.Notes) == 0 || l.From[0].Email != "a@b.test" {
		t.Errorf("%+v", l)
	}
	l = Parse([]byte("From: a@b.test\r\nContent-Type: multipart/mixed; boundary=x\r\n\r\n--x\r\nContent-Type: application/octet-stream; name=\"../../etc/passwd\"\r\nContent-Disposition: attachment; filename*=utf-8''..%2F..%2Fa%E2%80%AEgpj.exe\r\n\r\nMZ\r\n--x--"))
	if len(l.Parts) != 1 || strings.ContainsAny(l.Parts[0].Name, "/\\\u202e") || len(l.Parts[0].Danger) == 0 {
		t.Errorf("%+v", l.Parts)
	}
}

func TestDangers(t *testing.T) {
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	w, _ := z.Create("zeros.bin")
	block := make([]byte, 1<<20)
	for range 60 {
		_, _ = w.Write(block)
	}
	w, _ = z.Create("invoice.js")
	_, _ = w.Write([]byte("x"))
	_ = z.Close()
	d := Dangers("photos.zip", "application/zip", b.Bytes())
	if !has(d, "grows enormously") || !has(d, "invoice.js") {
		t.Errorf("%v", d)
	}
	for name, data := range map[string]string{"invoice.pdf.exe": "MZ", "a.exe": "", "report.pdf": "MZ\x90\x00", "photo.jpg": "<!doctype html><script>", "x.html": "<html>", "a.lnk": "x", "m.docm": "PK"} {
		if len(Dangers(name, "", []byte(data))) == 0 {
			t.Errorf("%s is not suspicious", name)
		}
	}
	for name, data := range map[string]string{"a.pdf": "%PDF-1.4", "a.txt": "hello", "a.png": "\x89PNG\r\n\x1a\n"} {
		if d := Dangers(name, "", []byte(data)); len(d) > 0 {
			t.Errorf("%s: %v", name, d)
		}
	}
	for in, bad := range map[string]string{"../../x": "/", "a\r\nb": "\n", "CON": "", "a\u202egpj.exe": "\u202e", "": "/"} {
		if s := SafeName(in); s == "" || bad != "" && strings.Contains(s, bad) {
			t.Errorf("%q: %q", in, s)
		}
	}
}

func TestAddresses(t *testing.T) {
	for in, want := range map[string]string{"Jana@Example.TEST": "jana@example.test", "jana@BÜCHER.test": "jana@xn--bcher-kva.test", "a@b": "", "a b@c.test": "", "a@b.test\r\nx": "", "@b.test": "", "a@@b.test": "", "a@-b.test": "", "a@b..test": "", "ü@b.test": "", "a@[127.0.0.1]": ""} {
		if got, ok := Normal(in); got != want && ok || ok != (want != "") {
			t.Errorf("%q: %q %v", in, got, ok)
		}
	}
	as := Addresses(`"Doe, \"J\"" <j@a.test>, (comment, more) k@a.test, Group: l@a.test, m@a.test;, broken, =?utf-8?Q?A=2C_B?= <n@a.test>`)
	if len(as) != 5 || as[0].Name != `Doe, "J"` || as[4].Name != "A, B" {
		t.Errorf("%+v", as)
	}
	known := []string{"harrowcycles.test", "paypal.test"}
	for d, want := range map[string]string{"harrowcyc1es.test": "harrowcycles.test", "harrowcycels.test": "harrowcycles.test", "xn--pypal-4ve.test": "paypal.test", "harrowcycles.test": "", "shop.harrowcycles.test": "", "other.test": ""} {
		if got := Lookalike(d, known); got != want {
			t.Errorf("%s: %q", d, got)
		}
	}
	if !Mixed("xn--pypal-4ve.test") || Mixed("bücher.test") {
		t.Error("mixed alphabets")
	}
	if (Addr{"ceo@bank.test", "x@evil.test"}).NameHidesAddress() == "" {
		t.Error("an address as a name")
	}
}

func TestReport(t *testing.T) {
	l := Parse([]byte("From: MAILER-DAEMON@x.test\r\nContent-Type: multipart/report; report-type=delivery-status; boundary=q\r\n\r\n--q\r\n\r\nSorry\r\n--q\r\nContent-Type: message/delivery-status\r\n\r\nReporting-MTA: dns; x.test\r\n\r\nFinal-Recipient: rfc822; Jana@V.test\r\nAction: failed\r\nStatus: 5.1.1\r\nDiagnostic-Code: smtp; 550 no such user\r\n--q\r\nContent-Type: message/rfc822\r\n\r\nMessage-ID: <abc@h.test>\r\nSubject: s\r\n\r\nx\r\n--q--\r\n"))
	if l.Report == nil || l.Report.MessageID != "abc@h.test" || len(l.Report.Rows) != 1 || l.Report.Rows[0].Email != "jana@v.test" || l.Report.Rows[0].Status != "5.1.1" || l.Auto == "" {
		t.Fatalf("%+v %q", l.Report, l.Auto)
	}
}

func FuzzParse(f *testing.F) {
	f.Add([]byte("From: a@b.test\r\nContent-Type: multipart/mixed; boundary=x\r\n\r\n--x\r\nContent-Type: text/html\r\n\r\n<p>x</p>\r\n--x--"))
	f.Add([]byte("Subject: =?utf-8?B?w58=?=\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n=C3=9F=\r\n> x"))
	f.Add([]byte("Content-Type: message/delivery-status\n\nAction: failed\nFinal-Recipient: rfc822;a@b.test"))
	f.Fuzz(func(t *testing.T, raw []byte) {
		began := time.Now()
		l := Parse(raw)
		a := time.Since(began)
		s := SplitReply(l.Text)
		b := time.Since(began)
		Read(s.New, nil)
		c := time.Since(began)
		Clean(l.HTML)
		if d := time.Since(began); d > 3*time.Second {
			t.Fatalf("slow: %d bytes, parse %v, split %v, read %v, clean %v", len(raw), a, b, c, d)
		}
		for _, v := range []string{l.Text, l.HTML, l.Subject, s.New, s.Quoted, s.Signature} {
			if !utf8.ValidString(v) || strings.Contains(v, "\x00") {
				t.Fatalf("%q", v)
			}
		}
		rs := []rune(s.New)
		for _, v := range Read(s.New, []Reader{{Label: "x", After: "x"}}) {
			if v.Start < 0 || v.End > len(rs) || v.Start >= v.End || string(rs[v.Start:v.End]) != v.Text {
				t.Fatalf("%+v", v)
			}
		}
		if c := strings.ToLower(Clean(l.HTML)); strings.Contains(c, "<script") || strings.Contains(c, "href=") || strings.Contains(c, "<img") {
			t.Fatalf("%q", c)
		}
		for _, p := range l.Parts {
			if strings.ContainsAny(p.Name, "/\\\r\n\x00") || p.Name == "" {
				t.Fatalf("%q", p.Name)
			}
		}
	})
}
