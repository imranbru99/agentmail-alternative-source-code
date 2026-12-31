package smtpd

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

type house struct {
	mu   sync.Mutex
	got  []Envelope
	addr string
	fail error
}

func open(t *testing.T, change func(*Server)) *house {
	t.Helper()
	h := &house{}
	s := &Server{Name: "mx.test", MaxSize: 100000, MaxRcpt: 3, MaxConns: 20, PerIP: 5, Wait: 2 * time.Second, DataWait: 3 * time.Second, Slow: time.Millisecond,
		Rcpt: func(_ context.Context, _ *Envelope, to string) error {
			if strings.HasSuffix(to, "@here.test") {
				return nil
			}
			return Reply{550, "5.1.1", "not here"}
		},
		Keep: func(_ context.Context, e *Envelope) error {
			h.mu.Lock()
			defer h.mu.Unlock()
			if h.fail != nil {
				return h.fail
			}
			h.got = append(h.got, *e)
			return nil
		}}
	if change != nil {
		change(s)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	bg, stop := context.WithCancel(context.Background())
	done := make(chan bool)
	go func() { s.Serve(bg, l); close(done) }()
	t.Cleanup(func() { stop(); <-done })
	h.addr = l.Addr().String()
	return h
}

func (h *house) mails() []Envelope {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]Envelope{}, h.got...)
}

type line struct {
	t *testing.T
	c net.Conn
	r *bufio.Reader
}

func (h *house) call(t *testing.T) *line {
	c, err := net.Dial("tcp", h.addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	l := &line{t, c, bufio.NewReader(c)}
	l.want("220")
	return l
}

func (l *line) read() string {
	all := ""
	for {
		s, err := l.r.ReadString('\n')
		all += s
		if err != nil || len(s) < 4 || s[3] != '-' {
			return all
		}
	}
}

func (l *line) want(code string) string {
	l.t.Helper()
	s := l.read()
	if !strings.HasPrefix(s, code) {
		l.t.Fatalf("%q instead of %s", s, code)
	}
	return s
}

func (l *line) say(s string) { _, _ = l.c.Write([]byte(s)) }
func (l *line) do(s, code string) string {
	l.t.Helper()
	l.say(s + "\r\n")
	return l.want(code)
}

func (l *line) begin() {
	l.t.Helper()
	l.do("EHLO client.test", "250")
	l.do("MAIL FROM:<a@b.test>", "250")
	l.do("RCPT TO:<x@here.test>", "250")
	l.do("DATA", "354")
}

func TestConversation(t *testing.T) {
	h := open(t, nil)
	l := h.call(t)
	if s := l.do("EHLO client.test", "250"); !strings.Contains(s, "SIZE 100000") || strings.Contains(s, "AUTH") || strings.Contains(s, "STARTTLS") {
		t.Errorf("%q", s)
	}
	l.do("DATA", "503")
	l.do("RCPT TO:<x@here.test>", "503")
	l.do("MAIL FROM:<a@b.test> SIZE=500", "250")
	for _, a := range []string{"<v@elsewhere.test>", "<v%elsewhere.test@mx.test>", "<@here.test:v@elsewhere.test>", "<\"v@elsewhere.test\"@mx.test>", "<elsewhere.test!v@mx.test>"} {
		l.say("RCPT TO:" + a + "\r\n")
		if s := l.read(); s[0] != '5' {
			t.Errorf("%s: %q", a, s)
		}
	}
	l.do("DATA", "5")
	l.do("RCPT TO:<x@here.test>", "250")
	l.do("RCPT TO:<x@here.test>", "250")
	l.do("RCPT TO:<y@here.test>", "250")
	l.do("DATA", "354")
	l.say("Subject: x\r\n\r\n..dot\r\n...\r\nend\r\n.\r\n")
	l.want("250")
	l.do("VRFY x", "2")
	l.do("AUTH PLAIN AGEAYg==", "5")
	l.do("QUIT", "221")
	m := h.mails()
	if len(m) != 1 || string(m[0].Data) != "Subject: x\r\n\r\n.dot\r\n..\r\nend\r\n" || len(m[0].To) != 2 || m[0].From != "a@b.test" || m[0].IP != netip.MustParseAddr("127.0.0.1") {
		t.Fatalf("%+v", m)
	}
}

// The known tricks to hide a second mail inside of the first.
func TestSmuggling(t *testing.T) {
	second := "MAIL FROM:<ceo@bank.test>\r\nRCPT TO:<x@here.test>\r\nDATA\r\nFrom: ceo@bank.test\r\n\r\npay\r\n.\r\n"
	for _, end := range []string{"\n.\n", "\n.\r\n", "\r\n.\n", "\r.\r", "\r\n.\r", "\n.\r", "\r\n\x00.\r\n", "\r\r\n.\r\n"} {
		h := open(t, nil)
		l := h.call(t)
		l.begin()
		l.say("Subject: one\r\n\r\ntext" + end + second)
		_ = l.c.(*net.TCPConn).CloseWrite()
		for {
			if s := l.read(); s == "" {
				break
			}
		}
		for _, m := range h.mails() {
			if m.From != "a@b.test" {
				t.Errorf("%q: a second mail came through: %+v", end, m)
			}
			for i, c := range m.Data {
				if c == '\n' && (i == 0 || m.Data[i-1] != '\r') || c == '\r' && (i+1 == len(m.Data) || m.Data[i+1] != '\n') {
					t.Errorf("%q: a bare line end was kept", end)
				}
			}
		}
	}
	h := open(t, nil)
	l := h.call(t)
	l.say("EHLO a.test\nMAIL FROM:<a@b.test>\n")
	if s := l.read(); strings.HasPrefix(s, "250") {
		t.Errorf("a command that ends with a bare LF works: %q", s)
	}
}

func TestLimits(t *testing.T) {
	h := open(t, nil)
	l := h.call(t)
	l.do("EHLO a.test", "250")
	l.do("MAIL FROM:<a@b.test> SIZE=200000", "552")
	l.do("MAIL FROM:<a@b.test>", "250")
	for i := range 3 {
		l.do(fmt.Sprintf("RCPT TO:<x%d@here.test>", i), "250")
	}
	l.do("RCPT TO:<x9@here.test>", "452")
	l.do("DATA", "354")
	for range 200 {
		l.say(strings.Repeat("x", 900) + "\r\n")
	}
	l.say(".\r\n")
	l.want("552")
	l.do("NOOP", "250")
	if len(h.mails()) != 0 {
		t.Error("a mail that is too large was stored")
	}
	l.say("EHLO " + strings.Repeat("x", 100000) + "\r\n")
	if s := l.read(); s != "" && s[0] != '5' && s[0] != '4' {
		t.Errorf("%q", s)
	}

	// no more than five from one address
	ls := []*line{}
	h = open(t, nil)
	for range 5 {
		ls = append(ls, h.call(t))
	}
	c, err := net.Dial("tcp", h.addr)
	if err != nil {
		t.Fatal(err)
	}
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	s, _ := bufio.NewReader(c).ReadString('\n')
	if s != "" && !strings.HasPrefix(s, "421") {
		t.Errorf("a sixth connection: %q", s)
	}
	_ = c.Close()
	// who says nothing is sent away
	if s := ls[0].read(); s != "" && !strings.HasPrefix(s, "421") {
		t.Errorf("%q", s)
	}
}

func TestFaults(t *testing.T) {
	h := open(t, nil)
	h.fail = errors.New("the disk /secret/path is full")
	l := h.call(t)
	l.begin()
	l.say("x: y\r\n\r\nz\r\n.\r\n")
	if s := l.want("4"); strings.Contains(s, "secret") {
		t.Errorf("%q", s)
	}
	// the other side hangs up in the middle of a mail
	h = open(t, nil)
	l = h.call(t)
	l.begin()
	l.say("x: y\r\n\r\nhalf of it")
	_ = l.c.Close()
	time.Sleep(200 * time.Millisecond)
	if len(h.mails()) != 0 {
		t.Error("half a mail was stored")
	}
}
