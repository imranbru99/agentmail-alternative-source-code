// Package smtpd is a small SMTP server that only takes mail in. It knows no way to pass mail on to other servers.
package smtpd

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/imranbru99/agentmail-alternative-source-code/internal/letter"
)

// Reply is an answer with its codes. It is also used as an error.
type Reply struct {
	Code      int
	Enh, Text string
}

func (r Reply) Error() string { return r.String() }

func (r Reply) String() string {
	if r.Enh == "" {
		return fmt.Sprintf("%d %s", r.Code, r.Text)
	}
	return fmt.Sprintf("%d %s %s", r.Code, r.Enh, r.Text)
}

// Envelope is one arrived message with what the other side said about it.
type Envelope struct {
	IP         netip.Addr
	Helo, From string // From is empty for reports about failed mail
	To         []string
	TLS        bool
	Data       []byte
}

// Server receives mail.
type Server struct {
	Name     string
	MaxSize  int64
	MaxRcpt  int
	MaxConns int
	PerIP    int
	TLS      *tls.Config
	// Open is asked for each new connection.
	Open func(ip netip.Addr) error
	// Rcpt decides about one receiver. Only a receiver on this server may be accepted.
	Rcpt func(ctx context.Context, e *Envelope, to string) error
	// Keep stores the message. Only when it returns nil the sender is told that the mail has arrived.
	Keep func(ctx context.Context, e *Envelope) error
	// Wait is the time for one command, DataWait the time for a whole message, Slow the pause after a wrong receiver.
	Wait, DataWait, Slow time.Duration

	mu    sync.Mutex
	conns map[net.Conn]string
	wg    sync.WaitGroup
}

// Serve answers until ctx ends.
func (s *Server) Serve(ctx context.Context, l net.Listener) {
	s.mu.Lock()
	if s.conns == nil {
		s.conns = map[net.Conn]string{}
	}
	s.mu.Unlock()
	stop := context.AfterFunc(ctx, func() {
		_ = l.Close()
		s.mu.Lock()
		for c := range s.conns {
			_ = c.SetReadDeadline(time.Now())
		}
		s.mu.Unlock()
	})
	defer stop()
	for {
		c, err := l.Accept()
		if err != nil {
			if ctx.Err() != nil {
				s.wg.Wait()
				return
			}
			time.Sleep(50 * time.Millisecond)
			continue
		}
		host, _, _ := net.SplitHostPort(c.RemoteAddr().String())
		s.mu.Lock()
		same := 0
		for _, h := range s.conns {
			if h == host {
				same++
			}
		}
		full := len(s.conns) >= s.MaxConns || same >= s.PerIP
		if !full {
			s.conns[c] = host
			s.wg.Add(1)
		}
		s.mu.Unlock()
		if full {
			_ = c.SetWriteDeadline(time.Now().Add(time.Second))
			_, _ = fmt.Fprintf(c, "421 4.7.0 %s Too many connections, please try later\r\n", s.Name)
			_ = c.Close()
			continue
		}
		go func() {
			defer s.wg.Done()
			defer func() {
				if v := recover(); v != nil {
					slog.Error("smtp conversation", "value", v)
				}
				_ = c.Close()
				s.mu.Lock()
				delete(s.conns, c)
				s.mu.Unlock()
			}()
			ip, _ := netip.ParseAddr(host)
			(&talk{s: s, c: c, r: bufio.NewReaderSize(c, 4096), w: bufio.NewWriter(c), ip: ip.Unmap()}).run(ctx)
		}()
	}
}

type talk struct {
	s            *Server
	c            net.Conn
	r            *bufio.Reader
	w            *bufio.Writer
	ip           netip.Addr
	helo         string
	extended     bool
	secure, mail bool
	env          Envelope
	wrong, lost  int
}

var errEnd = errors.New("end of the conversation")

func (t *talk) say(r Reply) error {
	_ = t.c.SetWriteDeadline(time.Now().Add(t.s.Wait))
	if _, err := t.w.WriteString(r.String() + "\r\n"); err != nil {
		return err
	}
	if t.r.Buffered() > 0 {
		return nil // more commands are here already, answer them together
	}
	return t.w.Flush()
}

func (t *talk) bye(r Reply) error {
	_ = t.say(r)
	_ = t.w.Flush()
	return errEnd
}

// line reads a command. A line that does not end with CR LF ends the conversation, because servers that disagree
// about the end of a line can be used to slip in a second message.
func (t *talk) line() (string, error) {
	var b []byte
	for {
		p, err := t.r.ReadSlice('\n')
		b = append(b, p...)
		if len(b) > 2048 {
			return "", t.bye(Reply{500, "5.5.2", "The line is too long"})
		}
		if err == nil {
			break
		}
		if !errors.Is(err, bufio.ErrBufferFull) {
			return "", err
		}
	}
	l, ok := bytes.CutSuffix(b, []byte("\r\n"))
	if !ok || bytes.ContainsAny(l, "\r\x00") {
		return "", t.bye(Reply{500, "5.5.2", "Lines have to end with CR LF"})
	}
	return string(l), nil
}

func (t *talk) run(ctx context.Context) {
	if t.s.Open != nil {
		if err := t.s.Open(t.ip); err != nil {
			_ = t.bye(asReply(err))
			return
		}
	}
	if t.say(Reply{220, "", t.s.Name + " ESMTP ready, incoming mail only"}) != nil {
		return
	}
	for {
		_ = t.c.SetReadDeadline(time.Now().Add(t.s.Wait))
		if ctx.Err() != nil {
			_ = t.bye(Reply{421, "4.3.2", t.s.Name + " is shutting down"})
			return
		}
		l, err := t.line()
		if err != nil {
			var n net.Error
			if errors.As(err, &n) && n.Timeout() {
				_ = t.bye(Reply{421, "4.4.2", t.s.Name + " closes the connection"})
			}
			return
		}
		if err := t.command(ctx, l); err != nil {
			return
		}
		if t.wrong > 12 {
			_ = t.bye(Reply{421, "4.7.0", "Too many errors"})
			return
		}
	}
}

func (t *talk) reset() { t.mail, t.env = false, Envelope{} }

var (
	heloName = regexp.MustCompile(`^[A-Za-z0-9._:\[\]-]{1,255}$`)
	path     = regexp.MustCompile(`(?i)^(FROM|TO):[ ]?<([^<>]*)>((?: +[^ ]+)*) *$`)
)

func (t *talk) command(ctx context.Context, l string) error {
	verb, arg, _ := strings.Cut(l, " ")
	bad := func(code int, enh, text string) error { t.wrong++; return t.say(Reply{code, enh, text}) }
	switch strings.ToUpper(verb) {
	case "HELO", "EHLO":
		arg = strings.TrimSpace(arg)
		if !heloName.MatchString(arg) {
			return bad(501, "5.5.4", "Say your name after "+strings.ToUpper(verb))
		}
		t.reset()
		t.helo, t.extended = strings.ToLower(strings.Trim(arg, "[]")), strings.EqualFold(verb, "EHLO")
		if !t.extended {
			return t.say(Reply{250, "", t.s.Name})
		}
		ls := []string{t.s.Name, "PIPELINING", "SIZE " + strconv.FormatInt(t.s.MaxSize, 10), "8BITMIME", "ENHANCEDSTATUSCODES"}
		if t.s.TLS != nil && !t.secure {
			ls = append(ls, "STARTTLS")
		}
		for _, x := range ls[:len(ls)-1] {
			_, _ = t.w.WriteString("250-" + x + "\r\n")
		}
		return t.say(Reply{250, "", ls[len(ls)-1]})
	case "STARTTLS":
		if t.s.TLS == nil || t.secure {
			return bad(502, "5.5.1", "STARTTLS is not available")
		}
		if t.r.Buffered() > 0 { // commands sent before the encryption began must not count afterwards
			return t.bye(Reply{501, "5.5.1", "Nothing may follow STARTTLS"})
		}
		if t.say(Reply{220, "2.0.0", "Go ahead"}) != nil {
			return errEnd
		}
		c := tls.Server(t.c, t.s.TLS)
		_ = t.c.SetDeadline(time.Now().Add(20 * time.Second))
		if err := c.HandshakeContext(ctx); err != nil {
			return errEnd
		}
		_ = t.c.SetDeadline(time.Time{})
		t.c, t.r, t.w = c, bufio.NewReaderSize(c, 4096), bufio.NewWriter(c)
		t.secure, t.helo = true, ""
		t.reset()
		return nil
	case "MAIL":
		if t.helo == "" {
			return bad(503, "5.5.1", "Say EHLO first")
		}
		if t.mail {
			return bad(503, "5.5.1", "There is a sender already")
		}
		m := path.FindStringSubmatch(arg)
		if m == nil || !strings.EqualFold(m[1], "FROM") {
			return bad(501, "5.5.4", "Write MAIL FROM:<address>")
		}
		for _, p := range strings.Fields(m[3]) {
			k, v, _ := strings.Cut(strings.ToUpper(p), "=")
			switch {
			case k == "SIZE":
				if n, err := strconv.ParseInt(v, 10, 64); err != nil || n < 0 {
					return bad(501, "5.5.4", "SIZE is not a number")
				} else if n > t.s.MaxSize {
					return bad(552, "5.3.4", "The message is too large")
				}
			case k == "BODY" && (v == "7BIT" || v == "8BITMIME"):
			default:
				return bad(555, "5.5.4", "This option is not known")
			}
		}
		from := ""
		if m[2] != "" {
			var ok bool
			if from, ok = letter.Normal(m[2]); !ok {
				return bad(553, "5.1.7", "The address of the sender cannot be used")
			}
		}
		t.mail, t.env = true, Envelope{IP: t.ip, Helo: t.helo, From: from, TLS: t.secure}
		return t.say(Reply{250, "2.1.0", "Sender noted"})
	case "RCPT":
		if !t.mail {
			return bad(503, "5.5.1", "Name the sender first")
		}
		m := path.FindStringSubmatch(arg)
		if m == nil || !strings.EqualFold(m[1], "TO") || strings.TrimSpace(m[3]) != "" {
			return bad(501, "5.5.4", "Write RCPT TO:<address>")
		}
		if len(t.env.To) >= t.s.MaxRcpt {
			return bad(452, "4.5.3", "Too many receivers in one message")
		}
		to, ok := letter.Normal(m[2])
		err := error(Reply{553, "5.1.3", "The address of the receiver cannot be used"})
		if ok {
			err = t.s.Rcpt(ctx, &t.env, to)
		}
		if err != nil {
			if t.lost++; t.lost > 2 && t.s.Slow > 0 {
				time.Sleep(t.s.Slow)
			}
			t.wrong++
			return t.say(asReply(err))
		}
		for _, x := range t.env.To {
			if x == to {
				return t.say(Reply{250, "2.1.5", "Receiver noted"})
			}
		}
		t.env.To = append(t.env.To, to)
		return t.say(Reply{250, "2.1.5", "Receiver noted"})
	case "DATA":
		if len(t.env.To) == 0 {
			return bad(503, "5.5.1", "There is no receiver")
		}
		if arg != "" {
			return bad(501, "5.5.4", "DATA stands alone")
		}
		if t.r.Buffered() > 0 {
			return t.bye(Reply{503, "5.5.1", "Wait for the answer to DATA"})
		}
		if err := t.say(Reply{354, "", "Send the message and end it with a line that holds only a dot"}); err != nil {
			return err
		}
		_ = t.c.SetReadDeadline(time.Now().Add(t.s.DataWait))
		data, big, bare, err := body(t.r, t.s.MaxSize)
		if err != nil {
			return errEnd // cut off: nothing is stored, the sender will try again
		}
		_ = t.c.SetReadDeadline(time.Now().Add(t.s.DataWait))
		e := t.env
		t.reset()
		if bare {
			return t.bye(Reply{554, "5.6.0", "The message holds a bare CR or LF. Refused, because servers read that differently"})
		}
		if big {
			return bad(552, "5.3.4", "The message is too large")
		}
		e.Data = data
		if err := t.s.Keep(ctx, &e); err != nil {
			return t.say(asReply(err))
		}
		return t.say(Reply{250, "2.0.0", "Kept"})
	case "RSET":
		t.reset()
		return t.say(Reply{250, "2.0.0", "Forgotten"})
	case "NOOP":
		return t.say(Reply{250, "2.0.0", "Nothing done"})
	case "VRFY", "EXPN":
		return bad(252, "2.5.0", "Addresses are not confirmed here")
	case "HELP":
		return t.say(Reply{214, "", "This server takes in mail for its own addresses"})
	case "QUIT":
		return t.bye(Reply{221, "2.0.0", "Goodbye"})
	case "AUTH":
		return bad(502, "5.5.1", "Nobody can send through this server")
	}
	return bad(500, "5.5.1", "This command is not known")
}

func asReply(err error) Reply {
	var r Reply
	if errors.As(err, &r) {
		return r
	}
	slog.Error("incoming mail", "err", err)
	return Reply{451, "4.3.0", "Something went wrong here, please try again later"}
}

// body reads a message up to CR LF dot CR LF and nothing else. A lone CR or LF never counts as the end of a line.
func body(r *bufio.Reader, limit int64) (data []byte, big, bare bool, err error) {
	var b bytes.Buffer
	start, n := true, int64(0)
	put := func(c byte) {
		if n++; n <= limit {
			b.WriteByte(c)
		}
	}
	for {
		c, err := r.ReadByte()
		if err != nil {
			return nil, false, false, io.ErrUnexpectedEOF
		}
		if n > 4*limit {
			return nil, true, bare, io.ErrShortBuffer
		}
		if start && c == '.' {
			if c, err = r.ReadByte(); err != nil {
				return nil, false, false, io.ErrUnexpectedEOF
			}
			if c == '\r' {
				d, err := r.ReadByte()
				if err != nil {
					return nil, false, false, io.ErrUnexpectedEOF
				}
				if d == '\n' {
					return b.Bytes(), n > limit, bare, nil
				}
				_ = r.UnreadByte()
				bare, start = true, false
				put(c)
				continue
			}
		}
		start = false
		switch c {
		case '\r':
			d, err := r.ReadByte()
			if err != nil {
				return nil, false, false, io.ErrUnexpectedEOF
			}
			put(c)
			if d == '\n' {
				put(d)
				start = true
			} else {
				bare = true
				_ = r.UnreadByte()
			}
		case '\n':
			bare = true
			put(c)
		default:
			put(c)
		}
	}
}
