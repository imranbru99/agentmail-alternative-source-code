package app

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/imranbru99/agentmail-alternative-source-code/internal/letter"
	"github.com/imranbru99/agentmail-alternative-source-code/internal/proof"
	"github.com/imranbru99/agentmail-alternative-source-code/internal/smtpd"
)

func listenTCP(addr string) (net.Listener, error) { return net.Listen("tcp", addr) }

// certs reads the certificate again when the file has changed, so that a renewal needs no restart.
func certs(cert, key string) (*tls.Config, error) {
	var mu sync.Mutex
	var have *tls.Certificate
	var from time.Time
	get := func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		mu.Lock()
		defer mu.Unlock()
		st, err := os.Stat(cert)
		if err == nil && (have == nil || !st.ModTime().Equal(from)) {
			c, e := tls.LoadX509KeyPair(cert, key)
			if e == nil {
				have, from = &c, st.ModTime()
			}
			err = e
		}
		if have == nil {
			return nil, err
		}
		return have, nil
	}
	if _, err := get(nil); err != nil {
		return nil, fmt.Errorf("the certificate for mail cannot be used: %w", err)
	}
	return &tls.Config{GetCertificate: get, MinVersion: tls.VersionTLS12}, nil
}

// practice names never exist in the real world. Mail with them stays inside of this program.
func practice(domain string) bool {
	return strings.HasSuffix(domain, ".test") || strings.HasSuffix(domain, ".localhost")
}

// guard never asks real name servers for names that are reserved for examples and tests.
type guard struct {
	r   proof.Resolver
	own bool // a name server was set on purpose
}

func (g guard) ask(name string) bool { return g.own || !reserved(name) }

// reserved names are set aside for examples and tests and belong to nobody.
func reserved(name string) bool {
	for _, t := range []string{".test", ".localhost", ".example", ".invalid"} {
		if strings.HasSuffix(name, t) {
			return true
		}
	}
	return false
}

func (g guard) TXT(ctx context.Context, n string) ([]string, error) {
	if !g.ask(n) {
		return nil, proof.ErrNone
	}
	return g.r.TXT(ctx, n)
}

func (g guard) MX(ctx context.Context, n string) ([]string, error) {
	if !g.ask(n) {
		return nil, proof.ErrNone
	}
	return g.r.MX(ctx, n)
}

func (g guard) IP(ctx context.Context, n string) ([]netip.Addr, error) {
	if !g.ask(n) {
		return nil, proof.ErrNone
	}
	return g.r.IP(ctx, n)
}

const boxQuery = "SELECT i.*, w.status AS ws_status, d.name AS domain FROM inboxes i JOIN domains d ON d.id=i.domain_id AND d.proven=1 JOIN workspaces w ON w.id=i.workspace_id WHERE "

// target finds the inbox for an address. A tag after a plus sign belongs to the same inbox. The address that is used as
// the return path of outgoing mail leads to the inbox it was sent from.
func (s *service) target(to string) (box Row, rcpt Row, err error) {
	at := strings.LastIndexByte(to, '@')
	loc, dom := to[:at], to[at+1:]
	if t, ok := strings.CutPrefix(loc, "back-"); ok {
		if rcpt, err = s.db.One("SELECT r.*, m.inbox_id AS box FROM rcpts r JOIN mails m ON m.id=r.mail_id WHERE r.token=?", t); err != nil {
			return nil, nil, err
		}
		if rcpt != nil {
			if box, err = s.db.One(boxQuery+"i.id=? AND d.name=?", rcpt.I("box"), dom); box != nil || err != nil {
				return box, rcpt, err
			}
		}
	}
	if box, err = s.db.One(boxQuery+"i.address=?", to); box != nil || err != nil {
		return box, nil, err
	}
	if l, _, ok := strings.Cut(loc, "+"); ok && l != "" {
		box, err = s.db.One(boxQuery+"i.address=?", l+"@"+dom)
	}
	return box, nil, err
}

func ended(box Row, now int64) bool {
	return box.S("status") == "ended" || box.I("ends_at") > 0 && box.I("ends_at") <= now
}

func (s *service) smtpOpen(ip netip.Addr) error {
	if !s.a.Allow("smtp:"+ip.String(), 120, time.Minute) {
		return smtpd.Reply{Code: 421, Enh: "4.7.0", Text: "Too many connections in one minute"}
	}
	return nil
}

func (s *service) smtpRcpt(_ context.Context, e *smtpd.Envelope, to string) error {
	box, _, err := s.target(to)
	switch {
	case err != nil:
		return err
	case box == nil:
		return smtpd.Reply{Code: 550, Enh: "5.1.1", Text: "There is no such inbox here, and this server does not pass mail on"}
	case box.S("ws_status") != "active" || box.S("status") == "paused":
		return smtpd.Reply{Code: 450, Enh: "4.2.1", Text: "This inbox is resting, please try later"}
	case ended(box, s.now()):
		return smtpd.Reply{Code: 550, Enh: "5.2.1", Text: "This inbox is no longer in use"}
	case !s.a.Allow("box:"+box.S("id"), 600, time.Hour):
		return smtpd.Reply{Code: 452, Enh: "4.2.2", Text: "This inbox gets too much mail at the moment"}
	}
	return nil
}

func (s *service) smtpKeep(bg context.Context, e *smtpd.Envelope) error {
	safe := "ESMTP"
	if e.TLS {
		safe = "ESMTPS"
	}
	trace := fmt.Sprintf("Return-Path: <%s>\r\nReceived: from %s ([%s])\r\n by %s with %s;\r\n %s\r\n", e.From, e.Helo, e.IP, s.cfg.Name, safe, time.Unix(s.now(), 0).UTC().Format("Mon, 02 Jan 2006 15:04:05 -0700"))
	l := letter.Parse(e.Data)
	from := ""
	if len(l.From) > 0 {
		from = letter.Host(l.From[0].Email)
	}
	rep := proof.Check(bg, s.dns, e.Data, e.IP, e.From, e.Helo, from, time.Unix(s.now(), 0))
	if rep.Verdict == "forged" && rep.Policy == "reject" {
		return smtpd.Reply{Code: 550, Enh: "5.7.1", Text: "The sender could not be proven and its domain asks to refuse such mail"}
	}
	if from == "" && e.From != "" {
		return smtpd.Reply{Code: 550, Enh: "5.6.0", Text: "The message needs one sender in its From line"}
	}
	var last error
	good := 0
	for _, to := range e.To {
		_, err := s.arrive(arrival{raw: append([]byte(trace), e.Data...), letter: l, to: to, from: e.From, null: e.From == "", source: "smtp", proof: rep})
		if err == nil {
			good++
			continue
		}
		last = err
	}
	var r smtpd.Reply
	if last != nil && !errors.As(last, &r) {
		return last // a fault here: the sender keeps the mail and tries again, and what was stored is recognised then
	}
	if good == 0 {
		return last
	}
	if r.Code/100 == 4 {
		return last
	}
	return nil
}

type arrival struct {
	raw    []byte
	letter *letter.Letter
	to     string // address of the inbox
	box    Row    // or the inbox itself
	from   string // return path
	null   bool   // there was no return path
	source string // smtp, door, import or local
	proof  proof.Report
	at     int64
}

func mark(l *letter.Letter, raw []byte) string {
	_, body := letter.Cut(raw)
	h := sha256.New()
	fmt.Fprintf(h, "%q", []string{l.MessageID, l.Header.Get("From"), l.Header.Get("Subject"), l.Header.Get("Date"), l.Header.Get("To")})
	h.Write(body)
	return hex.EncodeToString(h.Sum(nil))
}

// arrive stores a message in one inbox, or says why not. The same message is stored once, however often it comes.
func (s *service) arrive(a arrival) (int64, error) {
	if a.letter == nil {
		a.letter = letter.Parse(a.raw)
	}
	l := a.letter
	box, rcpt := a.box, Row(nil)
	if box == nil {
		var err error
		if box, rcpt, err = s.target(a.to); err != nil {
			return 0, err
		}
	}
	if box == nil {
		return 0, smtpd.Reply{Code: 550, Enh: "5.1.1", Text: "There is no such inbox here"}
	}
	if ended(box, s.now()) {
		return 0, smtpd.Reply{Code: 550, Enh: "5.2.1", Text: "This inbox is no longer in use"}
	}
	if a.at == 0 {
		a.at = s.now()
	}
	from := letter.Addr{}
	if len(l.From) > 0 {
		from = l.From[0]
	}
	dup := mark(l, a.raw)
	if old := s.db.Int("SELECT id FROM mails WHERE inbox_id=? AND dup=?", box.I("id"), dup); old > 0 {
		return old, nil
	}
	turn := func(why string, r smtpd.Reply) (int64, error) {
		err := s.change(box.I("workspace_id"), 0, func(x *act) error {
			return x.Run("INSERT INTO turned(workspace_id,inbox_id,email,why,last_at) VALUES(?,?,?,?,?) ON CONFLICT(inbox_id,email,why) DO UPDATE SET n=n+1,last_at=excluded.last_at", box.I("workspace_id"), box.I("id"), from.Email, why, a.at)
		})
		if err != nil {
			return 0, err
		}
		return 0, r
	}
	report := l.Report != nil || rcpt != nil && a.null
	switch {
	case l.MessageID != "" && s.db.Int("SELECT COUNT(*) FROM mails WHERE inbox_id=? AND way='out' AND msgid=?", box.I("id"), l.MessageID) > 0:
		return turn("The inbox's own mail came back to it", smtpd.Reply{Code: 554, Enh: "5.4.6", Text: "This mail runs in a circle"})
	case l.Received > 50 || l.Hops > 25:
		return turn("It had passed through too many servers or programs", smtpd.Reply{Code: 554, Enh: "5.4.6", Text: "This mail runs in a circle"})
	case box.S("who") == "listed" && !report && !partner(box, from.Email):
		return turn("The sender is not on the list of this inbox", smtpd.Reply{Code: 550, Enh: "5.7.1", Text: "This inbox only takes mail from people it knows"})
	case box.S("who") == "listed" && !report && a.proof.Verdict == "forged":
		return turn("The sender is on the list, but the mail does not really come from there", smtpd.Reply{Code: 550, Enh: "5.7.1", Text: "The sender could not be proven"})
	}
	ws := box.I("workspace_id")
	if err := s.a.Spend(ws, "messages", 1); err != nil {
		return 0, smtpd.Reply{Code: 452, Enh: "4.3.1", Text: "This mail house is full at the moment, please try later"}
	}
	id := int64(0)
	err := s.change(ws, 0, func(x *act) error {
		// looked up again inside of the change: the inbox may have been ended or the same mail stored meanwhile
		if id = x.Int("SELECT id FROM mails WHERE inbox_id=? AND dup=?", box.I("id"), dup); id > 0 {
			return errAgain
		}
		now, err := x.One("SELECT * FROM inboxes WHERE id=?", box.I("id"))
		if err != nil || now == nil || ended(now, s.now()) {
			return errors.Join(err, smtpd.Reply{Code: 550, Enh: "5.2.1", Text: "This inbox is no longer in use"})
		}
		id, err = x.file(now, a, from, dup, rcpt)
		return err
	})
	if err != nil {
		s.a.Meter(ws, "messages", -1)
		if errors.Is(err, errAgain) {
			return id, nil
		}
		return 0, err
	}
	return id, nil
}

var errAgain = errors.New("the same mail is here already")

// partner tells whether an address is on the list of an inbox. A line is an address or a whole domain as @example.org.
func partner(box Row, email string) bool {
	return email != "" && slices.ContainsFunc(strings.Fields(box.S("partners")), func(p string) bool { return p == email || p[0] == '@' && letter.Host(email) == p[1:] })
}

// known tells whether an inbox has dealt with an address before: it wrote here and was not a forgery, or a mail to it
// was sent or said yes to.
func known(db reader, box int64, email string) bool {
	return db.Int("SELECT EXISTS(SELECT 1 FROM mails WHERE inbox_id=? AND way='in' AND from_email=? AND verdict<>'forged') OR EXISTS(SELECT 1 FROM mails m JOIN rcpts r ON r.mail_id=m.id WHERE m.inbox_id=? AND r.email=? AND r.status IN ('waiting','sending','sent','test'))", box, email, box, email) > 0
}

func (x *act) file(box Row, a arrival, from letter.Addr, dup string, rcpt Row) (int64, error) {
	l, ws, bid := a.letter, box.I("workspace_id"), box.I("id")
	warn := []string{}
	add := func(f string, v ...any) {
		if len(warn) < 12 {
			warn = append(warn, fmt.Sprintf(f, v...))
		}
	}
	// the conversation
	tid, joined := int64(0), false
	refs := slices.Clone(l.InReplyTo)
	for i := len(l.References) - 1; i >= 0 && len(refs) < 40; i-- {
		refs = append(refs, l.References[i])
	}
	if l.Report != nil && l.Report.MessageID != "" {
		refs = append(refs, l.Report.MessageID)
	}
	if rcpt != nil {
		tid = x.Int("SELECT thread_id FROM mails WHERE id=?", rcpt.I("mail_id"))
	}
	for _, r := range refs {
		if tid > 0 {
			break
		}
		tid = x.Int("SELECT thread_id FROM mails WHERE inbox_id=? AND msgid=? ORDER BY id LIMIT 1", bid, r)
	}
	joined = tid > 0
	if joined && l.Report == nil && from.Email != "" {
		if x.Int("SELECT COUNT(*) FROM mails m WHERE m.thread_id=?1 AND (m.from_email=?2 OR EXISTS(SELECT 1 FROM rcpts r WHERE r.mail_id=m.id AND r.email=?2) OR instr(m.to_json,'\"'||?2||'\"')>0 OR instr(m.cc_json,'\"'||?2||'\"')>0)", tid, from.Email) == 0 {
			add("%s was not part of this conversation before.", from.Email)
		}
	}
	// what a person or a program should know before trusting it
	switch a.proof.Verdict {
	case "forged":
		add("The sender is probably forged. %s", a.proof.Say)
	case "unproven", "unknown":
		if a.source == "smtp" {
			add("%s", a.proof.Say)
		}
	}
	if l.Hidden {
		add("The message holds text that is hidden from human readers. It was left out.")
	}
	if from.Email != "" {
		mine := []string{letter.Host(box.S("address"))}
		rs, err := x.All("SELECT name d FROM domains WHERE workspace_id=?1 UNION SELECT DISTINCT substr(from_email,instr(from_email,'@')+1) d FROM mails WHERE workspace_id=?1 AND way='in' AND verdict='proven' LIMIT 2000", ws)
		if err != nil {
			return 0, err
		}
		for _, r := range rs {
			mine = append(mine, r.S("d"))
		}
		d := letter.Host(from.Email)
		if k := letter.Lookalike(d, mine); k != "" {
			add("The domain %s looks like %s but is another one.", letter.Readable(d), letter.Readable(k))
		}
		if letter.Mixed(d) {
			add("The domain %s mixes letters of different alphabets.", letter.Readable(d))
		}
		if h := from.NameHidesAddress(); h != "" {
			add("The name of the sender shows the address %s, but the mail comes from %s.", h, from.Email)
		}
		if len(l.ReplyTo) > 0 && letter.Host(l.ReplyTo[0].Email) != d {
			add("Answers are meant to go to another address: %s.", l.ReplyTo[0].Email)
		}
	}
	for _, k := range l.Links {
		if k.Differs {
			add("A link shows “%s” but leads to %s.", line(k.Shown, 60), line(k.Goes, 100))
		}
	}
	for _, p := range l.Parts {
		for _, d := range p.Danger {
			add("“%s”: %s", line(p.Name, 60), d)
		}
	}
	sp := letter.SplitReply(l.Text)
	auto := l.Auto
	if auto == "" && a.null {
		auto = "It has no return address."
	}
	if l.Report != nil {
		auto = "It is a report about a mail that was sent."
	}
	if !joined {
		var err error
		if tid, err = x.Insert("threads", Row{"workspace_id": ws, "inbox_id": bid, "subject": l.Subject, "last_at": a.at, "created_at": a.at}); err != nil {
			return 0, err
		}
	} else if err := x.Run("UPDATE threads SET last_at=max(last_at,?) WHERE id=?", a.at, tid); err != nil {
		return 0, err
	}
	back := ""
	if len(l.ReplyTo) > 0 && l.ReplyTo[0].Email != from.Email {
		back = l.ReplyTo[0].Email
	}
	links := l.Links
	if links == nil {
		links = []letter.Link{}
	}
	notes := l.Notes
	if notes == nil {
		notes = []string{}
	}
	id, err := x.Insert("mails", Row{"workspace_id": ws, "inbox_id": bid, "thread_id": tid, "way": "in", "status": "kept", "source": a.source, "msgid": l.MessageID, "reply_to": back, "refs": jsonOf(l.References), "from_name": from.Name, "from_email": from.Email, "to_json": jsonOf(l.To), "cc_json": jsonOf(l.Cc),
		"subject": l.Subject, "body": l.Text, "new_text": sp.New, "quoted": sp.Quoted, "signature": sp.Signature, "html": l.HTML, "links": jsonOf(links), "remote": l.Remote, "size": len(a.raw), "auto": auto, "hops": l.Hops, "notes": jsonOf(notes), "warn": jsonOf(warn), "proof": jsonOf(a.proof), "verdict": a.proof.Verdict, "dup": dup, "written_at": max(l.Date.Unix(), 0), "created_at": a.at})
	if err != nil {
		return 0, err
	}
	if _, err := x.Insert("raws", Row{"mail_id": id, "data": a.raw}); err != nil {
		return 0, err
	}
	for _, p := range l.Parts {
		if _, err := x.Insert("parts", Row{"mail_id": id, "n": p.N, "name": p.Name, "type": p.Type, "real": p.Real, "size": p.Size, "sha": p.SHA, "danger": jsonOf(p.Danger)}); err != nil {
			return 0, err
		}
	}
	readers, err := x.readers(ws)
	if err != nil {
		return 0, err
	}
	for i, f := range letter.Read(sp.New, readers) {
		if _, err := x.Insert("finds", Row{"mail_id": id, "n": i, "kind": f.Kind, "label": f.Label, "text": f.Text, "value": f.Value, "start": f.Start, "stop": f.End, "doubt": f.Doubt}); err != nil {
			return 0, err
		}
	}
	if err := x.index(id, l.Subject, from.Name+" "+from.Email, sp.New); err != nil {
		return 0, err
	}
	if l.Report != nil {
		if err := x.fates(bid, l.Report, rcpt); err != nil {
			return 0, err
		}
	}
	return id, x.happen(ws, bid, id, tid, "message.received")
}

func (x *act) index(id int64, subject, who, body string) error {
	if len(body) > 300000 {
		body = strings.ToValidUTF8(body[:300000], "")
	}
	return x.Run("INSERT INTO mail_words(rowid,subject,who,body) VALUES(?,?,?,?)", id, subject, who, body)
}

// fates reads a delivery report. It counts only for a mail that this inbox has sent to that address and whose
// unguessable number the report knows.
func (x *act) fates(box int64, rep *letter.Report, rcpt Row) error {
	for _, f := range rep.Rows {
		r := Row(nil)
		var err error
		if rcpt != nil && rcpt.S("email") == f.Email {
			r, err = x.One("SELECT * FROM rcpts WHERE id=?", rcpt.I("id"))
		} else if rep.MessageID != "" {
			r, err = x.One("SELECT r.* FROM rcpts r JOIN mails m ON m.id=r.mail_id WHERE m.inbox_id=? AND m.way='out' AND m.msgid=? AND r.email=?", box, rep.MessageID, f.Email)
		}
		if err != nil {
			return err
		}
		if r == nil || r.S("status") != "sent" && r.S("status") != "unknown" {
			continue
		}
		say := strings.TrimSpace(f.Status + " " + f.Why)
		if f.Action != "failed" {
			if err := x.Run("UPDATE rcpts SET say=? WHERE id=?", line("Report: "+f.Action+" "+say, 300), r.I("id")); err != nil {
				return err
			}
			continue
		}
		if err := x.settle(r, "bounced", 0, line(say, 300), 0); err != nil {
			return err
		}
		if strings.HasPrefix(f.Status, "5.") {
			if err := x.suppress(r.I("workspace_id"), f.Email, "Came back: "+line(say, 200)); err != nil {
				return err
			}
		}
	}
	return nil
}

// suppress puts an address on the list of addresses that get no more mail.
func (x *act) suppress(ws int64, email, why string) error {
	if x.Int("SELECT COUNT(*) FROM suppressions WHERE workspace_id=? AND address=?", ws, email) > 0 {
		return nil
	}
	_, err := x.Insert("suppressions", Row{"workspace_id": ws, "address": email, "reason": why, "created_at": x.s.now()})
	return err
}

func (x *act) readers(ws int64) ([]letter.Reader, error) {
	rs, err := x.All("SELECT * FROM readers WHERE workspace_id=? ORDER BY id LIMIT 50", ws)
	out := []letter.Reader{}
	for _, r := range rs {
		if v, e := readerOf(r); e == nil {
			out = append(out, v)
		}
	}
	return out, err
}

func proofOf(m Row) proof.Report {
	var p proof.Report
	_ = json.Unmarshal([]byte(m.S("proof")), &p)
	return p
}

func asReply(err error) (string, bool) {
	var r smtpd.Reply
	if errors.As(err, &r) {
		return r.Text, true
	}
	return "", false
}
