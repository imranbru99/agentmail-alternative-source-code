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
	"net/smtp"
	"net/textproto"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/imranbru99/agentmail-alternative-source-code/internal/agent"
	"github.com/imranbru99/agentmail-alternative-source-code/internal/letter"
	"github.com/imranbru99/agentmail-alternative-source-code/internal/platform"
	"github.com/imranbru99/agentmail-alternative-source-code/internal/proof"
	"github.com/imranbru99/agentmail-alternative-source-code/internal/smtpd"
)

// Limits against mass mail. They cannot be changed in the program on purpose.
const (
	mostTo    = 10 // receivers of one message
	mostSame  = 15 // people who get the same text within a day
	mostCold  = 50 // people within a day who never wrote to this workspace
	mostFiles = 10
	mostHour  = 10 // messages of programs in one conversation within an hour without a person
	mostHops  = 5
)

// author is who writes: a person in the panel, a program with a key, or the model.
type author struct {
	uid, key int64
	name     string
	program  bool
	model    bool
}

var picture = regexp.MustCompile(`(?i)<(img|picture|svg)[\s/>]`)

type note struct {
	To, Cc              []string
	Subject, Text, HTML string
	Answer              int64
	Files               []letter.File
	Idem                string
	Draft               bool
}

func addresses(in []string) ([]letter.Addr, error) {
	out := []letter.Addr{}
	for _, t := range in {
		if strings.TrimSpace(t) == "" {
			continue
		}
		if strings.ContainsAny(t, "\r\n") {
			return nil, userErr("An address holds a line break.")
		}
		as := letter.Addresses(t)
		if len(as) == 0 {
			return nil, userErr("“%s” is not an address that mail can be sent to.", line(t, 80))
		}
		out = append(out, as...)
	}
	return out, nil
}

func addrsOf(s string) []letter.Addr {
	x := []letter.Addr{}
	_ = json.Unmarshal([]byte(s), &x)
	return x
}

// write stores a new message and, unless it is a draft, hands it on.
func (s *service) write(ws int64, box Row, n note, by author) (Row, bool, error) {
	if !n.Draft {
		if err := s.a.Spend(ws, "messages", 1); err != nil {
			return nil, false, err
		}
	}
	var m Row
	again := false
	err := s.change(ws, by.uid, func(x *act) error {
		var err error
		if m, again, err = x.compose(box, n, by); err != nil || again || n.Draft {
			return err
		}
		m, err = x.submit(m, by)
		return err
	})
	if (err != nil || again) && !n.Draft {
		s.a.Meter(ws, "messages", -1)
	}
	return m, again, err
}

func hashNote(n note) string {
	h := sha256.New()
	fmt.Fprintf(h, "%q%q%q%q%q%d%v", n.To, n.Cc, n.Subject, n.Text, n.HTML, n.Answer, n.Draft)
	for _, f := range n.Files {
		fmt.Fprintf(h, "%q%q%x", f.Name, f.Type, sha256.Sum256(f.Data))
	}
	return hex.EncodeToString(h.Sum(nil))
}

func (x *act) compose(box Row, n note, by author) (Row, bool, error) {
	box, err := load(x, "inboxes", x.ws, box.I("id"))
	if err != nil {
		return nil, false, err
	}
	if len(n.Idem) > 200 {
		return nil, false, userErr("The Idempotency-Key is longer than 200 characters.")
	}
	if n.Idem != "" {
		old, err := x.One("SELECT * FROM mails WHERE inbox_id=? AND key_id=? AND idem=?", box.I("id"), by.key, n.Idem)
		if err != nil {
			return nil, false, err
		}
		if old != nil {
			if old.S("idem_hash") != hashNote(n) {
				return nil, false, userErr("This Idempotency-Key was used before with another message.")
			}
			return old, true, nil
		}
	}
	if err := usable(box, x.s.now()); err != nil {
		return nil, false, err
	}
	to, err := addresses(n.To)
	if err != nil {
		return nil, false, err
	}
	cc, err := addresses(n.Cc)
	if err != nil {
		return nil, false, err
	}
	sum := hashNote(n)
	in := Row(nil)
	if n.Answer > 0 {
		if in, err = x.One("SELECT * FROM mails WHERE id=? AND inbox_id=? AND way='in'", n.Answer, box.I("id")); err != nil {
			return nil, false, err
		}
		if in == nil {
			return nil, false, userErr("The message to answer is not in this inbox.")
		}
		if len(to) == 0 {
			e := in.S("reply_to")
			if e == "" {
				e = in.S("from_email")
			}
			if e == "" {
				return nil, false, userErr("The message has no sender who could be answered.")
			}
			to = []letter.Addr{{Email: e}}
			if e == in.S("from_email") {
				to[0].Name = in.S("from_name")
			}
		}
		if strings.TrimSpace(n.Subject) == "" {
			n.Subject = "Re: " + regexp.MustCompile(`(?i)^((re|aw|sv|antw|fwd?|wg)\s*:\s*)+`).ReplaceAllString(in.S("subject"), "")
		}
	}
	html := ""
	if strings.TrimSpace(n.HTML) != "" {
		if strings.TrimSpace(n.Text) != "" {
			return nil, false, userErr("Send either text or html. The text version of an HTML message is made from it, so that both say the same.")
		}
		if picture.MatchString(n.HTML) {
			return nil, false, userErr("Pictures cannot stand inside of the HTML. Attach them as files.")
		}
		html = letter.Clean(n.HTML)
		n.Text, _, _, _ = letter.FromHTML(html)
	}
	text, _ := letter.Plain(n.Text)
	text = strings.TrimSpace(text)
	switch {
	case text == "" && len(n.Files) == 0:
		return nil, false, userErr("The message is empty.")
	case len(text) > 500000:
		return nil, false, userErr("The text is too long.")
	case strings.TrimSpace(n.Subject) == "":
		return nil, false, userErr("The message needs a subject.")
	case strings.ContainsAny(strings.TrimSpace(n.Subject), "\r\n"):
		return nil, false, userErr("The subject holds a line break.")
	case len(n.Files) > mostFiles:
		return nil, false, userErr("A message can carry %d files.", mostFiles)
	}
	tid, hops, answers, refs := int64(0), 0, "", []string{}
	if in != nil {
		tid, answers = in.I("thread_id"), in.S("msgid")
		refs = listOf(in.S("refs"))
		if answers != "" {
			refs = append(refs, answers)
		}
		if by.program || by.model {
			hops = int(in.I("hops")) + 1
		}
	} else if tid, err = x.Insert("threads", Row{"workspace_id": x.ws, "inbox_id": box.I("id"), "subject": line(n.Subject, 400), "last_at": x.s.now(), "created_at": x.s.now()}); err != nil {
		return nil, false, err
	}
	source := "hand"
	if by.program {
		source = "api"
	}
	if by.model {
		source = "model"
	}
	r := Row{"workspace_id": x.ws, "inbox_id": box.I("id"), "thread_id": tid, "way": "out", "status": "draft", "source": source, "msgid": letter.NewID(letter.Host(box.S("address"))), "answers": answers, "answers_id": n.Answer, "refs": jsonOf(refs), "from_name": box.S("name"), "from_email": box.S("address"),
		"to_json": jsonOf(to), "cc_json": jsonOf(cc), "subject": line(n.Subject, 400), "body": text, "new_text": text, "html": html, "hops": hops, "created_at": x.s.now(), "by_user": by.uid, "by_name": by.name, "key_id": by.key, "idem": n.Idem, "words": gist(text)}
	if n.Idem != "" {
		r["idem_hash"] = sum
	}
	id, err := x.Insert("mails", r)
	if err != nil {
		return nil, false, err
	}
	for i, f := range n.Files {
		d := letter.Parse(letter.Out{Text: "x", Files: []letter.File{f}}.Build()).Parts // the way the other side will see it
		p := letter.Part{Name: letter.SafeName(f.Name), Type: "application/octet-stream"}
		if len(d) == 1 {
			p = d[0]
		}
		if _, err := x.Insert("parts", Row{"mail_id": id, "n": i + 1, "name": p.Name, "type": p.Type, "real": p.Real, "size": len(f.Data), "sha": p.SHA, "danger": jsonOf(p.Danger), "data": f.Data}); err != nil {
			return nil, false, err
		}
	}
	if err := x.index(id, r.S("subject"), box.S("name")+" "+list(to)+" "+list(cc), text); err != nil {
		return nil, false, err
	}
	if err := x.Run("UPDATE threads SET last_at=max(last_at,?) WHERE id=?", x.s.now(), tid); err != nil {
		return nil, false, err
	}
	m, err := x.One("SELECT * FROM mails WHERE id=?", id)
	return m, false, err
}

func list(as []letter.Addr) string {
	out := []string{}
	for _, a := range as {
		out = append(out, a.String())
	}
	return strings.Join(out, ", ")
}

// gist is a text without numbers, spaces and signs. Two mails with the same gist are the same mail to many people.
func gist(s string) string {
	h := sha256.Sum256([]byte(strings.Map(func(r rune) rune {
		if unicode.IsLetter(r) {
			return unicode.ToLower(r)
		}
		return -1
	}, s)))
	return hex.EncodeToString(h[:12])
}

func usable(box Row, now int64) error {
	switch {
	case ended(box, now):
		return userErr("This inbox has ended. It neither takes nor sends mail.")
	case box.S("status") == "paused":
		return userErr("This inbox is paused. A person has to switch it on again.")
	}
	return nil
}

func (x *act) sending() (Row, error) { return sending(x, x.ws) }

func sending(db reader, ws int64) (Row, error) {
	r, err := db.One("SELECT * FROM sending WHERE workspace_id=?", ws)
	if r == nil && err == nil {
		r = Row{"workspace_id": ws, "host": "", "port": int64(587), "user": "", "pass": "", "safety": "starttls", "test": int64(1), "limits": "{}", "labels": ""}
	}
	return r, err
}

func everyone(m Row) []string {
	out := []string{}
	for _, a := range append(addrsOf(m.S("to_json")), addrsOf(m.S("cc_json"))...) {
		if !slices.Contains(out, a.Email) {
			out = append(out, a.Email)
		}
	}
	return out
}

// refusal are the rules nobody can say yes to.
func (x *act) refusal(box, m Row) error {
	to := everyone(m)
	if len(to) == 0 {
		return userErr("The message has no receiver.")
	}
	if len(to) > mostTo {
		return userErr("A message can go to %d receivers. This is not a program for mass mail.", mostTo)
	}
	if err := usable(box, x.s.now()); err != nil {
		return err
	}
	for _, e := range to {
		if s, err := x.One("SELECT reason FROM suppressions WHERE workspace_id=? AND address=?", x.ws, e); err != nil {
			return err
		} else if s != nil {
			return userErr("%s gets no mail from here. It is on the list “Blocked receivers”.", e)
		}
		if box.S("who") == "listed" && !partner(box, e) {
			return userErr("%s is not on the list of this inbox.", e)
		}
	}
	ps, err := x.All("SELECT name,danger FROM parts WHERE mail_id=?", m.I("id"))
	if err != nil {
		return err
	}
	for _, p := range ps {
		if d := listOf(p.S("danger")); len(d) > 0 {
			return userErr("“%s” cannot be sent. %s", p.S("name"), d[0])
		}
	}
	day := x.s.now() - 86400
	if m.S("new_text") != "" {
		if n := x.Int("SELECT COUNT(DISTINCT r.email) FROM rcpts r JOIN mails o ON o.id=r.mail_id WHERE o.workspace_id=? AND o.words=? AND o.queued_at>? AND o.id<>?", x.ws, m.S("words"), day, m.I("id")); n+int64(len(to)) > mostSame {
			return userErr("The same text went to %d people within a day. This is not a program for mass mail.", n)
		}
	}
	const cold = "SELECT COUNT(DISTINCT r.email) FROM rcpts r JOIN mails o ON o.id=r.mail_id WHERE o.workspace_id=?1 AND o.queued_at>?2 AND NOT EXISTS(SELECT 1 FROM mails i WHERE i.workspace_id=?1 AND i.way='in' AND i.from_email=r.email)"
	if n := x.Int(cold, x.ws, day); n >= mostCold {
		for _, e := range to {
			if x.Int("SELECT COUNT(*) FROM mails WHERE workspace_id=? AND way='in' AND from_email=?", x.ws, e) == 0 {
				return userErr("%d people who never wrote to you got mail within a day. This is not a program for mass mail.", n)
			}
		}
	}
	return nil
}

// questions are the reasons why a person has to say yes first.
func (x *act) questions(box, m Row, by author) ([]string, error) {
	why := []string{}
	add := func(f string, a ...any) { why = append(why, fmt.Sprintf(f, a...)) }
	if by.model {
		add("The language model wrote it.")
	}
	mine := []string{}
	// domains to compare with: the own ones, and those whose mail was proven
	rs, err := x.All("SELECT name d FROM domains WHERE workspace_id=?1 UNION SELECT DISTINCT substr(from_email,instr(from_email,'@')+1) d FROM mails WHERE workspace_id=?1 AND way='in' AND verdict='proven' LIMIT 2000", x.ws)
	if err != nil {
		return nil, err
	}
	for _, r := range rs {
		mine = append(mine, r.S("d"))
	}
	for _, e := range everyone(m) {
		if box.B("ask_new") && !known(x, box.I("id"), e) {
			add("%s is new to this inbox.", e)
			if k := letter.Lookalike(letter.Host(e), mine); k != "" {
				add("The domain %s looks like %s but is another one.", letter.Readable(letter.Host(e)), letter.Readable(k))
			}
		}
	}
	if n := x.Int("SELECT COUNT(*) FROM parts WHERE mail_id=?", m.I("id")); n > 0 && box.B("ask_files") {
		if n == 1 {
			add("It carries a file.")
		} else {
			add("It carries %d files.", n)
		}
	}
	all := m.S("subject") + "\n" + m.S("body")
	if lim := box.I("ask_over"); lim > 0 {
		top, say := int64(0), ""
		for _, f := range letter.Read(all, nil) {
			if f.Kind != "amount" {
				continue
			}
			c, _, _ := letter.Cents(strings.Fields(f.Value)[0])
			if f.Doubt != "" {
				c = max(c, c/1000)
			}
			if c > top {
				top, say = c, f.Text
			}
		}
		if top > lim {
			add("It names %s. The limit is %d.%02d.", say, lim/100, lim%100)
		}
	}
	low := " " + strings.Join(strings.FieldsFunc(strings.ToLower(all), func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsNumber(r) }), " ") + " "
	for w := range strings.SplitSeq(box.S("ask_words"), ",") {
		k := strings.Join(strings.FieldsFunc(strings.ToLower(w), func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsNumber(r) }), " ")
		if k != "" && strings.Contains(low, " "+k+" ") {
			add("It holds the word “%s”.", strings.TrimSpace(w))
		}
	}
	if n := x.Int("SELECT COUNT(*) FROM mails WHERE inbox_id=? AND way='out' AND queued_at>? AND id<>?", box.I("id"), x.s.now()-86400, m.I("id")); n >= box.I("per_day") {
		add("This inbox has sent %d messages within a day. The limit is %d.", n, box.I("per_day"))
	}
	if a := m.I("answers_id"); a > 0 {
		in, err := x.One("SELECT * FROM mails WHERE inbox_id=? AND id=? AND way='in'", box.I("id"), a)
		if err != nil {
			return nil, err
		}
		if in.S("auto") != "" {
			add("It answers an automatic message. Two programs could go on for ever.")
		}
		if in.S("verdict") == "forged" {
			add("It answers a message whose sender is probably forged.")
		}
	}
	if m.I("hops") >= mostHops {
		add("Programs have answered each other %d times in a row.", m.I("hops"))
	}
	if n := x.Int("SELECT COUNT(*) FROM mails WHERE thread_id=? AND way='out' AND source IN ('api','model') AND queued_at>? AND decided_by=0 AND id<>?", m.I("thread_id"), x.s.now()-3600, m.I("id")); n >= mostHour {
		add("This program has written %d messages in this conversation within an hour.", n)
	}
	return why, nil
}

// mayDecide tells whether a person can say yes for an inbox: managers, owners, and the editor who looks after it.
func mayDecide(role string, uid int64, box Row) bool {
	return chief(role) || role == "editor" && box.I("owner_id") == uid
}

// submit checks a draft against the rules and queues it or puts it before a person.
func (x *act) submit(m Row, by author) (Row, error) {
	if m.S("status") != "draft" {
		return nil, userErr("This message is not a draft any more.")
	}
	box, err := load(x, "inboxes", x.ws, m.I("inbox_id"))
	if err != nil {
		return nil, err
	}
	if err := x.refusal(box, m); err != nil {
		return nil, err
	}
	if err := x.wayOut(box); err != nil {
		return nil, err
	}
	why, err := x.questions(box, m, by)
	if err != nil {
		return nil, err
	}
	if !by.program && !by.model && mayDecide(role(x, x.ws, by.uid), by.uid, box) {
		why = nil // the person who writes is the one who may say yes
	}
	if len(why) > 0 {
		if err := x.Run("UPDATE mails SET status='asked',reasons=?,rev=rev+1 WHERE id=?", jsonOf(why), m.I("id")); err != nil {
			return nil, err
		}
		title := fmt.Sprintf("%s wants to write to %s", line(by.name, 60), line(strings.Join(everyone(m), ", "), 80))
		x.notify(box.I("owner_id"), title, fmt.Sprintf("/app/mail/%d", m.I("id")))
		if err := x.happen(x.ws, box.I("id"), m.I("id"), m.I("thread_id"), "message.asked"); err != nil {
			return nil, err
		}
	} else if err := x.queue(box, m); err != nil {
		return nil, err
	}
	return x.One("SELECT * FROM mails WHERE id=?", m.I("id"))
}

// wayOut makes sure that there is a server to send with, or that nothing is meant to leave.
func (x *act) wayOut(box Row) error {
	p, err := x.sending()
	if err != nil || p.B("test") || box.B("test") || practice(letter.Host(box.S("address"))) {
		return err
	}
	if p.S("host") == "" {
		return userErr("No sending server is set. A manager can enter one under Sending, or switch on test mode.")
	}
	if x.Int("SELECT proven FROM domains WHERE id=?", box.I("domain_id")) == 0 {
		return userErr("The domain of this inbox is not proven yet.")
	}
	return nil
}

// queue builds the message as it will be sent. What a person said yes to is what leaves, also on a second try.
func (x *act) queue(box, m Row) error {
	fs, err := x.All("SELECT * FROM parts WHERE mail_id=? ORDER BY n", m.I("id"))
	if err != nil {
		return err
	}
	o := letter.Out{From: letter.Addr{Name: box.S("name"), Email: box.S("address")}, To: addrsOf(m.S("to_json")), Cc: addrsOf(m.S("cc_json")), Subject: m.S("subject"), Text: m.S("body"), HTML: m.S("html"), MessageID: m.S("msgid"), ReplyTo: m.S("answers"), References: listOf(m.S("refs")), Date: time.Unix(x.s.now(), 0).UTC(), Hops: int(m.I("hops")), Program: m.S("source") != "hand"}
	for _, f := range fs {
		o.Files = append(o.Files, letter.File{Name: f.S("name"), Type: f.S("type"), Data: []byte(f.S("data"))})
	}
	raw := o.Build()
	if int64(len(raw)) > x.s.cfg.Max {
		return userErr("The message is larger than %d MB.", x.s.cfg.Max>>20)
	}
	d, err := x.One("SELECT * FROM domains WHERE id=?", box.I("domain_id"))
	if err != nil {
		return err
	}
	if raw, err = proof.Sign(raw, d.S("name"), d.S("selector"), x.s.a.Open(d.S("private")), time.Unix(x.s.now(), 0)); err != nil {
		return err
	}
	if err := x.Run("INSERT INTO raws(mail_id,data) VALUES(?,?) ON CONFLICT(mail_id) DO UPDATE SET data=excluded.data", m.I("id"), raw); err != nil {
		return err
	}
	for _, e := range everyone(m) {
		if _, err := x.Insert("rcpts", Row{"mail_id": m.I("id"), "workspace_id": x.ws, "email": e, "token": platform.Token(10), "next_at": x.s.now()}); err != nil {
			return err
		}
	}
	return x.Run("UPDATE mails SET status='queued',queued_at=?,size=?,written_at=?,rev=rev+1 WHERE id=?", x.s.now(), len(raw), x.s.now(), m.I("id"))
}

// decide is a person's yes or no. rev is the version the person has seen.
func (x *act) decide(id, rev int64, yes bool, why string) error {
	m, err := load(x, "mails", x.ws, id)
	if err != nil {
		return err
	}
	if m.S("status") != "asked" {
		return userErr("Somebody has decided about this message already, or it was taken back.")
	}
	if m.I("rev") != rev {
		return userErr("The message has changed since you opened it. Please read it again.")
	}
	box, err := load(x, "inboxes", x.ws, m.I("inbox_id"))
	if err != nil {
		return err
	}
	if !mayDecide(role(x, x.ws, x.uid), x.uid, box) {
		return platform.ErrForbidden
	}
	if err := x.Run("UPDATE mails SET decided_by=?,decided_at=?,decided_why=? WHERE id=?", x.uid, x.s.now(), line(why, 300), id); err != nil {
		return err
	}
	if !yes {
		if err := x.Run("UPDATE mails SET status='refused',rev=rev+1 WHERE id=?", id); err != nil {
			return err
		}
		return x.happen(x.ws, box.I("id"), id, m.I("thread_id"), "message.refused")
	}
	if err := x.refusal(box, m); err != nil {
		return err
	}
	if err := x.wayOut(box); err != nil {
		return err
	}
	if err := x.queue(box, m); err != nil {
		return err
	}
	return x.happen(x.ws, box.I("id"), id, m.I("thread_id"), "message.approved")
}

// settle notes what became of a mail for one receiver and works out the state of the whole message.
func (x *act) settle(r Row, status string, code int, say string, next int64) error {
	done := int64(0)
	if status != "waiting" && status != "sending" {
		done = x.s.now()
	}
	if err := x.Run("UPDATE rcpts SET status=?,code=?,say=?,next_at=?,done_at=? WHERE id=?", status, code, say, next, done, r.I("id")); err != nil {
		return err
	}
	m, err := x.One("SELECT * FROM mails WHERE id=?", r.I("mail_id"))
	if err != nil || m == nil {
		return err
	}
	rs, err := x.All("SELECT status FROM rcpts WHERE mail_id=?", m.I("id"))
	if err != nil {
		return err
	}
	n := map[string]int{}
	for _, v := range rs {
		n[v.S("status")]++
	}
	all, now := len(rs), "partly"
	switch {
	case n["waiting"]+n["sending"] > 0:
		now = "queued"
	case n["unknown"] > 0:
		now = "unknown"
	case n["test"] == all:
		now = "test"
	case n["sent"]+n["test"] == all:
		now = "sent"
	case n["stopped"] == all:
		now = "stopped"
	case n["bounced"] > 0 && n["sent"]+n["test"] == 0:
		now = "bounced"
	case n["sent"]+n["test"] == 0:
		now = "failed"
	}
	if now == m.S("status") {
		return nil
	}
	if err := x.Run("UPDATE mails SET status=? WHERE id=?", now, m.I("id")); err != nil || now == "queued" {
		return err
	}
	if now == "unknown" || now == "failed" || now == "bounced" || now == "partly" {
		word := map[string]string{"unknown": "Please check: a mail may or may not have arrived", "failed": "A mail could not be delivered", "bounced": "A mail came back", "partly": "A mail did not reach everybody"}[now]
		x.notify(x.Int("SELECT owner_id FROM inboxes WHERE id=?", m.I("inbox_id")), word+": "+line(m.S("subject"), 80), fmt.Sprintf("/app/mail/%d", m.I("id")))
	}
	return x.happen(m.I("workspace_id"), m.I("inbox_id"), m.I("id"), m.I("thread_id"), "message."+now)
}

// sendOne takes the next waiting mail for one receiver. It tells whether there was something to do.
func (s *service) sendOne() bool {
	r, err := s.db.One("SELECT r.*, m.inbox_id FROM rcpts r JOIN mails m ON m.id=r.mail_id JOIN workspaces w ON w.id=r.workspace_id AND w.status='active' WHERE r.status='waiting' AND r.next_at<=? ORDER BY r.next_at,r.id LIMIT 1", s.now())
	if err != nil || r == nil {
		oops("looking for mail to send", err)
		return false
	}
	ws, id := r.I("workspace_id"), r.I("id")
	var p, box Row
	var raw []byte
	how := ""
	err = s.change(ws, 0, func(x *act) error {
		// the first worker that changes the record has it
		n, err := x.Changed("UPDATE rcpts SET status='sending',tries=tries+1 WHERE id=? AND status='waiting' AND next_at<=?", id, s.now())
		if err != nil || n == 0 {
			return err
		}
		if box, err = x.One("SELECT i.*, d.name AS domain FROM inboxes i JOIN domains d ON d.id=i.domain_id WHERE i.id=?", r.I("inbox_id")); err != nil {
			return err
		}
		if p, err = x.sending(); err != nil {
			return err
		}
		switch {
		case ended(box, s.now()):
			return x.settle(r, "stopped", 0, "The inbox ended before the mail left.", 0)
		case box.S("status") == "paused":
			return x.Run("UPDATE rcpts SET status='waiting',tries=tries-1,next_at=?,say='Waits, because the inbox is paused.' WHERE id=?", s.now()+60, id)
		case x.Int("SELECT COUNT(*) FROM suppressions WHERE workspace_id=? AND address=?", ws, r.S("email")) > 0:
			return x.settle(r, "failed", 0, "The address is on the list “Blocked receivers”.", 0)
		}
		near, err := x.One("SELECT i.id FROM inboxes i JOIN domains d ON d.id=i.domain_id AND d.proven=1 WHERE i.workspace_id=? AND (i.address=? OR i.address=?)", ws, r.S("email"), untag(r.S("email")))
		if err != nil {
			return err
		}
		switch {
		case near != nil:
			how = "near"
		case p.B("test") || box.B("test") || practice(box.S("domain")):
			return x.settle(r, "test", 0, "Test mode: the mail did not leave.", 0)
		case practice(letter.Host(r.S("email"))):
			return x.settle(r, "test", 0, "Names that end in .test do not exist, so the mail did not leave.", 0)
		default:
			how = "far"
		}
		d, err := x.One("SELECT data FROM raws WHERE mail_id=?", r.I("mail_id"))
		raw = []byte(d.S("data"))
		return err
	})
	if err != nil {
		oops("preparing mail", err)
		return false
	}
	switch how {
	case "near":
		_, err := s.arrive(arrival{raw: append([]byte("Return-Path: <back-"+r.S("token")+"@"+box.S("domain")+">\r\n"), raw...), to: r.S("email"), from: box.S("address"), source: "local", proof: proof.Report{Checked: true, Verdict: "proven", Policy: "none", Say: "The message comes from another inbox of this workspace."}})
		st, code, say := "sent", 250, "Delivered inside of this program."
		var no smtpd.Reply
		if errors.As(err, &no) {
			st, code, say = "failed", no.Code, no.Text
		} else if err != nil {
			st, code, say = "unknown", 0, "Something went wrong here while the mail was handed over."
			oops("local mail", err)
		}
		oops("noting local mail", s.change(ws, 0, func(x *act) error { return x.settle(r, st, code, say, 0) }))
	case "far":
		st, code, say := s.hand(s.bg, p, "back-"+r.S("token")+"@"+box.S("domain"), r.S("email"), raw)
		oops("noting sent mail", s.change(ws, 0, func(x *act) error {
			now, err := x.One("SELECT * FROM rcpts WHERE id=?", id)
			if err != nil || now == nil {
				return err
			}
			if st == "again" {
				if k := int(now.I("tries")) - 1; k < len(s.again) {
					return x.settle(r, "waiting", code, say, s.now()+int64(s.again[k]/time.Second))
				}
				st, say = "failed", say+" Given up after "+now.S("tries")+" tries."
			}
			if err := x.settle(r, st, code, say, 0); err != nil {
				return err
			}
			if st == "failed" && strings.HasPrefix(say, "5.1.") {
				return x.suppress(ws, r.S("email"), "Refused: "+line(say, 200))
			}
			return nil
		}))
	}
	return true
}

func untag(e string) string {
	l, d, _ := strings.Cut(e, "@")
	l, _, _ = strings.Cut(l, "+")
	return l + "@" + d
}

// loginAuth is an old way to sign in that some providers still ask for.
type loginAuth struct{ user, pass string }

func (l loginAuth) Start(i *smtp.ServerInfo) (string, []byte, error) {
	if !i.TLS {
		return "", nil, errors.New("no encryption")
	}
	return "LOGIN", nil, nil
}

func (l loginAuth) Next(from []byte, more bool) ([]byte, error) {
	if !more {
		return nil, nil
	}
	if strings.Contains(strings.ToLower(string(from)), "user") {
		return []byte(l.user), nil
	}
	return []byte(l.pass), nil
}

// hand gives one mail to the sending server. The answer is sent, failed, again or unknown. It is unknown when the whole
// message was handed over and no answer came: then nobody but a person may try again.
func (s *service) hand(bg context.Context, p Row, from, to string, raw []byte) (state string, code int, say string) {
	c, state, code, say := s.dial(bg, p)
	if c == nil {
		return state, code, say
	}
	defer func() { _ = c.Close() }()
	judge := func(err error, text string) (string, int, string) {
		var t *textproto.Error
		if !errors.As(err, &t) {
			return "again", 0, "The connection broke before the mail was handed over."
		}
		st := "again"
		if t.Code/100 == 5 {
			st = "failed"
		}
		if m := line(t.Msg, 200); m != "" {
			text = m
		}
		return st, t.Code, text
	}
	if err := c.Mail(from); err != nil {
		return judge(err, "The server refused the sender.")
	}
	if err := c.Rcpt(to); err != nil {
		return judge(err, "The server refused the receiver.")
	}
	w, err := c.Data()
	if err != nil {
		return judge(err, "The server refused the message.")
	}
	if _, err := w.Write(raw); err != nil {
		return "again", 0, "The connection broke before the mail was handed over."
	}
	if err := w.Close(); err != nil {
		var t *textproto.Error
		if errors.As(err, &t) {
			return judge(err, "The server refused the message.")
		}
		return "unknown", 0, "The mail was handed over, but the server did not answer. It may have arrived."
	}
	_ = c.Quit()
	return "sent", 250, "The sending server took the mail."
}

func (s *service) dial(bg context.Context, p Row) (c *smtp.Client, state string, code int, say string) {
	host := p.S("host")
	no := func(f string, a ...any) (*smtp.Client, string, int, string) {
		return nil, "again", 0, fmt.Sprintf(f, a...)
	}
	if reserved(host) && s.cfg.DNS == "" {
		return no("The name of the sending server is reserved for examples. No such server exists.")
	}
	conn, err := agent.Dialer(s.a.Cfg.AllowPrivateNet, 15*time.Second).DialContext(bg, "tcp", net.JoinHostPort(host, strconv.FormatInt(p.I("port"), 10)))
	if agent.IsPrivate(err) {
		return no("The sending server has a private address, and this installation does not allow that.")
	}
	if err != nil {
		return no("The sending server could not be reached.")
	}
	_ = conn.SetDeadline(time.Now().Add(3 * time.Minute))
	conf := &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}
	if p.S("safety") == "tls" {
		conn = tls.Client(conn, conf)
	}
	c, err = smtp.NewClient(conn, host)
	if err != nil {
		_ = conn.Close()
		return no("The sending server did not greet as expected.")
	}
	end := func(f string, a ...any) (*smtp.Client, string, int, string) {
		_ = c.Close()
		return no(f, a...)
	}
	if err := c.Hello(s.cfg.Name); err != nil {
		return end("The sending server did not accept our greeting.")
	}
	if p.S("safety") == "starttls" {
		if ok, _ := c.Extension("STARTTLS"); !ok {
			return end("The sending server offers no encryption. Nothing was sent.")
		}
		if err := c.StartTLS(conf); err != nil {
			return end("No encrypted connection could be made. The certificate may be wrong.")
		}
	}
	if u := p.S("user"); u != "" {
		_, how := c.Extension("AUTH")
		var a smtp.Auth = smtp.PlainAuth("", u, s.a.Open(p.S("pass")), host)
		if !strings.Contains(" "+strings.ToUpper(how)+" ", " PLAIN ") && strings.Contains(strings.ToUpper(how), "LOGIN") {
			a = loginAuth{u, s.a.Open(p.S("pass"))}
		}
		if err := c.Auth(a); err != nil {
			return end("The sending server did not accept the user name and password.")
		}
	}
	return c, "", 0, ""
}
