package app

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/imranbru99/agentmail-alternative-source-code/internal/letter"
	"github.com/imranbru99/agentmail-alternative-source-code/internal/platform"
)

// limits are the rules of a new inbox. A manager sets them for the workspace; a program can only make them tighter.
type limits struct {
	AskNew   bool   `json:"ask_new"`
	AskFiles bool   `json:"ask_files"`
	AskOver  int64  `json:"ask_over"` // cents, 0 is off
	AskWords string `json:"ask_words"`
	PerDay   int64  `json:"per_day"`
	KeepDays int64  `json:"keep_days"` // 0 keeps for ever
	MostDays int64  `json:"most_days"` // longest life of an inbox made by a program, 0 is no limit
}

func limitsOf(p Row) limits {
	l := limits{AskNew: true, AskFiles: true, AskWords: "contract, bank account, password", PerDay: 20, KeepDays: 90}
	_ = json.Unmarshal([]byte(p.S("limits")), &l)
	return l
}

func (l limits) Row() Row {
	b := func(v bool) int64 {
		if v {
			return 1
		}
		return 0
	}
	return Row{"ask_new": b(l.AskNew), "ask_files": b(l.AskFiles), "ask_over": l.AskOver, "ask_words": l.AskWords, "per_day": l.PerDay, "keep_days": l.KeepDays}
}

// Shown adds what forms show.
func (l limits) Shown() Row {
	r := l.Row()
	r["over"] = plainCents(l.AskOver)
	return r
}

func plainCents(n int64) string {
	if n == 0 {
		return ""
	}
	return fmt.Sprintf("%d.%02d", n/100, n%100)
}

func words(s string) string {
	out := []string{}
	for w := range strings.SplitSeq(strings.ReplaceAll(s, "\n", ","), ",") {
		if w = line(w, 60); w != "" && len(out) < 40 && !slices.Contains(out, w) {
			out = append(out, w)
		}
	}
	return strings.Join(out, ", ")
}

// partnersOf reads a list of addresses and domains (@example.org), one per line.
func partnersOf(s string) (string, error) {
	out := []string{}
	for _, p := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ';' || r == '\n' || r == '\r' || r == ' ' }) {
		v, ok := "", false
		if strings.HasPrefix(p, "@") {
			v, ok = letter.Domain(p[1:])
			v = "@" + v
		} else {
			v, ok = letter.Normal(p)
		}
		if !ok {
			return "", userErr("“%s” is neither an address nor a domain like @example.org.", line(p, 60))
		}
		if !slices.Contains(out, v) {
			out = append(out, v)
		}
	}
	if len(out) > 500 {
		return "", userErr("The list can hold 500 lines.")
	}
	return strings.Join(out, "\n"), nil
}

var boxName = regexp.MustCompile(`^[a-z0-9]([a-z0-9._-]{0,38}[a-z0-9])?$`)

type newBox struct {
	Local, Domain, Name, Purpose, Who, Partners, Idem string
	Owner, Ends, Room                                 int64
	Test                                              bool
	Limits                                            limits
}

// room is the number of inboxes that the plan allows at the same time, or -1.
func (s *service) room(w Row) int64 {
	if lim, ok := s.a.PlanOf(w).Limits["inboxes"]; ok {
		return lim
	}
	return -1
}

func (x *act) create(n newBox, by author, most int64) (Row, bool, error) {
	if n.Idem != "" {
		if old, err := x.One("SELECT * FROM inboxes WHERE workspace_id=? AND key_id=? AND idem=?", x.ws, by.key, n.Idem); old != nil || err != nil {
			return old, true, err
		}
	}
	if n.Room >= 0 && x.Int("SELECT COUNT(*) FROM inboxes WHERE workspace_id=? AND status<>'ended'", x.ws) >= n.Room {
		return nil, false, userErr("Your plan includes %d inboxes that are in use at the same time. End one or upgrade.", n.Room)
	}
	d, err := x.One("SELECT * FROM domains WHERE workspace_id=? AND (name=? OR ?='') ORDER BY proven DESC,id LIMIT 1", x.ws, n.Domain, n.Domain)
	if err != nil {
		return nil, false, err
	}
	if d == nil {
		return nil, false, userErr("This domain is not set up in this workspace.")
	}
	n.Purpose = line(n.Purpose, 200)
	if n.Purpose == "" {
		return nil, false, userErr("Say in a few words what the inbox is for.")
	}
	n.Local = strings.ToLower(strings.TrimSpace(n.Local))
	if n.Local == "" {
		n.Local = "box-" + platform.Token(5)
	}
	if !boxName.MatchString(n.Local) || strings.Contains(n.Local, "..") || strings.HasPrefix(n.Local, "back-") {
		return nil, false, userErr("The name before the @ can have up to 40 small letters, digits, dots and dashes. It may not begin with “back-”.")
	}
	addr := n.Local + "@" + d.S("name")
	if x.Int("SELECT COUNT(*) FROM inboxes WHERE workspace_id=? AND address=?", x.ws, addr) > 0 {
		return nil, false, userErr("There is an inbox %s already. An address that has ended stays taken until the inbox is deleted.", addr)
	}
	if by.program && slices.Contains([]string{"postmaster", "abuse", "admin", "administrator", "webmaster", "hostmaster", "root", "security", "ssladmin"}, n.Local) {
		return nil, false, userErr("Programs cannot take this address. It has a special meaning.")
	}
	if most > 0 && x.Int("SELECT COUNT(*) FROM inboxes WHERE key_id=? AND status<>'ended'", by.key) >= most {
		return nil, false, userErr("This key may have %d inboxes at the same time.", most)
	}
	if n.Who == "" {
		n.Who = "anyone"
	}
	if n.Who != "anyone" && n.Who != "listed" {
		return nil, false, userErr("“who” is anyone or listed.")
	}
	if n.Partners, err = partnersOf(n.Partners); err != nil {
		return nil, false, err
	}
	if n.Ends > 0 && n.Ends <= x.s.now() {
		return nil, false, userErr("The end lies in the past.")
	}
	if role(x, x.ws, n.Owner) == "" {
		n.Owner = by.uid
	}
	r := n.Limits.Row()
	for k, v := range (Row{"workspace_id": x.ws, "domain_id": d.I("id"), "address": addr, "name": line(n.Name, 80), "purpose": n.Purpose, "owner_id": n.Owner, "who": n.Who, "partners": n.Partners, "ends_at": n.Ends, "key_id": by.key, "made_by": by.name, "idem": n.Idem, "created_at": x.s.now()}) {
		r[k] = v
	}
	if n.Test {
		r["test"] = 1
	}
	id, err := x.Insert("inboxes", r)
	if err != nil {
		return nil, false, err
	}
	b, err := x.One("SELECT * FROM inboxes WHERE id=?", id)
	return b, false, err
}

// end closes an inbox. Mail that waits is not sent any more. What is stored stays until its time is over.
func (x *act) end(b Row) error {
	if b.S("status") == "ended" {
		return nil
	}
	if err := x.Run("UPDATE inboxes SET status='ended',rev=rev+1,ends_at=CASE WHEN ends_at=0 OR ends_at>?1 THEN ?1 ELSE ends_at END WHERE id=?2", x.s.now(), b.I("id")); err != nil {
		return err
	}
	rs, err := x.All("SELECT r.* FROM rcpts r JOIN mails m ON m.id=r.mail_id WHERE m.inbox_id=? AND r.status='waiting'", b.I("id"))
	if err != nil {
		return err
	}
	for _, r := range rs {
		if err := x.settle(r, "stopped", 0, "The inbox ended before the mail left.", 0); err != nil {
			return err
		}
	}
	if err := x.Run("UPDATE mails SET status='stopped',rev=rev+1 WHERE inbox_id=? AND status IN ('asked','draft')", b.I("id")); err != nil {
		return err
	}
	return x.happen(b.I("workspace_id"), b.I("id"), 0, 0, "inbox.ended")
}

// tick ends inboxes whose time is over and deletes what is older than its rule allows.
func (s *service) tick() {
	now := s.now()
	bs, err := s.db.All("SELECT * FROM inboxes WHERE status<>'ended' AND ends_at>0 AND ends_at<=? LIMIT 200", now)
	oops("ending inboxes", err)
	for _, b := range bs {
		oops("ending an inbox", s.change(b.I("workspace_id"), 0, func(x *act) error { return x.end(b) }))
	}
	for range 20 {
		n, err := s.db.Changed("DELETE FROM mails WHERE id IN (SELECT m.id FROM mails m JOIN inboxes i ON i.id=m.inbox_id WHERE i.keep_days>0 AND m.created_at<?-i.keep_days*86400 AND m.status NOT IN ('asked','queued') LIMIT 500)", now)
		oops("deleting old mail", err)
		if n < 500 {
			break
		}
	}
	for _, q := range []string{"DELETE FROM threads WHERE id IN (SELECT t.id FROM threads t WHERE t.last_at<? AND NOT EXISTS(SELECT 1 FROM mails m WHERE m.thread_id=t.id))", "DELETE FROM hook_sends WHERE status IN ('done','lost') AND done_at<?", "DELETE FROM happenings WHERE created_at<? AND NOT EXISTS(SELECT 1 FROM hook_sends d WHERE d.happening_id=happenings.id)", "DELETE FROM turned WHERE last_at<?"} {
		_, err := s.db.Exec(q, now-30*86400)
		oops("tidying", err)
	}
}

func readerOf(r Row) (letter.Reader, error) {
	out := letter.Reader{Label: r.S("name")}
	if r.S("how") == "pattern" {
		p, err := regexp.Compile(r.S("mark"))
		if err != nil || p.MatchString("") {
			return out, userErr("The pattern cannot be used. It has to be a regular expression in Go's syntax that does not match an empty text.")
		}
		out.Pattern = p
		return out, nil
	}
	if out.After = strings.TrimSpace(r.S("mark")); len(out.After) < 2 {
		return out, userErr("Enter at least two characters.")
	}
	return out, nil
}

func (s *service) modules() error {
	if err := s.a.AddResource(&platform.Resource{Key: "suppressions", Title: "Blocked receivers", Singular: "address", Icon: "shield", Write: "manager",
		Desc: "Addresses that get no mail from this workspace. The program adds addresses that do not exist or whose mail came back for good.",
		Fields: []platform.Field{
			{Name: "address", Label: "Address", Type: "text", Required: true, List: true},
			{Name: "reason", Label: "Reason", Type: "text", List: true},
		},
		Check: func(c *ctx, r Row) error {
			e, ok := letter.Normal(r.S("address"))
			if !ok {
				return userErr("This is not an address.")
			}
			r["address"], r["reason"] = e, line(r.S("reason"), 300)
			if s.a.DB.Int("SELECT COUNT(*) FROM suppressions WHERE workspace_id=? AND address=? AND id<>?", c.WSID(), e, r.I("id")) > 0 {
				return userErr("The address is on the list already.")
			}
			return nil
		}}); err != nil {
		return err
	}
	return s.a.AddResource(&platform.Resource{Key: "readers", Title: "Reading rules", Singular: "reading rule", Icon: "search", Write: "manager",
		Desc: "Own values to pick out of arriving mail, besides codes, amounts, dates and order numbers. A rule applies to mail that arrives after it was made.",
		Fields: []platform.Field{
			{Name: "name", Label: "Name of the value", Type: "text", Required: true, List: true, Help: "For example: Delivery time"},
			{Name: "how", Label: "How to find it", Type: "select", Options: []string{"behind", "pattern"}, Default: "behind", List: true, Help: "Behind: the rest of the line behind some words. Pattern: a regular expression; its first group is the value."},
			{Name: "mark", Label: "Words or pattern", Type: "text", Required: true, List: true, Help: "For example: Delivery time:"},
		},
		Check: func(_ *ctx, r Row) error {
			r["name"] = line(r.S("name"), 60)
			_, err := readerOf(r)
			return err
		}})
}

// once and show hand a secret to the page that follows, for one look.
func (s *service) show(c *ctx, to, what, secret string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.secrets == nil {
		s.secrets = map[int64][3]string{}
	}
	s.secrets[c.UID()] = [3]string{what, secret, strconv.FormatInt(time.Now().Unix()+120, 10)}
	return c.Go(to, "")
}

func (s *service) once(c *ctx) Row {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.secrets[c.UID()]
	delete(s.secrets, c.UID())
	if end, _ := strconv.ParseInt(v[2], 10, 64); !ok || end < time.Now().Unix() {
		return nil
	}
	return Row{"what": v[0], "secret": v[1]}
}

func (s *service) formLimits(c *ctx) (limits, error) {
	num := func(k, what string, lo, hi int64) (int64, error) {
		n, err := strconv.ParseInt(c.F(k), 10, 64)
		if err != nil || n < lo || n > hi {
			return 0, userErr("%s has to be a number from %d to %d.", what, lo, hi)
		}
		return n, nil
	}
	l := limits{AskNew: c.F("ask_new") == "1", AskFiles: c.F("ask_files") == "1", AskWords: words(c.F("ask_words"))}
	if v := c.F("ask_over"); v != "" {
		f, err := strconv.ParseFloat(v, 64)
		if err != nil || !(f >= 0 && f < 1e10) {
			return l, userErr("The amount has to be a number.")
		}
		l.AskOver = int64(f*100 + .5)
	}
	var err error
	if l.PerDay, err = num("per_day", "Messages a day", 0, 1000); err != nil {
		return l, err
	}
	l.KeepDays, err = num("keep_days", "Days to keep mail", 0, 3650)
	return l, err
}

func dayEnd(v string) (int64, error) {
	if v == "" {
		return 0, nil
	}
	t, err := time.Parse("2006-01-02", v)
	if err != nil {
		return 0, userErr("The last day is not a date.")
	}
	return t.Unix() + 86400, nil
}

func (s *service) boxRoutes() {
	a := s.a
	a.Member("GET /app/inboxes", "viewer", func(c *ctx) error {
		rs, err := s.boxes(c.WSID(), c.F("all") == "1")
		if err != nil {
			return err
		}
		return c.Render("inboxes", Row{"Title": "Inboxes", "Rows": rs, "All": c.F("all") == "1", "Ended": s.db.Int("SELECT COUNT(*) FROM inboxes WHERE workspace_id=? AND status='ended'", c.WSID()), "Write": c.Can("editor")})
	})
	form := func(c *ctx, title string, b Row) error {
		ds, err := s.db.All("SELECT id,name,proven FROM domains WHERE workspace_id=? ORDER BY proven DESC,id", c.WSID())
		if err != nil {
			return err
		}
		return c.Render("inboxform", Row{"Title": title, "Box": b, "Domains": ds, "People": s.people(c.WSID())})
	}
	a.Member("GET /app/inboxes/write", "editor", func(c *ctx) error {
		p, err := sending(s.db, c.WSID())
		if err != nil {
			return err
		}
		b := limitsOf(p).Shown()
		b["owner_id"], b["who"] = c.UID(), "anyone"
		return form(c, "New inbox", b)
	})
	a.Member("POST /app/inboxes", "editor", func(c *ctx) error {
		l, err := s.formLimits(c)
		if err != nil {
			return err
		}
		if !c.Can("manager") { // editors take over the rules of the workspace
			p, err := sending(s.db, c.WSID())
			if err != nil {
				return err
			}
			l = limitsOf(p)
		}
		ends, err := dayEnd(c.F("ends"))
		if err != nil {
			return err
		}
		var b Row
		if err := s.do(c, func(x *act) error {
			var err error
			b, _, err = x.create(newBox{Local: c.F("local"), Domain: c.F("domain"), Name: c.F("name"), Purpose: c.F("purpose"), Who: c.F("who"), Partners: c.F("partners"), Owner: Row{"n": c.F("owner")}.I("n"), Ends: ends, Test: c.F("test") == "1", Room: s.room(c.WS), Limits: l}, author{uid: c.UID(), name: c.User.S("name")}, 0)
			return err
		}); err != nil {
			return err
		}
		c.Audit("inbox.create", b.S("address"))
		return c.Go("/app/inboxes/"+b.S("id"), "The inbox is ready.")
	})
	a.Member("GET /app/inboxes/{id}", "viewer", func(c *ctx) error {
		b, err := s.box(c.WSID(), c.ID("id"))
		if err != nil {
			return err
		}
		pg := max(1, Row{"n": c.F("page")}.I("n"))
		lab, args := "", []any{b.I("id")}
		if v := c.F("label"); v != "" {
			lab, args = " AND t.label=?", append(args, v)
		}
		ts, err := s.db.All(threadList+" WHERE t.inbox_id=?"+lab+" ORDER BY t.last_at DESC,t.id DESC LIMIT 26 OFFSET ?", append(args, (pg-1)*25)...)
		if err != nil {
			return err
		}
		more := len(ts) > 25
		if more {
			ts = ts[:25]
		}
		away, err := s.db.All("SELECT * FROM turned WHERE inbox_id=? ORDER BY last_at DESC LIMIT 8", b.I("id"))
		if err != nil {
			return err
		}
		p, err := sending(s.db, c.WSID())
		if err != nil {
			return err
		}
		return c.Render("inbox", Row{"Title": b.S("address"), "Box": b, "Threads": ts, "Turned": away, "Page": pg, "Prev": pg - 1, "Next": pg + 1, "More": more, "Label": c.F("label"), "Labels": labelsOf(p), "Write": c.Can("editor"), "Chief": c.Can("manager"), "Test": p.B("test") || b.B("test"), "Practice": practice(letter.Host(b.S("address"))),
			"Days": s.daily(b.I("id")), "Sum": s.sums(b.I("id")), "Uninvited": b.S("who") == "listed"})
	})
	a.Member("GET /app/inboxes/{id}/edit", "editor", func(c *ctx) error {
		b, err := s.box(c.WSID(), c.ID("id"))
		if err != nil {
			return err
		}
		if b.I("ends_at") > 0 {
			b["ends"] = time.Unix(b.I("ends_at")-86400, 0).UTC().Format("2006-01-02")
		}
		return form(c, "Change "+b.S("address"), b)
	})
	a.Member("POST /app/inboxes/{id}/edit", "editor", func(c *ctx) error {
		l, err := s.formLimits(c)
		if err != nil {
			return err
		}
		ends, err := dayEnd(c.F("ends"))
		if err != nil {
			return err
		}
		ps, err := partnersOf(c.F("partners"))
		if err != nil {
			return err
		}
		purpose, who := line(c.F("purpose"), 200), c.F("who")
		if purpose == "" || who != "anyone" && who != "listed" {
			return userErr("Say in a few words what the inbox is for.")
		}
		if err := s.do(c, func(x *act) error {
			b, err := load(x, "inboxes", x.ws, c.ID("id"))
			if err != nil {
				return err
			}
			if b.S("status") == "ended" {
				return userErr("This inbox has ended.")
			}
			if v := c.F("rev"); v != "" && v != b.S("rev") {
				return userErr("Somebody else has changed this inbox meanwhile. Please look at it again.")
			}
			if ends > 0 && ends <= s.now() {
				return userErr("The last day lies in the past. Use “End it” instead.")
			}
			if err := x.Run("UPDATE inboxes SET name=?,purpose=?,ends_at=?,rev=rev+1 WHERE id=?", line(c.F("name"), 80), purpose, ends, b.I("id")); err != nil {
				return err
			}
			if !c.Can("manager") { // the rules belong to managers
				return nil
			}
			o := Row{"n": c.F("owner")}.I("n")
			if role(x, x.ws, o) == "" {
				return userErr("The person who looks after it is not in this workspace.")
			}
			r := l.Row()
			return x.Run("UPDATE inboxes SET owner_id=?,who=?,partners=?,test=?,ask_new=?,ask_files=?,ask_over=?,ask_words=?,per_day=?,keep_days=? WHERE id=?", o, who, ps, c.F("test") == "1", r["ask_new"], r["ask_files"], r["ask_over"], r["ask_words"], r["per_day"], r["keep_days"], b.I("id"))
		}); err != nil {
			return err
		}
		c.Audit("inbox.update", c.R.PathValue("id"))
		return c.Go("/app/inboxes/"+c.R.PathValue("id"), "Saved.")
	})
	a.Member("POST /app/inboxes/{id}/{what}", "manager", func(c *ctx) error {
		what, to, say := c.R.PathValue("what"), "/app/inboxes/"+c.R.PathValue("id"), ""
		if err := s.do(c, func(x *act) error {
			b, err := load(x, "inboxes", x.ws, c.ID("id"))
			if err != nil {
				return err
			}
			if b.S("status") == "ended" && what != "delete" {
				return userErr("This inbox has ended.")
			}
			switch what {
			case "pause":
				say = "Paused. Other servers are asked to try again later."
				return x.Run("UPDATE inboxes SET status='paused',rev=rev+1 WHERE id=?", b.I("id"))
			case "start":
				say = "It takes and sends mail again."
				return x.Run("UPDATE inboxes SET status='on',rev=rev+1 WHERE id=?", b.I("id"))
			case "end":
				say = "The inbox has ended."
				return x.end(b)
			case "delete":
				if c.F("address") != b.S("address") {
					return userErr("Type the address of the inbox to delete it with all its mail.")
				}
				to, say = "/app/inboxes", "The inbox and all its mail are deleted."
				return x.Run("DELETE FROM inboxes WHERE id=?", b.I("id"))
			}
			return platform.ErrNotFound
		}); err != nil {
			return err
		}
		c.Audit("inbox."+what, c.R.PathValue("id"))
		return c.Go(to, say)
	})
	a.Member("GET /app/inboxes/{id}/mail.csv", "viewer", func(c *ctx) error {
		b, err := s.box(c.WSID(), c.ID("id"))
		if err != nil {
			return err
		}
		rs, err := s.db.All("SELECT * FROM mails WHERE inbox_id=? ORDER BY id LIMIT 50000", b.I("id"))
		if err != nil {
			return err
		}
		c.W.Header().Set("Content-Type", "text/csv; charset=utf-8")
		c.W.Header().Set("Content-Disposition", `attachment; filename="`+strings.SplitN(b.S("address"), "@", 2)[0]+`.csv"`)
		w := csv.NewWriter(c.W)
		_ = w.Write([]string{"id", "thread", "time", "direction", "status", "from", "to", "subject", "text", "sender check"})
		for _, m := range rs {
			_ = w.Write([]string{m.S("id"), m.S("thread_id"), time.Unix(m.I("created_at"), 0).UTC().Format(time.RFC3339), m.S("way"), m.S("status"), cell(letter.Addr{Name: m.S("from_name"), Email: m.S("from_email")}.String()), cell(list(addrsOf(m.S("to_json")))), cell(m.S("subject")), cell(m.S("new_text")), word(m.S("verdict"))})
		}
		w.Flush()
		return w.Error()
	})
	a.Member("GET /app/sending", "viewer", func(c *ctx) error {
		p, err := sending(s.db, c.WSID())
		if err != nil {
			return err
		}
		return c.Render("sending", Row{"Title": "Sending and rules", "P": p, "HasPass": p.S("pass") != "", "L": limitsOf(p), "Chief": c.Can("manager"), "Private": a.Cfg.AllowPrivateNet, "Labels": strings.Join(labelsOf(p), ", ")})
	})
	a.Member("POST /app/sending", "manager", func(c *ctx) error {
		host, port := strings.ToLower(c.F("host")), Row{"n": c.F("port")}.I("n")
		safety := c.F("safety")
		if host != "" && !regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]{0,200}[a-z0-9])?$`).MatchString(host) {
			return userErr("Enter the name of the server only, for example smtp.example.org.")
		}
		if safety != "starttls" && safety != "tls" && safety != "none" {
			return userErr("Choose how the connection is protected.")
		}
		if !a.Cfg.AllowPrivateNet {
			if !slices.Contains([]int64{25, 465, 587, 2465, 2525, 2587}, port) {
				return userErr("The port has to be 25, 465, 587, 2465, 2525 or 2587.")
			}
			if safety == "none" {
				return userErr("Mail and passwords do not leave without encryption.")
			}
		}
		if port < 1 || port > 65535 {
			return userErr("The port has to be a number up to 65535.")
		}
		if safety == "none" && c.F("user") != "" {
			return userErr("A password is only sent over an encrypted connection.")
		}
		if len(c.F("user")) > 300 || len(c.F("pass")) > 1000 {
			return userErr("The user name or password is too long.")
		}
		say := "Saved."
		if err := s.do(c, func(x *act) error {
			p, err := x.sending()
			if err != nil {
				return err
			}
			pass := p.S("pass")
			if c.F("pass") != "" {
				pass = a.Seal(c.F("pass"))
			} else if p.S("host") != host || p.I("port") != port || p.S("user") != c.F("user") || p.S("safety") != safety {
				if pass != "" {
					say = "Saved. The stored password was removed, because it belonged to another server or user."
				}
				pass = ""
			}
			test := c.F("test") == "1"
			if !test && host == "" {
				return userErr("Enter a sending server before you switch off test mode.")
			}
			return x.Run("INSERT INTO sending(workspace_id,host,port,user,pass,safety,test,limits,labels,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?) ON CONFLICT(workspace_id) DO UPDATE SET host=excluded.host,port=excluded.port,user=excluded.user,pass=excluded.pass,safety=excluded.safety,test=excluded.test,updated_at=excluded.updated_at", x.ws, host, port, c.F("user"), pass, safety, test, p.S("limits"), p.S("labels"), s.now())
		}); err != nil {
			return err
		}
		c.Audit("sending.update", host)
		return c.Go("/app/sending", say)
	})
	a.Member("POST /app/sending/try", "manager", func(c *ctx) error {
		p, err := sending(s.db, c.WSID())
		if err != nil {
			return err
		}
		if p.S("host") == "" {
			return userErr("Enter a sending server first.")
		}
		if !a.Allow("try:"+c.WS.S("id"), 10, 10*time.Minute) {
			return userErr("Please wait a few minutes before the next try.")
		}
		t, stop := context.WithTimeout(c.R.Context(), 25*time.Second)
		defer stop()
		cl, _, _, say := s.dial(t, p)
		if cl == nil {
			return c.Fail("/app/sending", say)
		}
		_ = cl.Quit()
		return c.Go("/app/sending", "The connection works and the server knows the user. No mail was sent.")
	})
	a.Member("POST /app/rules", "manager", func(c *ctx) error {
		l, err := s.formLimits(c)
		if err != nil {
			return err
		}
		if l.MostDays = (Row{"n": c.F("most_days")}).I("n"); l.MostDays < 0 || l.MostDays > 3650 {
			return userErr("The longest life has to be a number from 0 to 3650.")
		}
		labels := words(strings.ToLower(c.F("labels")))
		if err := s.do(c, func(x *act) error {
			return x.Run("INSERT INTO sending(workspace_id,limits,labels) VALUES(?,?,?) ON CONFLICT(workspace_id) DO UPDATE SET limits=excluded.limits,labels=excluded.labels", x.ws, jsonOf(l), labels)
		}); err != nil {
			return err
		}
		c.Audit("rules.update", "")
		return c.Go("/app/sending", "Saved. The rules apply to inboxes that are made from now on.")
	})
	a.Member("POST /app/forget", "manager", func(c *ctx) error {
		e, ok := letter.Normal(c.F("email"))
		if !ok {
			return userErr("Enter the address of the person.")
		}
		n := int64(0)
		if err := s.do(c, func(x *act) error {
			q := "way='in' AND from_email=?2 OR EXISTS(SELECT 1 FROM rcpts r WHERE r.mail_id=mails.id AND r.email=?2) OR instr(to_json,'\"'||?2||'\"')>0 OR instr(cc_json,'\"'||?2||'\"')>0"
			if x.Int("SELECT COUNT(*) FROM mails WHERE workspace_id=?1 AND status IN ('asked','queued') AND ("+q+")", x.ws, e) > 0 {
				return userErr("A message to this address still waits. Decide about it first.")
			}
			var err error
			if n, err = x.Changed("DELETE FROM mails WHERE workspace_id=?1 AND ("+q+")", x.ws, e); err != nil {
				return err
			}
			if err := x.Run("DELETE FROM threads WHERE workspace_id=? AND NOT EXISTS(SELECT 1 FROM mails m WHERE m.thread_id=threads.id)", x.ws); err != nil {
				return err
			}
			return x.Run("DELETE FROM turned WHERE workspace_id=? AND email=?", x.ws, e)
		}); err != nil {
			return err
		}
		c.Audit("person.forget", fmt.Sprintf("%d messages", n))
		return c.Go("/app/search", fmt.Sprintf("%d messages from and to %s are deleted.", n, e))
	})
}

// cell keeps spreadsheet programs from running a text as a formula.
func cell(s string) string {
	t := strings.TrimLeft(s, " \t\r\n\u00a0\ufeff\u3000'\"")
	if t != "" && strings.ContainsRune("=+-@＝＋－＠", []rune(t)[0]) || s != "" && strings.ContainsRune("\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}

func labelsOf(p Row) []string {
	out := []string{}
	for l := range strings.SplitSeq(p.S("labels"), ",") {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}
	return out
}

func (s *service) box(ws, id int64) (Row, error) {
	b, err := s.db.One("SELECT i.*, d.name AS domain, d.proven, (SELECT COUNT(*) FROM mails m WHERE m.inbox_id=i.id AND m.status='asked') AS asked FROM inboxes i JOIN domains d ON d.id=i.domain_id WHERE i.id=? AND i.workspace_id=?", id, ws)
	if err != nil {
		return nil, err
	}
	if b == nil {
		return nil, platform.ErrNotFound
	}
	b["owner"], b["over"], b["partnerlist"] = s.names(ws)[b.I("owner_id")], plainCents(b.I("ask_over")), strings.Fields(b.S("partners"))
	if ended(b, s.now()) {
		b["status"] = "ended"
	}
	return b, nil
}

func (s *service) boxes(ws int64, all bool) ([]Row, error) {
	q := "SELECT i.*, (SELECT COUNT(*) FROM mails m WHERE m.inbox_id=i.id AND m.way='in') AS came, (SELECT COUNT(*) FROM mails m WHERE m.inbox_id=i.id AND m.way='out' AND m.status IN ('sent','partly','test')) AS went, (SELECT COUNT(*) FROM mails m WHERE m.inbox_id=i.id AND m.status='asked') AS asked, (SELECT COUNT(*) FROM mails m WHERE m.inbox_id=i.id AND m.status='unknown') AS unsure, (SELECT MAX(created_at) FROM mails m WHERE m.inbox_id=i.id) AS last FROM inboxes i WHERE i.workspace_id=?"
	if !all {
		q += " AND i.status<>'ended'"
	}
	rs, err := s.db.All(q+" ORDER BY i.status='ended',i.address", ws)
	names := s.names(ws)
	for _, r := range rs {
		r["owner"] = names[r.I("owner_id")]
		if ended(r, s.now()) {
			r["status"] = "ended"
		}
		r["local"], r["host"], _ = strings.Cut(r.S("address"), "@")
		r["pile"] = make([]struct{}, min(r.I("came"), 7))
	}
	return rs, err
}

// daily counts the mail of the last fourteen days.
func (s *service) daily(box int64) []platform.Point {
	return s.a.Daily("mails", "inbox_id=? AND (way='in' OR status IN ('sent','partly','test'))", 14, box)
}

func (s *service) sums(box int64) Row {
	since := s.now() - 30*86400
	r, _ := s.db.One("SELECT COUNT(CASE WHEN way='in' THEN 1 END) came, COUNT(CASE WHEN way='out' AND status IN ('sent','partly','test') THEN 1 END) went, COUNT(CASE WHEN reasons<>'[]' THEN 1 END) asked, COUNT(CASE WHEN status='refused' THEN 1 END) refused, COUNT(CASE WHEN status IN ('bounced','failed','unknown') THEN 1 END) lost, COUNT(CASE WHEN way='in' AND auto<>'' THEN 1 END) auto FROM mails WHERE inbox_id=? AND created_at>?", box, since)
	if r == nil {
		r = Row{}
	}
	r["turned"] = s.db.Int("SELECT SUM(n) FROM turned WHERE inbox_id=? AND last_at>?", box, since)
	// the middle of all waiting times between a mail and the first answer
	ts, _ := s.db.All("SELECT o.created_at-i.created_at t FROM mails i JOIN mails o ON o.id=(SELECT MIN(id) FROM mails m WHERE m.thread_id=i.thread_id AND m.way='out' AND m.answers_id=i.id AND m.status IN ('sent','partly','test')) WHERE i.inbox_id=? AND i.way='in' AND i.created_at>? ORDER BY t LIMIT 2000", box, since)
	r["answer"] = "–"
	if len(ts) > 0 {
		t := time.Duration(ts[len(ts)/2].I("t")) * time.Second
		switch {
		case t < time.Minute:
			r["answer"] = "under a minute"
		case t < 2*time.Hour:
			r["answer"] = fmt.Sprintf("%d min", int(t.Minutes()))
		default:
			r["answer"] = fmt.Sprintf("%d h", int(t.Hours()))
		}
	}
	return r
}

const threadList = "SELECT t.*, (SELECT COUNT(*) FROM mails m WHERE m.thread_id=t.id) AS n, l.new_text AS last_text, l.from_name, l.from_email, l.way, l.status AS last_status, l.warn, l.auto, l.to_json, l.by_name, (SELECT COUNT(*) FROM parts p JOIN mails m ON m.id=p.mail_id WHERE m.thread_id=t.id) AS files FROM threads t JOIN mails l ON l.id=(SELECT MAX(id) FROM mails m WHERE m.thread_id=t.id)"

// wall is the first page: a pigeonhole for every inbox, and what waits for a person.
func (s *service) wall(c *ctx) (string, Row, error) {
	ws := c.WSID()
	bs, err := s.boxes(ws, false)
	if err != nil {
		return "", nil, err
	}
	asked, err := s.askedRows(ws, 6)
	if err != nil {
		return "", nil, err
	}
	unsure, err := s.db.All("SELECT m.*, i.address FROM mails m JOIN inboxes i ON i.id=m.inbox_id WHERE m.workspace_id=? AND m.status='unknown' ORDER BY m.id DESC LIMIT 5", ws)
	if err != nil {
		return "", nil, err
	}
	last, err := s.db.All("SELECT e.kind,e.mail_id,e.created_at,i.address,m.subject,m.from_email,m.to_json,m.way FROM happenings e JOIN inboxes i ON i.id=e.inbox_id LEFT JOIN mails m ON m.id=e.mail_id WHERE e.workspace_id=? ORDER BY e.created_at DESC,e.id DESC LIMIT 9", ws)
	if err != nil {
		return "", nil, err
	}
	for _, e := range last {
		e["word"] = map[string]string{"message.asked": "needs a yes", "message.approved": "was allowed", "message.refused": "was refused", "message.sent": "was sent", "message.partly": "was sent to some receivers", "message.test": "was sent in test mode", "message.failed": "could not be sent", "message.bounced": "came back", "message.unknown": "may or may not have arrived", "message.stopped": "was taken back"}[e.S("kind")]
	}
	p, err := sending(s.db, ws)
	if err != nil {
		return "", nil, err
	}
	domains := s.db.Int("SELECT COUNT(*) FROM domains WHERE workspace_id=? AND proven=1", ws)
	return "wall", Row{"Title": "Mail room", "Boxes": bs, "Asked": asked, "Unsure": unsure, "Last": last, "Test": p.B("test"), "Listen": s.cfg.Listen, "NoDomain": domains == 0, "Write": c.Can("editor"), "Chief": c.Can("manager")}, nil
}

func (s *service) askedRows(ws int64, n int) ([]Row, error) {
	rs, err := s.db.All("SELECT m.*, i.address, i.owner_id FROM mails m JOIN inboxes i ON i.id=m.inbox_id WHERE m.workspace_id=? AND m.status='asked' ORDER BY m.id LIMIT ?", ws, n)
	for _, r := range rs {
		r["why"], r["to"] = listOf(r.S("reasons")), list(addrsOf(r.S("to_json")))
	}
	return rs, err
}
