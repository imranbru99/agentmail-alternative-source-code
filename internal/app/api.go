package app

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/imranbru99/agentmail-alternative-source-code/internal/letter"
	"github.com/imranbru99/agentmail-alternative-source-code/internal/platform"
)

// caller is a program with its key.
type caller struct {
	*ctx
	scope
	by    author
	box   int64 // the only inbox it may use, 0 for all or its own
	most  int64 // how many inboxes it may make, 0 for none
	days  int64
	all   bool // a key of the workspace, not limited to inboxes
	write bool
}

// key registers an address for programs. need is read, send or make.
func (s *service) key(pattern, need string, h func(*caller) error) {
	s.a.Mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
		c := &caller{ctx: &ctx{W: w, R: r, App: s.a}}
		no := func(code int, text string) { _ = c.JSON(code, Row{"error": text}) }
		tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok {
			no(401, "missing or invalid API key")
			return
		}
		ws, uid := int64(0), int64(0)
		if strings.HasPrefix(tok, "bx_") {
			k, _ := s.db.One("SELECT * FROM box_keys WHERE hash=?", platform.Hash(tok))
			if k == nil {
				no(401, "missing or invalid API key")
				return
			}
			ws, uid = k.I("workspace_id"), k.I("created_by")
			if !chief(role(s.db, ws, uid)) {
				no(401, "this key stopped working because the person who created it left or lost the role")
				return
			}
			c.by = author{uid: uid, key: k.I("id"), name: k.S("name"), program: true}
			c.box, c.most, c.days, c.write = k.I("inbox_id"), k.I("most"), k.I("days"), k.B("can_send")
			c.scope = scope{ws: ws, cond: " AND i.key_id=?", args: []any{k.I("id")}}
			if c.box > 0 {
				c.scope = scope{ws: ws, cond: " AND i.id=?", args: []any{c.box}}
			}
			_, _ = s.a.DB.Exec("UPDATE box_keys SET used_at=? WHERE id=?", s.now(), k.I("id"))
		} else {
			k, _ := s.a.DB.One("SELECT * FROM api_keys WHERE hash=?", platform.Hash(tok))
			if k == nil {
				no(401, "missing or invalid API key")
				return
			}
			ws, uid = k.I("workspace_id"), k.I("created_by")
			have := role(s.db, ws, uid)
			if have == "" || k.S("role") == "editor" && !worker(have) {
				no(401, "this key stopped working because the person who created it left or lost the role")
				return
			}
			// numbers of the two kinds of keys are kept apart
			c.by = author{uid: uid, key: -k.I("id"), name: k.S("name"), program: true}
			c.scope, c.all, c.write = scope{ws: ws}, true, k.S("role") == "editor"
			_, _ = s.a.DB.Exec("UPDATE api_keys SET last_used=? WHERE id=?", s.now(), k.I("id"))
		}
		if !s.a.Allow(fmt.Sprintf("key:%d", c.by.key), 120, time.Minute) {
			no(429, "rate limit reached: 120 requests per minute")
			return
		}
		c.WS, _ = s.a.DB.One("SELECT * FROM workspaces WHERE id=?", ws)
		c.User, _ = s.a.DB.One("SELECT * FROM users WHERE id=?", uid)
		if c.WS.S("status") != "active" {
			no(403, "workspace is not active")
			return
		}
		switch {
		case need == "send" && !c.write:
			no(403, "this key may only read")
			return
		case need == "make" && !(c.all && c.write || c.most > 0):
			no(403, "this key may not make inboxes")
			return
		}
		err := h(c)
		var ue platform.UserError
		switch {
		case err == nil:
		case errors.As(err, &ue):
			no(422, ue.Error())
		case errors.Is(err, platform.ErrNotFound):
			no(404, "not found")
		case errors.Is(err, platform.ErrForbidden):
			no(403, "this key may not do that")
		default:
			oops("api "+r.URL.Path, err)
			no(500, "internal error")
		}
	})
}

// inbox loads an inbox this key may use. For all others the answer is the same as for one that does not exist.
func (s *service) inbox(c *caller, id int64) (Row, error) {
	b, err := s.db.One("SELECT i.*, d.name AS domain, d.proven FROM inboxes i JOIN domains d ON d.id=i.domain_id WHERE i.id=? AND i.workspace_id=?"+c.cond, append([]any{id, c.ws}, c.args...)...)
	if err == nil && b == nil {
		err = platform.ErrNotFound
	}
	return b, err
}

func (s *service) message(c *caller, id int64) (Row, Row, error) {
	m, err := load(s.db, "mails", c.ws, id)
	if err != nil {
		return nil, nil, err
	}
	b, err := s.inbox(c, m.I("inbox_id"))
	return m, b, err
}

func (s *service) boxView(b Row) Row {
	st := b.S("status")
	if ended(b, s.now()) {
		st = "ended"
	}
	out := Row{"id": b.I("id"), "address": b.S("address"), "name": b.S("name"), "purpose": b.S("purpose"), "status": st, "who": b.S("who"), "correspondents": strings.Fields(b.S("partners")), "test": b.B("test"), "created_at": stampOf(b.I("created_at")), "ends_at": nil,
		"rules": Row{"ask_new": b.B("ask_new"), "ask_files": b.B("ask_files"), "ask_over": float64(b.I("ask_over")) / 100, "ask_words": strings.Split(b.S("ask_words"), ", "), "per_day": b.I("per_day"), "keep_days": b.I("keep_days")}}
	if b.I("ends_at") > 0 {
		out["ends_at"] = stampOf(b.I("ends_at"))
	}
	return out
}

// view is a message as programs see it.
func (s *service) view(m Row, whole bool) (Row, error) {
	out := Row{"id": m.I("id"), "inbox_id": m.I("inbox_id"), "thread_id": m.I("thread_id"), "direction": m.S("way"), "status": m.S("status"), "subject": m.S("subject"), "from": letter.Addr{Name: m.S("from_name"), Email: m.S("from_email")}, "to": addrsOf(m.S("to_json")), "cc": addrsOf(m.S("cc_json")), "text": m.S("new_text"), "at": stampOf(m.I("created_at")), "message_id": m.S("msgid")}
	in := m.S("way") == "in"
	if in {
		out["untrusted"], out["note"], out["sender"], out["automatic"], out["warnings"] = true, untrusted, word(m.S("verdict")), m.S("auto") != "", listOf(m.S("warn"))
		if m.S("reply_to") != "" {
			out["reply_to"] = m.S("reply_to")
		}
	} else {
		out["questions"], out["written_by"] = listOf(m.S("reasons")), m.S("by_name")
		if m.S("decided_why") != "" {
			out["decision_note"] = m.S("decided_why")
		}
	}
	fs, err := s.db.All("SELECT kind,label,text,value,start,stop,doubt FROM finds WHERE mail_id=? ORDER BY start", m.I("id"))
	if err != nil {
		return nil, err
	}
	fields := []letter.Found{}
	for _, f := range fs {
		fields = append(fields, letter.Found{Kind: f.S("kind"), Label: f.S("label"), Text: f.S("text"), Value: f.S("value"), Start: int(f.I("start")), End: int(f.I("stop")), Doubt: f.S("doubt")})
	}
	out["fields"] = fields
	ps, err := s.db.All("SELECT n,name,type,real,size,sha,danger FROM parts WHERE mail_id=? ORDER BY n", m.I("id"))
	if err != nil {
		return nil, err
	}
	files := []Row{}
	for _, p := range ps {
		files = append(files, Row{"n": p.I("n"), "name": p.S("name"), "type": p.S("type"), "looks_like": p.S("real"), "size": p.I("size"), "sha256": p.S("sha"), "dangers": listOf(p.S("danger"))})
	}
	out["files"] = files
	if !whole {
		return out, nil
	}
	if in {
		links := []letter.Link{}
		unjson(m.S("links"), &links)
		ls := []Row{}
		for _, l := range links {
			ls = append(ls, Row{"shown": l.Shown, "goes_to": l.Goes, "differs": l.Differs})
		}
		out["full_text"], out["quoted"], out["signature"], out["links"], out["notes"], out["proof"], out["outside_content"] = m.S("body"), m.S("quoted"), m.S("signature"), ls, listOf(m.S("notes")), proofOf(m), m.I("remote")
	} else {
		rs, err := s.db.All("SELECT email,status,tries,code,say,next_at,done_at FROM rcpts WHERE mail_id=? ORDER BY id", m.I("id"))
		if err != nil {
			return nil, err
		}
		to := []Row{}
		for _, r := range rs {
			v := Row{"email": r.S("email"), "status": r.S("status"), "tries": r.I("tries"), "code": r.I("code"), "note": r.S("say")}
			if r.S("status") == "waiting" {
				v["next_try"] = stampOf(r.I("next_at"))
			}
			to = append(to, v)
		}
		out["deliveries"], out["rev"] = to, m.I("rev")
	}
	return out, nil
}

func (s *service) views(ms []Row) ([]Row, error) {
	out := []Row{}
	for _, m := range ms {
		v, err := s.view(m, false)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, nil
}

func (c *caller) num(k string, def, lo, hi int64) int64 {
	if c.F(k) == "" {
		return def
	}
	return min(max(Row{"n": c.F(k)}.I("n"), lo), hi)
}

func (c *caller) body(v any) error {
	d := json.NewDecoder(c.R.Body)
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		var u *json.UnmarshalTypeError
		switch {
		case errors.As(err, &u):
			return userErr("The field “%s” has the wrong type.", u.Field)
		case strings.Contains(err.Error(), "unknown field"):
			return userErr("%s.", strings.TrimPrefix(err.Error(), "json: "))
		}
		return userErr("Send a JSON object.")
	}
	return nil
}

type apiFile struct {
	Name    string `json:"name"`
	Type    string `json:"type"`
	Content string `json:"content"`
}

type apiNote struct {
	To      []string  `json:"to"`
	Cc      []string  `json:"cc"`
	Subject string    `json:"subject"`
	Text    string    `json:"text"`
	HTML    string    `json:"html"`
	ReplyTo int64     `json:"reply_to_message"`
	Files   []apiFile `json:"files"`
	Draft   bool      `json:"draft"`
}

func (n apiNote) note(c *caller) (note, error) {
	out := note{To: n.To, Cc: n.Cc, Subject: n.Subject, Text: n.Text, HTML: n.HTML, Answer: n.ReplyTo, Draft: n.Draft, Idem: strings.TrimSpace(c.R.Header.Get("Idempotency-Key"))}
	for _, f := range n.Files {
		b, err := base64.StdEncoding.DecodeString(f.Content)
		if err != nil || f.Name == "" {
			return out, userErr("A file needs a name and its content in base64.")
		}
		out.Files = append(out.Files, letter.File{Name: f.Name, Type: f.Type, Data: b})
	}
	return out, nil
}

// poll holds a request until something is there. A key can have ten open at a time.
func (s *service) poll(c *caller, look func() (bool, error)) error {
	wait := time.Duration(c.num("wait", 0, 0, 55)) * time.Second
	if wait > 0 {
		k := fmt.Sprint(c.by.key)
		s.mu.Lock()
		full := s.polls[k] >= 10
		if !full {
			s.polls[k]++
		}
		s.mu.Unlock()
		if full {
			return userErr("This key holds ten requests open already.")
		}
		defer func() {
			s.mu.Lock()
			if s.polls[k]--; s.polls[k] == 0 {
				delete(s.polls, k)
			}
			s.mu.Unlock()
		}()
	}
	return s.await(c.R.Context(), c.ws, wait, look)
}

func (s *service) apiRoutes() {
	s.key("GET /api/v1/inboxes", "read", func(c *caller) error {
		rs, err := s.db.All("SELECT i.* FROM inboxes i WHERE i.workspace_id=?"+c.cond+" ORDER BY i.id LIMIT 500", append([]any{c.ws}, c.args...)...)
		if err != nil {
			return err
		}
		out := []Row{}
		for _, r := range rs {
			out = append(out, s.boxView(r))
		}
		return c.JSON(200, Row{"data": out})
	})
	s.key("POST /api/v1/inboxes", "make", func(c *caller) error {
		var in struct {
			Name           string   `json:"name"` // before the @
			Domain         string   `json:"domain"`
			Sender         string   `json:"sender_name"`
			Purpose        string   `json:"purpose"`
			Who            string   `json:"who"`
			Correspondents []string `json:"correspondents"`
			Hours          int64    `json:"ends_in_hours"`
			AskNew         bool     `json:"ask_new"`
			AskFiles       bool     `json:"ask_files"`
			PerDay         *int64   `json:"per_day"`
			KeepDays       *int64   `json:"keep_days"`
			Test           bool     `json:"test"`
		}
		if err := c.body(&in); err != nil {
			return err
		}
		p, err := sending(s.db, c.ws)
		if err != nil {
			return err
		}
		l := limitsOf(p)
		// a program can make the rules of the workspace tighter, never looser
		l.AskNew, l.AskFiles = l.AskNew || in.AskNew, l.AskFiles || in.AskFiles
		if in.PerDay != nil {
			if *in.PerDay < 0 || *in.PerDay > l.PerDay {
				return userErr("per_day can be up to %d here.", l.PerDay)
			}
			l.PerDay = *in.PerDay
		}
		if in.KeepDays != nil {
			if *in.KeepDays < 1 || l.KeepDays > 0 && *in.KeepDays > l.KeepDays {
				return userErr("keep_days can be from 1 to %d here.", l.KeepDays)
			}
			l.KeepDays = *in.KeepDays
		}
		days := l.MostDays
		if c.days > 0 && (days == 0 || c.days < days) {
			days = c.days
		}
		if in.Hours < 0 || in.Hours > 24*3650 {
			return userErr("ends_in_hours has to be a positive number.")
		}
		if days > 0 && (in.Hours == 0 || in.Hours > days*24) {
			if in.Hours > 0 {
				return userErr("Inboxes made by this program can live for %d days.", days)
			}
			in.Hours = days * 24
		}
		n := newBox{Local: in.Name, Domain: strings.ToLower(in.Domain), Name: in.Sender, Purpose: in.Purpose, Who: in.Who, Partners: strings.Join(in.Correspondents, "\n"), Owner: c.by.uid, Test: in.Test, Room: s.room(c.WS), Limits: l, Idem: strings.TrimSpace(c.R.Header.Get("Idempotency-Key"))}
		if len(n.Idem) > 200 {
			return userErr("The Idempotency-Key is longer than 200 characters.")
		}
		if in.Hours > 0 {
			n.Ends = s.now() + in.Hours*3600
		}
		var b Row
		again := false
		err = s.change(c.ws, c.by.uid, func(x *act) error {
			var err error
			if n.Idem != "" {
				if b, err = x.One("SELECT * FROM inboxes WHERE workspace_id=? AND key_id=? AND idem=?", c.ws, c.by.key, n.Idem); b != nil || err != nil {
					again = true
					return err
				}
			}
			b, _, err = x.create(n, c.by, c.most)
			return err
		})
		if err != nil {
			return err
		}
		if again {
			return c.JSON(200, s.boxView(b))
		}
		c.Audit("inbox.create", b.S("address")+" by "+c.by.name)
		return c.JSON(201, s.boxView(b))
	})
	s.key("GET /api/v1/inboxes/{id}", "read", func(c *caller) error {
		b, err := s.inbox(c, c.ID("id"))
		if err != nil {
			return err
		}
		return c.JSON(200, s.boxView(b))
	})
	s.key("POST /api/v1/inboxes/{id}/end", "make", func(c *caller) error {
		b, err := s.inbox(c, c.ID("id"))
		if err != nil {
			return err
		}
		if err := s.change(c.ws, c.by.uid, func(x *act) error { return x.end(b) }); err != nil {
			return err
		}
		c.Audit("inbox.end", b.S("address")+" by "+c.by.name)
		if b, err = s.inbox(c, b.I("id")); err != nil {
			return err
		}
		return c.JSON(200, s.boxView(b))
	})
	s.key("GET /api/v1/inboxes/{id}/messages", "read", func(c *caller) error {
		b, err := s.inbox(c, c.ID("id"))
		if err != nil {
			return err
		}
		q, args := "SELECT * FROM mails WHERE inbox_id=? AND id>?", []any{b.I("id"), c.num("after", 0, 0, 1<<60)}
		if v := c.F("direction"); v != "" {
			if v != "in" && v != "out" {
				return userErr("direction is in or out.")
			}
			q, args = q+" AND way=?", append(args, v)
		}
		if v := c.F("from"); v != "" {
			q, args = q+" AND from_email=?", append(args, strings.ToLower(v))
		}
		if v := c.num("thread", 0, 0, 1<<60); v > 0 {
			q, args = q+" AND thread_id=?", append(args, v)
		}
		if v := c.F("status"); v != "" {
			q, args = q+" AND status=?", append(args, v)
		}
		n := c.num("limit", 50, 1, 100)
		var ms []Row
		if err := s.poll(c, func() (bool, error) {
			var err error
			ms, err = s.db.All(q+" ORDER BY id LIMIT ?", append(slices.Clone(args), n)...)
			return len(ms) > 0, err
		}); err != nil {
			return err
		}
		out, err := s.views(ms)
		if err != nil {
			return err
		}
		last := c.num("after", 0, 0, 1<<60)
		if len(ms) > 0 {
			last = ms[len(ms)-1].I("id")
		}
		return c.JSON(200, Row{"data": out, "last": last})
	})
	s.key("POST /api/v1/inboxes/{id}/messages", "send", func(c *caller) error {
		b, err := s.inbox(c, c.ID("id"))
		if err != nil {
			return err
		}
		var in apiNote
		if err := c.body(&in); err != nil {
			return err
		}
		n, err := in.note(c)
		if err != nil {
			return err
		}
		m, again, err := s.write(c.ws, b, n, c.by)
		if err != nil {
			return err
		}
		v, err := s.view(m, true)
		if err != nil {
			return err
		}
		if again {
			return c.JSON(200, v)
		}
		return c.JSON(201, v)
	})
	s.key("POST /api/v1/inboxes/{id}/import", "send", func(c *caller) error {
		b, err := s.inbox(c, c.ID("id"))
		if err != nil {
			return err
		}
		raw, more, err := letter.Copy(c.R.Body, 5<<20)
		if err != nil || more || len(raw) == 0 {
			return userErr("Send one raw message (message/rfc822) of up to 5 MB.")
		}
		id, err := s.bring(b, raw)
		if err != nil {
			return err
		}
		m, err := s.db.One("SELECT * FROM mails WHERE id=?", id)
		if err != nil {
			return err
		}
		v, err := s.view(m, true)
		if err != nil {
			return err
		}
		return c.JSON(201, v)
	})
	s.key("GET /api/v1/inboxes/{id}/threads", "read", func(c *caller) error {
		b, err := s.inbox(c, c.ID("id"))
		if err != nil {
			return err
		}
		pg := c.num("page", 1, 1, 100000)
		rs, err := s.db.All(threadList+" WHERE t.inbox_id=? ORDER BY t.last_at DESC,t.id DESC LIMIT 50 OFFSET ?", b.I("id"), (pg-1)*50)
		if err != nil {
			return err
		}
		out := []Row{}
		for _, t := range rs {
			out = append(out, Row{"id": t.I("id"), "subject": t.S("subject"), "label": t.S("label"), "messages": t.I("n"), "last_at": stampOf(t.I("last_at"))})
		}
		return c.JSON(200, Row{"data": out, "page": pg})
	})
	s.key("GET /api/v1/threads/{id}", "read", func(c *caller) error {
		t, err := s.thread(c, c.ID("id"))
		if err != nil {
			return err
		}
		ms, err := s.db.All("SELECT * FROM mails WHERE thread_id=? ORDER BY id LIMIT 200", t.I("id"))
		if err != nil {
			return err
		}
		vs, err := s.views(ms)
		if err != nil {
			return err
		}
		return c.JSON(200, Row{"id": t.I("id"), "inbox_id": t.I("inbox_id"), "subject": t.S("subject"), "label": t.S("label"), "summary": t.S("summary"), "messages": vs})
	})
	s.key("PUT /api/v1/threads/{id}/label", "send", func(c *caller) error {
		t, err := s.thread(c, c.ID("id"))
		if err != nil {
			return err
		}
		var in struct {
			Label string `json:"label"`
		}
		if err := c.body(&in); err != nil {
			return err
		}
		if err := s.change(c.ws, c.by.uid, func(x *act) error { return x.label(t.I("id"), in.Label) }); err != nil {
			return err
		}
		return c.JSON(200, Row{"id": t.I("id"), "label": in.Label})
	})
	s.key("GET /api/v1/messages/{id}", "read", func(c *caller) error {
		m, _, err := s.message(c, c.ID("id"))
		if err != nil {
			return err
		}
		v, err := s.view(m, true)
		if err != nil {
			return err
		}
		return c.JSON(200, v)
	})
	s.key("GET /api/v1/messages/{id}/raw", "read", func(c *caller) error {
		m, _, err := s.message(c, c.ID("id"))
		if err != nil {
			return err
		}
		raw, err := s.raw(m.I("id"))
		if err != nil {
			return err
		}
		download(c.W, "message-"+m.S("id")+".eml", raw)
		return nil
	})
	s.key("GET /api/v1/messages/{id}/files/{n}", "read", func(c *caller) error {
		m, _, err := s.message(c, c.ID("id"))
		if err != nil {
			return err
		}
		p, data, err := s.file(m, c.ID("n"))
		if err != nil {
			return err
		}
		if d := listOf(p.S("danger")); len(d) > 0 && c.F("sure") != "1" {
			return userErr("This file looks dangerous: %s Add ?sure=1 to get it all the same.", d[0])
		}
		download(c.W, p.S("name"), data)
		return nil
	})
	s.key("PUT /api/v1/messages/{id}", "send", func(c *caller) error {
		m, _, err := s.message(c, c.ID("id"))
		if err != nil {
			return err
		}
		var in apiNote
		if err := c.body(&in); err != nil {
			return err
		}
		n, err := in.note(c)
		if err != nil {
			return err
		}
		n.Draft = true
		by := c.by
		by.model = m.S("source") == "model"
		if m, err = s.rewrite(c.ws, m.I("id"), 0, n, by); err != nil {
			return err
		}
		v, err := s.view(m, true)
		if err != nil {
			return err
		}
		return c.JSON(200, v)
	})
	s.key("POST /api/v1/messages/{id}/send", "send", func(c *caller) error {
		m, _, err := s.message(c, c.ID("id"))
		if err != nil {
			return err
		}
		if m, err = s.send(c.ws, m.I("id"), 0, c.by); err != nil {
			return err
		}
		v, err := s.view(m, true)
		if err != nil {
			return err
		}
		return c.JSON(200, v)
	})
	s.key("POST /api/v1/messages/{id}/stop", "send", func(c *caller) error {
		m, _, err := s.message(c, c.ID("id"))
		if err != nil {
			return err
		}
		if err := s.change(c.ws, c.by.uid, func(x *act) error { return x.stop(m.I("id"), c.by) }); err != nil {
			return err
		}
		if m, err = s.db.One("SELECT * FROM mails WHERE id=?", m.I("id")); err != nil {
			return err
		}
		v, err := s.view(m, true)
		if err != nil {
			return err
		}
		return c.JSON(200, v)
	})
	s.key("GET /api/v1/search", "read", func(c *caller) error {
		rs, err := s.search(c.scope, c.F("q"), c.num("inbox", 0, 0, 1<<60), int(c.num("limit", 20, 1, 50)))
		if err != nil {
			return err
		}
		out := []Row{}
		for _, r := range rs {
			m, err := s.db.One("SELECT * FROM mails WHERE id=?", r.I("id"))
			if err != nil {
				return err
			}
			if m == nil {
				continue
			}
			v, err := s.view(m, false)
			if err != nil {
				return err
			}
			out = append(out, v)
		}
		return c.JSON(200, Row{"data": out})
	})
	s.key("GET /api/v1/events", "read", func(c *caller) error {
		want, err := kindsOf(c.F("kinds"))
		if err != nil {
			return err
		}
		after := c.num("after", -1, -1, 1<<60)
		if after < 0 { // without a number the waiting begins now
			after = s.db.Int("SELECT MAX(id) FROM happenings WHERE workspace_id=?", c.ws)
		}
		var es []Row
		if err := s.poll(c, func() (bool, error) {
			var err error
			es, err = s.eventsAfter(c.scope, after, c.num("inbox", 0, 0, 1<<60), want, int(c.num("limit", 50, 1, 200)))
			return len(es) > 0, err
		}); err != nil {
			return err
		}
		out := []Row{}
		for _, e := range es {
			out, after = append(out, s.eventView(e)), e.I("id")
		}
		return c.JSON(200, Row{"data": out, "last": after})
	})
	// The same events as a stream. A program that lost the connection goes on with Last-Event-ID.
	s.key("GET /api/v1/stream", "read", func(c *caller) error {
		want, err := kindsOf(c.F("kinds"))
		if err != nil {
			return err
		}
		after := c.num("after", -1, -1, 1<<60)
		if v := c.R.Header.Get("Last-Event-ID"); v != "" {
			after = Row{"n": v}.I("n")
		}
		if after < 0 {
			after = s.db.Int("SELECT MAX(id) FROM happenings WHERE workspace_id=?", c.ws)
		}
		k := fmt.Sprintf("stream %d", c.by.key)
		s.mu.Lock()
		full := s.polls[k] >= 5
		if !full {
			s.polls[k]++
		}
		s.mu.Unlock()
		if full {
			return userErr("This key holds five streams open already.")
		}
		defer func() {
			s.mu.Lock()
			if s.polls[k]--; s.polls[k] == 0 {
				delete(s.polls, k)
			}
			s.mu.Unlock()
		}()
		fl := http.NewResponseController(c.W)
		c.W.Header().Set("Content-Type", "text/event-stream")
		c.W.Header().Set("Cache-Control", "no-cache")
		c.W.Header().Set("X-Accel-Buffering", "no")
		_, _ = fmt.Fprint(c.W, ": open\n\n")
		_ = fl.Flush()
		gone, tok := false, c.R.Header.Get("Authorization")
		for !gone && c.R.Context().Err() == nil && s.bg.Err() == nil {
			_ = s.await(c.R.Context(), c.ws, 20*time.Second, func() (bool, error) {
				es, err := s.eventsAfter(c.scope, after, c.num("inbox", 0, 0, 1<<60), want, 100)
				for _, e := range es {
					after = e.I("id")
					if _, err := fmt.Fprintf(c.W, "id: %d\nevent: %s\ndata: %s\n\n", after, e.S("kind"), jsonOf(s.eventView(e))); err != nil {
						gone = true
					}
				}
				if len(es) > 0 {
					_ = fl.Flush()
				}
				return len(es) > 0 || gone, err
			})
			// a key that was withdrawn ends its streams
			h := platform.Hash(strings.TrimPrefix(tok, "Bearer "))
			gone = gone || s.db.Int("SELECT (SELECT COUNT(*) FROM box_keys WHERE hash=?1)+(SELECT COUNT(*) FROM api_keys WHERE hash=?1)", h) == 0
			_, _ = fmt.Fprint(c.W, ": here\n\n")
			if fl.Flush() != nil {
				gone = true
			}
		}
		return nil
	})
}

func (s *service) thread(c *caller, id int64) (Row, error) {
	t, err := load(s.db, "threads", c.ws, id)
	if err != nil {
		return nil, err
	}
	_, err = s.inbox(c, t.I("inbox_id"))
	return t, err
}

func (s *service) keyRoutes() {
	a := s.a
	a.Member("GET /app/keys", "manager", func(c *ctx) error {
		rs, err := s.db.All("SELECT k.*, i.address, (SELECT COUNT(*) FROM inboxes b WHERE b.key_id=k.id AND b.status<>'ended') AS made FROM box_keys k LEFT JOIN inboxes i ON i.id=k.inbox_id WHERE k.workspace_id=? ORDER BY k.id", c.WSID())
		if err != nil {
			return err
		}
		bs, err := s.db.All("SELECT id,address FROM inboxes WHERE workspace_id=? AND status<>'ended' ORDER BY address", c.WSID())
		if err != nil {
			return err
		}
		return c.Render("keys", Row{"Title": "Keys for programs", "Rows": rs, "Boxes": bs, "Shown": s.once(c), "Base": a.Cfg.BaseURL})
	})
	a.Member("POST /app/keys", "manager", func(c *ctx) error {
		name, kind := line(c.F("name"), 60), c.F("kind")
		if name == "" {
			return userErr("Give the key the name of the program.")
		}
		tok := "bx_" + platform.Token(24)
		r := Row{"workspace_id": c.WSID(), "name": name, "prefix": tok[:9], "hash": platform.Hash(tok), "can_send": c.F("send") == "1", "created_by": c.UID(), "created_at": s.now()}
		if err := s.do(c, func(x *act) error {
			if x.Int("SELECT COUNT(*) FROM box_keys WHERE workspace_id=?", x.ws) >= 500 {
				return userErr("There are 500 keys already. Delete some first.")
			}
			if kind == "make" {
				most, days := Row{"n": c.F("most")}.I("n"), Row{"n": c.F("days")}.I("n")
				if most < 1 || most > 1000 || days < 0 || days > 3650 {
					return userErr("Enter how many inboxes the program may have, and for how many days.")
				}
				r["most"], r["days"] = most, days
			} else {
				b, err := load(x, "inboxes", x.ws, Row{"n": c.F("inbox")}.I("n"))
				if err != nil {
					return userErr("Choose the inbox for this key.")
				}
				r["inbox_id"] = b.I("id")
			}
			_, err := x.Insert("box_keys", r)
			return err
		}); err != nil {
			return err
		}
		c.Audit("key.create", name)
		return s.show(c, "/app/keys", "The key for “"+name+"”. It is shown only now", tok)
	})
	a.Member("POST /app/keys/{id}/delete", "manager", func(c *ctx) error {
		if err := s.do(c, func(x *act) error {
			k, err := load(x, "box_keys", x.ws, c.ID("id"))
			if err != nil {
				return err
			}
			return x.Run("DELETE FROM box_keys WHERE id=?", k.I("id"))
		}); err != nil {
			return err
		}
		c.Audit("key.delete", c.R.PathValue("id"))
		return c.Go("/app/keys", "The key does not work any more. The inboxes it made stay.")
	})
}
