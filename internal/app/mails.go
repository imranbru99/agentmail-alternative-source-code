package app

import (
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strings"
	"time"

	"github.com/imranbru99/agentmail-alternative-source-code/internal/letter"
	"github.com/imranbru99/agentmail-alternative-source-code/internal/platform"
)

func unjson(s string, v any) { _ = json.Unmarshal([]byte(s), v) }

// seg is a piece of text, marked when a value was read from it.
type seg struct{ Text, Kind, Title string }

func segments(text string, finds []Row) []seg {
	rs, out, at := []rune(text), []seg{}, 0
	for _, f := range finds {
		a, b := int(f.I("start")), int(f.I("stop"))
		if a < at || b > len(rs) || a >= b {
			continue
		}
		if a > at {
			out = append(out, seg{Text: string(rs[at:a])})
		}
		t := f.S("label") + ": " + f.S("value")
		if f.S("doubt") != "" {
			t += ". " + f.S("doubt")
		}
		out = append(out, seg{string(rs[a:b]), f.S("kind"), t})
		at = b
	}
	return append(out, seg{Text: string(rs[at:])})
}

// open adds to a message what its page shows.
func (s *service) open(m Row) error {
	id := m.I("id")
	fs, err := s.db.All("SELECT * FROM finds WHERE mail_id=? ORDER BY start", id)
	if err != nil {
		return err
	}
	ps, err := s.db.All("SELECT n,name,type,real,size,sha,danger FROM parts WHERE mail_id=? ORDER BY n", id)
	if err != nil {
		return err
	}
	for _, p := range ps {
		p["dangers"], p["weight"] = listOf(p.S("danger")), weight(p.I("size"))
	}
	rs, err := s.db.All("SELECT * FROM rcpts WHERE mail_id=? ORDER BY id", id)
	if err != nil {
		return err
	}
	links := []letter.Link{}
	unjson(m.S("links"), &links)
	m["finds"], m["parts"], m["rcpts"], m["segs"], m["linklist"] = fs, ps, rs, segments(m.S("new_text"), fs), links
	m["why"], m["warns"], m["notelist"] = listOf(m.S("reasons")), listOf(m.S("warn")), listOf(m.S("notes"))
	m["to"], m["cc"] = list(addrsOf(m.S("to_json"))), list(addrsOf(m.S("cc_json")))
	m["check"] = proofOf(m)
	if d := letter.Host(m.S("from_email")); d != "" && letter.Readable(d) != d {
		m["readable"] = letter.Readable(d)
	}
	return nil
}

func (s *service) mail(ws, id int64) (Row, Row, error) {
	m, err := load(s.db, "mails", ws, id)
	if err != nil {
		return nil, nil, err
	}
	b, err := s.box(ws, m.I("inbox_id"))
	return m, b, err
}

// raw returns the message as it came or as it leaves.
func (s *service) raw(id int64) ([]byte, error) {
	r, err := s.db.One("SELECT data FROM raws WHERE mail_id=?", id)
	if err == nil && r == nil {
		err = platform.ErrNotFound
	}
	return []byte(r.S("data")), err
}

// file returns one attachment. Files of arrived mail are read from the original.
func (s *service) file(m Row, n int64) (Row, []byte, error) {
	p, err := s.db.One("SELECT * FROM parts WHERE mail_id=? AND n=?", m.I("id"), n)
	if err != nil {
		return nil, nil, err
	}
	if p == nil {
		return nil, nil, platform.ErrNotFound
	}
	if m.S("way") == "out" {
		return p, []byte(p.S("data")), nil
	}
	raw, err := s.raw(m.I("id"))
	if err != nil {
		return nil, nil, err
	}
	for _, x := range letter.Parse(raw).Parts {
		if int64(x.N) == n && x.SHA == p.S("sha") {
			return p, x.Data, nil
		}
	}
	return nil, nil, platform.ErrNotFound
}

// hand out a file so that no browser runs it.
func download(w http.ResponseWriter, name string, data []byte) {
	h := w.Header()
	h.Set("Content-Type", "application/octet-stream")
	h.Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": letter.SafeName(name)}))
	h.Set("Content-Security-Policy", "sandbox; default-src 'none'")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cache-Control", "private, no-store")
	_, _ = w.Write(data)
}

func (s *service) mailRoutes() {
	a := s.a
	a.Member("GET /app/threads/{id}", "viewer", func(c *ctx) error {
		t, err := load(s.db, "threads", c.WSID(), c.ID("id"))
		if err != nil {
			return err
		}
		b, err := s.box(c.WSID(), t.I("inbox_id"))
		if err != nil {
			return err
		}
		ms, err := s.db.All("SELECT * FROM mails WHERE thread_id=? ORDER BY id LIMIT 200", t.I("id"))
		if err != nil {
			return err
		}
		names, last := s.names(c.WSID()), int64(0)
		for _, m := range ms {
			if err := s.open(m); err != nil {
				return err
			}
			m["decider"] = names[m.I("decided_by")]
			m["may"] = mayDecide(c.Role, c.UID(), b)
			if m.S("way") == "in" {
				last = m.I("id")
			}
		}
		p, err := sending(s.db, c.WSID())
		if err != nil {
			return err
		}
		title := t.S("subject")
		if title == "" {
			title = "Without a subject"
		}
		return c.Render("thread", Row{"Title": title, "T": t, "Box": b, "Mails": ms, "Last": last, "Labels": labelsOf(p), "Write": c.Can("editor") && b.S("status") == "on", "Edit": c.Can("editor"), "May": mayDecide(c.Role, c.UID(), b), "Model": s.model(c.WSID()).Ready(), "Fresh": t.I("summary_upto") >= s.db.Int("SELECT MAX(id) FROM mails WHERE thread_id=?", t.I("id"))})
	})
	a.Member("POST /app/threads/{id}/label", "editor", func(c *ctx) error {
		if err := s.do(c, func(x *act) error { return x.label(c.ID("id"), c.F("label")) }); err != nil {
			return err
		}
		return c.Go("/app/threads/"+c.R.PathValue("id"), "Saved.")
	})
	a.Member("GET /app/mail/{id}", "viewer", func(c *ctx) error {
		m, b, err := s.mail(c.WSID(), c.ID("id"))
		if err != nil {
			return err
		}
		if err := s.open(m); err != nil {
			return err
		}
		m["decider"] = s.names(c.WSID())[m.I("decided_by")]
		head := ""
		if raw, err := s.raw(m.I("id")); err == nil {
			h, _ := letter.Cut(raw)
			head, _ = letter.Plain(strings.ToValidUTF8(string(h[:min(len(h), 20000)]), "\uFFFD"))
		}
		var in Row
		if v := m.I("answers_id"); v > 0 {
			if in, err = s.db.One("SELECT * FROM mails WHERE inbox_id=? AND id=? AND way='in'", b.I("id"), v); err != nil {
				return err
			}
		}
		return c.Render("mail", Row{"Title": m.S("subject"), "Raw": s.db.Int("SELECT COUNT(*) FROM raws WHERE mail_id=?", m.I("id")) > 0, "M": m, "Box": b, "Head": head, "In": in, "May": mayDecide(c.Role, c.UID(), b), "Edit": c.Can("editor"), "Chief": c.Can("manager")})
	})
	// The HTML part, rebuilt from a few harmless elements, in a frame without any rights.
	a.Member("GET /app/mail/{id}/page", "viewer", func(c *ctx) error {
		m, err := load(s.db, "mails", c.WSID(), c.ID("id"))
		if err != nil {
			return err
		}
		h := c.W.Header()
		h.Set("Content-Type", "text/html; charset=utf-8")
		h.Set("Content-Security-Policy", "sandbox; default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'self'; base-uri 'none'; form-action 'none'")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "private, no-store")
		_, err = io.WriteString(c.W, `<!doctype html><meta charset="utf-8"><title>Message</title><style>body{font:15px/1.5 system-ui,sans-serif;margin:16px;color:#241a2b;overflow-wrap:anywhere}td,th{padding:4px 8px;vertical-align:top;text-align:left}blockquote{margin:0 0 0 12px;padding-left:12px;border-left:2px solid #b9a37a;color:#5d5266}.to{color:#5d5266;font-size:.85em}.bad{background:#b3261e;color:#fff;padding:0 4px}.pic{color:#5d5266;font-size:.85em}</style>`+letter.Clean(m.S("html")))
		return err
	})
	a.Member("GET /app/mail/{id}/raw", "viewer", func(c *ctx) error {
		m, err := load(s.db, "mails", c.WSID(), c.ID("id"))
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
	a.Member("GET /app/mail/{id}/files/{n}", "viewer", func(c *ctx) error {
		m, err := load(s.db, "mails", c.WSID(), c.ID("id"))
		if err != nil {
			return err
		}
		p, data, err := s.file(m, c.ID("n"))
		if err != nil {
			return err
		}
		if len(listOf(p.S("danger"))) > 0 && c.F("sure") != "1" {
			return userErr("This file looks dangerous. Go back to the message and confirm that you want it.")
		}
		download(c.W, p.S("name"), data)
		return nil
	})
	a.Member("POST /app/mail/{id}/decide", "editor", func(c *ctx) error {
		yes := c.F("do") == "yes"
		if err := s.do(c, func(x *act) error {
			return x.decide(c.ID("id"), Row{"n": c.F("rev")}.I("n"), yes, c.F("why"))
		}); err != nil {
			return err
		}
		c.Audit("message.decide", c.F("do")+" "+c.R.PathValue("id"))
		to := "/app/ask"
		if c.F("back") == "mail" {
			to = "/app/mail/" + c.R.PathValue("id")
		}
		if yes {
			return c.Go(to, "Sent on its way.")
		}
		return c.Go(to, "Refused. The program can see your reason.")
	})
	a.Member("GET /app/ask", "viewer", func(c *ctx) error {
		rs, err := s.askedRows(c.WSID(), 50)
		if err != nil {
			return err
		}
		for _, r := range rs {
			if err := s.open(r); err != nil {
				return err
			}
			r["may"] = mayDecide(c.Role, c.UID(), Row{"owner_id": r["owner_id"]})
		}
		done, err := s.db.All("SELECT m.*, i.address FROM mails m JOIN inboxes i ON i.id=m.inbox_id WHERE m.workspace_id=? AND m.decided_at>0 ORDER BY m.decided_at DESC LIMIT 15", c.WSID())
		if err != nil {
			return err
		}
		names := s.names(c.WSID())
		for _, r := range done {
			r["decider"], r["to"] = names[r.I("decided_by")], list(addrsOf(r.S("to_json")))
		}
		return c.Render("ask", Row{"Title": "Needs a yes", "Rows": rs, "Done": done})
	})
	a.Member("GET /app/out", "viewer", func(c *ctx) error {
		f := c.F("state")
		q, args := "SELECT m.*, i.address FROM mails m JOIN inboxes i ON i.id=m.inbox_id WHERE m.workspace_id=? AND m.way='out'", []any{c.WSID()}
		if f != "" {
			q, args = q+" AND m.status=?", append(args, f)
		}
		rs, err := s.db.All(q+" ORDER BY m.created_at DESC,m.id DESC LIMIT 100", args...)
		if err != nil {
			return err
		}
		for _, r := range rs {
			r["to"] = list(addrsOf(r.S("to_json")))
			if r.S("status") == "queued" || r.S("status") == "failed" || r.S("status") == "bounced" || r.S("status") == "unknown" || r.S("status") == "partly" {
				if v, _ := s.db.One("SELECT say,next_at,tries,status FROM rcpts WHERE mail_id=? ORDER BY status='sent',id LIMIT 1", r.I("id")); v != nil {
					r["say"], r["next_at"], r["tries"] = v["say"], v["next_at"], v["tries"]
				}
			}
		}
		return c.Render("out", Row{"Title": "Sent and waiting", "Rows": rs, "State": f, "States": []string{"draft", "asked", "queued", "sent", "partly", "test", "bounced", "failed", "unknown", "refused", "stopped"}})
	})
	a.Member("GET /app/inboxes/{id}/compose", "editor", func(c *ctx) error {
		b, err := s.box(c.WSID(), c.ID("id"))
		if err != nil {
			return err
		}
		m := Row{}
		if n := (Row{"n": c.F("draft")}).I("n"); n > 0 {
			if m, err = s.db.One("SELECT * FROM mails WHERE id=? AND inbox_id=? AND status='draft'", n, b.I("id")); err != nil {
				return err
			}
			if m == nil {
				return platform.ErrNotFound
			}
			m["to"], m["cc"] = list(addrsOf(m.S("to_json"))), list(addrsOf(m.S("cc_json")))
			m["files"] = s.db.Int("SELECT COUNT(*) FROM parts WHERE mail_id=?", n)
		}
		return c.Render("compose", Row{"Title": "Write from " + b.S("address"), "Box": b, "M": m, "May": mayDecide(c.Role, c.UID(), b)})
	})
	a.Member("POST /app/inboxes/{id}/compose", "editor", func(c *ctx) error {
		b, err := s.box(c.WSID(), c.ID("id"))
		if err != nil {
			return err
		}
		n := note{To: []string{c.F("to")}, Cc: []string{c.F("cc")}, Subject: c.F("subject"), Text: c.R.FormValue("text"), Answer: Row{"n": c.F("answer")}.I("n"), Draft: c.F("do") == "draft"}
		if c.R.MultipartForm != nil {
			for _, h := range c.R.MultipartForm.File["files"] {
				f, err := h.Open()
				if err != nil {
					return err
				}
				data, err := io.ReadAll(f)
				_ = f.Close()
				if err != nil {
					return err
				}
				if h.Filename != "" {
					n.Files = append(n.Files, letter.File{Name: h.Filename, Type: h.Header.Get("Content-Type"), Data: data})
				}
			}
		}
		by := author{uid: c.UID(), name: c.User.S("name")}
		var m Row
		if d := (Row{"n": c.F("draft")}).I("n"); d > 0 {
			m, err = s.rewrite(c.WSID(), d, Row{"n": c.F("rev")}.I("n"), n, by)
		} else {
			m, _, err = s.write(c.WSID(), b, n, by)
		}
		if err != nil {
			return err
		}
		c.Audit("message.write", m.S("id"))
		return c.Go("/app/mail/"+m.S("id"), map[string]string{"draft": "The draft is kept.", "asked": "Somebody has to say yes first.", "queued": "Sent on its way."}[m.S("status")])
	})
	a.Member("POST /app/mail/{id}/{what}", "editor", func(c *ctx) error {
		id, what, say := c.ID("id"), c.R.PathValue("what"), ""
		m, b, err := s.mail(c.WSID(), id)
		if err != nil {
			return err
		}
		switch what {
		case "send":
			if m, err = s.send(c.WSID(), id, Row{"n": c.F("rev")}.I("n"), author{uid: c.UID(), name: c.User.S("name")}); err != nil {
				return err
			}
			say = map[string]string{"asked": "Somebody has to say yes first.", "queued": "Sent on its way."}[m.S("status")]
		case "stop":
			if err := s.do(c, func(x *act) error { return x.stop(id, author{uid: c.UID()}) }); err != nil {
				return err
			}
			say = "Taken back. What had already left cannot be called back."
		case "again", "arrived":
			if !mayDecide(c.Role, c.UID(), b) {
				return platform.ErrForbidden
			}
			if err := s.do(c, func(x *act) error { return x.resolve(id, what == "again") }); err != nil {
				return err
			}
			say = map[string]string{"again": "It will be sent once more.", "arrived": "Noted as sent."}[what]
		case "delete":
			if !c.Can("manager") {
				return platform.ErrForbidden
			}
			if err := s.do(c, func(x *act) error {
				if v := m.S("status"); v == "queued" {
					return userErr("The message is on its way. Take it back first.")
				}
				if err := x.Run("DELETE FROM mails WHERE id=?", id); err != nil {
					return err
				}
				return x.Run("DELETE FROM threads WHERE id=? AND NOT EXISTS(SELECT 1 FROM mails m WHERE m.thread_id=threads.id)", m.I("thread_id"))
			}); err != nil {
				return err
			}
			c.Audit("message.delete", c.R.PathValue("id"))
			return c.Go("/app/inboxes/"+b.S("id"), "Deleted.")
		default:
			return platform.ErrNotFound
		}
		c.Audit("message."+what, c.R.PathValue("id"))
		return c.Go("/app/mail/"+c.R.PathValue("id"), say)
	})
	a.Member("POST /app/inboxes/{id}/import", "editor", func(c *ctx) error {
		b, err := s.box(c.WSID(), c.ID("id"))
		if err != nil {
			return err
		}
		f, _, err := c.R.FormFile("file")
		if err != nil {
			return userErr("Choose a mail file (.eml).")
		}
		raw, more, err := letter.Copy(f, 5<<20)
		_ = f.Close()
		if err != nil || more || len(raw) == 0 {
			return userErr("The file is empty or larger than 5 MB.")
		}
		id, err := s.bring(b, raw)
		if err != nil {
			return err
		}
		c.Audit("message.import", b.S("address"))
		return c.Go(fmt.Sprintf("/app/mail/%d", id), "Taken in. Its sender was not checked, because it came as a file.")
	})
	a.Member("GET /app/search", "viewer", func(c *ctx) error {
		rs, err := s.search(scope{ws: c.WSID()}, c.F("q"), 0, 50)
		if err != nil {
			return err
		}
		return c.Render("search", Row{"Title": "Search", "Rows": rs, "Q": c.F("q"), "Chief": c.Can("manager")})
	})
}

// bring stores a message that somebody hands in as a file.
func (s *service) bring(b Row, raw []byte) (int64, error) {
	if b.S("status") == "paused" {
		return 0, userErr("This inbox is paused.")
	}
	id, err := s.arrive(arrival{raw: raw, box: b, source: "import"})
	if r, ok := asReply(err); ok {
		return 0, userErr("%s.", r)
	}
	return id, err
}

func (x *act) label(id int64, v string) error {
	t, err := load(x, "threads", x.ws, id)
	if err != nil {
		return err
	}
	p, err := x.sending()
	if err != nil {
		return err
	}
	ok := v == ""
	for _, l := range labelsOf(p) {
		ok = ok || l == v
	}
	if !ok {
		return userErr("This label is not set up. A manager can add it under Sending and rules.")
	}
	return x.Run("UPDATE threads SET label=? WHERE id=?", v, t.I("id"))
}

// rewrite replaces a draft. The new version keeps nothing of a yes or no, because drafts have none.
func (s *service) rewrite(ws, id, rev int64, n note, by author) (Row, error) {
	if !n.Draft {
		if err := s.a.Spend(ws, "messages", 1); err != nil {
			return nil, err
		}
	}
	var out Row
	err := s.change(ws, by.uid, func(x *act) error {
		old, err := load(x, "mails", ws, id)
		if err != nil {
			return err
		}
		if err := own(old, by); err != nil {
			return err
		}
		if old.S("status") != "draft" {
			return userErr("This message is not a draft any more.")
		}
		if rev > 0 && rev != old.I("rev") {
			return userErr("Somebody else has changed this draft meanwhile. Please look at it again.")
		}
		if n.Answer == 0 { // 0 again if the answered mail has been deleted meanwhile
			n.Answer = x.Int("SELECT id FROM mails WHERE inbox_id=? AND id=? AND way='in'", old.I("inbox_id"), old.I("answers_id"))
		}
		if n.Files == nil {
			fs, err := x.All("SELECT * FROM parts WHERE mail_id=? ORDER BY n", id)
			if err != nil {
				return err
			}
			for _, f := range fs {
				n.Files = append(n.Files, letter.File{Name: f.S("name"), Type: f.S("type"), Data: []byte(f.S("data"))})
			}
		}
		n.Idem = ""
		m, _, err := x.compose(Row{"id": old.I("inbox_id")}, n, by)
		if err != nil {
			return err
		}
		fresh := m.I("id")
		if err := x.Run("DELETE FROM mails WHERE id=?", id); err != nil {
			return err
		}
		// the draft keeps its number, so that links to it stay right
		if err := x.Run("UPDATE mail_words SET rowid=? WHERE rowid=?", id, fresh); err != nil {
			return err
		}
		if err := x.Run("PRAGMA defer_foreign_keys=ON"); err != nil {
			return err
		}
		if err := x.Run("UPDATE mails SET id=?,rev=?,key_id=?,idem=?,idem_hash=? WHERE id=?", id, old.I("rev")+1, old.I("key_id"), old.S("idem"), old.S("idem_hash"), fresh); err != nil {
			return err
		}
		if err := x.Run("UPDATE parts SET mail_id=? WHERE mail_id=?", id, fresh); err != nil {
			return err
		}
		if old.I("thread_id") != m.I("thread_id") {
			if err := x.Run("DELETE FROM threads WHERE id=? AND NOT EXISTS(SELECT 1 FROM mails m WHERE m.thread_id=threads.id)", old.I("thread_id")); err != nil {
				return err
			}
		}
		if out, err = x.One("SELECT * FROM mails WHERE id=?", id); err != nil || n.Draft {
			return err
		}
		out, err = x.submit(out, by)
		return err
	})
	if err != nil && !n.Draft {
		s.a.Meter(ws, "messages", -1)
	}
	return out, err
}

// own keeps programs away from what others have written: they change, send and stop only their own messages.
func own(m Row, by author) error {
	if by.program && m.I("key_id") != by.key {
		return userErr("This message was written by somebody else. A program can only change, send or stop its own.")
	}
	return nil
}

func (s *service) send(ws, id, rev int64, by author) (Row, error) {
	if err := s.a.Spend(ws, "messages", 1); err != nil {
		return nil, err
	}
	var m Row
	err := s.change(ws, by.uid, func(x *act) error {
		d, err := load(x, "mails", ws, id)
		if err != nil {
			return err
		}
		if err := own(d, by); err != nil {
			return err
		}
		if rev > 0 && rev != d.I("rev") {
			return userErr("The draft has changed since you opened it. Please read it again.")
		}
		// the words of the model stay the words of the model, whoever sends them
		by.model = d.S("source") == "model" && by.program
		m, err = x.submit(d, by)
		return err
	})
	if err != nil {
		s.a.Meter(ws, "messages", -1)
	}
	return m, err
}

// stop takes a message back as far as it has not left.
func (x *act) stop(id int64, by author) error {
	m, err := load(x, "mails", x.ws, id)
	if err == nil {
		err = own(m, by)
	}
	if err != nil {
		return err
	}
	switch m.S("status") {
	case "draft", "asked":
		if err := x.Run("UPDATE mails SET status='stopped',rev=rev+1 WHERE id=?", id); err != nil {
			return err
		}
		return x.happen(x.ws, m.I("inbox_id"), id, m.I("thread_id"), "message.stopped")
	case "queued":
		rs, err := x.All("SELECT * FROM rcpts WHERE mail_id=? AND status='waiting'", id)
		if err != nil {
			return err
		}
		if len(rs) == 0 {
			return userErr("The message is being handed over right now.")
		}
		for _, r := range rs {
			if err := x.settle(r, "stopped", 0, "Taken back.", 0); err != nil {
				return err
			}
		}
		return nil
	}
	return userErr("There is nothing left to take back.")
}

// resolve is a person's answer to an unknown outcome.
func (x *act) resolve(id int64, again bool) error {
	rs, err := x.All("SELECT r.* FROM rcpts r JOIN mails m ON m.id=r.mail_id WHERE r.mail_id=? AND m.workspace_id=? AND r.status='unknown'", id, x.ws)
	if err != nil {
		return err
	}
	if len(rs) == 0 {
		return userErr("The outcome is not open any more.")
	}
	for _, r := range rs {
		if again {
			err = x.settle(r, "waiting", 0, "Sent once more on request.", x.s.now())
		} else {
			err = x.settle(r, "sent", 0, "A person confirmed that it arrived.", 0)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// search looks for all words. Quotation marks and operators in the question have no special meaning.
func (s *service) search(c scope, q string, box int64, n int) ([]Row, error) {
	ws := []string{}
	for w := range strings.FieldsSeq(q) {
		if w = strings.ReplaceAll(strings.ReplaceAll(w, `"`, ""), "\x00", ""); w != "" && len(ws) < 12 {
			ws = append(ws, `"`+w+`"*`)
		}
	}
	if len(ws) == 0 {
		return []Row{}, nil
	}
	sql, args := "SELECT m.id,m.thread_id,m.inbox_id,m.way,m.status,m.subject,m.from_name,m.from_email,m.to_json,m.created_at,m.by_name,i.address,snippet(mail_words,2,'\x01','\x02','…',18) AS bit FROM mail_words JOIN mails m ON m.id=mail_words.rowid JOIN inboxes i ON i.id=m.inbox_id WHERE mail_words MATCH ? AND m.workspace_id=?", []any{strings.Join(ws, " "), c.ws}
	if box > 0 {
		sql, args = sql+" AND m.inbox_id=?", append(args, box)
	}
	rs, err := s.db.All(sql+c.cond+" ORDER BY m.created_at DESC,m.id DESC LIMIT ?", append(append(args, c.args...), n)...)
	for _, r := range rs {
		bits := []seg{}
		for i, p := range strings.Split(r.S("bit"), "\x01") {
			if i == 0 {
				bits = append(bits, seg{Text: p})
				continue
			}
			a, b, _ := strings.Cut(p, "\x02")
			bits = append(bits, seg{Text: a, Kind: "hit"}, seg{Text: b})
		}
		r["bits"], r["to"] = bits, list(addrsOf(r.S("to_json")))
	}
	return rs, err
}

func weight(n int64) string {
	switch {
	case n < 1000:
		return fmt.Sprintf("%d bytes", n)
	case n < 1000000:
		return fmt.Sprintf("%d kB", (n+500)/1000)
	}
	return fmt.Sprintf("%.1f MB", float64(n)/1e6)
}

func stampOf(n int64) string {
	if n == 0 {
		return ""
	}
	return time.Unix(n, 0).UTC().Format(time.RFC3339)
}
