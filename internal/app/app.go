// Package app contains the product modules.
package app

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/imranbru99/agentmail-alternative-source-code/internal/agent"
	"github.com/imranbru99/agentmail-alternative-source-code/internal/letter"
	"github.com/imranbru99/agentmail-alternative-source-code/internal/platform"
	"github.com/imranbru99/agentmail-alternative-source-code/internal/proof"
	"github.com/imranbru99/agentmail-alternative-source-code/internal/smtpd"
)

type (
	// Row is a database record.
	Row = platform.Row
	ctx = platform.Ctx
)

func userErr(f string, a ...any) error { return platform.UserError(fmt.Sprintf(f, a...)) }

const schema = `
CREATE TABLE IF NOT EXISTS domains(id INTEGER PRIMARY KEY AUTOINCREMENT, workspace_id INTEGER NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE, name TEXT NOT NULL, token TEXT NOT NULL, proven INTEGER NOT NULL DEFAULT 0,
 selector TEXT NOT NULL, private TEXT NOT NULL, public TEXT NOT NULL, next_selector TEXT NOT NULL DEFAULT '', next_private TEXT NOT NULL DEFAULT '', next_public TEXT NOT NULL DEFAULT '', seen TEXT NOT NULL DEFAULT '{}', checked_at INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL, UNIQUE(workspace_id,name));
CREATE UNIQUE INDEX IF NOT EXISTS ux_domains_proven ON domains(name) WHERE proven=1;
CREATE TABLE IF NOT EXISTS sending(workspace_id INTEGER PRIMARY KEY REFERENCES workspaces(id) ON DELETE CASCADE, host TEXT NOT NULL DEFAULT '', port INTEGER NOT NULL DEFAULT 587, user TEXT NOT NULL DEFAULT '', pass TEXT NOT NULL DEFAULT '', safety TEXT NOT NULL DEFAULT 'starttls' CHECK(safety IN ('starttls','tls','none')), test INTEGER NOT NULL DEFAULT 1, limits TEXT NOT NULL DEFAULT '{}', labels TEXT NOT NULL DEFAULT '', updated_at INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS inboxes(id INTEGER PRIMARY KEY AUTOINCREMENT, workspace_id INTEGER NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE, domain_id INTEGER NOT NULL REFERENCES domains(id), address TEXT NOT NULL, name TEXT NOT NULL DEFAULT '', purpose TEXT NOT NULL, owner_id INTEGER NOT NULL, who TEXT NOT NULL DEFAULT 'anyone' CHECK(who IN ('anyone','listed')), partners TEXT NOT NULL DEFAULT '',
 ask_new INTEGER NOT NULL DEFAULT 1, ask_files INTEGER NOT NULL DEFAULT 1, ask_over INTEGER NOT NULL DEFAULT 0, ask_words TEXT NOT NULL DEFAULT '', per_day INTEGER NOT NULL DEFAULT 20, keep_days INTEGER NOT NULL DEFAULT 90, test INTEGER NOT NULL DEFAULT 0,
 status TEXT NOT NULL DEFAULT 'on' CHECK(status IN ('on','paused','ended')), ends_at INTEGER NOT NULL DEFAULT 0, key_id INTEGER NOT NULL DEFAULT 0, made_by TEXT NOT NULL DEFAULT '', idem TEXT NOT NULL DEFAULT '', rev INTEGER NOT NULL DEFAULT 1, created_at INTEGER NOT NULL, UNIQUE(workspace_id,address));
CREATE INDEX IF NOT EXISTS ix_inboxes ON inboxes(address);
CREATE UNIQUE INDEX IF NOT EXISTS ux_inboxes_idem ON inboxes(workspace_id,key_id,idem) WHERE idem<>'';
CREATE TABLE IF NOT EXISTS threads(id INTEGER PRIMARY KEY AUTOINCREMENT, workspace_id INTEGER NOT NULL, inbox_id INTEGER NOT NULL REFERENCES inboxes(id) ON DELETE CASCADE, subject TEXT NOT NULL, label TEXT NOT NULL DEFAULT '', summary TEXT NOT NULL DEFAULT '', summary_upto INTEGER NOT NULL DEFAULT 0, last_at INTEGER NOT NULL, created_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS ix_threads ON threads(inbox_id,last_at);
CREATE TABLE IF NOT EXISTS mails(id INTEGER PRIMARY KEY AUTOINCREMENT, workspace_id INTEGER NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE, inbox_id INTEGER NOT NULL REFERENCES inboxes(id) ON DELETE CASCADE, thread_id INTEGER NOT NULL REFERENCES threads(id) ON DELETE CASCADE, way TEXT NOT NULL CHECK(way IN ('in','out')),
 status TEXT NOT NULL CHECK(status IN ('kept','draft','asked','refused','queued','sent','partly','test','failed','bounced','unknown','stopped')), source TEXT NOT NULL, msgid TEXT NOT NULL DEFAULT '', answers TEXT NOT NULL DEFAULT '', answers_id INTEGER NOT NULL DEFAULT 0, reply_to TEXT NOT NULL DEFAULT '', refs TEXT NOT NULL DEFAULT '[]', from_name TEXT NOT NULL DEFAULT '', from_email TEXT NOT NULL DEFAULT '', to_json TEXT NOT NULL DEFAULT '[]', cc_json TEXT NOT NULL DEFAULT '[]',
 subject TEXT NOT NULL DEFAULT '', body TEXT NOT NULL DEFAULT '', new_text TEXT NOT NULL DEFAULT '', quoted TEXT NOT NULL DEFAULT '', signature TEXT NOT NULL DEFAULT '', html TEXT NOT NULL DEFAULT '', links TEXT NOT NULL DEFAULT '[]', remote INTEGER NOT NULL DEFAULT 0, size INTEGER NOT NULL DEFAULT 0, auto TEXT NOT NULL DEFAULT '', hops INTEGER NOT NULL DEFAULT 0, notes TEXT NOT NULL DEFAULT '[]', warn TEXT NOT NULL DEFAULT '[]', proof TEXT NOT NULL DEFAULT '{}', verdict TEXT NOT NULL DEFAULT '', dup TEXT NOT NULL DEFAULT '', written_at INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL,
 rev INTEGER NOT NULL DEFAULT 1, by_user INTEGER NOT NULL DEFAULT 0, by_name TEXT NOT NULL DEFAULT '', key_id INTEGER NOT NULL DEFAULT 0, reasons TEXT NOT NULL DEFAULT '[]', decided_by INTEGER NOT NULL DEFAULT 0, decided_at INTEGER NOT NULL DEFAULT 0, decided_why TEXT NOT NULL DEFAULT '', idem TEXT NOT NULL DEFAULT '', idem_hash TEXT NOT NULL DEFAULT '', words TEXT NOT NULL DEFAULT '', queued_at INTEGER NOT NULL DEFAULT 0);
CREATE UNIQUE INDEX IF NOT EXISTS ux_mails_dup ON mails(inbox_id,dup) WHERE dup<>'';
CREATE UNIQUE INDEX IF NOT EXISTS ux_mails_idem ON mails(inbox_id,key_id,idem) WHERE idem<>'';
CREATE INDEX IF NOT EXISTS ix_mails_thread ON mails(thread_id,id);
CREATE INDEX IF NOT EXISTS ix_mails_msgid ON mails(inbox_id,msgid);
CREATE INDEX IF NOT EXISTS ix_mails_status ON mails(workspace_id,way,status);
CREATE INDEX IF NOT EXISTS ix_mails_from ON mails(inbox_id,from_email);
CREATE TABLE IF NOT EXISTS raws(mail_id INTEGER PRIMARY KEY REFERENCES mails(id) ON DELETE CASCADE, data BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS parts(mail_id INTEGER NOT NULL REFERENCES mails(id) ON DELETE CASCADE, n INTEGER NOT NULL, name TEXT NOT NULL, type TEXT NOT NULL, real TEXT NOT NULL, size INTEGER NOT NULL, sha TEXT NOT NULL, danger TEXT NOT NULL DEFAULT '[]', data BLOB, PRIMARY KEY(mail_id,n));
CREATE TABLE IF NOT EXISTS finds(mail_id INTEGER NOT NULL REFERENCES mails(id) ON DELETE CASCADE, n INTEGER NOT NULL, kind TEXT NOT NULL, label TEXT NOT NULL, text TEXT NOT NULL, value TEXT NOT NULL, start INTEGER NOT NULL, stop INTEGER NOT NULL, doubt TEXT NOT NULL DEFAULT '', PRIMARY KEY(mail_id,n));
CREATE TABLE IF NOT EXISTS rcpts(id INTEGER PRIMARY KEY AUTOINCREMENT, mail_id INTEGER NOT NULL REFERENCES mails(id) ON DELETE CASCADE, workspace_id INTEGER NOT NULL, email TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'waiting' CHECK(status IN ('waiting','sending','sent','test','failed','bounced','unknown','stopped')), tries INTEGER NOT NULL DEFAULT 0, next_at INTEGER NOT NULL DEFAULT 0, code INTEGER NOT NULL DEFAULT 0, say TEXT NOT NULL DEFAULT '', token TEXT NOT NULL UNIQUE, done_at INTEGER NOT NULL DEFAULT 0, UNIQUE(mail_id,email));
CREATE INDEX IF NOT EXISTS ix_rcpts ON rcpts(status,next_at);
CREATE INDEX IF NOT EXISTS ix_rcpts_email ON rcpts(workspace_id,email);
CREATE TABLE IF NOT EXISTS turned(id INTEGER PRIMARY KEY AUTOINCREMENT, workspace_id INTEGER NOT NULL, inbox_id INTEGER NOT NULL REFERENCES inboxes(id) ON DELETE CASCADE, email TEXT NOT NULL, why TEXT NOT NULL, n INTEGER NOT NULL DEFAULT 1, last_at INTEGER NOT NULL, UNIQUE(inbox_id,email,why));
CREATE TABLE IF NOT EXISTS happenings(id INTEGER PRIMARY KEY AUTOINCREMENT, workspace_id INTEGER NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE, inbox_id INTEGER NOT NULL, mail_id INTEGER NOT NULL DEFAULT 0, thread_id INTEGER NOT NULL DEFAULT 0, kind TEXT NOT NULL, created_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS ix_happenings ON happenings(workspace_id,id);
CREATE TABLE IF NOT EXISTS hooks(id INTEGER PRIMARY KEY AUTOINCREMENT, workspace_id INTEGER NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE, inbox_id INTEGER NOT NULL DEFAULT 0, name TEXT NOT NULL, url TEXT NOT NULL, secret TEXT NOT NULL, kinds TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'on' CHECK(status IN ('on','paused','resting')), lost INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS hook_sends(id INTEGER PRIMARY KEY AUTOINCREMENT, workspace_id INTEGER NOT NULL, hook_id INTEGER NOT NULL REFERENCES hooks(id) ON DELETE CASCADE, happening_id INTEGER NOT NULL, status TEXT NOT NULL DEFAULT 'waiting' CHECK(status IN ('waiting','sending','done','lost')), tries INTEGER NOT NULL DEFAULT 0, next_at INTEGER NOT NULL DEFAULT 0, code INTEGER NOT NULL DEFAULT 0, say TEXT NOT NULL DEFAULT '', millis INTEGER NOT NULL DEFAULT 0, done_at INTEGER NOT NULL DEFAULT 0, UNIQUE(hook_id,happening_id));
CREATE INDEX IF NOT EXISTS ix_hook_sends ON hook_sends(status,next_at);
CREATE TABLE IF NOT EXISTS doors(id INTEGER PRIMARY KEY AUTOINCREMENT, workspace_id INTEGER NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE, name TEXT NOT NULL, path TEXT NOT NULL UNIQUE, secret TEXT NOT NULL, used_at INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS box_keys(id INTEGER PRIMARY KEY AUTOINCREMENT, workspace_id INTEGER NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE, name TEXT NOT NULL, prefix TEXT NOT NULL, hash TEXT NOT NULL UNIQUE, inbox_id INTEGER NOT NULL DEFAULT 0, most INTEGER NOT NULL DEFAULT 0, days INTEGER NOT NULL DEFAULT 0, can_send INTEGER NOT NULL DEFAULT 0, created_by INTEGER NOT NULL, created_at INTEGER NOT NULL, used_at INTEGER NOT NULL DEFAULT 0);
CREATE VIRTUAL TABLE IF NOT EXISTS mail_words USING fts5(subject, who, body, tokenize='unicode61 remove_diacritics 2');
INSERT INTO mail_words(mail_words,rank) VALUES('secure-delete',1);
CREATE TRIGGER IF NOT EXISTS tr_mails AFTER DELETE ON mails BEGIN DELETE FROM mail_words WHERE rowid=OLD.id; END;
CREATE TRIGGER IF NOT EXISTS tr_inboxes AFTER DELETE ON inboxes BEGIN DELETE FROM box_keys WHERE inbox_id=OLD.id; DELETE FROM hooks WHERE inbox_id=OLD.id; END;
`

// settings of the mail house, read from the environment.
type config struct {
	Listen, Name, Cert, Key, DNS string
	Max                          int64
}

func readConfig() config {
	env := func(k, d string) string {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" {
			return v
		}
		return d
	}
	mb, _ := strconv.ParseInt(env("MAIL_MAX_MB", "10"), 10, 64)
	name := env("MAIL_HOSTNAME", "")
	if name == "" {
		if u, err := url.Parse(env("BASE_URL", "")); err == nil {
			name = u.Hostname()
		}
	}
	if name == "" {
		name = "localhost"
	}
	return config{Listen: env("MAIL_LISTEN", ""), Name: name, Cert: env("MAIL_TLS_CERT", ""), Key: env("MAIL_TLS_KEY", ""), DNS: env("MAIL_DNS", ""), Max: min(max(mb, 1), 50) << 20}
}

type service struct {
	a    *platform.App
	bg   context.Context
	db   *platform.DB // waits until the disk has everything: mail is confirmed only after that
	cfg  config
	dns  proof.Resolver
	now  func() int64
	set  atomic.Int64 // a clock that stands still, for the demo and for tests; 0 is the real time
	hold atomic.Bool  // the workers rest while the demo is played

	mailWake, hookWake chan struct{}

	every time.Duration
	// waits before the next try
	again, hookAgain []time.Duration

	mu      sync.Mutex
	bells   map[int64]map[chan struct{}]bool
	polls   map[string]int
	addr    string // where the mail server really listens
	secrets map[int64][3]string
}

func newService(bg context.Context, a *platform.App) (*service, error) {
	db, err := sql.Open("sqlite", "file:"+filepath.Join(a.Cfg.DataDir, "app.db")+"?_pragma=busy_timeout(8000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)&_pragma=secure_delete(1)&_pragma=synchronous(FULL)&_txlock=immediate")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(4)
	m := func(ns ...int) (out []time.Duration) {
		for _, n := range ns {
			out = append(out, time.Duration(n)*time.Second)
		}
		return
	}
	s := &service{a: a, bg: bg, db: &platform.DB{DB: db}, cfg: readConfig(), mailWake: make(chan struct{}, 1), hookWake: make(chan struct{}, 1), every: time.Second,
		again: m(60, 300, 900, 3600, 3*3600, 6*3600, 12*3600), hookAgain: m(5, 60, 300, 1800, 2*3600, 6*3600, 12*3600), bells: map[int64]map[chan struct{}]bool{}, polls: map[string]int{}}
	s.now = func() int64 {
		if v := s.set.Load(); v > 0 {
			return v
		}
		return platform.Now()
	}
	s.dns = guard{proof.NewDNS(s.cfg.DNS), s.cfg.DNS != ""}
	return s, nil
}

func (s *service) nudge() {
	for _, c := range []chan struct{}{s.mailWake, s.hookWake} {
		select {
		case c <- struct{}{}:
		default:
		}
	}
}

// ring tells everybody who waits for news of a workspace.
func (s *service) ring(ws int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for c := range s.bells[ws] {
		select {
		case c <- struct{}{}:
		default:
		}
	}
}

func (s *service) listen(ws int64) (chan struct{}, func()) {
	c := make(chan struct{}, 1)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.bells[ws] == nil {
		s.bells[ws] = map[chan struct{}]bool{}
	}
	s.bells[ws][c] = true
	return c, func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if delete(s.bells[ws], c); len(s.bells[ws]) == 0 {
			delete(s.bells, ws)
		}
	}
}

// reader is a database or a transaction.
type reader interface {
	All(q string, args ...any) ([]Row, error)
	One(q string, args ...any) (Row, error)
	Int(q string, args ...any) int64
}

// store offers the helpers of the database inside a transaction.
type store struct{ tx *sql.Tx }

func (s store) All(q string, args ...any) ([]Row, error) {
	rows, err := s.tx.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	cols, err := rows.Columns()
	if err != nil {
		return nil, err
	}
	out := []Row{}
	for rows.Next() {
		vals, ptrs := make([]any, len(cols)), make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			return nil, err
		}
		r := Row{}
		for i, c := range cols {
			if b, ok := vals[i].([]byte); ok {
				r[c] = string(b)
			} else {
				r[c] = vals[i]
			}
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s store) One(q string, args ...any) (Row, error) {
	rs, err := s.All(q, args...)
	if err != nil || len(rs) == 0 {
		return nil, err
	}
	return rs[0], nil
}

func (s store) Int(q string, args ...any) int64 {
	var n sql.NullInt64
	if s.tx.QueryRow(q, args...).Scan(&n) != nil {
		return 0
	}
	return n.Int64
}

func (s store) Run(q string, args ...any) error { _, err := s.tx.Exec(q, args...); return err }

func (s store) Changed(q string, args ...any) (int64, error) {
	r, err := s.tx.Exec(q, args...)
	if err != nil {
		return 0, err
	}
	return r.RowsAffected()
}

func (s store) Insert(table string, r Row) (int64, error) {
	cols, marks, args := []string{}, []string{}, []any{}
	for k, v := range r {
		cols, marks, args = append(cols, k), append(marks, "?"), append(args, v)
	}
	res, err := s.tx.Exec("INSERT INTO "+table+"("+strings.Join(cols, ",")+") VALUES("+strings.Join(marks, ",")+")", args...)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// load reads one record of a workspace.
func load(db reader, table string, ws, id int64) (Row, error) {
	r, err := db.One("SELECT * FROM "+table+" WHERE id=? AND workspace_id=?", id, ws)
	if err == nil && r == nil {
		err = platform.ErrNotFound
	}
	return r, err
}

func role(db reader, ws, uid int64) string {
	r, _ := db.One("SELECT m.role FROM members m JOIN users u ON u.id=m.user_id AND u.status='active' WHERE m.workspace_id=? AND m.user_id=?", ws, uid)
	return r.S("role")
}

func chief(role string) bool  { return role == "owner" || role == "manager" }
func worker(role string) bool { return chief(role) || role == "editor" }

// act is one change: everything in it happens or nothing.
type act struct {
	store
	s     *service
	ws    int64
	uid   int64
	after []func()
}

func (x *act) later(fn func()) { x.after = append(x.after, fn) }

// change is the only way to alter the data of the product.
func (s *service) change(ws, uid int64, fn func(*act) error) error {
	t, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = t.Rollback() }()
	x := &act{store: store{t}, s: s, ws: ws, uid: uid}
	if err := fn(x); err != nil {
		return err
	}
	if err := t.Commit(); err != nil {
		return err
	}
	for _, f := range x.after {
		f()
	}
	s.nudge()
	s.ring(ws)
	return nil
}

func (s *service) do(c *ctx, fn func(*act) error) error { return s.change(c.WSID(), c.UID(), fn) }

func (x *act) notify(uid int64, title, href string) {
	if uid > 0 && uid != x.uid {
		x.later(func() { x.s.a.Notify(uid, title, href) })
	}
}

// people are the members of a workspace.
func (s *service) people(ws int64) []Row {
	rs, _ := s.a.DB.All("SELECT u.id,u.name,m.role FROM members m JOIN users u ON u.id=m.user_id WHERE m.workspace_id=? AND u.status='active' ORDER BY u.name", ws)
	return rs
}

// names are the people of a workspace by number, also those who have left but still stand in its records.
func (s *service) names(ws int64) map[int64]string {
	out := map[int64]string{}
	rs, _ := s.a.DB.All("SELECT id,name FROM users WHERE id IN (SELECT user_id FROM members WHERE workspace_id=?1 UNION SELECT owner_id FROM inboxes WHERE workspace_id=?1 UNION SELECT decided_by FROM mails WHERE workspace_id=?1)", ws)
	for _, r := range rs {
		out[r.I("id")] = r.S("name")
	}
	return out
}

// model is the connection a workspace uses, its own or the shared one.
func (s *service) model(ws int64) agent.Model {
	t := .2
	w, _ := s.a.DB.One("SELECT * FROM workspaces WHERE id=?", ws)
	if w.S("llm_base") != "" && w.S("llm_model") != "" {
		return agent.Model{Base: w.S("llm_base"), Name: w.S("llm_model"), Key: s.a.Open(w.S("llm_key")), AllowPrivate: s.a.Cfg.AllowPrivateNet, Temperature: &t, MaxTokens: 1500}
	}
	return agent.Model{Base: s.a.Cfg.LLMBase, Name: s.a.Cfg.LLMModel, Key: s.a.Cfg.LLMKey, AllowPrivate: true, Temperature: &t, MaxTokens: 1500}
}

func jsonOf(v any) string { b, _ := json.Marshal(v); return string(b) }

func listOf(s string) []string { x := []string{}; _ = json.Unmarshal([]byte(s), &x); return x }

func line(s string, n int) string { return letter.Line(s, n) }

func oops(what string, err error) {
	if err != nil {
		slog.Error(what, "err", err)
	}
}

// Setup adds the product to the platform.
func Setup(bg context.Context, a *platform.App) error {
	s, err := newService(bg, a)
	if err != nil {
		return err
	}
	if err := s.prepare(); err != nil {
		return err
	}
	if err := s.openMail(); err != nil {
		return err
	}
	s.start()
	houses.Store(a, s)
	return nil
}

var houses sync.Map // the service of each app, for the demo

func (s *service) prepare() error {
	if err := s.modules(); err != nil {
		return err
	}
	if _, err := s.db.Exec(schema); err != nil {
		return err
	}
	s.boxRoutes()
	s.mailRoutes()
	s.domainRoutes()
	s.hookRoutes()
	s.keyRoutes()
	s.apiRoutes()
	s.modelRoutes()
	s.a.Dashboard = s.wall
	return s.recover()
}

// recover looks after what was under way when the server stopped. A mail that may have been handed over already is
// marked as unknown and never sent again by itself.
func (s *service) recover() error {
	rs, err := s.db.All("SELECT * FROM rcpts WHERE status='sending'")
	if err != nil {
		return err
	}
	for _, r := range rs {
		if err := s.change(r.I("workspace_id"), 0, func(x *act) error {
			return x.settle(r, "unknown", 0, "The server stopped while this mail was being handed over. It may have arrived.", 0)
		}); err != nil {
			return err
		}
	}
	_, err = s.db.Exec("UPDATE hook_sends SET status='waiting' WHERE status='sending'") // receivers know the number of the event
	return err
}

func (s *service) start() {
	s.a.Every(s.bg, 30*time.Second, func(context.Context) {
		if !s.hold.Load() {
			s.tick()
		}
	})
	for range 4 {
		go s.loop(s.mailWake, s.sendOne)
	}
	for range 6 {
		go s.loop(s.hookWake, s.hookOne)
	}
	go func() {
		<-s.bg.Done()
		time.Sleep(4 * time.Second)
		_ = s.db.Close()
	}()
}

func (s *service) loop(wake chan struct{}, one func() bool) {
	for s.bg.Err() == nil {
		if !s.hold.Load() && one() {
			continue
		}
		select {
		case <-s.bg.Done():
		case <-wake:
		case <-time.After(s.every):
		}
	}
}

// openMail starts the SMTP server when an address for it is set.
func (s *service) openMail() error {
	if s.cfg.Listen == "" {
		return nil
	}
	srv := &smtpd.Server{Name: s.cfg.Name, MaxSize: s.cfg.Max, MaxRcpt: 25, MaxConns: 200, PerIP: 20, Open: s.smtpOpen, Rcpt: s.smtpRcpt, Keep: s.smtpKeep, Wait: 2 * time.Minute, DataWait: 5 * time.Minute, Slow: time.Second}
	if s.cfg.Cert != "" {
		t, err := certs(s.cfg.Cert, s.cfg.Key)
		if err != nil {
			return err
		}
		srv.TLS = t
	}
	l, err := listenTCP(s.cfg.Listen)
	if err != nil {
		return err
	}
	s.addr = l.Addr().String()
	slog.Info("mail server", "address", s.addr, "name", s.cfg.Name, "starttls", srv.TLS != nil)
	go srv.Serve(s.bg, l)
	return nil
}
