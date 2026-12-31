package app

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/imranbru99/agentmail-alternative-source-code/internal/letter"
	"github.com/imranbru99/agentmail-alternative-source-code/internal/platform"
	"github.com/imranbru99/agentmail-alternative-source-code/internal/proof"
)

// record is one line that belongs into the DNS of a domain.
type record struct {
	Kind, Name, Value, For string
	State                  string // seen, missing, other or unknown
	Found                  []string
	Must                   bool
}

func (s *service) records(d Row) []record {
	n := d.S("name")
	rs := []record{
		{Kind: "TXT", Name: "_pillarbox." + n, Value: "pillarbox=" + d.S("token"), For: "Proves that the domain is yours. Without it the domain takes no mail here.", Must: true},
		{Kind: "MX", Name: n, Value: "10 " + s.cfg.Name + ".", For: "Leads mail for the domain to this server.", Must: true},
		{Kind: "TXT", Name: d.S("selector") + "._domainkey." + n, Value: "v=DKIM1; k=rsa; p=" + d.S("public"), For: "The public key for the signature on your mail (DKIM).", Must: true},
		{Kind: "TXT", Name: n, Value: "v=spf1 include:YOUR-PROVIDER -all", For: "Names the servers that may send for the domain (SPF). Your mail provider tells you the exact line."},
		{Kind: "TXT", Name: "_dmarc." + n, Value: "v=DMARC1; p=quarantine", For: "Tells others what to do with mail that is not really from you (DMARC)."},
	}
	if d.S("next_selector") != "" {
		rs = slices.Insert(rs, 3, record{Kind: "TXT", Name: d.S("next_selector") + "._domainkey." + n, Value: "v=DKIM1; k=rsa; p=" + d.S("next_public"), For: "Your new key. It is used for signing as soon as it is found in DNS.", Must: true})
	}
	return rs
}

type sight struct {
	State string   `json:"state"`
	Found []string `json:"found"`
}

// look asks DNS for the records of a domain.
func (s *service) look(bg context.Context, d Row) map[string]sight {
	bg, stop := context.WithTimeout(bg, 25*time.Second)
	defer stop()
	out := map[string]sight{}
	for i, r := range s.records(d) {
		var got []string
		var err error
		if r.Kind == "MX" {
			got, err = s.dns.MX(bg, r.Name)
		} else {
			got, err = s.dns.TXT(bg, r.Name)
		}
		v := sight{State: "missing", Found: []string{}}
		if err != nil && !errors.Is(err, proof.ErrNone) {
			v.State = "unknown"
		}
		keep := func(f func(string) bool) {
			for _, g := range got {
				if f(g) && len(v.Found) < 4 {
					v.Found = append(v.Found, line(g, 500))
				}
			}
		}
		set := func(ok bool) {
			if ok {
				v.State = "seen"
			} else if len(v.Found) > 0 {
				v.State = "other"
			}
		}
		tight := func(x string) string { return strings.Join(strings.Fields(x), "") }
		has := func(p string) func(string) bool {
			return func(g string) bool { return strings.HasPrefix(strings.ToLower(tight(g)), p) }
		}
		switch {
		case i == 0:
			keep(has("pillarbox="))
			set(slices.ContainsFunc(got, func(g string) bool { return strings.TrimSpace(g) == r.Value }))
		case r.Kind == "MX":
			keep(func(string) bool { return true })
			set(slices.Contains(got, strings.ToLower(s.cfg.Name)))
		case strings.Contains(r.Name, "._domainkey."):
			keep(func(string) bool { return true })
			_, want, _ := strings.Cut(r.Value, "p=")
			set(slices.ContainsFunc(got, func(g string) bool { return strings.Contains(tight(g), "p="+want) }))
		case r.Name == d.S("name"):
			keep(has("v=spf1"))
			set(len(v.Found) == 1)
		default:
			keep(has("v=dmarc1"))
			set(len(v.Found) == 1)
		}
		out[r.Kind+" "+r.Name] = v
	}
	return out
}

func (s *service) checkDomain(bg context.Context, ws, id int64) (string, error) {
	d, err := load(s.db, "domains", ws, id)
	if err != nil {
		return "", err
	}
	if practice(d.S("name")) {
		return "This is a practice domain. It does not exist in DNS, so there is nothing to look up.", nil
	}
	seen := s.look(bg, d)
	say := "Looked up."
	err = s.change(ws, 0, func(x *act) error {
		now, err := load(x, "domains", ws, id)
		if err != nil {
			return err
		}
		if now.S("token") != d.S("token") {
			return nil
		}
		if err := x.Run("UPDATE domains SET seen=?,checked_at=? WHERE id=?", jsonOf(seen), s.now(), id); err != nil {
			return err
		}
		mine := seen["TXT _pillarbox."+d.S("name")].State
		if mine == "seen" && !now.B("proven") {
			// whoever has the record in DNS now has the domain, also if it was proven elsewhere before
			if err := x.Run("UPDATE domains SET proven=0 WHERE name=?", d.S("name")); err != nil {
				return err
			}
			if err := x.Run("UPDATE domains SET proven=1 WHERE id=?", id); err != nil {
				return err
			}
			say = "The domain is yours. Its inboxes can take mail now."
		} else if mine == "missing" || mine == "other" {
			if now.B("proven") {
				if err := x.Run("UPDATE domains SET proven=0 WHERE id=?", id); err != nil {
					return err
				}
				say = "The record that proves the domain is gone. The domain takes no more mail until it is back."
			} else {
				say = "The record that proves the domain was not found. New records can take some hours to be seen everywhere."
			}
		} else if mine == "unknown" {
			say = "The name server did not answer. Please try again later. Nothing was changed."
		}
		if n := now.S("next_selector"); n != "" && n == d.S("next_selector") && seen["TXT "+n+"._domainkey."+d.S("name")].State == "seen" {
			say += " The new signing key is in use."
			return x.Run("UPDATE domains SET selector=next_selector,private=next_private,public=next_public,next_selector='',next_private='',next_public='' WHERE id=?", id)
		}
		return nil
	})
	return say, err
}

func (x *act) addDomain(name string) (int64, error) {
	n, ok := letter.Domain(name)
	if !ok {
		return 0, userErr("Enter a domain name, for example mail.example.org.")
	}
	if x.Int("SELECT COUNT(*) FROM domains WHERE workspace_id=?", x.ws) >= 20 {
		return 0, userErr("A workspace can have 20 domains.")
	}
	if x.Int("SELECT COUNT(*) FROM domains WHERE workspace_id=? AND name=?", x.ws, n) > 0 {
		return 0, userErr("The domain is here already.")
	}
	proven := practice(n)
	if proven && x.Int("SELECT COUNT(*) FROM domains WHERE name=? AND proven=1", n) > 0 {
		return 0, userErr("This practice name is taken. Choose another one that ends in .test.")
	}
	private, public, err := proof.NewKey()
	if err != nil {
		return 0, err
	}
	return x.Insert("domains", Row{"workspace_id": x.ws, "name": n, "token": platform.Token(16), "proven": proven, "selector": "pb1", "private": x.s.a.Seal(private), "public": public, "created_at": x.s.now()})
}

func (s *service) domainRoutes() {
	a := s.a
	a.Member("GET /app/domains", "viewer", func(c *ctx) error {
		rs, err := s.db.All("SELECT d.id,d.name,d.proven,d.checked_at,d.selector,(SELECT COUNT(*) FROM inboxes i WHERE i.domain_id=d.id) AS n FROM domains d WHERE d.workspace_id=? ORDER BY d.id", c.WSID())
		if err != nil {
			return err
		}
		for _, r := range rs {
			r["practice"], r["shown"] = practice(r.S("name")), letter.Readable(r.S("name"))
		}
		return c.Render("domains", Row{"Title": "Domains", "Rows": rs, "Chief": c.Can("manager"), "Listen": s.cfg.Listen, "Host": s.cfg.Name, "TLS": s.cfg.Cert != ""})
	})
	a.Member("POST /app/domains", "manager", func(c *ctx) error {
		id := int64(0)
		if err := s.do(c, func(x *act) error {
			var err error
			id, err = x.addDomain(c.F("name"))
			return err
		}); err != nil {
			return err
		}
		c.Audit("domain.create", line(c.F("name"), 200))
		return c.Go(fmt.Sprintf("/app/domains/%d", id), "Added.")
	})
	a.Member("GET /app/domains/{id}", "viewer", func(c *ctx) error {
		d, err := load(s.db, "domains", c.WSID(), c.ID("id"))
		if err != nil {
			return err
		}
		rs, seen := s.records(d), map[string]sight{}
		unjson(d.S("seen"), &seen)
		for i, r := range rs {
			if v, ok := seen[r.Kind+" "+r.Name]; ok {
				rs[i].State, rs[i].Found = v.State, v.Found
			}
		}
		delete(d, "private")
		delete(d, "next_private")
		n := s.db.Int("SELECT COUNT(*) FROM inboxes WHERE domain_id=?", d.I("id"))
		return c.Render("domain", Row{"Title": letter.Readable(d.S("name")), "D": d, "Records": rs, "Practice": practice(d.S("name")), "Chief": c.Can("manager"), "Count": n, "Listen": s.cfg.Listen})
	})
	a.Member("POST /app/domains/{id}/{what}", "manager", func(c *ctx) error {
		id, what, back, say := c.ID("id"), c.R.PathValue("what"), "/app/domains/"+c.R.PathValue("id"), "Done."
		switch what {
		case "check":
			if !a.Allow("dns:"+c.WS.S("id"), 20, 10*time.Minute) {
				return userErr("Please wait a few minutes before the next look.")
			}
			say, err := s.checkDomain(c.R.Context(), c.WSID(), id)
			if err != nil {
				return err
			}
			return c.Go(back, say)
		case "key":
			private, public, err := proof.NewKey()
			if err != nil {
				return err
			}
			if err := s.do(c, func(x *act) error {
				d, err := load(x, "domains", x.ws, id)
				if err != nil {
					return err
				}
				n := 1
				_, _ = fmt.Sscanf(d.S("selector"), "pb%d", &n)
				if practice(d.S("name")) {
					return x.Run("UPDATE domains SET selector=?,private=?,public=? WHERE id=?", fmt.Sprintf("pb%d", n+1), a.Seal(private), public, id)
				}
				return x.Run("UPDATE domains SET next_selector=?,next_private=?,next_public=? WHERE id=?", fmt.Sprintf("pb%d", n+1), a.Seal(private), public, id)
			}); err != nil {
				return err
			}
			say = "A new key is ready. Mail is signed with the old one until the new one is found in DNS."
		case "delete":
			if err := s.do(c, func(x *act) error {
				d, err := load(x, "domains", x.ws, id)
				if err != nil {
					return err
				}
				if n := x.Int("SELECT COUNT(*) FROM inboxes WHERE domain_id=?", id); n > 0 {
					return userErr("%d inboxes use this domain. Delete them first.", n)
				}
				return x.Run("DELETE FROM domains WHERE id=?", d.I("id"))
			}); err != nil {
				return err
			}
			back, say = "/app/domains", "Deleted."
		default:
			return platform.ErrNotFound
		}
		c.Audit("domain."+what, c.R.PathValue("id"))
		return c.Go(back, say)
	})
}
