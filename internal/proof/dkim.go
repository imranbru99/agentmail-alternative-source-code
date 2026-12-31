package proof

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

type rawField struct{ name, raw string } // raw is the whole field with its line ends

func cut(msg []byte) ([]rawField, []byte) {
	fs, i := []rawField{}, 0
	for i < len(msg) {
		j := bytes.Index(msg[i:], []byte("\r\n"))
		if j < 0 {
			j = len(msg) - i
		}
		l := string(msg[i:min(i+j+2, len(msg))])
		i = min(i+j+2, len(msg))
		if l == "\r\n" {
			return fs, msg[i:]
		}
		if (l[0] == ' ' || l[0] == '\t') && len(fs) > 0 {
			fs[len(fs)-1].raw += l
			continue
		}
		n, _, _ := strings.Cut(l, ":")
		fs = append(fs, rawField{strings.ToLower(strings.TrimSpace(n)), l})
	}
	return fs, nil
}

var spaces = regexp.MustCompile(`[ \t]+`)

func relaxHeader(raw string) string {
	k, v, _ := strings.Cut(raw, ":")
	v = strings.ReplaceAll(v, "\r\n", "")
	return strings.ToLower(strings.TrimRight(k, " \t")) + ":" + strings.Trim(spaces.ReplaceAllString(v, " "), " \t") + "\r\n"
}

func canonBody(b []byte, relaxed bool) []byte {
	if relaxed {
		var o bytes.Buffer
		for l := range bytes.SplitAfterSeq(b, []byte("\r\n")) {
			end := bytes.HasSuffix(l, []byte("\r\n"))
			o.Write(bytes.TrimRight(spaces.ReplaceAll(bytes.TrimSuffix(l, []byte("\r\n")), []byte(" ")), " "))
			if end {
				o.WriteString("\r\n")
			}
		}
		b = o.Bytes()
	}
	for bytes.HasSuffix(b, []byte("\r\n")) {
		b = b[:len(b)-2]
	}
	if len(b) == 0 && relaxed {
		return nil
	}
	return append(b[:len(b):len(b)], '\r', '\n')
}

// NewKey makes a signing key. It returns the private key as PEM and the public one for the DNS record.
func NewKey() (private, public string, err error) {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return "", "", err
	}
	p, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
	if err != nil {
		return "", "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)})), base64.StdEncoding.EncodeToString(p), nil
}

// signed are the fields covered by a signature. The important ones are named once more than they occur, so that
// nobody can add a second one later.
var signed = []string{"from", "from", "to", "to", "cc", "cc", "subject", "subject", "date", "date", "message-id", "message-id", "in-reply-to", "references", "reply-to", "mime-version", "content-type", "content-type", "content-transfer-encoding", "auto-submitted"}

// Sign puts a DKIM signature in front of a message.
func Sign(msg []byte, domain, selector, key string, now time.Time) ([]byte, error) {
	b, _ := pem.Decode([]byte(key))
	if b == nil {
		return nil, errors.New("the signing key cannot be read")
	}
	k, err := x509.ParsePKCS1PrivateKey(b.Bytes)
	if err != nil {
		return nil, errors.New("the signing key cannot be read")
	}
	fs, body := cut(msg)
	sum := sha256.Sum256(canonBody(body, true))
	head := fmt.Sprintf("DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=%s; s=%s;\r\n t=%d; h=%s;\r\n bh=%s;\r\n b=", domain, selector, now.Unix(), strings.Join(signed, ":"), base64.StdEncoding.EncodeToString(sum[:]))
	h := sha256.Sum256([]byte(pick(fs, signed, true) + strings.TrimSuffix(relaxHeader(head), "\r\n")))
	sig, err := rsa.SignPKCS1v15(rand.Reader, k, crypto.SHA256, h[:])
	if err != nil {
		return nil, err
	}
	e := base64.StdEncoding.EncodeToString(sig)
	var o strings.Builder
	o.WriteString(head)
	for len(e) > 72 {
		o.WriteString(e[:72] + "\r\n ")
		e = e[72:]
	}
	o.WriteString(e + "\r\n")
	return append([]byte(o.String()), msg...), nil
}

func pick(fs []rawField, names []string, relaxed bool) string {
	used, o := map[string]int{}, strings.Builder{}
	for _, n := range names {
		n = strings.ToLower(strings.TrimSpace(n))
		k := used[n]
		used[n]++
		for i := len(fs) - 1; i >= 0; i-- {
			if fs[i].name != n {
				continue
			}
			if k--; k < 0 {
				if relaxed {
					o.WriteString(relaxHeader(fs[i].raw))
				} else {
					o.WriteString(fs[i].raw)
				}
				break
			}
		}
	}
	return o.String()
}

// Signature is the result for one DKIM signature.
type Signature struct{ Domain, Selector, Result, Why string }

func tags(s string) map[string]string {
	m := map[string]string{}
	for t := range strings.SplitSeq(s, ";") {
		if k, v, ok := strings.Cut(t, "="); ok {
			if _, twice := m[strings.TrimSpace(k)]; !twice {
				m[strings.TrimSpace(k)] = strings.TrimSpace(v)
			}
		}
	}
	return m
}

func squeeze(s string) string { return strings.Join(strings.Fields(s), "") }

var bTag = regexp.MustCompile(`(^|;)([ \t\r\n]*b[ \t\r\n]*=)[^;]*`)

// Verify checks the signatures of a message, at most five of them.
func Verify(ctx context.Context, r Resolver, msg []byte, now time.Time) []Signature {
	fs, body := cut(msg)
	out := []Signature{}
	for _, f := range fs {
		if f.name == "dkim-signature" {
			if len(out) == 5 {
				break
			}
			out = append(out, verify(ctx, r, fs, body, f.raw, now))
		}
	}
	return out
}

func verify(ctx context.Context, r Resolver, fs []rawField, body []byte, raw string, now time.Time) (s Signature) {
	_, v, _ := strings.Cut(raw, ":")
	t := tags(strings.ReplaceAll(v, "\r\n", ""))
	s = Signature{Domain: strings.ToLower(t["d"]), Selector: strings.ToLower(t["s"]), Result: PermError}
	bad := func(res, why string) Signature { s.Result, s.Why = res, why; return s }
	names := strings.Split(t["h"], ":")
	switch {
	case t["v"] != "1" || s.Domain == "" || s.Selector == "" || t["b"] == "" || t["bh"] == "":
		return bad(PermError, "The signature is incomplete.")
	case !slices.ContainsFunc(names, func(n string) bool { return strings.EqualFold(strings.TrimSpace(n), "from") }):
		return bad(PermError, "The sender is not covered by the signature.")
	case t["l"] != "":
		return bad(PermError, "The signature covers only a part of the text.")
	}
	if i := t["i"]; i != "" {
		if h := strings.ToLower(i[strings.LastIndexByte(i, '@')+1:]); h != s.Domain && !strings.HasSuffix(h, "."+s.Domain) {
			return bad(PermError, "The signature contradicts itself.")
		}
	}
	if x, err := strconv.ParseInt(t["x"], 10, 64); err == nil && x < now.Unix() {
		return bad(Fail, "The signature has expired.")
	}
	hc, bc, _ := strings.Cut(strings.ToLower(t["c"]), "/")
	sum := sha256.Sum256(canonBody(body, bc == "relaxed"))
	if base64.StdEncoding.EncodeToString(sum[:]) != squeeze(t["bh"]) {
		return bad(Fail, "The text was changed after it had been signed.")
	}
	sig, err := base64.StdEncoding.DecodeString(squeeze(t["b"]))
	if err != nil {
		return bad(PermError, "The signature cannot be read.")
	}
	recs, err := r.TXT(ctx, s.Selector+"._domainkey."+s.Domain)
	if errors.Is(err, ErrNone) {
		return bad(PermError, "There is no key for this signature in DNS.")
	}
	if err != nil {
		return bad(TempError, "The key could not be looked up.")
	}
	k := tags(strings.Join(recs, ""))
	if len(recs) > 1 {
		k = tags(recs[0])
	}
	if k["p"] == "" {
		return bad(PermError, "The key was withdrawn.")
	}
	der, err := base64.StdEncoding.DecodeString(squeeze(k["p"]))
	if err != nil {
		return bad(PermError, "The key in DNS cannot be read.")
	}
	own := strings.TrimSuffix(bTag.ReplaceAllString(v, "$1$2"), "\r\n")
	name, _, _ := strings.Cut(raw, ":")
	data := pick(fs, names, hc == "relaxed")
	if hc == "relaxed" {
		data += strings.TrimSuffix(relaxHeader("dkim-signature:"+own), "\r\n")
	} else {
		data += name + ":" + own
	}
	h := sha256.Sum256([]byte(data))
	good := false
	switch strings.ToLower(t["a"]) {
	case "rsa-sha256":
		if k["k"] != "" && k["k"] != "rsa" {
			return bad(PermError, "The key is of another kind.")
		}
		p, err := x509.ParsePKIXPublicKey(der)
		pub, ok := p.(*rsa.PublicKey)
		if err != nil || !ok {
			if pub, err = x509.ParsePKCS1PublicKey(der); err != nil {
				return bad(PermError, "The key in DNS cannot be read.")
			}
		}
		if pub.N.BitLen() < 1024 || pub.N.BitLen() > 8192 {
			return bad(PermError, "The key is too weak to prove anything.")
		}
		good = rsa.VerifyPKCS1v15(pub, crypto.SHA256, h[:], sig) == nil
	case "ed25519-sha256":
		good = k["k"] == "ed25519" && len(der) == ed25519.PublicKeySize && ed25519.Verify(der, h[:], sig)
	default:
		return bad(PermError, "The kind of signature is not supported.")
	}
	if !good {
		return bad(Fail, "The signature does not fit the message.")
	}
	s.Result = Pass
	return s
}
