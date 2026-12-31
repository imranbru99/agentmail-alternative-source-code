package letter

import (
	"bytes"
	"strings"
)

// Report is a delivery status message: another server tells what became of a mail.
type Report struct {
	MessageID string // of the mail it is about
	Rows      []Fate
}

// Fate is what happened for one receiver.
type Fate struct{ Email, Action, Status, Why string }

func parseReport(b []byte) *Report {
	r := &Report{}
	for _, g := range bytes.Split(bytes.ReplaceAll(b, []byte("\r\n"), []byte("\n")), []byte("\n\n")) {
		h := parseHeader(append(bytes.TrimLeft(g, "\n"), '\n'), func(string, ...any) {})
		to := h.Get("Final-Recipient")
		if to == "" {
			to = h.Get("Original-Recipient")
		}
		if to == "" || len(r.Rows) >= 50 {
			continue
		}
		if _, v, ok := strings.Cut(to, ";"); ok {
			to = v
		}
		e, ok := Normal(strings.Trim(strings.TrimSpace(to), "<>"))
		if !ok {
			continue
		}
		_, why, _ := strings.Cut(h.Get("Diagnostic-Code"), ";")
		st, _, _ := strings.Cut(strings.TrimSpace(h.Get("Status")), " ")
		r.Rows = append(r.Rows, Fate{e, strings.ToLower(strings.TrimSpace(h.Get("Action"))), Line(st, 20), Line(why, 300)})
	}
	return r
}
