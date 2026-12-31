package letter

import (
	"regexp"
	"strings"
	"unicode"

	"golang.org/x/text/unicode/norm"
)

// base is a letter without its accent.
func base(r rune) rune {
	if d := []rune(norm.NFD.String(string(r))); len(d) > 1 && unicode.Is(unicode.Mn, d[1]) {
		return d[0]
	}
	return r
}

// Split is a text in three parts: what the person wrote now, the earlier text they quoted, and their signature.
type Split struct{ New, Quoted, Signature string }

var (
	wrote    = regexp.MustCompile(`(?i)^(on\b.{4,300}\bwrote|am\b.{4,300}\bschrieb\b.*|le\b.{4,300}\ba écrit|el\b.{4,300}\bescribió|il\b.{4,300}\bha scritto|op\b.{4,300}\bschreef\b.*|em\b.{4,300}\bescreveu|.{4,300}\bnapisał\(?a?\)?)\s*:?\s*$`)
	original = regexp.MustCompile(`(?i)^\s*(-{2,}\s*(original message|forwarded message|ursprüngliche nachricht|message d'origine|mensaje original|messaggio originale)\s*-{2,}|begin forwarded message:|_{20,})\s*$`)
	block    = regexp.MustCompile(`(?i)^\s*\*?(from|von|de|da|van)\s?:\*?\s+\S`)
	blockTwo = regexp.MustCompile(`(?i)^\s*\*?(sent|date|to|subject|gesendet|datum|an|betreff|envoyé|à|objet|enviado|para|asunto|inviato|oggetto|verzonden|aan|onderwerp)\s?:\*?\s+\S`)
	mobile   = regexp.MustCompile(`(?i)^\s*(sent from my \S.{0,40}|sent from (outlook|mail|yahoo).{0,40}|get outlook for (ios|android).{0,60}|von meinem \S.{0,40} gesendet|envoyé de mon \S.{0,40})\s*$`)
)

// SplitReply separates the new words of a reply from the quoted ones. It follows habits of mail programs and is not
// always right. The original stays, so nothing is lost.
func SplitReply(text string) Split {
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	quoted := make([]bool, len(lines))
	isQ := func(l string) bool { return strings.HasPrefix(strings.TrimLeft(l, " \t"), ">") }
	cut, lastQ := len(lines), -1
	for i, l := range lines {
		if isQ(l) {
			lastQ = i
		}
	}
	for i, l := range lines {
		t := strings.TrimSpace(l)
		if isQ(l) {
			quoted[i] = true
			continue
		}
		if t == "" {
			continue
		}
		next := ""
		for _, n := range lines[i+1:] {
			if strings.TrimSpace(n) != "" {
				next = n
				break
			}
		}
		joined := t
		if i+1 < len(lines) && len(t) > 20 && !strings.HasSuffix(t, ":") {
			joined = t + " " + strings.TrimSpace(lines[i+1]) // the line “On … wrote:” is often broken in two
		}
		if wrote.MatchString(t) || joined != t && wrote.MatchString(joined) {
			quoted[i] = true
			if joined != t && !wrote.MatchString(t) {
				quoted[i+1] = true
			}
			if lastQ <= i { // the program did not mark the quoted lines
				cut = i
				break
			}
			continue
		}
		if original.MatchString(t) || i > 0 && block.MatchString(t) && blockTwo.MatchString(next) {
			cut = i
			break
		}
	}
	for i := cut; i < len(lines); i++ {
		quoted[i] = true
	}
	sig := len(lines)
	for i, l := range lines {
		if quoted[i] {
			continue
		}
		if l == "-- " || strings.TrimRight(l, " ") == "--" || mobile.MatchString(l) {
			after := 0
			for j := i + 1; j < len(lines) && !quoted[j]; j++ {
				after++
			}
			if after <= 15 {
				sig = i
				break
			}
		}
	}
	var s Split
	a, q, g := []string{}, []string{}, []string{}
	end := false
	for i, l := range lines {
		switch {
		case quoted[i]:
			q = append(q, l)
			end = end || i > sig
		case i >= sig && !end:
			g = append(g, l)
		default:
			a = append(a, l)
		}
	}
	tidy := func(x []string) string {
		return strings.Trim(regexp.MustCompile(`\n{3,}`).ReplaceAllString(strings.Join(x, "\n"), "\n\n"), "\n \t")
	}
	s.New, s.Quoted, s.Signature = tidy(a), tidy(q), tidy(g)
	return s
}
