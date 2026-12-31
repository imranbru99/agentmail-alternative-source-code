package letter

import (
	"fmt"
	stdhtml "html"
	"net/url"
	"regexp"
	"strings"

	"golang.org/x/net/html"
	"golang.org/x/net/html/atom"
)

var (
	keep   = set("p div span br hr h1 h2 h3 h4 h5 h6 b strong i em u s small sub sup blockquote pre code ul ol li dl dt dd table thead tbody tfoot tr td th caption")
	void   = set("br hr")
	drop   = set("script style head title meta link base iframe frame frameset object embed applet noscript template svg math audio video source track canvas map area select option datalist dialog slot")
	blocks = set("p div br hr h1 h2 h3 h4 h5 h6 blockquote pre ul ol li dl dt dd table tr caption center section article header footer main aside form fieldset")
	// hiding finds the usual ways to put text into a mail that its reader does not see.
	hiding = regexp.MustCompile(`(?i)(display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0*(\.0+)?(px|pt|em|rem|%)?\s*(;|$|!)|opacity\s*:\s*0*(\.0+)?\s*(;|$|!)|(max-)?height\s*:\s*0(px|pt|em)?\s*(;|$|!)|mso-hide\s*:\s*all|text-indent\s*:\s*-\d{3,}|(left|top)\s*:\s*-\d{3,}px|font\s*:\s*0(px|pt)?[ /])`)
	outer  = regexp.MustCompile(`(?i)url\s*\(\s*["']?\s*(https?:|//)`)
)

func set(s string) map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields(s) {
		m[w] = true
	}
	return m
}

func attr(n *html.Node, k string) string {
	for _, a := range n.Attr {
		if a.Key == k && a.Namespace == "" {
			return a.Val
		}
	}
	return ""
}

func isHidden(n *html.Node) bool {
	for _, a := range n.Attr {
		if a.Key == "hidden" {
			return true
		}
	}
	return hiding.MatchString(attr(n, "style"))
}

func outside(s string) bool {
	s = strings.ToLower(strings.TrimSpace(s))
	return strings.HasPrefix(s, "http:") || strings.HasPrefix(s, "https:") || strings.HasPrefix(s, "//")
}

func tree(s string) *html.Node {
	if len(s) > maxText {
		s = s[:maxText]
	}
	n, err := html.Parse(strings.NewReader(s))
	if err != nil { // nested too deep for the parser: read the words only
		var b strings.Builder
		z, skip := html.NewTokenizer(strings.NewReader(s)), 0
		for {
			t := z.Next()
			if t == html.ErrorToken {
				break
			}
			name, _ := z.TagName()
			if t == html.StartTagToken && drop[string(name)] {
				skip++
			} else if t == html.EndTagToken && drop[string(name)] && skip > 0 {
				skip--
			} else if t == html.TextToken && skip == 0 {
				b.WriteString(string(z.Text()))
				b.WriteByte('\n')
			}
		}
		p := &html.Node{Type: html.ElementNode, Data: "p", DataAtom: atom.P}
		p.AppendChild(&html.Node{Type: html.TextNode, Data: b.String()})
		return p
	}
	return n
}

// FromHTML makes readable text. Earlier mails in it are marked with “> ”. It also returns the links, the number of
// things that would be loaded from outside, and whether there was text that a reader would not have seen.
func FromHTML(s string) (text string, links []Link, remote int, hidden bool) {
	var b strings.Builder
	depth := 0
	nl := func() {
		if t := b.String(); t != "" && !strings.HasSuffix(t, "\n") && !strings.HasSuffix(t, "> ") {
			b.WriteByte('\n')
		}
	}
	atStart := func() bool { t := b.String(); return t == "" || strings.HasSuffix(t, "\n") }
	size := 0
	write := func(t string) {
		if t == "" || size > maxText {
			return
		}
		size += len(t)
		if atStart() {
			b.WriteString(strings.Repeat("> ", min(depth, 20)))
		}
		b.WriteString(t)
	}
	// strings.Builder.String is cheap, it does not copy
	var walk func(n *html.Node, pre bool)
	walk = func(n *html.Node, pre bool) {
		switch n.Type {
		case html.TextNode:
			if pre {
				for i, l := range strings.Split(n.Data, "\n") {
					if i > 0 {
						b.WriteByte('\n')
					}
					write(l)
				}
				return
			}
			t := strings.Join(strings.Fields(n.Data), " ")
			if t == "" {
				if n.Data != "" && !atStart() && !strings.HasSuffix(b.String(), " ") {
					b.WriteByte(' ')
				}
				return
			}
			if !atStart() && strings.TrimLeft(n.Data, " \t\r\n") != n.Data && !strings.HasSuffix(b.String(), " ") {
				b.WriteByte(' ')
			}
			write(t)
			if strings.TrimRight(n.Data, " \t\r\n") != n.Data {
				b.WriteByte(' ')
			}
			return
		case html.ElementNode:
			if outside(attr(n, "src")) || outside(attr(n, "background")) || outside(attr(n, "poster")) || outside(attr(n, "srcset")) || n.Data == "link" && outside(attr(n, "href")) || outer.MatchString(attr(n, "style")) {
				remote++
			}
			if n.Data == "style" && n.FirstChild != nil && (outer.MatchString(n.FirstChild.Data) || strings.Contains(strings.ToLower(n.FirstChild.Data), "@import")) {
				remote++
			}
			if drop[n.Data] || n.Data == "input" || n.Data == "textarea" || n.Data == "button" {
				if n.Data == "head" || n.Data == "noscript" {
					for c := n.FirstChild; c != nil; c = c.NextSibling {
						if c.Type == html.ElementNode && drop[c.Data] {
							walk(c, false)
						}
					}
				}
				return
			}
			if isHidden(n) {
				if strings.TrimSpace(inner(n)) != "" {
					hidden = true
				}
				remote += images(n)
				return
			}
			q := n.Data == "blockquote" || strings.Contains(attr(n, "class"), "gmail_quote")
			if blocks[n.Data] {
				nl()
			}
			if q && n.Data != "blockquote" {
				q = n.Data == "div" && quotesInside(n) == 0
			}
			if q {
				nl()
				depth++
			}
			if n.Data == "li" {
				write("- ")
			}
			if n.Data == "a" {
				if l, ok := linkOf(n); ok && len(links) < 200 {
					links = append(links, l)
				}
			}
			for c := n.FirstChild; c != nil; c = c.NextSibling {
				walk(c, pre || n.Data == "pre")
			}
			if n.Data == "td" || n.Data == "th" {
				b.WriteByte(' ')
			}
			if q {
				nl()
				depth--
			}
			if blocks[n.Data] {
				if n.Data == "br" {
					b.WriteByte('\n')
				}
				nl()
				if len(n.Data) == 2 && n.Data[0] == 'h' || n.Data == "p" || n.Data == "table" {
					b.WriteByte('\n')
				}
			}
			return
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c, pre)
		}
	}
	walk(tree(s), false)
	lines := strings.Split(b.String(), "\n")
	for i := range lines {
		lines[i] = strings.TrimRight(lines[i], " \t")
	}
	return strings.TrimSpace(regexp.MustCompile(`\n{3,}`).ReplaceAllString(strings.Join(lines, "\n"), "\n\n")), links, remote, hidden
}

func quotesInside(n *html.Node) int {
	k := 0
	for d := range n.Descendants() {
		if d.Type == html.ElementNode && d.Data == "blockquote" {
			k++
		}
	}
	return k
}

func images(n *html.Node) int {
	k := 0
	for d := range n.Descendants() {
		if d.Type == html.ElementNode && outside(attr(d, "src")) {
			k++
		}
	}
	if outside(attr(n, "src")) {
		k++
	}
	return k
}

func inner(n *html.Node) string {
	var b strings.Builder
	for d := range n.Descendants() {
		if d.Type == html.TextNode && (d.Parent == nil || !drop[d.Parent.Data]) {
			b.WriteString(d.Data)
		}
	}
	return b.String()
}

var hostIn = regexp.MustCompile(`(?i)^\s*(?:https?://)?(?:www\.)?((?:[\p{L}\p{N}-]+\.)+\p{L}{2,})(?:[/:?#\s]|$)`)

func linkOf(n *html.Node) (Link, bool) {
	h := strings.TrimSpace(attr(n, "href"))
	u, err := url.Parse(h)
	if h == "" || strings.HasPrefix(h, "#") {
		return Link{}, false
	}
	l := Link{Shown: Line(inner(n), 200), Goes: Line(h, 1000)}
	if err != nil || u.Scheme != "http" && u.Scheme != "https" && u.Scheme != "mailto" {
		l.Differs = err != nil || u.Scheme != "tel"
		return l, true
	}
	if m := hostIn.FindStringSubmatch(l.Shown); m != nil && u.Scheme != "mailto" {
		a, _ := Domain(m[1])
		b, _ := Domain(strings.TrimPrefix(strings.ToLower(u.Hostname()), "www."))
		l.Differs = a != b && !strings.HasSuffix(b, "."+a)
	}
	return l, true
}

// Clean rebuilds an HTML part from a short list of allowed elements. Scripts, styles, forms, pictures and every link
// target are gone. The address of a link is written behind its text.
func Clean(s string) string {
	var b strings.Builder
	var walk func(n *html.Node)
	walk = func(n *html.Node) {
		if b.Len() > 2*maxText {
			return
		}
		switch n.Type {
		case html.TextNode:
			t, _ := Plain(n.Data)
			b.WriteString(stdhtml.EscapeString(t))
			return
		case html.ElementNode:
			if drop[n.Data] || isHidden(n) {
				return
			}
			if n.Data == "img" {
				alt := Line(attr(n, "alt"), 80)
				if alt == "" {
					alt = "without a name"
				}
				if !outside(attr(n, "src")) || attr(n, "width") != "1" {
					b.WriteString(`<span class="pic">[picture not loaded: ` + stdhtml.EscapeString(alt) + `]</span>`)
				}
				return
			}
			ok := keep[n.Data] && n.Namespace == ""
			if ok {
				b.WriteString("<" + n.Data)
				for _, k := range []string{"colspan", "rowspan"} {
					if v := attr(n, k); regexp.MustCompile(`^[1-9][0-9]?$`).MatchString(v) {
						fmt.Fprintf(&b, ` %s="%s"`, k, v)
					}
				}
				b.WriteString(">")
			}
			for c := n.FirstChild; c != nil; c = c.NextSibling {
				walk(c)
			}
			if ok && !void[n.Data] {
				b.WriteString("</" + n.Data + ">")
			}
			if n.Data == "a" {
				if l, is := linkOf(n); is {
					mark := "to"
					if l.Differs {
						mark = "to bad"
					}
					b.WriteString(` <span class="` + mark + `">[` + stdhtml.EscapeString(Line(l.Goes, 160)) + `]</span>`)
				}
			}
			return
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(tree(s))
	return b.String()
}
