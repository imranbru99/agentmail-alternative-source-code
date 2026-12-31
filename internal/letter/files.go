package letter

import (
	"archive/zip"
	"bytes"
	"fmt"
	"net/http"
	"path"
	"strings"
)

var risky = map[string]string{}

func init() {
	for k, v := range map[string]string{
		"a program or a script that can run on a computer":     "exe com scr pif bat cmd msi msp dll cpl vbs vbe js jse wsf wsh hta ps1 psm1 jar app apk deb rpm dmg pkg sh bash command run lnk url scf reg inf gadget py pl rb ade adp mde chm hlp",
		"a document with macros":                               "docm dotm xlsm xltm xlam pptm potm ppam ppsm sldm xll iqy slk",
		"a disk image, which can carry programs past a filter": "iso img vhd vhdx udf",
		"a page that can run scripts in a browser":             "html htm xhtml shtml svg svgz xht mht mhtml xml xsl",
	} {
		for _, e := range strings.Fields(v) {
			risky[e] = k
		}
	}
}

func ext(name string) string {
	return strings.TrimPrefix(strings.ToLower(path.Ext(strings.TrimRight(name, ". \t"))), ".")
}

// sniff names a file by its first bytes.
func sniff(b []byte) string {
	for _, m := range [][2]string{{"MZ", "application/x-msdownload"}, {"\x7fELF", "application/x-executable"}, {"#!", "text/x-script"}, {"\xca\xfe\xba\xbe", "application/x-java"}, {"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "application/x-ole-storage"}, {"Rar!", "application/vnd.rar"}, {"7z\xbc\xaf\x27\x1c", "application/x-7z-compressed"}} {
		if bytes.HasPrefix(b, []byte(m[0])) {
			return m[1]
		}
	}
	t, _, _ := strings.Cut(http.DetectContentType(b), ";")
	return t
}

// Dangers lists what is suspicious about a file. The file is never unpacked: only the list at the end of a ZIP
// archive is read.
func Dangers(name, declared string, data []byte) []string {
	out := []string{}
	add := func(f string, a ...any) {
		if len(out) < 6 {
			out = append(out, fmt.Sprintf(f, a...))
		}
	}
	e, real := ext(name), sniff(data)
	if w := risky[e]; w != "" {
		add("It is %s (.%s).", w, e)
	}
	if ps := strings.Split(strings.ToLower(name), "."); len(ps) > 2 && risky[e] != "" && len(ps[len(ps)-2]) <= 4 {
		add("Its name has two endings, which makes it look like another kind of file.")
	}
	switch real {
	case "application/x-msdownload", "application/x-executable", "application/x-java", "text/x-script":
		if risky[e] == "" {
			add("It is called “%s” but its content is a program.", Line(name, 60))
		}
	case "text/html":
		if risky[e] == "" {
			add("Its content is a web page, whatever the name says.")
		}
	}
	if want := map[string]string{"pdf": "application/pdf", "png": "image/png", "jpg": "image/jpeg", "jpeg": "image/jpeg", "gif": "image/gif", "zip": "application/zip"}[e]; want != "" && len(data) > 0 && real != want && len(out) == 0 {
		add("It is called .%s but the content is something else.", e)
	}
	if bytes.HasPrefix(data, []byte("PK\x03\x04")) || bytes.HasPrefix(data, []byte("PK\x05\x06")) {
		z, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
		if err != nil {
			add("It is a damaged archive.")
			return out
		}
		var sum uint64
		locked, bad, nested := false, "", false
		for _, f := range z.File {
			if sum+f.UncompressedSize64 < sum {
				sum = 1 << 62
			} else {
				sum += f.UncompressedSize64
			}
			locked = locked || f.Flags&1 != 0
			x := ext(f.Name)
			if risky[x] != "" && x != "xml" && bad == "" {
				bad = Line(path.Base(strings.ReplaceAll(f.Name, "\\", "/")), 60)
			}
			nested = nested || x == "zip" || x == "rar" || x == "7z" || x == "gz"
			if strings.Contains(f.Name, "vbaProject.bin") {
				bad = "vbaProject.bin"
			}
		}
		if len(data) > 0 && (sum/uint64(len(data)) > 200 && sum > 10<<20 || sum > 4<<30 || len(z.File) > 10000) {
			add("It is an archive that grows enormously when it is unpacked: %d files, %d MB out of %d KB.", len(z.File), min(sum>>20, 1<<40), len(data)>>10)
		}
		if locked {
			add("It is an archive with a password. Nobody can check what is inside.")
		}
		if bad != "" {
			add("The archive holds “%s”, which can run on a computer.", bad)
		}
		if nested {
			add("The archive holds another archive.")
		}
	}
	return out
}

// SafeName is a file name for a download.
func SafeName(s string) string {
	s = strings.Map(func(r rune) rune {
		if strings.ContainsRune(`/\:*?"<>|%`, r) || r < 32 {
			return '-'
		}
		return r
	}, Line(s, 120))
	if s = strings.TrimLeft(s, ".- "); s == "" {
		return "file"
	}
	return s
}
