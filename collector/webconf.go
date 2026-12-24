package main

// webconf.go: where a web server's own settings say its logs go. The settings
// are read in memory to follow those paths; they are only put in the
// collection when tool settings were asked for, because they can hold passwords.

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"unicode/utf16"
)

const (
	maxConfBytes = 16 << 20 // the largest settings file read
	maxConfFiles = 300      // and how many of them, for one server
	maxConfDepth = 5        // files that include files that include files
)

// confText turns a settings file into text, whichever way it was saved.
func confText(b []byte) string {
	switch {
	case bytes.HasPrefix(b, []byte("\xEF\xBB\xBF")):
		b = b[3:]
	case bytes.HasPrefix(b, []byte("\xFF\xFE")):
		u := make([]uint16, 0, len(b)/2)
		for i := 2; i+1 < len(b); i += 2 {
			u = append(u, uint16(b[i])|uint16(b[i+1])<<8)
		}
		return string(utf16.Decode(u))
	}
	return string(b)
}

// iisLogFolders returns the folders applicationHost.config sends logs to: for
// every site by default, for one site, and for the whole server.
func iisLogFolders(text string) ([]string, error) {
	d := xml.NewDecoder(strings.NewReader(text))
	// The text has already been decoded, whatever its first line says.
	d.CharsetReader = func(_ string, r io.Reader) (io.Reader, error) { return r, nil }
	var out []string
	seen := map[string]bool{}
	for {
		tok, err := d.Token()
		if err == io.EOF {
			return out, nil
		}
		if err != nil {
			return out, fmt.Errorf("not readable as XML: %w", err)
		}
		el, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		switch strings.ToLower(el.Name.Local) {
		case "logfile", "centralw3clogfile", "centralbinarylogfile":
		default:
			continue
		}
		for _, a := range el.Attr {
			v := strings.TrimSpace(a.Value)
			if key := strings.ToLower(v); strings.EqualFold(a.Name.Local, "directory") && v != "" && !seen[key] {
				seen[key] = true
				out = append(out, v)
			}
		}
	}
}

// confFile is one settings file: its full path and what is in it.
type confFile struct{ path, text string }

// confReader returns the files that match a full path, which can have "*" in it.
type confReader func(pattern string) []confFile

// winPath puts a path from a settings file in one form: backslashes, joined to
// the folder it is relative to, with "." and ".." worked out.
func winPath(base, p string) string {
	p = strings.ReplaceAll(strings.TrimSpace(p), "/", `\`)
	switch {
	case strings.HasPrefix(p, `\\`): // another machine
		return p
	case len(p) >= 2 && p[1] == ':':
	case strings.HasPrefix(p, `\`) && len(base) >= 2:
		p = base[:2] + p
	default:
		p = base + `\` + p
	}
	var parts []string
	for _, part := range strings.Split(p, `\`) {
		switch part {
		case "", ".":
		case "..":
			if len(parts) > 1 {
				parts = parts[:len(parts)-1]
			}
		default:
			parts = append(parts, part)
		}
	}
	return strings.Join(parts, `\`)
}

// words splits a line of settings on spaces, keeping what is in quotes together.
func words(line string) []string {
	var out []string
	var b strings.Builder
	quote, in := byte(0), false
	for i := 0; i < len(line); i++ {
		ch := line[i]
		switch {
		case quote != 0 && ch == '\\' && i+1 < len(line) && line[i+1] == quote:
			i++
			b.WriteByte(quote)
		case quote != 0 && ch == quote:
			quote = 0
		case quote == 0 && (ch == '"' || ch == '\''):
			quote, in = ch, true
		case quote == 0 && (ch == ' ' || ch == '\t'):
			if in {
				out = append(out, b.String())
				b.Reset()
				in = false
			}
		default:
			b.WriteByte(ch)
			in = true
		}
	}
	if in {
		out = append(out, b.String())
	}
	return out
}

var apacheVar = regexp.MustCompile(`\$\{([^}]*)\}`)

// apacheLogs follows httpd.conf and what it includes, and returns the full
// paths its logs are written to, as they are written there.
func apacheLogs(conf string, read confReader) []string {
	// ServerRoot is normally the folder above conf; the file can say otherwise.
	root := winPath("", conf+`\..\..`)
	vars := map[string]string{}
	var out []string
	files := 0
	var follow func(pattern string, depth int)
	follow = func(pattern string, depth int) {
		if depth > maxConfDepth {
			return
		}
		for _, f := range read(pattern) {
			if files++; files > maxConfFiles {
				return
			}
			for _, line := range strings.Split(strings.ReplaceAll(f.text, "\r", ""), "\n") {
				line = strings.TrimSpace(line)
				if line == "" || line[0] == '#' {
					continue
				}
				w := words(line)
				if len(w) < 2 {
					continue
				}
				value := func(s string) string {
					return apacheVar.ReplaceAllStringFunc(s, func(m string) string {
						if v, ok := vars[strings.ToLower(m[2:len(m)-1])]; ok {
							return v
						}
						return m
					})
				}
				switch strings.ToLower(w[0]) {
				case "define":
					if len(w) > 2 {
						vars[strings.ToLower(w[1])] = value(w[2])
					}
				case "serverroot":
					root = winPath(root, value(w[1]))
				case "include", "includeoptional":
					follow(winPath(root, value(w[1])), depth+1)
				case "errorlog", "customlog", "transferlog", "globallog", "scriptlog":
					if p := apacheLogPath(value(w[1])); p != "" {
						out = append(out, winPath(root, p))
					}
				}
			}
		}
	}
	follow(conf, 0)
	return out
}

// apacheLogPath is the file in a log setting. A log can also be sent to a
// program that starts a new file each day, and then the file is in its command.
func apacheLogPath(s string) string {
	if strings.HasPrefix(strings.ToLower(s), "syslog") {
		return ""
	}
	if !strings.HasPrefix(s, "|") {
		return s
	}
	w := words(strings.TrimLeft(s, "|$"))
	for _, p := range w[min(1, len(w)):] {
		if !strings.HasPrefix(p, "-") && strings.ContainsAny(p, `/\.`) {
			return p
		}
	}
	return ""
}

// nginxLogs does the same for nginx.conf.
func nginxLogs(conf string, read confReader) []string {
	folder := winPath("", conf+`\..`)
	root := winPath("", folder+`\..`)
	var out []string
	files := 0
	var follow func(pattern string, depth int)
	follow = func(pattern string, depth int) {
		if depth > maxConfDepth {
			return
		}
		for _, f := range read(pattern) {
			if files++; files > maxConfFiles {
				return
			}
			for _, st := range nginxStatements(f.text) {
				w := words(st)
				if len(w) < 2 {
					continue
				}
				switch strings.ToLower(w[0]) {
				case "include":
					follow(winPath(folder, w[1]), depth+1)
				case "access_log", "error_log":
					low := strings.ToLower(w[1])
					if low == "off" || low == "stderr" || strings.HasPrefix(low, "syslog:") || strings.HasPrefix(low, "memory:") {
						continue
					}
					out = append(out, winPath(root, w[1]))
				}
			}
		}
	}
	follow(conf, 0)
	return out
}

// nginxStatements splits nginx settings into statements, without comments.
func nginxStatements(text string) []string {
	var b strings.Builder
	for _, line := range strings.Split(strings.ReplaceAll(text, "\r", ""), "\n") {
		if i := strings.IndexByte(line, '#'); i >= 0 && (i == 0 || line[i-1] == ' ' || line[i-1] == '\t' || line[i-1] == ';') {
			line = line[:i]
		}
		b.WriteString(line)
		b.WriteByte(' ')
	}
	return strings.FieldsFunc(b.String(), func(r rune) bool { return r == ';' || r == '{' || r == '}' })
}

var logDatePart = regexp.MustCompile(`%[-#^0-9]*[A-Za-z]|\$\{?\w+\}?`)

// logPattern turns the path of one log into a pattern that also finds the
// older ones beside it: access.log also names access.log.1 and access-2026.log,
// and access.%Y-%m-%d.log names one for each day.
func logPattern(path string) string {
	i := strings.LastIndexByte(path, '\\') + 1
	folder, name := path[:i], path[i:]
	if star := logDatePart.ReplaceAllString(name, "*"); star != name {
		name = star
	} else if dot := strings.LastIndexByte(name, '.'); dot > 0 {
		name = name[:dot]
	}
	if !strings.HasSuffix(name, "*") {
		name += "*"
	}
	if strings.Trim(name, "*.-_") == "" {
		name = "*log*"
	}
	return folder + name
}

// place works out which drive and path of this machine a full path from a
// settings file means. When it cannot be looked at, the error says why.
func (c *Collector) place(full string) (drive, rel string, err error) {
	p := strings.TrimSpace(full)
	low := strings.ToLower(p)
	for _, v := range [][2]string{
		{"%systemdrive%", c.Drive + ":"}, {"%systemroot%", c.Drive + `:\Windows`}, {"%windir%", c.Drive + `:\Windows`},
		{"%programdata%", c.Drive + `:\ProgramData`}, {"%allusersprofile%", c.Drive + `:\ProgramData`},
		{"%programfiles%", c.Drive + `:\Program Files`}, {"%public%", c.Drive + `:\Users\Public`},
	} {
		if strings.HasPrefix(low, v[0]) {
			p = v[1] + p[len(v[0]):]
			break
		}
	}
	p = strings.ReplaceAll(p, "/", `\`)
	switch {
	case strings.HasPrefix(p, `\\`):
		return "", "", errors.New("it is on another machine, which this tool does not contact")
	case len(p) < 3 || p[1] != ':' || p[2] != '\\' || strings.ContainsAny(p, "%$"):
		return "", "", errors.New("the path could not be worked out")
	}
	parts := splitPath(winPath("", p)[2:])
	for _, part := range parts {
		if !validName(part) || strings.ContainsAny(part, `<>|"?`) {
			return "", "", errors.New("the path could not be worked out")
		}
	}
	drive = strings.ToUpper(p[:1])
	rel = strings.Join(parts, `\`)
	if drive == c.Drive {
		return drive, rel, nil
	}
	// On a drive that was put in this machine to be examined, C: in its settings is that drive.
	if !c.System {
		if drive == "C" {
			return c.Drive, rel, nil
		}
		return "", "", errors.New("it is on another drive of the machine these settings came from")
	}
	if c.Other == nil || c.Other(drive) == nil {
		return "", "", fmt.Errorf("drive %s: is not a disk in this machine", drive)
	}
	return drive, rel, nil
}

// on does something with another drive as the one being read.
func (c *Collector) on(drive string, fn func() error) error {
	if drive == c.Drive {
		return fn()
	}
	src := c.Other(drive)
	if src == nil {
		return nil
	}
	oldDrive, oldSrc := c.Drive, c.Src
	c.Drive, c.Src = drive, src
	defer func() { c.Drive, c.Src = oldDrive, oldSrc }()
	return fn()
}

// readConf reads the settings files that match a full path.
func (c *Collector) readConf(pattern string) []confFile {
	drive, rel, err := c.place(pattern)
	if err != nil {
		return nil // a log in a file that cannot be reached is not known about
	}
	var out []confFile
	c.on(drive, func() error {
		return c.expand("", splitPath(rel), true, func(rel string) error {
			path := c.Drive + `:\` + rel
			fd, err := c.Src.Open(rel)
			if err != nil {
				if !notThere(err) {
					c.Arch.Man.AddError("web-settings", path, "could not be read, so logs it names in other folders are not known: "+shortError(err))
				}
				return nil
			}
			defer fd.Close()
			if fd.Size > maxConfBytes {
				return nil
			}
			b, err := io.ReadAll(io.LimitReader(fd.R, maxConfBytes))
			if err == nil {
				out = append(out, confFile{path, confText(b)})
			}
			return nil
		})
	})
	return out
}

// namedLog is a log that a web server's settings name: which catalogue item it
// belongs to, the settings file, the path as it is written there, and a pattern
// for the files.
type namedLog struct{ item, by, path, pattern string }

// namedLogs reads the settings of every web server found and returns the logs
// they name.
func (c *Collector) namedLogs() []namedLog {
	it, ok := findItem("web-settings")
	if !ok {
		return nil
	}
	var out []namedLog
	seen := map[string]bool{}
	add := func(item, by, path, pattern string) {
		if key := item + strings.ToLower(pattern); !seen[key] {
			seen[key] = true
			out = append(out, namedLog{item, by, path, pattern})
		}
	}
	for _, p := range it.target().Items {
		for _, f := range c.readConf(c.Drive + `:\` + p.Pattern) {
			switch strings.ToLower(baseName(f.path)) {
			case "applicationhost.config":
				folders, err := iisLogFolders(f.text)
				if err != nil {
					c.Arch.Man.AddError("web-settings", f.path, err.Error())
				}
				for _, d := range folders {
					d = strings.TrimRight(strings.ReplaceAll(d, "/", `\`), `\`)
					add("iis-logs", f.path, d, d+`\*.log`)
					add("iis-logs", f.path, d, d+`\*\*.log`)
				}
			case "httpd.conf":
				for _, log := range apacheLogs(f.path, c.readConf) {
					add("apache-logs", f.path, log, logPattern(log))
				}
			case "nginx.conf":
				for _, log := range nginxLogs(f.path, c.readConf) {
					add("nginx-logs", f.path, log, logPattern(log))
				}
			}
		}
	}
	return out
}
