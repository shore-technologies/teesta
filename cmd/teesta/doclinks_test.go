package main

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

const docsPagesDir = "../../docs/src/content/docs"

var (
	docsPageTitle   = regexp.MustCompile(`(?m)^title:\s*(.+?)\s*$`)
	docsPageHeading = regexp.MustCompile(`^#{1,6}\s+(.+?)\s*$`)
	docsPageLink    = regexp.MustCompile(`\[([^\]\[]+)\]\((https://teesta\.io)?(/[a-z0-9/-]*)?(#[a-z0-9_-]+)?\)`)
	// One or more emoji and the space after them, at the start of a heading.
	docsHeadingEmoji = regexp.MustCompile(`^(?:\p{So}|\p{Sk}|[\x{FE0F}\x{200D}\x{20E3}])+\s*`)
)

// docsPage is what a link can name: the title of a page and its headings by
// their anchors.
type docsPage struct {
	title    string
	headings map[string]string
}

// A link that names a page of the site, or a heading of a page, states the
// title or the heading as the page does: "See [Signing Identity](/sign/identity/)"
// and "see [Boot Sequence](/targets/#boot-sequence)", in that casing. A link
// that carries the title of a page leads to the page and not to one of its
// sections, and an anchor of a page of the site names a heading that exists.
// A link text that starts with a lower-case letter is part of a sentence and
// is not checked.
func TestLinksNameTheirPagesAndHeadings(t *testing.T) {
	pages := docsPages(t)
	if len(pages) < 10 {
		t.Fatalf("found %d pages under %s", len(pages), docsPagesDir)
	}
	files := []string{
		"../../README.md",
		"../../CONTRIBUTING.md",
		"../../SECURITY.md",
		"../../extensions/README.md",
		"../../docs/README.md",
	}
	err := filepath.WalkDir(docsPagesDir, func(path string, entry fs.DirEntry, err error) error {
		if err == nil && !entry.IsDir() && strings.HasSuffix(path, ".mdx") {
			files = append(files, path)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range files {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		name := strings.TrimPrefix(file, "../../")
		// The file itself: a page of the site, or a document of the
		// repository whose anchors are those of its own headings.
		own, onSite := docsPage{headings: docsHeadings(string(data))}, strings.HasSuffix(file, ".mdx")
		if onSite {
			own = pages[docsRoute(t, file)]
		}
		fenced := false
		for number, line := range strings.Split(string(data), "\n") {
			if strings.HasPrefix(strings.TrimSpace(line), "```") {
				fenced = !fenced
			}
			if fenced {
				continue
			}
			for _, match := range docsPageLink.FindAllStringSubmatch(line, -1) {
				text, site, route, anchor := strings.ReplaceAll(match[1], "`", ""), match[2], match[3], strings.TrimPrefix(match[4], "#")
				if route == "" && anchor == "" || route != "" && site == "" && !onSite {
					continue
				}
				target, known, where := own, true, "#"+anchor
				if route != "" {
					if !strings.HasSuffix(route, "/") {
						route += "/"
					}
					target, known = pages[route]
					where = route + match[4]
				}
				if !known {
					continue
				}
				first, _ := utf8.DecodeRuneInString(text)
				named := unicode.IsUpper(first)
				if anchor == "" {
					if named && strings.EqualFold(text, target.title) && text != target.title {
						t.Errorf("%s:%d: the link [%s] to %s names the page; write its title, [%s]", name, number+1, match[1], where, target.title)
					}
					continue
				}
				heading, found := target.headings[anchor]
				switch {
				case !found && (route != "" || onSite):
					t.Errorf("%s:%d: the link [%s] to %s names no heading of that page", name, number+1, match[1], where)
				case !found:
				case named && strings.EqualFold(text, heading) && text != heading:
					t.Errorf("%s:%d: the link [%s] to %s names the heading; write it as the page does, [%s]", name, number+1, match[1], where, heading)
				case named && target.title != "" && strings.EqualFold(text, target.title) && !strings.EqualFold(heading, target.title):
					t.Errorf("%s:%d: the link [%s] to %s names the page and leads to its section %q; name the heading, [%s], or link the page", name, number+1, match[1], where, heading, heading)
				}
			}
		}
	}
}

// docsPages returns every page of the site by its route, such as
// "/sign/identity/".
func docsPages(t *testing.T) map[string]docsPage {
	t.Helper()
	pages := map[string]docsPage{}
	err := filepath.WalkDir(docsPagesDir, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() || !strings.HasSuffix(path, ".mdx") {
			return err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		match := docsPageTitle.FindSubmatch(data)
		if match == nil {
			return fmt.Errorf("%s has no title", path)
		}
		pages[docsRoute(t, path)] = docsPage{
			title:    strings.Trim(string(match[1]), `"'`),
			headings: docsHeadings(string(data)),
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return pages
}

// docsRoute returns the route of a page file of the site.
func docsRoute(t *testing.T, path string) string {
	t.Helper()
	relative, err := filepath.Rel(docsPagesDir, path)
	if err != nil {
		t.Fatal(err)
	}
	route := "/" + strings.TrimSuffix(filepath.ToSlash(relative), ".mdx") + "/"
	return strings.TrimSuffix(route, "index/")
}

// docsHeadings returns the headings of a Markdown document by their anchors:
// the heading in lower case, without punctuation, with a hyphen for each space,
// and with a number after a heading that repeats an earlier one. The emoji in
// front of a heading of the site is not part of its name or of its anchor.
func docsHeadings(document string) map[string]string {
	headings := map[string]string{}
	fenced := false
	for _, line := range strings.Split(document, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "```") {
			fenced = !fenced
		}
		match := docsPageHeading.FindStringSubmatch(line)
		if fenced || match == nil {
			continue
		}
		heading := docsHeadingEmoji.ReplaceAllString(strings.ReplaceAll(match[1], "`", ""), "")
		anchor := strings.Map(func(character rune) rune {
			switch {
			case character == ' ':
				return '-'
			case character == '-', character == '_', unicode.IsLetter(character), unicode.IsDigit(character):
				return unicode.ToLower(character)
			}
			return -1
		}, heading)
		unique := anchor
		for count := 1; ; count++ {
			if _, taken := headings[unique]; !taken {
				break
			}
			unique = fmt.Sprintf("%s-%d", anchor, count)
		}
		headings[unique] = heading
	}
	return headings
}
