package main

import (
	"image/png"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"unicode/utf8"
)

var docsPageDescription = regexp.MustCompile(`(?m)^description:\s*(.+?)\s*$`)

// A search result and the card of a shared link show the description of a
// page under its title, and cut it off after about 160 characters.
func TestPagesHaveADescriptionForSearchAndSharing(t *testing.T) {
	const limit = 160
	pages := 0
	err := filepath.WalkDir(docsPagesDir, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() || !strings.HasSuffix(path, ".mdx") {
			return err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		pages++
		name := strings.TrimPrefix(path, "../../")
		match := docsPageDescription.FindSubmatch(data)
		if match == nil {
			t.Errorf("%s has no description", name)
			return nil
		}
		description := strings.Trim(string(match[1]), `"'`)
		if length := utf8.RuneCountInString(description); length > limit {
			t.Errorf("the description of %s has %d characters; keep it to %d", name, length, limit)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if pages < 10 {
		t.Fatalf("found %d pages under %s", pages, docsPagesDir)
	}
}

// The tags of every page state the size of the picture of a shared link, and
// sharing platforms expect that size. The build draws the picture of a page
// of the documentation in that size; the picture of the landing page is a
// file of the repository.
func TestThePictureOfASharedLinkHasTheStatedSize(t *testing.T) {
	file, err := os.Open("../../docs/public/social-card.png")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	card, err := png.DecodeConfig(file)
	if err != nil {
		t.Fatal(err)
	}
	if card.Width != 1200 || card.Height != 630 {
		t.Errorf("docs/public/social-card.png is %d by %d, not 1200 by 630", card.Width, card.Height)
	}
	for file, lines := range map[string][]string{
		"../../docs/src/social/paths.mjs": {
			"export const cardWidth = 1200;",
			"export const cardHeight = 630;",
			"export const siteCard = '/social-card.png';",
		},
		"../../docs/src/routeData.js": {
			"property: 'og:image', content: card",
			"property: 'og:image:width', content: String(cardWidth)",
			"property: 'og:image:height', content: String(cardHeight)",
			"name: 'twitter:image', content: card",
		},
		"../../docs/astro.config.mjs": {
			"routeMiddleware: './src/routeData.js'",
		},
	} {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range lines {
			if !strings.Contains(string(data), line) {
				t.Errorf("%s has no %q", strings.TrimPrefix(file, "../../"), line)
			}
		}
	}
}
