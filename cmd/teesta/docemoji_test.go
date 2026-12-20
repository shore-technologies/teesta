package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The Markdown files of the repository that GitHub renders. The pages of the
// site are not among them: the site gives a heading the anchor of its words.
var repositoryDocuments = []string{
	"README.md",
	"CONTRIBUTING.md",
	"SECURITY.md",
	"AGENTS.md",
	"extensions/README.md",
	"images/sigstore/README.md",
	"docs/README.md",
	"docs/tapes/fixtures/README.md",
	".github/PULL_REQUEST_TEMPLATE.md",
}

var (
	// One emoji of one character and a space, then the words.
	repositoryHeading = regexp.MustCompile(`^(#{2,6}) (.*)$`)
	oneEmojiThenWords = regexp.MustCompile(`^\p{So} [\pL\pN]`)
	// An emoji, with or without a variation selector, a space and the words.
	emojiThenWords     = regexp.MustCompile(`^(\p{So}\x{FE0F}?) (\S.*)$`)
	repositoryLink     = regexp.MustCompile(`\]\(([A-Za-z0-9_./-]*)#([^)\s]+)\)`)
	notInAGitHubAnchor = regexp.MustCompile(`[^\pL\pN\pM_ -]`)
	workflowJobName    = regexp.MustCompile(`^    name: (.*)$`)
	workflowStepName   = regexp.MustCompile(`^\s+- name: (.*)$`)
)

// The headings of a document outside its code blocks, as GitHub anchors them:
// the emoji goes, the space after it becomes a hyphen.
func repositoryAnchors(t *testing.T, path string) (headings []string, anchors map[string]bool) {
	t.Helper()
	contents, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	anchors = map[string]bool{}
	fenced := false
	for _, line := range strings.Split(string(contents), "\n") {
		if strings.HasPrefix(line, "```") {
			fenced = !fenced
		}
		if fenced || !strings.HasPrefix(line, "#") {
			continue
		}
		words := strings.TrimSpace(strings.TrimLeft(line, "#"))
		anchor := strings.ReplaceAll(notInAGitHubAnchor.ReplaceAllString(strings.ToLower(words), ""), " ", "-")
		anchors[anchor] = true
		headings = append(headings, line)
	}
	return headings, anchors
}

// Every "##" and "###" heading of a document of the repository starts with one
// emoji, as the headings of the site do. GitHub keeps a variation selector in
// the anchor of a heading, so the emoji is one character without one, and a
// link to a heading names the anchor that GitHub gives it: "#-checks".
func TestRepositoryDocumentsStartHeadingsWithOneEmoji(t *testing.T) {
	root := filepath.Join("..", "..")
	for _, document := range repositoryDocuments {
		path := filepath.Join(root, document)
		headings, _ := repositoryAnchors(t, path)
		for _, heading := range headings {
			match := repositoryHeading.FindStringSubmatch(heading)
			if match == nil {
				continue
			}
			if len(match[1]) > 3 {
				t.Errorf("%s: %q is a heading below ###", document, heading)
			}
			if !oneEmojiThenWords.MatchString(match[2]) {
				t.Errorf("%s: %q does not start with one emoji of one character and a space", document, heading)
			}
		}

		contents, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, link := range repositoryLink.FindAllStringSubmatch(string(contents), -1) {
			target := path
			if link[1] != "" {
				target = filepath.Join(filepath.Dir(path), link[1])
			}
			if !strings.HasSuffix(target, ".md") {
				continue
			}
			if _, anchors := repositoryAnchors(t, target); !anchors[link[2]] {
				t.Errorf("%s: no heading of %s has the anchor #%s", document, target, link[2])
			}
		}
	}
}

// The name of every job and every step of a workflow, and of every step of
// the setup action, starts with one emoji, and steps of the same name carry
// the same one in every file.
func TestWorkflowJobsAndStepsStartWithAnEmoji(t *testing.T) {
	root := filepath.Join("..", "..")
	files, err := filepath.Glob(filepath.Join(root, ".github", "workflows", "*.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if len(files) == 0 {
		t.Fatal("found no workflow")
	}
	files = append(files, filepath.Join(root, "action.yml"))
	emojiOfStep := map[string]string{}
	names := 0
	for _, file := range files {
		contents, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range strings.Split(string(contents), "\n") {
			name, step := "", false
			if match := workflowStepName.FindStringSubmatch(line); match != nil {
				name, step = match[1], true
			} else if match := workflowJobName.FindStringSubmatch(line); match != nil && filepath.Base(file) != "action.yml" {
				name = match[1]
			} else {
				continue
			}
			names++
			match := emojiThenWords.FindStringSubmatch(name)
			if match == nil {
				t.Errorf("%s: the name %q does not start with one emoji and a space", file, name)
				continue
			}
			if !step {
				continue
			}
			if other, seen := emojiOfStep[match[2]]; seen && other != match[1] {
				t.Errorf("%s: the step %q has the emoji %s here and %s elsewhere", file, match[2], match[1], other)
			}
			emojiOfStep[match[2]] = match[1]
		}
	}
	if names < 50 {
		t.Errorf("found %d names of jobs and steps", names)
	}
}
