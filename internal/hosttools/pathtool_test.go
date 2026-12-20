package hosttools

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
)

// pathWith is a PATH that holds one stand-in tool, or none when the script is
// empty.
func pathWith(t *testing.T, name, script string) func(string) (string, error) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the stand-in tools are POSIX shell scripts")
	}
	dir := t.TempDir()
	if script != "" {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(script), 0755); err != nil {
			t.Fatal(err)
		}
	}
	return func(wanted string) (string, error) {
		path := filepath.Join(dir, wanted)
		if _, err := os.Stat(path); err != nil {
			return "", exec.ErrNotFound
		}
		return path, nil
	}
}

func TestFindPacker(t *testing.T) {
	found, err := FindPacker(context.Background(), pathWith(t, "packer", "#!/bin/sh\necho 'Packer v1.17.2'\necho 'Your version of Packer is out of date!'\n"), "")
	if err != nil || found.Version != "1.17.2" || filepath.Base(found.Path) != "packer" {
		t.Fatalf("found = %#v, err = %v", found, err)
	}
	// An executable that the caller names is found under that name.
	found, err = FindPacker(context.Background(), pathWith(t, "packer-1.16", "#!/bin/sh\necho 'Packer v1.16.3'\n"), "packer-1.16")
	if err != nil || found.Version != "1.16.3" || filepath.Base(found.Path) != "packer-1.16" {
		t.Fatalf("named Packer: found = %#v, err = %v", found, err)
	}
	for name, test := range map[string]struct {
		script, named, message string
	}{
		"not installed":          {message: "packer is not in the PATH; install Packer 1.x (" + PackerInstallURL + ") or name its executable with --packer PATH"},
		"a named one is missing": {named: "/opt/packer", message: `the Packer executable "/opt/packer" was not found`},
		"an older major":         {script: "#!/bin/sh\necho 'Packer v0.12.3'\n", message: "version 0.12.3 is not a 1.x release; install Packer 1.x"},
		"a later major":          {script: "#!/bin/sh\necho 'Packer v2.0.0'\n", message: "version 2.0.0 is not a 1.x release"},
		"another version format": {script: "#!/bin/sh\necho 'Packer v1.17'\n", message: "is not HashiCorp Packer"},
		"a failing command":      {script: "#!/bin/sh\necho 'Packer v1.17.2'\nexit 3\n", message: "did not answer its version command"},
		"no output":              {script: "#!/bin/sh\nexit 0\n", message: "is not HashiCorp Packer"},
	} {
		found, err := FindPacker(context.Background(), pathWith(t, "packer", test.script), test.named)
		if err == nil || !strings.Contains(err.Error(), test.message) {
			t.Errorf("%s: found = %#v, err = %v; want an error with %q", name, found, err, test.message)
		}
		if found.Path != "" {
			t.Errorf("%s: a refused Packer has the path %s", name, found.Path)
		}
	}
}

// The PATH of some distributions holds the dictionary packer of cracklib. It
// takes its argument as the name of the files to write and reads words from
// its input.
func TestFindPackerLeavesNothingBehindForAnotherProgramOfThatName(t *testing.T) {
	work := t.TempDir()
	t.Chdir(work)
	marker := filepath.Join(t.TempDir(), "cwd")
	t.Setenv("TEESTA_TEST_MARKER", marker)
	script := "#!/bin/sh\npwd > \"$TEESTA_TEST_MARKER\"\ncat > \"$1.pwd\"\necho \"wrote $1.pwd\"\n"
	found, err := FindPacker(context.Background(), pathWith(t, "packer", script), "")
	if err == nil || !strings.Contains(err.Error(), "is not HashiCorp Packer") {
		t.Fatalf("found = %#v, err = %v", found, err)
	}
	entries, readErr := os.ReadDir(work)
	if readErr != nil || len(entries) != 0 {
		t.Fatalf("the program wrote into the working directory: %v, %v", entries, readErr)
	}
	ranIn, readErr := os.ReadFile(marker)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if dir := strings.TrimSpace(string(ranIn)); dir == work {
		t.Fatal("the program ran in the working directory")
	} else if _, statErr := os.Stat(dir); statErr == nil {
		t.Fatalf("the directory that the program ran in was not removed: %s", dir)
	}
}

func TestFindCosign(t *testing.T) {
	found, err := FindCosign(context.Background(), pathWith(t, "cosign", "#!/bin/sh\nprintf 'cosign: A tool\\nGitVersion:    v3.2.1\\nGitCommit: abc\\n'\n"), "", false)
	if err != nil || found.Version != "3.2.1" || filepath.Base(found.Path) != "cosign" {
		t.Fatalf("found = %#v, err = %v", found, err)
	}
	for name, test := range map[string]struct {
		script, named, message string
	}{
		"not installed":          {message: "cosign is not in the PATH; install cosign 3.x (" + CosignInstallURL + ") or name its executable with --cosign PATH"},
		"a named one is missing": {named: "/opt/cosign", message: `the cosign executable "/opt/cosign" was not found`},
		"an older major":         {script: "#!/bin/sh\nprintf 'GitVersion: v2.6.1\\n'\n", message: "version 2.6.1 is not a 3.x release; install cosign 3.x"},
		"a build from a branch":  {script: "#!/bin/sh\nprintf 'GitVersion: v3.2.1-4-gabc\\n'\n", message: "reports no cosign release version"},
		"a development build":    {script: "#!/bin/sh\nprintf 'GitVersion: devel\\n'\n", message: "--allow-unpinned-cosign accepts any cosign"},
		"a failing command":      {script: "#!/bin/sh\nexit 1\n", message: "did not answer its version command"},
	} {
		found, err := FindCosign(context.Background(), pathWith(t, "cosign", test.script), test.named, false)
		if err == nil || !strings.Contains(err.Error(), test.message) {
			t.Errorf("%s: found = %#v, err = %v; want an error with %q", name, found, err, test.message)
		}
		if found.Path != "" {
			t.Errorf("%s: a refused cosign has the path %s", name, found.Path)
		}
	}
}

// With the opt-in, a cosign of another major version or from a branch is
// accepted, and the version that it reports is returned as it is.
func TestFindCosignAcceptsAnyVersionOnRequest(t *testing.T) {
	for _, reported := range []string{"2.6.1", "3.2.1-4-gabc", "devel"} {
		script := "#!/bin/sh\nprintf 'GitVersion: v" + reported + "\\n'\n"
		if reported == "devel" {
			script = "#!/bin/sh\nprintf 'GitVersion: devel\\n'\n"
		}
		found, err := FindCosign(context.Background(), pathWith(t, "cosign", script), "", true)
		if err != nil || found.Version != reported {
			t.Errorf("cosign %s: found = %#v, err = %v", reported, found, err)
		}
	}
	for name, script := range map[string]string{
		"no version line":   "#!/bin/sh\necho cosign\n",
		"a failing command": "#!/bin/sh\nexit 1\n",
	} {
		if found, err := FindCosign(context.Background(), pathWith(t, "cosign", script), "", true); err == nil {
			t.Errorf("%s: found = %#v", name, found)
		}
	}
	if _, err := FindCosign(context.Background(), pathWith(t, "cosign", ""), "", true); err == nil || !strings.Contains(err.Error(), "cosign is not in the PATH") {
		t.Errorf("a missing cosign with the opt-in: %v", err)
	}
}

func TestSameMajor(t *testing.T) {
	for _, test := range []struct {
		found, supported string
		want             bool
	}{
		{"1.16.3", "1.16.3", true},
		{"1.16.4", "1.16.3", true},
		{"1.20.1", "1.16.3", true},
		{"1.16.2", "1.16.3", true},
		{"1.7.0", "1.16.3", true},
		{"0.99.9", "1.16.3", false},
		{"2.0.0", "1.16.3", false},
		{"1.16", "1.16.3", false},
		{"1.16.x", "1.16.3", false},
		{"", "1.16.3", false},
	} {
		got, reason := SameMajor(test.found, test.supported)
		if got != test.want || (got == (reason != "")) {
			t.Errorf("SameMajor(%q, %q) = %t, %q", test.found, test.supported, got, reason)
		}
	}
}

// TEESTA downloads no tool. The workflows and the setup action install Packer
// and cosign with the actions of their projects, and the container image
// takes them from the images of their projects. The versions that they name
// are the defaults of this package.
func TestUpstreamInstallsNameTheDefaultVersions(t *testing.T) {
	root := filepath.Join("..", "..")
	files, err := filepath.Glob(filepath.Join(root, ".github", "workflows", "*.yml"))
	if err != nil {
		t.Fatal(err)
	}
	files = append(files, filepath.Join(root, "action.yml"))
	for tool, test := range map[string]struct {
		action  string
		version *regexp.Regexp
		want    string
	}{
		"Packer": {
			action:  "uses: hashicorp/setup-packer@",
			version: regexp.MustCompile(`uses: hashicorp/setup-packer@[0-9a-f]{40} # v[0-9.]+\n\s+with:\n\s+version: "([^"]+)"`),
			want:    DefaultPackerVersion,
		},
		"cosign": {
			action:  "uses: sigstore/cosign-installer@",
			version: regexp.MustCompile(`uses: sigstore/cosign-installer@[0-9a-f]{40} # v[0-9.]+\n\s+with:\n\s+cosign-release: "v([^"]+)"`),
			want:    DefaultCosignVersion,
		},
	} {
		installs := 0
		for _, file := range files {
			contents, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			matches := test.version.FindAllSubmatch(contents, -1)
			if uses := strings.Count(string(contents), test.action); uses != len(matches) {
				t.Errorf("%s installs %s %d times, %d of them with a commit and a version", file, tool, uses, len(matches))
			}
			for _, match := range matches {
				installs++
				if got := string(match[1]); got != test.want {
					t.Errorf("%s installs %s %s, the default is %s", file, tool, got, test.want)
				}
			}
		}
		if installs == 0 {
			t.Errorf("no workflow installs %s with the action of its project", tool)
		}
	}

	// The GitHub Actions page shows the same two steps for a job that installs
	// the tools itself, with a tag where this repository has a commit.
	page, err := os.ReadFile(filepath.Join(root, "docs", "src", "content", "docs", "build", "github-actions.mdx"))
	if err != nil {
		t.Fatal(err)
	}
	for step, want := range map[string]string{
		`uses: hashicorp/setup-packer@v[0-9.]+\n\s+with:\n\s+version: "([^"]+)"`:            DefaultPackerVersion,
		`uses: sigstore/cosign-installer@v[0-9.]+\n\s+with:\n\s+cosign-release: "v([^"]+)"`: DefaultCosignVersion,
	} {
		match := regexp.MustCompile(step).FindSubmatch(page)
		if match == nil {
			t.Errorf("the GitHub Actions page has no step %s", step)
		} else if got := string(match[1]); got != want {
			t.Errorf("the GitHub Actions page installs release %s, the default is %s", got, want)
		}
	}

	dockerfile, err := os.ReadFile(filepath.Join(root, "Dockerfile"))
	if err != nil {
		t.Fatal(err)
	}
	for image, want := range map[string]string{
		`(?m)^FROM hashicorp/packer:([0-9.]+)@sha256:[0-9a-f]{64} AS packer$`:                 DefaultPackerVersion,
		`(?m)^FROM ghcr\.io/sigstore/cosign/cosign:v([0-9.]+)@sha256:[0-9a-f]{64} AS cosign$`: DefaultCosignVersion,
	} {
		match := regexp.MustCompile(image).FindSubmatch(dockerfile)
		if match == nil {
			t.Errorf("the Dockerfile has no stage %s", image)
		} else if got := string(match[1]); got != want {
			t.Errorf("the Dockerfile takes release %s, the default is %s", got, want)
		}
	}
}
