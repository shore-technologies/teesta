package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/shore-technologies/teesta/internal/workdir"
)

// TestMain gives the tests of the package a cache directory of their own, so
// that a test that names none writes neither into the cache directory of the
// user nor into the directory of the package.
func TestMain(m *testing.M) {
	os.Exit(runTests(m))
}

func runTests(m *testing.M) int {
	directory, err := os.MkdirTemp("", "teesta-test-cache-")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer func() { _ = os.RemoveAll(directory) }()
	for name, value := range map[string]string{
		workdir.EnvVar:   filepath.Join(directory, "teesta"),
		"XDG_CACHE_HOME": filepath.Join(directory, "xdg"),
	} {
		if err := os.Setenv(name, value); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
	}
	code := m.Run()
	for _, name := range []string{".tools", ".teesta"} {
		if _, err := os.Lstat(name); !os.IsNotExist(err) {
			fmt.Fprintf(os.Stderr, "a test left %s in the directory of the package: %v\n", name, err)
			code = 1
		}
	}
	return code
}

func TestToolsDirIsNoOption(t *testing.T) {
	fixture := newCommandFixture(t)
	dir := fixture.outputDir(t, true)
	for _, args := range [][]string{
		{"build", "tdx", "./payload", "--tools-dir", "tools"},
		{"sign", dir, "--tools-dir", "tools"},
		append([]string{"verify", dir, "--tools-dir", "tools"}, testIdentity...),
	} {
		code, _, stderr := fixture.run(args...)
		if code != 2 || !strings.Contains(stderr, "unknown flag: --tools-dir") {
			t.Errorf("%s --tools-dir returned %d and %q, want 2 and an unknown flag", args[0], code, stderr)
		}
	}
	if fixture.packerCommands(t) != nil || fixture.cosignCommands(t) != nil {
		t.Errorf("Packer or cosign ran for an unknown option")
	}
	for _, name := range []string{"tools", "cache"} {
		if _, err := os.Stat(filepath.Join(fixture.root, name)); !os.IsNotExist(err) {
			t.Errorf("%s was created for an unknown option: %v", name, err)
		}
	}
}

// userCacheDir is where the cache directory of the user is when the home
// directory is home and XDG_CACHE_HOME is not set.
func userCacheDir(home string) string {
	if runtime.GOOS == "darwin" {
		return filepath.Join(home, "Library", "Caches")
	}
	return filepath.Join(home, ".cache")
}

func TestBuildKeepsItsWorkingFilesInTheCacheDirectoryOfTheUser(t *testing.T) {
	fixture := newCommandFixture(t)
	home := filepath.Join(fixture.root, "home")
	t.Setenv(workdir.EnvVar, "")
	t.Setenv("XDG_CACHE_HOME", "")
	t.Setenv("HOME", home)
	project := filepath.Join(fixture.root, "project")
	if err := os.MkdirAll(filepath.Join(project, "app"), 0755); err != nil {
		t.Fatal(err)
	}
	t.Chdir(project)

	code, _, stderr := fixture.run("build", "tdx", "./app", "--builder-image", "custom:latest", "--sign", "--identity-token", "job-token")
	if code != 0 {
		t.Fatalf("build returned %d: %s", code, stderr)
	}
	cache := filepath.Join(userCacheDir(home), "teesta")
	info, err := os.Stat(cache)
	if err != nil {
		t.Fatal(err)
	}
	if mode := info.Mode().Perm(); mode != 0700 {
		t.Errorf("the cache directory has the mode %o, want 700", mode)
	}
	if pipelines, err := filepath.Glob(filepath.Join(cache, "pipeline-*")); err != nil || len(pipelines) != 1 {
		t.Fatalf("the cache directory does not hold the pipeline: %v, %v", pipelines, err)
	}
	for _, command := range fixture.cosignCommands(t) {
		if !strings.HasPrefix(command, filepath.Join(cache, "sigstore")+"|") {
			t.Errorf("cosign did not keep its trust data in the cache directory: %s", command)
		}
	}
	// The project holds its payload and the output.
	entries, err := os.ReadDir(project)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	if strings.Join(names, " ") != "app output" {
		t.Errorf("the project directory holds %q, want the payload and the output", names)
	}
}

func TestCommandsStopWithoutADirectoryForTheWorkingFiles(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("the cache directory of the user follows from HOME on Linux and macOS")
	}
	fixture := newCommandFixture(t)
	dir := fixture.outputDir(t, true)
	t.Setenv(workdir.EnvVar, "")
	t.Setenv("XDG_CACHE_HOME", "")
	t.Setenv("HOME", "")
	for _, args := range [][]string{
		{"build", "tdx", "./payload", "--builder-image", "custom:latest"},
		{"sign", dir, "--identity-token", "job-token"},
		append([]string{"verify", dir}, testIdentity...),
	} {
		code, _, stderr := fixture.run(args...)
		if code != 1 || !strings.Contains(stderr, "set "+workdir.EnvVar+" to a directory") {
			t.Errorf("%s without a home directory returned %d and %q", args[0], code, stderr)
		}
	}
	if fixture.packerCommands(t) != nil || fixture.cosignCommands(t) != nil {
		t.Errorf("Packer or cosign ran without a directory for the working files")
	}
}

func TestARelativeCacheDirectoryIsTakenAgainstTheWorkingDirectory(t *testing.T) {
	fixture := newCommandFixture(t)
	t.Setenv(workdir.EnvVar, ".teesta")
	// The stand-in Packer of this test also records its configuration
	// directory.
	writeExecutable(t, fixture.packer, strings.Join([]string{
		"#!/bin/sh",
		`if [ "$1" = version ]; then echo 'Packer v1.99.0'; exit 0; fi`,
		`printf '%s|%s\n' "$PACKER_CONFIG_DIR" "$PACKER_PLUGIN_PATH" >> "$TEESTA_PACKER_LOG"`,
		fakePackerOutputScript(),
		"exit 0",
	}, "\n"))

	code, _, stderr := fixture.run("build", "tdx", "./payload", "--builder-image", "custom:latest", "--sign", "--identity-token", "job-token")
	if code != 0 {
		t.Fatalf("build returned %d: %s", code, stderr)
	}
	cache := filepath.Join(fixture.root, ".teesta")
	if pipelines, err := filepath.Glob(filepath.Join(cache, "pipeline-*")); err != nil || len(pipelines) != 1 {
		t.Fatalf("%s does not hold the pipeline: %v, %v", cache, pipelines, err)
	}
	want := filepath.Join(cache, "packer.d") + "|" + filepath.Join(cache, "packer.d", "plugins")
	for _, command := range fixture.packerCommands(t) {
		if command != want {
			t.Errorf("Packer ran with %q, want %q", command, want)
		}
	}
	for _, command := range fixture.cosignCommands(t) {
		if !strings.HasPrefix(command, filepath.Join(cache, "sigstore")+"|") {
			t.Errorf("cosign did not keep its trust data in %s: %s", cache, command)
		}
	}
}

func TestPrivateInstancesKeepTheirTrustDataApart(t *testing.T) {
	fixture := newCommandFixture(t)
	dir := fixture.outputDir(t, true)
	roots := map[string]string{"first.json": `{"instance":1}`, "second.json": `{"instance":2}`, "copy-of-first.json": `{"instance":1}`}
	directories := map[string]string{}
	for name, contents := range roots {
		path := filepath.Join(fixture.root, name)
		if err := os.WriteFile(path, []byte(contents), 0644); err != nil {
			t.Fatal(err)
		}
		before := len(fixture.cosignCommands(t))
		code, _, stderr := fixture.run(append([]string{"verify", dir, "--trusted-root", path}, testIdentity...)...)
		if code != 0 {
			t.Fatalf("verify returned %d: %s", code, stderr)
		}
		commands := fixture.cosignCommands(t)[before:]
		if len(commands) == 0 {
			t.Fatalf("cosign did not run for %s", name)
		}
		for _, command := range commands {
			directory, _, _ := strings.Cut(command, "|")
			if other, seen := directories[name]; seen && other != directory {
				t.Errorf("one command used %s and %s", other, directory)
			}
			directories[name] = directory
		}
	}
	for name, directory := range directories {
		base := filepath.Base(directory)
		if filepath.Dir(directory) != fixture.cache || !strings.HasPrefix(base, "sigstore-private-") || len(base) != len("sigstore-private-")+16 {
			t.Errorf("the trust data of %s is in %s", name, directory)
		}
	}
	if directories["first.json"] == directories["second.json"] {
		t.Errorf("two private instances share the trust data directory %s", directories["first.json"])
	}
	if directories["first.json"] != directories["copy-of-first.json"] {
		t.Errorf("one trusted root in two files has the directories %s and %s", directories["first.json"], directories["copy-of-first.json"])
	}
}

func TestBuilderMarkerIsWrittenByManyBuildsAtOnce(t *testing.T) {
	cache := filepath.Join(t.TempDir(), "cache")
	const writers = 16
	digests := map[string]bool{}
	var group sync.WaitGroup
	failures := make(chan error, writers)
	for index := range writers {
		digest := "sha256:" + strings.Repeat(fmt.Sprintf("%x", index), 64)
		digests[digest] = true
		group.Add(1)
		go func() {
			defer group.Done()
			if err := writeBuilderMarker(cache, "tdx", "0.3.1", builderMarker{Reference: "registry.test/builder-tdx:0.3.1", Digest: digest}); err != nil {
				failures <- err
			}
		}()
	}
	group.Wait()
	close(failures)
	for err := range failures {
		t.Errorf("a writer failed: %v", err)
	}
	digest, remembered := readBuilderMarker(cache, "tdx", "0.3.1", "registry.test/builder-tdx:0.3.1")
	if !remembered || !digests[digest] {
		t.Fatalf("the marker holds %q, which no writer wrote", digest)
	}
	contents, err := os.ReadFile(builderMarkerPath(cache, "tdx", "0.3.1"))
	if err != nil {
		t.Fatal(err)
	}
	var marker builderMarker
	if err := json.Unmarshal(contents, &marker); err != nil {
		t.Fatalf("the marker is not whole: %v: %s", err, contents)
	}
	entries, err := os.ReadDir(filepath.Join(cache, "builders"))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "tdx-0.3.1.json" {
		t.Errorf("the writers left temporary files behind: %v", entries)
	}
	if info, err := os.Stat(cache); err != nil || info.Mode().Perm() != 0700 {
		t.Errorf("the cache directory was not created for its owner only: %v, %v", info, err)
	}
}

// A build that was killed leaves its temporary files in the cache directory:
// the name of each starts with a dot and ends in a random part, and no later
// build reads them.
func TestBuildIgnoresTheLeftoversOfAKilledBuild(t *testing.T) {
	fixture := newCommandFixture(t)
	leftovers := []string{
		filepath.Join(fixture.cache, ".pipeline-123456", "extensions", "tdx", "pipeline.sh"),
		filepath.Join(fixture.cache, ".payload-directory-123456", "run"),
		filepath.Join(fixture.cache, ".payload-snapshot-123456"),
		filepath.Join(fixture.cache, "builders", ".tdx-0.3.1.json-123456"),
	}
	for _, path := range leftovers {
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("left by a killed build\n"), 0755); err != nil {
			t.Fatal(err)
		}
	}
	code, _, stderr := fixture.run("build", "tdx", "./payload", "--builder-image", "custom:latest")
	if code != 0 {
		t.Fatalf("build returned %d: %s", code, stderr)
	}
	pipelines, err := filepath.Glob(filepath.Join(fixture.cache, "pipeline-*"))
	if err != nil || len(pipelines) != 1 {
		t.Fatalf("the cache directory does not hold one pipeline: %v, %v", pipelines, err)
	}
	for _, command := range fixture.packerCommands(t) {
		if strings.Contains(command, "123456") {
			t.Errorf("Packer was given a leftover: %s", command)
		}
		if !strings.Contains(command, pipelines[0]) {
			t.Errorf("Packer did not run the pipeline of the build: %s", command)
		}
	}
	for _, path := range leftovers {
		if contents, err := os.ReadFile(path); err != nil || string(contents) != "left by a killed build\n" {
			t.Errorf("the build touched %s: %v", path, err)
		}
	}
}

// Packer installs a plugin by writing its file in place and running it, so
// two commands that fetch a plugin into the cache directory at the same time
// fail each other. Builds that share the cache directory let Packer fetch its
// plugins one after the other.
func TestBuildsThatStartTogetherPreparePackerOneAfterTheOther(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("the lock is one of Linux and macOS")
	}
	fixture := newCommandFixture(t)
	mark := filepath.Join(fixture.root, "packer-init-runs")
	overlaps := filepath.Join(fixture.root, "packer-init-overlaps")
	// A stand-in Packer whose init notices another init that runs with it.
	writeExecutable(t, fixture.packer, strings.Join([]string{
		"#!/bin/sh",
		`if [ "$1" = version ]; then echo 'Packer v1.99.0'; exit 0; fi`,
		`printf '%s\n' "$*" >> "$TEESTA_PACKER_LOG"`,
		`if [ "$1" = init ]; then`,
		`  if ! mkdir "` + mark + `" 2>/dev/null; then echo overlap >> "` + overlaps + `"; fi`,
		`  sleep 0.1`,
		`  rmdir "` + mark + `" 2>/dev/null`,
		`  exit 0`,
		`fi`,
		fakePackerOutputScript(),
		"exit 0",
	}, "\n"))
	const builds = 4
	codes := make([]int, builds)
	logs := make([]string, builds)
	var group sync.WaitGroup
	for index := range builds {
		group.Add(1)
		go func() {
			defer group.Done()
			code, _, stderr := fixture.run("build", "tdx", "./payload", "--builder-image", "custom:latest", "--output", fmt.Sprintf("out-%d", index))
			codes[index], logs[index] = code, stderr
		}()
	}
	group.Wait()
	waited := 0
	for index := range builds {
		if codes[index] != 0 {
			t.Errorf("build %d returned %d: %s", index, codes[index], logs[index])
		}
		if strings.Contains(logs[index], "Waiting for another teesta command that prepares Packer") {
			waited++
		}
		if _, err := os.Stat(filepath.Join(fixture.root, fmt.Sprintf("out-%d", index), "tdx", "SHA256SUMS")); err != nil {
			t.Errorf("build %d wrote no output: %v", index, err)
		}
	}
	if contents, err := os.ReadFile(overlaps); !os.IsNotExist(err) {
		t.Errorf("Packer fetched its plugins in two builds at the same time: %s%v", contents, err)
	}
	if waited == 0 {
		t.Errorf("no build said that it waits for another")
	}
	inits := 0
	for _, command := range fixture.packerCommands(t) {
		if strings.HasPrefix(command, "init ") {
			inits++
		}
	}
	if inits != 2*builds {
		t.Errorf("Packer ran init %d times, want twice for each of the %d builds", inits, builds)
	}
	if pipelines, err := filepath.Glob(filepath.Join(fixture.cache, "pipeline-*")); err != nil || len(pipelines) != 1 {
		t.Errorf("the builds do not share one pipeline: %v, %v", pipelines, err)
	}
	if left, err := filepath.Glob(filepath.Join(fixture.cache, ".pipeline-*")); err != nil || len(left) != 0 {
		t.Errorf("a temporary pipeline directory stayed: %v, %v", left, err)
	}
}
