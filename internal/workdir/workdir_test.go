package workdir

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// isolate takes the three variables that decide the directory out of the
// environment of the test run.
func isolate(t *testing.T) {
	t.Helper()
	for _, name := range []string{EnvVar, "XDG_CACHE_HOME", "HOME"} {
		t.Setenv(name, "")
	}
}

func TestLocateUsesTheCacheDirectoryOfTheUser(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("the expectations are those of Linux and macOS")
	}
	home := t.TempDir()

	isolate(t)
	t.Setenv("HOME", home)
	want := filepath.Join(home, ".cache", "teesta")
	if runtime.GOOS == "darwin" {
		want = filepath.Join(home, "Library", "Caches", "teesta")
	}
	if got, err := Locate(); err != nil || got != want {
		t.Errorf("with HOME only: %q, %v; want %q", got, err, want)
	}

	if runtime.GOOS == "linux" {
		xdg := filepath.Join(t.TempDir(), "xdg")
		t.Setenv("XDG_CACHE_HOME", xdg)
		if got, err := Locate(); err != nil || got != filepath.Join(xdg, "teesta") {
			t.Errorf("with XDG_CACHE_HOME: %q, %v; want %q", got, err, filepath.Join(xdg, "teesta"))
		}
	}
	if _, err := os.Stat(filepath.Join(home, ".cache")); !os.IsNotExist(err) {
		t.Errorf("Locate created a directory: %v", err)
	}
}

func TestLocateTakesTheDirectoryOfTheVariable(t *testing.T) {
	isolate(t)
	t.Setenv("HOME", t.TempDir())
	working := t.TempDir()
	t.Chdir(working)
	// The working directory as the system names it, which a temporary
	// directory behind a symbolic link is not.
	working, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	absolute := filepath.Join(t.TempDir(), "elsewhere")
	for value, want := range map[string]string{
		absolute:        absolute,
		".teesta":       filepath.Join(working, ".teesta"),
		"./ci/cache/":   filepath.Join(working, "ci", "cache"),
		"../shared":     filepath.Join(filepath.Dir(working), "shared"),
		absolute + "/.": absolute,
	} {
		t.Setenv(EnvVar, value)
		if got, err := Locate(); err != nil || got != want {
			t.Errorf("%s=%s: %q, %v; want %q", EnvVar, value, got, err, want)
		}
	}
	entries, err := os.ReadDir(working)
	if err != nil || len(entries) != 0 {
		t.Errorf("Locate created %v in the working directory: %v", entries, err)
	}
}

func TestAnEmptyVariableCountsAsUnset(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("the expectations are those of Linux and macOS")
	}
	isolate(t)
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv(EnvVar, "")
	got, err := Locate()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(got, home+string(filepath.Separator)) || filepath.Base(got) != "teesta" {
		t.Errorf("an empty %s gives %q, want the directory teesta below %s", EnvVar, got, home)
	}
}

func TestLocateNamesTheVariableWhenThereIsNoHomeDirectory(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("the cache directory of the user follows from HOME on Linux and macOS")
	}
	isolate(t)
	got, err := Locate()
	if err == nil || got != "" {
		t.Fatalf("Locate without a home directory gives %q, %v", got, err)
	}
	if !strings.Contains(err.Error(), "set "+EnvVar+" to a directory") {
		t.Errorf("the error does not name the variable: %v", err)
	}
	// The variable is enough.
	directory := filepath.Join(t.TempDir(), "cache")
	t.Setenv(EnvVar, directory)
	if got, err := Locate(); err != nil || got != directory {
		t.Errorf("with the variable and no home directory: %q, %v", got, err)
	}
}

func TestCreateMakesADirectoryForItsOwnerOnly(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("file modes are those of POSIX")
	}
	directory := filepath.Join(t.TempDir(), "user", "cache", "teesta")
	if err := Create(directory); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{directory, filepath.Dir(directory)} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if mode := info.Mode().Perm(); mode != 0700 {
			t.Errorf("%s has the mode %o, want 700", path, mode)
		}
	}
	// A directory that exists keeps its mode and its files.
	existing := t.TempDir()
	if err := os.Chmod(existing, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(existing, "kept"), []byte("kept\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := Create(existing); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(existing); err != nil || info.Mode().Perm() != 0755 {
		t.Errorf("an existing directory changed its mode: %v, %v", info, err)
	}
	if _, err := os.Stat(filepath.Join(existing, "kept")); err != nil {
		t.Errorf("an existing directory lost a file: %v", err)
	}
	// A file in the place of the directory is an error that names the
	// variable.
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0644); err != nil {
		t.Fatal(err)
	}
	if err := Create(file); err == nil || !strings.Contains(err.Error(), EnvVar) {
		t.Errorf("a file in the place of the directory: %v", err)
	}
}
