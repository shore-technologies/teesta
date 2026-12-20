package pipeline

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

func Eject(source fs.FS, destination string) error {
	if destination == "" {
		return fmt.Errorf("eject destination must not be empty")
	}
	destination, err := filepath.Abs(destination)
	if err != nil {
		return fmt.Errorf("resolve eject destination: %w", err)
	}
	info, err := os.Lstat(destination)
	exists := err == nil
	if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("inspect eject destination: %w", err)
	}
	if exists {
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("eject destination %s is not a directory", destination)
		}
		entries, err := os.ReadDir(destination)
		if err != nil {
			return fmt.Errorf("read eject destination: %w", err)
		}
		if len(entries) != 0 {
			return fmt.Errorf("eject destination %s is not empty", destination)
		}
	}

	parent := filepath.Dir(destination)
	if err := os.MkdirAll(parent, 0755); err != nil {
		return fmt.Errorf("create eject parent directory: %w", err)
	}
	temporary, err := os.MkdirTemp(parent, ".teesta-eject-*")
	if err != nil {
		return fmt.Errorf("create temporary eject directory: %w", err)
	}
	defer func() { _ = os.RemoveAll(temporary) }()
	if err := writePipelineFiles(source, temporary); err != nil {
		return fmt.Errorf("write pipeline files: %w", err)
	}
	if exists {
		entries, err := os.ReadDir(destination)
		if err != nil {
			return fmt.Errorf("recheck eject destination: %w", err)
		}
		if len(entries) != 0 {
			return fmt.Errorf("eject destination %s is not empty", destination)
		}
		if err := os.Remove(destination); err != nil {
			return fmt.Errorf("replace empty eject destination: %w", err)
		}
	}
	if err := os.Rename(temporary, destination); err != nil {
		return fmt.Errorf("install ejected pipeline: %w", err)
	}
	return nil
}

func writePipelineFiles(source fs.FS, destination string) error {
	return fs.WalkDir(source, ".", func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if path == "." {
			return nil
		}
		target := filepath.Join(destination, filepath.FromSlash(path))
		if entry.IsDir() {
			return os.MkdirAll(target, 0755)
		}
		contents, err := fs.ReadFile(source, path)
		if err != nil {
			return err
		}
		mode := fs.FileMode(0644)
		base := filepath.Base(path)
		if strings.HasSuffix(base, ".sh") || strings.HasSuffix(base, ".py") || base == "run" {
			mode = 0755
		}
		if err := os.MkdirAll(filepath.Dir(target), 0755); err != nil {
			return err
		}
		return os.WriteFile(target, contents, mode)
	})
}
