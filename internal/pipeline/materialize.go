package pipeline

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

func Materialize(source fs.FS, toolsDir string) (string, error) {
	hash := sha256.New()
	if err := fs.WalkDir(source, ".", func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return nil
		}
		contents, err := fs.ReadFile(source, path)
		if err != nil {
			return err
		}
		_, _ = fmt.Fprintf(hash, "%s\x00", path)
		_, _ = hash.Write(contents)
		return nil
	}); err != nil {
		return "", fmt.Errorf("hash embedded pipeline: %w", err)
	}

	destination := filepath.Join(toolsDir, "pipeline-"+hex.EncodeToString(hash.Sum(nil)))
	if info, err := os.Stat(destination); err == nil && info.IsDir() {
		return destination, nil
	} else if err != nil && !os.IsNotExist(err) {
		return "", fmt.Errorf("inspect pipeline directory: %w", err)
	}
	if err := os.MkdirAll(toolsDir, 0755); err != nil {
		return "", fmt.Errorf("create tools directory: %w", err)
	}
	temporary, err := os.MkdirTemp(toolsDir, ".pipeline-*")
	if err != nil {
		return "", fmt.Errorf("create temporary pipeline directory: %w", err)
	}
	defer os.RemoveAll(temporary)
	if err := fs.WalkDir(source, ".", func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if path == "." {
			return nil
		}
		target := filepath.Join(temporary, filepath.FromSlash(path))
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
	}); err != nil {
		return "", fmt.Errorf("materialize pipeline files: %w", err)
	}
	if err := os.Rename(temporary, destination); err != nil {
		if info, statErr := os.Stat(destination); statErr == nil && info.IsDir() {
			return destination, nil
		}
		return "", fmt.Errorf("install materialized pipeline: %w", err)
	}
	return destination, nil
}
