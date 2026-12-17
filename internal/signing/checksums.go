package signing

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
)

const BundleFilename = "SHA256SUMS.sigstore.json"

func VerifyChecksums(dir string) error {
	checksums, err := os.ReadFile(filepath.Join(dir, "SHA256SUMS"))
	if err != nil {
		return fmt.Errorf("read SHA256SUMS: %w", err)
	}
	return verifyChecksums(dir, checksums)
}

func AddFileToChecksums(dir, name string) error {
	if name == "" || filepath.Base(name) != name || !filepath.IsLocal(name) {
		return fmt.Errorf("checksum filename %q must be a local file name", name)
	}
	file := filepath.Join(dir, name)
	info, err := os.Stat(file)
	if err != nil {
		return fmt.Errorf("inspect checksum file %q: %w", name, err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("checksum path %q is not a regular file", name)
	}
	handle, err := os.Open(file)
	if err != nil {
		return fmt.Errorf("open checksum file %q: %w", name, err)
	}
	hash := sha256.New()
	_, copyErr := io.Copy(hash, handle)
	closeErr := handle.Close()
	if copyErr != nil {
		return fmt.Errorf("hash checksum file %q: %w", name, copyErr)
	}
	if closeErr != nil {
		return fmt.Errorf("close checksum file %q: %w", name, closeErr)
	}

	checksumsPath := filepath.Join(dir, "SHA256SUMS")
	contents, err := os.ReadFile(checksumsPath)
	if err != nil {
		return fmt.Errorf("read SHA256SUMS: %w", err)
	}
	lines := strings.Split(strings.TrimSuffix(string(contents), "\n"), "\n")
	updated := make([]string, 0, len(lines)+1)
	for _, line := range lines {
		if line == "" {
			continue
		}
		separator := strings.Index(line, "  ")
		if separator >= 0 && line[separator+2:] == name {
			continue
		}
		updated = append(updated, line)
	}
	updated = append(updated, hex.EncodeToString(hash.Sum(nil))+"  "+name)
	temporary, err := os.CreateTemp(dir, ".SHA256SUMS-*")
	if err != nil {
		return fmt.Errorf("create temporary SHA256SUMS: %w", err)
	}
	defer os.Remove(temporary.Name())
	if err := temporary.Chmod(0644); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("set temporary SHA256SUMS permissions: %w", err)
	}
	if _, err := fmt.Fprintln(temporary, strings.Join(updated, "\n")); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("write temporary SHA256SUMS: %w", err)
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("sync temporary SHA256SUMS: %w", err)
	}
	if err := temporary.Close(); err != nil {
		return fmt.Errorf("close temporary SHA256SUMS: %w", err)
	}
	if err := os.Rename(temporary.Name(), checksumsPath); err != nil {
		return fmt.Errorf("replace SHA256SUMS: %w", err)
	}
	return nil
}

func verifyChecksums(dir string, checksums []byte) error {
	root, err := filepath.Abs(dir)
	if err != nil {
		return fmt.Errorf("resolve output directory: %w", err)
	}
	root, err = filepath.EvalSymlinks(root)
	if err != nil {
		return fmt.Errorf("resolve output directory: %w", err)
	}

	lines := strings.Split(strings.TrimSuffix(string(checksums), "\n"), "\n")
	if len(lines) == 0 || (len(lines) == 1 && lines[0] == "") {
		return fmt.Errorf("SHA256SUMS is empty")
	}
	seen := make(map[string]struct{}, len(lines))
	for index, line := range lines {
		line = strings.TrimSuffix(line, "\r")
		if strings.HasPrefix(line, `\`) {
			return fmt.Errorf("SHA256SUMS line %d uses an unsupported escaped filename", index+1)
		}
		if len(line) < 67 || line[64:66] != "  " {
			return fmt.Errorf("SHA256SUMS line %d is malformed", index+1)
		}
		want, name := line[:64], line[66:]
		if _, err := hex.DecodeString(want); err != nil {
			return fmt.Errorf("SHA256SUMS line %d has an invalid SHA-256 digest", index+1)
		}
		if name == "" || strings.ContainsAny(name, "\\\x00") || path.Clean(name) != name || !filepath.IsLocal(filepath.FromSlash(name)) {
			return fmt.Errorf("SHA256SUMS line %d has an unsafe path %q", index+1, name)
		}
		if _, ok := seen[name]; ok {
			return fmt.Errorf("SHA256SUMS contains duplicate path %q", name)
		}
		seen[name] = struct{}{}

		file := filepath.Join(root, filepath.FromSlash(name))
		resolved, err := filepath.EvalSymlinks(file)
		if err != nil {
			if os.IsNotExist(err) {
				return fmt.Errorf("SHA256SUMS file %q is missing", name)
			}
			return fmt.Errorf("resolve SHA256SUMS file %q: %w", name, err)
		}
		relative, err := filepath.Rel(root, resolved)
		if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) || filepath.IsAbs(relative) {
			return fmt.Errorf("SHA256SUMS path %q resolves outside the output directory", name)
		}
		info, err := os.Stat(resolved)
		if err != nil {
			return fmt.Errorf("inspect SHA256SUMS file %q: %w", name, err)
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("SHA256SUMS path %q is not a regular file", name)
		}
		fileHandle, err := os.Open(resolved)
		if err != nil {
			return fmt.Errorf("open SHA256SUMS file %q: %w", name, err)
		}
		hash := sha256.New()
		_, copyErr := io.Copy(hash, fileHandle)
		closeErr := fileHandle.Close()
		if copyErr != nil {
			return fmt.Errorf("hash SHA256SUMS file %q: %w", name, copyErr)
		}
		if closeErr != nil {
			return fmt.Errorf("close SHA256SUMS file %q: %w", name, closeErr)
		}
		if got := hex.EncodeToString(hash.Sum(nil)); got != want {
			return fmt.Errorf("SHA256SUMS digest mismatch for %q", name)
		}
	}
	return nil
}
