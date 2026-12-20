package signing

import (
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"fmt"
	"hash"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
)

const (
	SHA256SumsFilename   = "SHA256SUMS"
	SHA384SumsFilename   = "SHA384SUMS"
	BundleFilename       = "SHA256SUMS.sigstore.json"
	SHA384BundleFilename = "SHA384SUMS.sigstore.json"
)

func VerifyChecksums(dir string) error {
	checksums, err := os.ReadFile(filepath.Join(dir, SHA256SumsFilename))
	if err != nil {
		return fmt.Errorf("read SHA256SUMS: %w", err)
	}
	if err := verifyChecksums(dir, checksums); err != nil {
		return err
	}
	return VerifySHA384Checksums(dir, false)
}

func WriteSHA384Checksums(dir string) error {
	base, err := os.ReadFile(filepath.Join(dir, SHA256SumsFilename))
	if err != nil {
		return fmt.Errorf("read SHA256SUMS: %w", err)
	}
	if err := verifyChecksums(dir, base); err != nil {
		return fmt.Errorf("verify SHA256SUMS before creating SHA384SUMS: %w", err)
	}
	names, err := checksumNames(base, SHA256SumsFilename, 64)
	if err != nil {
		return err
	}
	entries := make([]string, 0, len(names))
	for _, name := range names {
		if name == SHA384SumsFilename {
			continue
		}
		file, err := os.Open(filepath.Join(dir, filepath.FromSlash(name)))
		if err != nil {
			return fmt.Errorf("open %s file %q: %w", SHA384SumsFilename, name, err)
		}
		hash := sha512.New384()
		_, copyErr := io.Copy(hash, file)
		closeErr := file.Close()
		if copyErr != nil {
			return fmt.Errorf("hash %s file %q: %w", SHA384SumsFilename, name, copyErr)
		}
		if closeErr != nil {
			return fmt.Errorf("close %s file %q: %w", SHA384SumsFilename, name, closeErr)
		}
		entries = append(entries, hex.EncodeToString(hash.Sum(nil))+"  "+name)
	}
	if len(entries) == 0 {
		return fmt.Errorf("SHA256SUMS contains no build files for %s", SHA384SumsFilename)
	}
	return writeChecksumList(dir, SHA384SumsFilename, entries)
}

func VerifySHA384Checksums(dir string, required bool) error {
	path := filepath.Join(dir, SHA384SumsFilename)
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) && !required {
			return nil
		}
		if os.IsNotExist(err) {
			return fmt.Errorf("SHA384SUMS is required but missing")
		}
		return fmt.Errorf("read SHA384SUMS: %w", err)
	}
	base, err := os.ReadFile(filepath.Join(dir, SHA256SumsFilename))
	if err != nil {
		return fmt.Errorf("read SHA256SUMS: %w", err)
	}
	baseNames, err := checksumNames(base, SHA256SumsFilename, 64)
	if err != nil {
		return err
	}
	if !containsName(baseNames, SHA384SumsFilename) {
		return fmt.Errorf("SHA256SUMS does not include SHA384SUMS")
	}
	wantNames := make([]string, 0, len(baseNames))
	for _, name := range baseNames {
		if name != SHA384SumsFilename {
			wantNames = append(wantNames, name)
		}
	}
	gotNames, err := checksumNames(data, SHA384SumsFilename, 96)
	if err != nil {
		return err
	}
	if !sameNames(wantNames, gotNames) {
		return fmt.Errorf("SHA384SUMS file names do not match SHA256SUMS")
	}
	return verifyChecksumList(dir, data, SHA384SumsFilename, 96, "SHA-384")
}

func AddFileToChecksums(dir, name string) error {
	if !safeChecksumName(name) {
		return fmt.Errorf("checksum path %q must be a safe local path", name)
	}
	root, err := filepath.Abs(dir)
	if err != nil {
		return fmt.Errorf("resolve checksum directory: %w", err)
	}
	root, err = filepath.EvalSymlinks(root)
	if err != nil {
		return fmt.Errorf("resolve checksum directory: %w", err)
	}
	file := filepath.Join(root, filepath.FromSlash(name))
	resolved, err := filepath.EvalSymlinks(file)
	if err != nil {
		return fmt.Errorf("inspect checksum file %q: %w", name, err)
	}
	relative, err := filepath.Rel(root, resolved)
	if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) || filepath.IsAbs(relative) {
		return fmt.Errorf("checksum path %q resolves outside the output directory", name)
	}
	file = resolved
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

	checksumsPath := filepath.Join(dir, SHA256SumsFilename)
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
	defer func() { _ = os.Remove(temporary.Name()) }()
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
	return verifyChecksumList(dir, checksums, SHA256SumsFilename, 64, "SHA-256")
}

func verifyChecksumList(dir string, checksums []byte, listName string, digestLength int, algorithm string) error {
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
		return fmt.Errorf("%s is empty", listName)
	}
	seen := make(map[string]struct{}, len(lines))
	for index, line := range lines {
		line = strings.TrimSuffix(line, "\r")
		if strings.HasPrefix(line, `\`) {
			return fmt.Errorf("%s line %d uses an unsupported escaped filename", listName, index+1)
		}
		if len(line) < digestLength+3 || line[digestLength:digestLength+2] != "  " {
			return fmt.Errorf("%s line %d is malformed", listName, index+1)
		}
		want, name := line[:digestLength], line[digestLength+2:]
		if _, err := hex.DecodeString(want); err != nil {
			return fmt.Errorf("%s line %d has an invalid %s digest", listName, index+1, algorithm)
		}
		if !safeChecksumName(name) {
			return fmt.Errorf("%s line %d has an unsafe path %q", listName, index+1, name)
		}
		if _, ok := seen[name]; ok {
			return fmt.Errorf("%s contains duplicate path %q", listName, name)
		}
		seen[name] = struct{}{}

		file := filepath.Join(root, filepath.FromSlash(name))
		resolved, err := filepath.EvalSymlinks(file)
		if err != nil {
			if os.IsNotExist(err) {
				return fmt.Errorf("%s file %q is missing", listName, name)
			}
			return fmt.Errorf("resolve %s file %q: %w", listName, name, err)
		}
		relative, err := filepath.Rel(root, resolved)
		if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) || filepath.IsAbs(relative) {
			return fmt.Errorf("%s path %q resolves outside the output directory", listName, name)
		}
		info, err := os.Stat(resolved)
		if err != nil {
			return fmt.Errorf("inspect %s file %q: %w", listName, name, err)
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("%s path %q is not a regular file", listName, name)
		}
		fileHandle, err := os.Open(resolved)
		if err != nil {
			return fmt.Errorf("open %s file %q: %w", listName, name, err)
		}
		var fileHash hash.Hash
		switch algorithm {
		case "SHA-256":
			fileHash = sha256.New()
		case "SHA-384":
			fileHash = sha512.New384()
		default:
			_ = fileHandle.Close()
			return fmt.Errorf("unsupported checksum algorithm %q", algorithm)
		}
		_, copyErr := io.Copy(fileHash, fileHandle)
		closeErr := fileHandle.Close()
		if copyErr != nil {
			return fmt.Errorf("hash %s file %q: %w", listName, name, copyErr)
		}
		if closeErr != nil {
			return fmt.Errorf("close %s file %q: %w", listName, name, closeErr)
		}
		if got := hex.EncodeToString(fileHash.Sum(nil)); got != want {
			return fmt.Errorf("%s digest mismatch for %q", listName, name)
		}
	}
	return nil
}

func checksumNames(contents []byte, listName string, digestLength int) ([]string, error) {
	lines := strings.Split(strings.TrimSuffix(string(contents), "\n"), "\n")
	if len(lines) == 0 || (len(lines) == 1 && lines[0] == "") {
		return nil, fmt.Errorf("%s is empty", listName)
	}
	seen := make(map[string]struct{}, len(lines))
	names := make([]string, 0, len(lines))
	for index, line := range lines {
		line = strings.TrimSuffix(line, "\r")
		if strings.HasPrefix(line, `\`) || len(line) < digestLength+3 || line[digestLength:digestLength+2] != "  " {
			return nil, fmt.Errorf("%s line %d is malformed", listName, index+1)
		}
		if _, err := hex.DecodeString(line[:digestLength]); err != nil {
			return nil, fmt.Errorf("%s line %d has an invalid digest", listName, index+1)
		}
		name := line[digestLength+2:]
		if !safeChecksumName(name) {
			return nil, fmt.Errorf("%s line %d has an unsafe path %q", listName, index+1, name)
		}
		if _, duplicate := seen[name]; duplicate {
			return nil, fmt.Errorf("%s contains duplicate path %q", listName, name)
		}
		seen[name] = struct{}{}
		names = append(names, name)
	}
	return names, nil
}

func safeChecksumName(name string) bool {
	return name != "" && !strings.ContainsAny(name, "\\\x00") && path.Clean(name) == name && filepath.IsLocal(filepath.FromSlash(name))
}

func sameNames(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	leftSorted := append([]string(nil), left...)
	rightSorted := append([]string(nil), right...)
	sort.Strings(leftSorted)
	sort.Strings(rightSorted)
	for index := range leftSorted {
		if leftSorted[index] != rightSorted[index] {
			return false
		}
	}
	return true
}

func containsName(names []string, name string) bool {
	for _, candidate := range names {
		if candidate == name {
			return true
		}
	}
	return false
}

func writeChecksumList(dir, name string, lines []string) error {
	path := filepath.Join(dir, name)
	temporary, err := os.CreateTemp(dir, "."+name+"-*")
	if err != nil {
		return fmt.Errorf("create temporary %s: %w", name, err)
	}
	defer func() { _ = os.Remove(temporary.Name()) }()
	if err := temporary.Chmod(0644); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("set temporary %s permissions: %w", name, err)
	}
	if _, err := fmt.Fprintln(temporary, strings.Join(lines, "\n")); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("write temporary %s: %w", name, err)
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("sync temporary %s: %w", name, err)
	}
	if err := temporary.Close(); err != nil {
		return fmt.Errorf("close temporary %s: %w", name, err)
	}
	if err := os.Rename(temporary.Name(), path); err != nil {
		return fmt.Errorf("replace %s: %w", name, err)
	}
	return nil
}
