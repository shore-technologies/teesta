package signing

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func FuzzVerifyChecksums(f *testing.F) {
	artifact := []byte("checksum fuzz fixture\n")
	digest := sha256.Sum256(artifact)
	valid := []byte(fmt.Sprintf("%s  artifact.bin\n", hex.EncodeToString(digest[:])))
	f.Add(valid)
	f.Add([]byte(fmt.Sprintf("%s  ../outside\n", hex.EncodeToString(digest[:]))))
	f.Add([]byte("not a checksum line\n"))
	f.Add([]byte(fmt.Sprintf("%s  artifact.bin\n%s  artifact.bin\n", hex.EncodeToString(digest[:]), hex.EncodeToString(digest[:]))))
	f.Fuzz(func(t *testing.T, data []byte) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "artifact.bin"), artifact, 0600); err != nil {
			t.Fatal(err)
		}
		_ = verifyChecksums(dir, data)
	})
}
