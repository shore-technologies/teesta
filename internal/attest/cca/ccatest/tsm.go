package ccatest

import (
	"errors"
	"fmt"
	"os"
	"path"
	"sync"
	"syscall"

	"github.com/google/go-configfs-tsm/configfs/configfsi"
)

const reportDirectory = configfsi.TsmPrefix + "/report"

// TSM stands in for the report subsystem of the kernel's TSM interface in
// configfs, with the attributes that a provider without privilege levels
// shows: inblob, outblob, provider and generation. It implements the client
// of go-configfs-tsm.
type TSM struct {
	mutex    sync.Mutex
	provider string
	tokens   map[[64]byte][]byte
	failure  error
	entries  map[string]*tsmEntry
	created  int
	requests int
}

type tsmEntry struct {
	inblob     []byte
	generation uint64
}

// NewTSM returns an interface whose registered provider has the given name
// and answers each 64-byte challenge with its token. An empty name is a
// kernel without a registered provider.
func NewTSM(provider string, tokens map[[64]byte][]byte) *TSM {
	return &TSM{provider: provider, tokens: tokens, entries: map[string]*tsmEntry{}}
}

// FailReports makes every token request fail with the error.
func (tsm *TSM) FailReports(err error) {
	tsm.mutex.Lock()
	defer tsm.mutex.Unlock()
	tsm.failure = err
}

// Entries is the number of report entries that exist now, Created the number
// that were ever created, and Requests the number of tokens that were
// requested from the provider.
func (tsm *TSM) Entries() int {
	tsm.mutex.Lock()
	defer tsm.mutex.Unlock()
	return len(tsm.entries)
}

func (tsm *TSM) Created() int {
	tsm.mutex.Lock()
	defer tsm.mutex.Unlock()
	return tsm.created
}

func (tsm *TSM) Requests() int {
	tsm.mutex.Lock()
	defer tsm.mutex.Unlock()
	return tsm.requests
}

func pathError(operation, name string, err error) error {
	return &os.PathError{Op: operation, Path: name, Err: err}
}

func (tsm *TSM) MkdirTemp(directory, pattern string) (string, error) {
	tsm.mutex.Lock()
	defer tsm.mutex.Unlock()
	if path.Clean(directory) != reportDirectory {
		return "", pathError("mkdir", directory, syscall.ENOENT)
	}
	if tsm.provider == "" {
		return "", pathError("mkdir", directory, syscall.ENXIO)
	}
	tsm.created++
	name := path.Join(reportDirectory, fmt.Sprintf("%s%d", pattern, tsm.created))
	tsm.entries[name] = &tsmEntry{}
	return name, nil
}

func (tsm *TSM) entry(operation, name string) (*tsmEntry, string, error) {
	parsed, err := configfsi.ParseTsmPath(name)
	if err != nil || parsed.Subsystem != "report" || parsed.Attribute == "" {
		return nil, "", pathError(operation, name, syscall.ENOENT)
	}
	entry, exists := tsm.entries[path.Join(reportDirectory, parsed.Entry)]
	if !exists {
		return nil, "", pathError(operation, name, syscall.ENOENT)
	}
	return entry, parsed.Attribute, nil
}

func (tsm *TSM) ReadFile(name string) ([]byte, error) {
	tsm.mutex.Lock()
	defer tsm.mutex.Unlock()
	entry, attribute, err := tsm.entry("read", name)
	if err != nil {
		return nil, err
	}
	switch attribute {
	case "generation":
		return []byte(fmt.Sprintf("%d\n", entry.generation)), nil
	case "provider":
		return []byte(tsm.provider + "\n"), nil
	case "outblob":
		// The kernel driver takes a challenge of 32 to 64 bytes; the
		// fixture tokens answer 64-byte ones.
		if len(entry.inblob) != 64 {
			return nil, pathError("read", name, syscall.EINVAL)
		}
		tsm.requests++
		if tsm.failure != nil {
			return nil, pathError("read", name, tsm.failure)
		}
		token, exists := tsm.tokens[[64]byte(entry.inblob)]
		if !exists {
			return nil, pathError("read", name, errors.New("no fixture token for this challenge"))
		}
		return append([]byte(nil), token...), nil
	}
	return nil, pathError("read", name, syscall.ENOENT)
}

func (tsm *TSM) WriteFile(name string, contents []byte) error {
	tsm.mutex.Lock()
	defer tsm.mutex.Unlock()
	entry, attribute, err := tsm.entry("write", name)
	if err != nil {
		return err
	}
	if attribute != "inblob" {
		return pathError("write", name, syscall.EACCES)
	}
	entry.inblob = append([]byte(nil), contents...)
	entry.generation++
	return nil
}

func (tsm *TSM) RemoveAll(name string) error {
	tsm.mutex.Lock()
	defer tsm.mutex.Unlock()
	name = path.Clean(name)
	if _, exists := tsm.entries[name]; !exists {
		return pathError("remove", name, syscall.ENOENT)
	}
	delete(tsm.entries, name)
	return nil
}

func (tsm *TSM) ReadDir(directory string) ([]os.DirEntry, error) {
	return nil, pathError("readdir", directory, syscall.ENOTSUP)
}
