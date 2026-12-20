package pipeline

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"
)

// DetectPayloadKind tells the kind of a payload from what its source is: a
// directory is a `dir` payload and a regular file a `binary` payload. A source
// that is no file and cannot be a path names a container image.
func DetectPayloadKind(source string) (string, error) {
	info, err := os.Stat(source)
	switch {
	case err == nil && info.IsDir():
		return "dir", nil
	case err == nil && info.Mode().IsRegular():
		return "binary", nil
	case err == nil:
		return "", fmt.Errorf("payload %s is neither a directory nor a regular file", source)
	case !errors.Is(err, fs.ErrNotExist):
		return "", fmt.Errorf("read payload: %w", err)
	}
	// An image reference starts with a letter or a digit; a path that begins
	// with `.`, `/` or `~` can only be a file that does not exist.
	if strings.HasPrefix(source, ".") || strings.HasPrefix(source, "/") || strings.HasPrefix(source, "~") {
		return "", fmt.Errorf("payload %s does not exist", source)
	}
	return "image", nil
}
