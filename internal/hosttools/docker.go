package hosttools

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os/exec"
	"regexp"
	"strings"
	"sync"
)

func CheckDocker(ctx context.Context) (string, error) {
	dockerPath, err := exec.LookPath("docker")
	if err != nil {
		return "", fmt.Errorf("docker is unavailable: `docker` was not found on PATH")
	}
	output, err := exec.CommandContext(ctx, dockerPath, "info", "--format", "{{.ServerVersion}}").CombinedOutput()
	if err != nil {
		detail := strings.TrimSpace(string(output))
		if detail == "" {
			detail = err.Error()
		}
		return "", fmt.Errorf("docker is unavailable: %s", detail)
	}
	version := strings.TrimSpace(string(output))
	if version == "" {
		return "", fmt.Errorf("docker is unavailable: `docker info` returned no server version")
	}
	return version, nil
}

// ImageID returns the ID of an image that the Docker daemon has, and whether
// it has the image.
func ImageID(ctx context.Context, image string) (string, bool, error) {
	dockerPath, err := exec.LookPath("docker")
	if err != nil {
		return "", false, fmt.Errorf("docker is unavailable: `docker` was not found on PATH")
	}
	output, err := exec.CommandContext(ctx, dockerPath, "image", "inspect", "--format", "{{.Id}}", image).CombinedOutput()
	if err == nil {
		id := strings.TrimSpace(string(output))
		return id, id != "", nil
	}
	detail := strings.TrimSpace(string(output))
	if strings.Contains(detail, "No such image") || strings.Contains(detail, "No such object") {
		return "", false, nil
	}
	if detail == "" {
		detail = err.Error()
	}
	return "", false, fmt.Errorf("inspect Docker image %q: %s", image, detail)
}

// PullImage pulls an image into the Docker daemon. The progress of Docker
// goes to the writer; the error holds the last line that Docker printed.
func PullImage(ctx context.Context, image string, progress io.Writer) error {
	dockerPath, err := exec.LookPath("docker")
	if err != nil {
		return fmt.Errorf("docker is unavailable: `docker` was not found on PATH")
	}
	var captured strings.Builder
	// The two streams of Docker are copied by two goroutines, which share
	// the writer of the caller.
	shared := &lockedWriter{writer: progress}
	command := exec.CommandContext(ctx, dockerPath, "pull", image)
	command.Stdout = shared
	command.Stderr = io.MultiWriter(shared, &captured)
	if err := command.Run(); err != nil {
		lines := strings.Split(strings.TrimSpace(captured.String()), "\n")
		detail := strings.TrimSpace(lines[len(lines)-1])
		if detail == "" {
			detail = err.Error()
		}
		return fmt.Errorf("pull %s: %s", image, detail)
	}
	return nil
}

// lockedWriter lets several goroutines write to one writer.
type lockedWriter struct {
	mutex  sync.Mutex
	writer io.Writer
}

func (shared *lockedWriter) Write(data []byte) (int, error) {
	shared.mutex.Lock()
	defer shared.mutex.Unlock()
	return shared.writer.Write(data)
}

var imageDigestPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// ImageDigest returns the digest under which a registry holds an image that
// the Docker daemon has: the digest that the daemon recorded for the
// repository when it pulled or pushed the image.
func ImageDigest(ctx context.Context, image, repository string) (string, error) {
	dockerPath, err := exec.LookPath("docker")
	if err != nil {
		return "", fmt.Errorf("docker is unavailable: `docker` was not found on PATH")
	}
	output, err := exec.CommandContext(ctx, dockerPath, "image", "inspect", "--format", "{{json .RepoDigests}}", image).CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("inspect Docker image %q: %s", image, strings.TrimSpace(string(output)))
	}
	var references []string
	if err := json.Unmarshal([]byte(strings.TrimSpace(string(output))), &references); err != nil {
		return "", fmt.Errorf("inspect Docker image %q: unexpected repository digests %q", image, strings.TrimSpace(string(output)))
	}
	for _, reference := range references {
		if digest, found := strings.CutPrefix(reference, repository+"@"); found && imageDigestPattern.MatchString(digest) {
			return digest, nil
		}
	}
	return "", fmt.Errorf("the Docker daemon has no registry digest of %s for the repository %s", image, repository)
}

// RemoveImage removes a reference to an image from the Docker daemon.
func RemoveImage(ctx context.Context, image string) error {
	dockerPath, err := exec.LookPath("docker")
	if err != nil {
		return fmt.Errorf("docker is unavailable: `docker` was not found on PATH")
	}
	if output, err := exec.CommandContext(ctx, dockerPath, "image", "rm", image).CombinedOutput(); err != nil {
		return fmt.Errorf("remove Docker image %q: %s", image, strings.TrimSpace(string(output)))
	}
	return nil
}
