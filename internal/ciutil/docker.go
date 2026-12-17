package ciutil

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
)

func CheckDocker(ctx context.Context) (string, error) {
	dockerPath, err := exec.LookPath("docker")
	if err != nil {
		return "", fmt.Errorf("Docker is unavailable: `docker` was not found on PATH")
	}
	output, err := exec.CommandContext(ctx, dockerPath, "info", "--format", "{{.ServerVersion}}").CombinedOutput()
	if err != nil {
		detail := strings.TrimSpace(string(output))
		if detail == "" {
			detail = err.Error()
		}
		return "", fmt.Errorf("Docker is unavailable: %s", detail)
	}
	version := strings.TrimSpace(string(output))
	if version == "" {
		return "", fmt.Errorf("Docker is unavailable: `docker info` returned no server version")
	}
	return version, nil
}

func ImageExists(ctx context.Context, image string) (bool, error) {
	dockerPath, err := exec.LookPath("docker")
	if err != nil {
		return false, fmt.Errorf("Docker is unavailable: `docker` was not found on PATH")
	}
	output, err := exec.CommandContext(ctx, dockerPath, "image", "inspect", "--format", "{{.Id}}", image).CombinedOutput()
	if err == nil {
		return strings.TrimSpace(string(output)) != "", nil
	}
	detail := strings.TrimSpace(string(output))
	if strings.Contains(detail, "No such image") || strings.Contains(detail, "No such object") {
		return false, nil
	}
	if detail == "" {
		detail = err.Error()
	}
	return false, fmt.Errorf("inspect Docker image %q: %s", image, detail)
}
