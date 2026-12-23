package webui

import (
	"embed"
	"fmt"
)

//go:embed runners/gw-runner-linux-amd64 runners/gw-runner-linux-arm64
var runnersFS embed.FS

// RunnerBinary returns the embedded static Linux gw-runner binary for arch ("amd64" or "arm64").
func RunnerBinary(arch string) ([]byte, error) {
	switch arch {
	case "amd64", "x86_64":
		return runnersFS.ReadFile("runners/gw-runner-linux-amd64")
	case "arm64", "aarch64":
		return runnersFS.ReadFile("runners/gw-runner-linux-arm64")
	default:
		return nil, fmt.Errorf("unsupported target Linux architecture: %q (supported: amd64, arm64)", arch)
	}
}
