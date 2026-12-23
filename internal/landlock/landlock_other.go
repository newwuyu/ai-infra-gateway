//go:build !linux

package landlock

import (
	"errors"

	"ai-infra-gateway/internal/policy"
)

var ErrUnsupported = errors.New("landlock ABI v3+ is only supported on Linux 6.2+")

func ProbeABI() (int, error) {
	return 0, ErrUnsupported
}

func ExecSandboxed(_ RunRequest) error {
	return ErrUnsupported
}

func Restrict(_ []policy.PathRule) (int, error) {
	return 0, ErrUnsupported
}
