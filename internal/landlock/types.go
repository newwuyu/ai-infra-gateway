package landlock

import "ai-infra-gateway/internal/policy"

// ExitLandlockUnsupported signals the host kernel does not support Landlock LSM
// or its ABI version is below MinLandlockABI.
const ExitLandlockUnsupported = 86

// MinLandlockABI is the minimum required Linux Landlock ABI version.
// ABI v3 (Linux 6.2+) introduced LANDLOCK_ACCESS_FS_TRUNCATE.
const MinLandlockABI = 3

// RunnerErrorPrefix marks errors emitted by gw-runner itself (distinct from target command stderr).
const RunnerErrorPrefix = "AGW_RUNNER_ERR:"

// RunnerVersion is the single-source-of-truth version of the embedded gw-runner binary.
const RunnerVersion = "1.1.1"

// RunRequest is passed on stdin as JSON from the gateway to gw-runner.
type RunRequest struct {
	Command    string            `json:"command"`
	WorkingDir string            `json:"working_dir,omitempty"`
	PathRules  []policy.PathRule `json:"path_rules"`
}

// CheckResult is printed by `gw-runner --check`.
type CheckResult struct {
	Supported  bool   `json:"supported"`
	ABIVersion int    `json:"abi_version"`
	MinABI     int    `json:"min_abi"`
	Version    string `json:"version"`
	Message    string `json:"message"`
}
