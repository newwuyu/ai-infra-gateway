package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"

	"ai-infra-gateway/internal/landlock"
)

func main() {
	check := flag.Bool("check", false, "Probe Linux Landlock ABI support and exit")
	version := flag.Bool("version", false, "Print gw-runner version and exit")
	flag.Parse()

	if *version {
		fmt.Println(landlock.RunnerVersion)
		return
	}

	if *check {
		abi, err := landlock.ProbeABI()
		supported := err == nil && abi >= landlock.MinLandlockABI
		res := landlock.CheckResult{
			Supported:  supported,
			ABIVersion: abi,
			MinABI:     landlock.MinLandlockABI,
			Version:    landlock.RunnerVersion,
			Message:    fmt.Sprintf("Landlock LSM available (ABI v%d)", abi),
		}
		if err != nil {
			res.Message = err.Error()
		} else if abi < landlock.MinLandlockABI {
			res.Message = fmt.Sprintf("Landlock ABI v%d 低于最低安全要求 v%d（需要 Linux 6.2+ 以拦截文件截断）", abi, landlock.MinLandlockABI)
		}
		_ = json.NewEncoder(os.Stdout).Encode(res)
		if !supported {
			os.Exit(landlock.ExitLandlockUnsupported)
		}
		return
	}

	var req landlock.RunRequest
	if err := json.NewDecoder(os.Stdin).Decode(&req); err != nil {
		fmt.Fprintf(os.Stderr, "%sINVALID_REQUEST: %v\n", landlock.RunnerErrorPrefix, err)
		os.Exit(2)
	}
	if strings.TrimSpace(req.Command) == "" {
		fmt.Fprintf(os.Stderr, "%sEMPTY_COMMAND\n", landlock.RunnerErrorPrefix)
		os.Exit(2)
	}

	// Lock OS thread, apply Landlock, and syscall.Exec("/bin/sh", ...) in-place.
	if err := landlock.ExecSandboxed(req); err != nil {
		fmt.Fprintf(os.Stderr, "%sLANDLOCK_UNSUPPORTED: %v\n", landlock.RunnerErrorPrefix, err)
		os.Exit(landlock.ExitLandlockUnsupported)
	}
}
