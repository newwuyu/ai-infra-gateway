//go:build linux

package landlock

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"unsafe"

	"ai-infra-gateway/internal/policy"

	"golang.org/x/sys/unix"
)

const (
	landlockCreateRulesetVersion = 1 << 0
	landlockRulePathBeneath      = 1

	fsExecute   uint64 = 1 << 0
	fsWriteFile uint64 = 1 << 1
	fsReadFile  uint64 = 1 << 2
	fsReadDir   uint64 = 1 << 3
	fsRemoveDir uint64 = 1 << 4
	fsRemoveFil uint64 = 1 << 5
	fsMakeChar  uint64 = 1 << 6
	fsMakeDir   uint64 = 1 << 7
	fsMakeReg   uint64 = 1 << 8
	fsMakeSock  uint64 = 1 << 9
	fsMakeFifo  uint64 = 1 << 10
	fsMakeBlock uint64 = 1 << 11
	fsMakeSym   uint64 = 1 << 12
	fsRefer     uint64 = 1 << 13 // ABI >= 2
	fsTruncate  uint64 = 1 << 14 // ABI >= 3
)

type rulesetAttr struct {
	handledAccessFS uint64
}

type pathBeneathAttr struct {
	allowedAccess uint64
	parentFd      int32
}

var systemRuntimePaths = []string{
	"/bin", "/sbin", "/usr/bin", "/usr/sbin",
	"/lib", "/lib64", "/usr/lib", "/usr/lib64", "/usr/libexec",
	"/dev/null", "/dev/zero", "/dev/urandom", "/proc/self",
}

// ProbeABI queries the Linux kernel's supported Landlock ABI version.
func ProbeABI() (int, error) {
	abi, _, errno := syscall.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, 0, 0, landlockCreateRulesetVersion)
	if errno != 0 {
		return 0, fmt.Errorf("landlock unsupported: %w", errno)
	}
	return int(abi), nil
}

// ExecSandboxed locks the current OS thread, applies the Landlock ruleset on that exact thread,
// optionally chdirs into req.WorkingDir, and replaces the process image in-place via syscall.Exec.
// This guarantees the executed /bin/sh process irreversibly inherits the Landlock sandbox.
func ExecSandboxed(req RunRequest) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	if _, err := Restrict(req.PathRules); err != nil {
		return err
	}
	if req.WorkingDir != "" {
		if err := os.Chdir(req.WorkingDir); err != nil {
			return fmt.Errorf("chdir(%s): %w", req.WorkingDir, err)
		}
	}
	return syscall.Exec("/bin/sh", []string{"/bin/sh", "-c", req.Command}, os.Environ())
}

// Restrict applies an immutable Landlock ruleset to the calling OS thread.
// Callers MUST invoke runtime.LockOSThread() before calling Restrict.
func Restrict(rules []policy.PathRule) (int, error) {
	abi, err := ProbeABI()
	if err != nil {
		return 0, err
	}
	if abi < MinLandlockABI {
		return 0, fmt.Errorf("Landlock ABI v%d 低于最低安全要求 v%d（需要 Linux 6.2+ 以拦截文件截断）", abi, MinLandlockABI)
	}

	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return 0, fmt.Errorf("prctl(PR_SET_NO_NEW_PRIVS): %w", err)
	}

	handled := fsExecute | fsWriteFile | fsReadFile | fsReadDir |
		fsRemoveDir | fsRemoveFil | fsMakeChar | fsMakeDir | fsMakeReg |
		fsMakeSock | fsMakeFifo | fsMakeBlock | fsMakeSym
	if abi >= 2 {
		handled |= fsRefer
	}
	if abi >= 3 {
		handled |= fsTruncate
	}

	attr := rulesetAttr{handledAccessFS: handled}
	rulesetFd, _, errno := syscall.Syscall(
		unix.SYS_LANDLOCK_CREATE_RULESET,
		uintptr(unsafe.Pointer(&attr)),
		unsafe.Sizeof(attr),
		0,
	)
	if errno != 0 {
		return 0, fmt.Errorf("landlock_create_ruleset: %w", errno)
	}
	defer unix.Close(int(rulesetFd))

	for _, sysPath := range systemRuntimePaths {
		info, err := os.Stat(sysPath)
		if err != nil {
			continue
		}
		access := fsReadFile | fsExecute
		if info.IsDir() {
			access |= fsReadDir
		}
		_ = addPathRule(int(rulesetFd), sysPath, access)
	}

	added := 0
	for _, r := range rules {
		if r.Path == "" {
			continue
		}
		clean := filepath.Clean(r.Path)
		info, err := os.Stat(clean)
		if err != nil {
			continue
		}
		var access uint64
		if r.Read {
			access |= fsReadFile
			if info.IsDir() {
				access |= fsReadDir
			}
		}
		if r.Write {
			access |= fsWriteFile
			if info.IsDir() {
				access |= fsMakeReg | fsMakeDir
			}
			if abi >= 3 {
				access |= fsTruncate
			}
		}
		if r.Delete && info.IsDir() {
			access |= fsRemoveFil | fsRemoveDir
			if r.Write && abi >= 2 {
				access |= fsRefer
			}
		}
		if access == 0 {
			continue
		}
		if err := addPathRule(int(rulesetFd), clean, access); err != nil {
			return 0, fmt.Errorf("landlock add rule for %s: %w", clean, err)
		}
		added++
	}

	if len(rules) > 0 && added == 0 {
		return 0, errors.New("none of the configured path_rules exist on target host")
	}

	if _, _, errno := syscall.Syscall(unix.SYS_LANDLOCK_RESTRICT_SELF, rulesetFd, 0, 0); errno != 0 {
		return 0, fmt.Errorf("landlock_restrict_self: %w", errno)
	}
	return abi, nil
}

func addPathRule(rulesetFd int, target string, access uint64) error {
	fd, err := unix.Open(target, unix.O_PATH|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	beneath := pathBeneathAttr{
		allowedAccess: access,
		parentFd:      int32(fd),
	}
	_, _, errno := syscall.Syscall6(
		unix.SYS_LANDLOCK_ADD_RULE,
		uintptr(rulesetFd),
		landlockRulePathBeneath,
		uintptr(unsafe.Pointer(&beneath)),
		0, 0, 0,
	)
	if errno != 0 {
		return errno
	}
	return nil
}
