//go:build darwin || linux

package wakeservice

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/awebai/aw/aweb/internal/pathpreflight"
)

// VerifyManagedPID compares the loaded managed unit and its exact program
// against the selected installation, without consulting the broker or PATH.
func (s Service) VerifyManagedPID(ctx context.Context, pid int, executable string) error {
	if pid <= 0 || !filepath.IsAbs(executable) || filepath.Clean(executable) != executable {
		return fail(CodeUnsupervised, "resident custody requires the running aweb machine unit")
	}
	unitPath := s.UnitPath()
	if err := pathpreflight.PreflightFile(unitPath, "installed custody unit", pathpreflight.AllowTempAmbientSymlinkPrefix()); err != nil {
		return err
	}
	if err := checkManagerPath(unitPath, s.UID, 0); err != nil {
		return err
	}
	installed, err := s.installed()
	if err != nil {
		return err
	}
	if !strings.Contains(installed, custodyMarker) {
		return fail(CodeUnsupervised, "resident custody requires the installed custody-enabled machine unit")
	}
	out, err := s.managedUnit(ctx)
	if err != nil {
		return err
	}
	if !s.matchesManagedUnit(out, pid, executable) {
		return fail(CodeUnsupervised, "the service manager did not verify the installed aweb custody process")
	}
	return nil
}

func (s Service) managedUnit(ctx context.Context) (string, error) {
	var query result
	if s.GOOS == "darwin" {
		query = s.runCustodyManager(ctx, "launchctl", "print", s.launchdTarget())
	} else {
		query = s.runCustodyManager(ctx, "systemctl", "--user", "show", "--no-pager", "-p",
			"Id,LoadState,ActiveState,SubState,MainPID,FragmentPath,ExecStart", Label+".service")
	}
	if query.err != nil {
		return "", fail(CodeManager, "could not verify the loaded aweb machine unit: %v", query.err)
	}
	return query.out, nil
}

func (s Service) runCustodyManager(ctx context.Context, tool string, args ...string) result {
	var path string
	env := []string{"HOME=" + s.Home, "LANG=C"}
	switch {
	case s.GOOS == "darwin" && tool == "launchctl":
		path = "/bin/launchctl"
	case s.GOOS == "linux" && tool == "systemctl":
		path = "/usr/bin/systemctl"
		runtime := filepath.Join("/run/user", strconv.Itoa(s.UID))
		bus := filepath.Join(runtime, "bus")
		if err := checkManagerPath(runtime, s.UID, os.ModeDir); err != nil {
			return result{err: err}
		}
		if err := checkManagerPath(bus, s.UID, os.ModeSocket); err != nil {
			return result{err: err}
		}
		env = append(env, "XDG_RUNTIME_DIR="+runtime, "DBUS_SESSION_BUS_ADDRESS=unix:path="+bus)
	case s.GOOS == "linux" && tool == "loginctl":
		path = "/usr/bin/loginctl"
	default:
		return result{err: fail(CodeUnsupported, "resident custody needs launchd or systemd")}
	}
	executable, err := filepath.EvalSymlinks(path)
	if err != nil {
		return result{err: err}
	}
	if err := checkManagerPath(executable, 0, 0); err != nil {
		return result{err: err}
	}
	for dir := filepath.Dir(executable); ; dir = filepath.Dir(dir) {
		if err := checkManagerPath(dir, 0, os.ModeDir); err != nil {
			return result{err: err}
		}
		if dir == string(filepath.Separator) {
			break
		}
	}
	ctx, cancel := context.WithTimeout(ctx, commandLimit)
	defer cancel()
	cmd := exec.CommandContext(ctx, executable, args...)
	cmd.Env = env
	var stdout, stderr strings.Builder
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err = cmd.Run()
	return result{out: stdout.String(), errOut: strings.TrimSpace(stderr.String()), err: err}
}

func checkManagerPath(path string, uid int, kind os.FileMode) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if stat, ok := info.Sys().(*syscall.Stat_t); !ok || int(stat.Uid) != uid ||
		info.Mode().Type() != kind || (kind != os.ModeSocket && info.Mode().Perm()&0o022 != 0) {
		return fmt.Errorf("the machine custody manager path is unsafe: %s", path)
	}
	return nil
}

func (s Service) matchesManagedUnit(out string, pid int, executable string) bool {
	fields := map[string]string{}
	if s.GOOS == "darwin" {
		header := s.launchdTarget() + " = {"
		if !strings.HasPrefix(out, header+"\n") {
			return false
		}
		for _, line := range strings.Split(out, "\n") {
			if !strings.HasPrefix(line, "\t") || strings.HasPrefix(line, "\t\t") {
				continue
			}
			key, value, ok := strings.Cut(line[1:], " = ")
			if !ok {
				continue
			}
			switch key {
			case "pid", "state", "path", "program":
				if _, duplicate := fields[key]; duplicate {
					return false
				}
				fields[key] = value
			}
		}
		return fields["pid"] == strconv.Itoa(pid) && fields["state"] == "running" &&
			fields["path"] == s.UnitPath() && fields["program"] == executable
	}
	for _, line := range strings.Split(out, "\n") {
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		if _, duplicate := fields[key]; duplicate {
			return false
		}
		fields[key] = value
	}
	start := fields["ExecStart"]
	return fields["Id"] == Label+".service" && fields["LoadState"] == "loaded" &&
		fields["ActiveState"] == "active" && fields["SubState"] == "running" &&
		fields["MainPID"] == strconv.Itoa(pid) && fields["FragmentPath"] == s.UnitPath() &&
		strings.HasPrefix(start, "{ path="+executable+" ; argv[]=") && strings.Count(start, "{ path=") == 1
}
