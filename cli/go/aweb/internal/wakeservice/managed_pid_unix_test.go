//go:build darwin || linux

package wakeservice

import (
	"fmt"
	"strings"
	"testing"
)

func TestManagedCustodyMatchesLoadedUnit(t *testing.T) {
	const (
		pid        = 912
		executable = "/approved package/aweb"
	)
	for _, platform := range []string{"darwin", "linux"} {
		t.Run(platform, func(t *testing.T) {
			host := Host{GOOS: platform, UID: 501, Home: "/test/home"}
			service := Service{Host: host}
			var loaded string
			if platform == "darwin" {
				loaded = fmt.Sprintf("%s = {\n\tpath = %s\n\tstate = running\n\tprogram = %s\n\tpid = %d\n}\n",
					service.launchdTarget(), service.UnitPath(), executable, pid)
			} else {
				t.Setenv("XDG_CONFIG_HOME", "")
				loaded = fmt.Sprintf("Id=%s.service\nLoadState=loaded\nActiveState=active\nSubState=running\nMainPID=%d\nFragmentPath=%s\nExecStart={ path=%s ; argv[]=%s wake run ; }\n",
					Label, pid, service.UnitPath(), executable, executable)
			}
			if !service.matchesManagedUnit(loaded, pid, executable) {
				t.Fatal("the exact manager result was refused")
			}
			if service.matchesManagedUnit(loaded, pid+1, executable) ||
				service.matchesManagedUnit(loaded, pid, "/another/aweb") ||
				service.matchesManagedUnit(strings.Replace(loaded, service.UnitPath(), "/another/unit", 1), pid, executable) {
				t.Fatal("a crossed process, program or service path was accepted")
			}
			withDuplicate := loaded + "\tpid = 999\n"
			if platform == "linux" {
				withDuplicate = loaded + "MainPID=999\n"
			}
			if service.matchesManagedUnit(withDuplicate, pid, executable) {
				t.Fatal("an ambiguous manager result was accepted")
			}
		})
	}
}
