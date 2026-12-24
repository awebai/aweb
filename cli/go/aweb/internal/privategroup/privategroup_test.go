package privategroup

import (
	"context"
	"errors"
	"strings"
	"testing"
)

const ubuntuNSS = "# /etc/nsswitch.conf\npasswd:         files systemd\ngroup:          files systemd\nshadow:         files systemd\nhosts:          files dns\n"

// An Ubuntu host: pat (uid 1000) in private group pat (gid 1001); quinn in
// her own; root, a service account and a shared group.
const passwd = "root:x:0:0:root:/root:/bin/bash\n" +
	"daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n" +
	"pat:x:1000:1001:Pat:/home/pat:/bin/bash\n" +
	"quinn:x:1001:1002::/home/quinn:/bin/bash\n"

const group = "root:x:0:\n" +
	"users:x:100:pat,quinn\n" +
	"pat:x:1001:\n" +
	"quinn:x:1002:\n"

func sources(nss, passwd, group string) Sources {
	return Sources{
		UserdbEntries: func(string) ([]string, error) { return nil, nil },
		NSSwitch:      func() ([]byte, error) { return []byte(nss), nil },
		Getent: func(_ context.Context, db string) ([]byte, error) {
			return []byte(map[string]string{"passwd": passwd, "group": group}[db]), nil
		},
	}
}

func prove(t *testing.T, s Sources, gid, euid uint32) Proof {
	t.Helper()
	return s.Prove(context.Background(), gid, euid)
}

func refused(t *testing.T, p Proof, reason string) {
	t.Helper()
	if p.OK || !strings.Contains(p.Reason, reason) {
		t.Fatalf("proof = %+v, want refused with %q", p, reason)
	}
}

func TestTheOperatorsPrivateGroupIsProven(t *testing.T) {
	if p := prove(t, sources(ubuntuNSS, passwd, group), 1001, 1000); !p.OK {
		t.Fatalf("pat's private group: %+v", p)
	}
	// files alone is as complete as files systemd.
	if p := prove(t, sources("passwd: files\ngroup: files\n", passwd, group), 1001, 1000); !p.OK {
		t.Fatalf("files only: %+v", p)
	}
	// The operator may be listed in their own group, by any name of their uid.
	alias := passwd + "pat2:x:1000:1001::/home/pat:/bin/sh\n"
	if p := prove(t, sources(ubuntuNSS, alias, strings.Replace(group, "pat:x:1001:", "pat:x:1001:pat,pat2", 1)), 1001, 1000); !p.OK {
		t.Fatalf("a second name for the operator's uid: %+v", p)
	}
}

func TestAGroupOthersCanBeInIsNotProven(t *testing.T) {
	s := sources(ubuntuNSS, passwd, group)
	refused(t, prove(t, s, 100, 1000), "is not your primary group")
	refused(t, prove(t, s, 1002, 1000), "the account quinn (uid 1001) also has group 1002")
	// Another member listed.
	refused(t, prove(t, sources(ubuntuNSS, passwd, strings.Replace(group, "pat:x:1001:", "pat:x:1001:quinn", 1)), 1001, 1000),
		"the group pat (gid 1001) also lists quinn")
	// A duplicate entry for the same gid, as groupadd -o makes, with another member.
	refused(t, prove(t, sources(ubuntuNSS, passwd, group+"patdup:x:1001:quinn\n"), 1001, 1000),
		"the group patdup (gid 1001) also lists quinn")
	// Another account whose primary group it is.
	refused(t, prove(t, sources(ubuntuNSS, passwd+"mallory:x:1005:1001::/home/m:/bin/sh\n", group), 1001, 1000),
		"the account mallory (uid 1005) also has group 1001")
}

func TestOnlyAPlainNameServiceIsTrusted(t *testing.T) {
	for _, nss := range []string{
		"passwd: files systemd sss\ngroup: files systemd sss\n",
		"passwd: compat\ngroup: compat\n",
		"passwd: files [NOTFOUND=return] systemd\ngroup: files systemd\n",
		"passwd: files systemd\ngroup: files ldap\n",
		"passwd: systemd files\ngroup: files systemd\n",
		"passwd: files systemd\n",
		"passwd: files\ngroup: files\ngroup: files ldap\n",
		"",
	} {
		if p := prove(t, sources(nss, passwd, group), 1001, 1000); p.OK {
			t.Errorf("nsswitch %q was trusted", nss)
		}
	}
	unreadable := sources(ubuntuNSS, passwd, group)
	unreadable.NSSwitch = func() ([]byte, error) { return nil, errors.New("permission denied") }
	refused(t, prove(t, unreadable, 1001, 1000), "cannot be read")
}

func TestAnUnanswerableNameServiceIsNotProven(t *testing.T) {
	for _, db := range []string{"passwd", "group"} {
		s := sources(ubuntuNSS, passwd, group)
		s.Getent = func(ctx context.Context, asked string) ([]byte, error) {
			if asked == db {
				return nil, errors.New("getent " + db + " did not answer within 5s")
			}
			return []byte(map[string]string{"passwd": passwd, "group": group}[asked]), nil
		}
		refused(t, prove(t, s, 1001, 1000), "did not answer")
	}
	refused(t, prove(t, sources(ubuntuNSS, "pat:x:1000\n", group), 1001, 1000), "is not name:password:uid:gid")
	refused(t, prove(t, sources(ubuntuNSS, passwd, "pat:x:1001\n"), 1001, 1000), "is not name:password:gid:members")
}

// runGetent bounds the wait: a getent that never answers is refused, not waited for.
func TestGetentThatHangsTimesOut(t *testing.T) {
	saved := getentPaths
	t.Cleanup(func() { getentPaths = saved })
	getentPaths = []string{"/nonexistent/getent"}
	if _, err := runGetent(context.Background(), "passwd"); err == nil || !strings.Contains(err.Error(), "not installed") {
		t.Fatalf("missing getent: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	getentPaths = []string{"/bin/sleep"}
	if _, err := runGetent(ctx, "30"); err == nil {
		t.Fatal("a getent that cannot answer was accepted")
	}
}

// A userdb drop-in naming the group, by name or gid, is not proven: on Ubuntu
// 24.04 an enumeration did not show its membership. Drop-ins for other groups
// change nothing.
func TestAUserdbDropInNamingTheGroupIsNotProven(t *testing.T) {
	with := func(dir string, files ...string) Sources {
		s := sources(ubuntuNSS, passwd, group)
		s.UserdbEntries = func(d string) ([]string, error) {
			if d == dir {
				return files, nil
			}
			return nil, nil
		}
		return s
	}
	refused(t, prove(t, with("/etc/userdb", "quinn:pat.membership"), 1001, 1000), "the systemd userdb drop-in /etc/userdb/quinn:pat.membership names group 1001")
	refused(t, prove(t, with("/run/userdb", "pat.group"), 1001, 1000), "/run/userdb/pat.group")
	refused(t, prove(t, with("/usr/lib/userdb", "1001.group"), 1001, 1000), "/usr/lib/userdb/1001.group")
	if p := prove(t, with("/etc/userdb", "quinn:users.membership", "quinn.user", "1002.group"), 1001, 1000); !p.OK {
		t.Fatalf("drop-ins for other groups: %+v", p)
	}
	unreadable := sources(ubuntuNSS, passwd, group)
	unreadable.UserdbEntries = func(string) ([]string, error) { return nil, errors.New("permission denied") }
	refused(t, prove(t, unreadable, 1001, 1000), "cannot be read")
}

// initgroups, when present, decides a login's supplementary groups in place
// of the group line, so it obeys the same rule; absent, the group line rules.
func TestAnInitgroupsLineMustBePlainToo(t *testing.T) {
	base := "passwd: files systemd\ngroup: files systemd\n"
	for _, conf := range []string{base, base + "initgroups: files\n", base + "initgroups: files systemd\n"} {
		if p := prove(t, sources(conf, passwd, group), 1001, 1000); !p.OK {
			t.Errorf("%q: %+v", conf, p)
		}
	}
	refused(t, prove(t, sources(base+"initgroups: files sss\n", passwd, group), 1001, 1000), `the name service reads initgroups from "files sss", not only files and systemd`)
	refused(t, prove(t, sources(base+"initgroups: files [SUCCESS=continue] systemd\n", passwd, group), 1001, 1000), "initgroups")
	refused(t, prove(t, sources(base+"initgroups: files\ninitgroups: files\n", passwd, group), 1001, 1000), "/etc/nsswitch.conf names initgroups twice")
}

// Prove keeps nothing between calls: a long-lived process sees a membership
// added after its first check.
func TestProveReadsTheNameServiceOnEveryCall(t *testing.T) {
	saved := System
	t.Cleanup(func() { System = saved })
	members := ""
	System = sources(ubuntuNSS, passwd, group)
	System.Getent = func(_ context.Context, db string) ([]byte, error) {
		if db == "passwd" {
			return []byte(passwd), nil
		}
		return []byte("pat:x:1001:" + members + "\n"), nil
	}
	if p := Prove(1001, 1000); !p.OK {
		t.Fatalf("first: %+v", p)
	}
	members = "mallory"
	refused(t, Prove(1001, 1000), "also lists mallory as a member")
}
