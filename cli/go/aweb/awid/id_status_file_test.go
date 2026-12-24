//go:build !windows

package awid

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

// anotherProcess stands for a new process of the same machine: nothing of
// this process's shared cache is left, and what remains is the directory.
func anotherProcess() { forgetSharedIDStatus() }

func statusDirShare(env *statusEnv, dir string) IDStatusShare {
	return IDStatusShare{Origin: statusTestRegistry, Authority: DomainAuthority{ControllerDID: env.ctrl["example.com"], DNSName: "_awid.example.com"}, Dir: dir}
}

// onlyStatusFile is the one entry file in dir.
func onlyStatusFile(t *testing.T, dir string) string {
	t.Helper()
	names, err := filepath.Glob(filepath.Join(dir, "*.json"))
	if err != nil || len(names) != 1 {
		t.Fatalf("the directory holds %v (%v), want one entry", names, err)
	}
	return names[0]
}

// TestStatusClientAMachinesProcessesShareOneRead: a client whose share names
// a private directory of the machine's identity home leaves what it read
// there, and a client of another process of the machine, with the same
// share, is served it for 60 seconds with no DNS or HTTP work. The file is
// 0600 in a 0700 directory.
func TestStatusClientAMachinesProcessesShareOneRead(t *testing.T) {
	env := newStatusEnv(t)
	t.Cleanup(forgetSharedIDStatus)
	anotherProcess()
	dir := filepath.Join(t.TempDir(), "id-status")
	share := statusDirShare(env, dir)
	first := env.evidence(env.shared(share))
	anotherProcess()
	env.clock.Add(60)
	second := env.evidence(env.shared(share))
	if r, d := env.counts(); r != 1 || d != 1 || ageOf(second) != 60.0 {
		t.Fatalf("another process of the machine: requests=%d dns=%d age %v", r, d, ageOf(second))
	}
	if !reflect.DeepEqual(first.Status, second.Status) || !reflect.DeepEqual(first.NamespaceAuthority, second.NamespaceAuthority) {
		t.Fatalf("the entry another process read is not the one that was written:\n%+v\n%+v", first, second)
	}
	if got := env.verdict(second); got.Reason != "verified" {
		t.Fatalf("verdict on the shared entry %+v", got)
	}
	if info, err := os.Lstat(dir); err != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("the directory: %v %v", info, err)
	}
	if info, err := os.Lstat(onlyStatusFile(t, dir)); err != nil || info.Mode().Perm() != 0o600 || !info.Mode().IsRegular() {
		t.Fatalf("the entry: %v %v", info, err)
	}
	// The age is from the stamp: a read never extends it.
	anotherProcess()
	env.clock.Add(1)
	if e := env.evidence(env.shared(share)); ageOf(e) != 0.0 {
		t.Fatalf("an entry 61 seconds old was presented: age %v", ageOf(e))
	}
	if r, _ := env.counts(); r != 2 {
		t.Fatalf("requests=%d, want a refresh at 61 seconds", r)
	}
}

// TestStatusClientAnEntryOfTheDirectoryThatIsNotItsOwnIsNoEntry: every case
// here leaves a fresh entry in the directory, and the next process reads the
// registry all the same.
func TestStatusClientAnEntryOfTheDirectoryThatIsNotItsOwnIsNoEntry(t *testing.T) {
	rewrite := func(t *testing.T, path string, change func(map[string]any)) {
		t.Helper()
		raw, err := os.ReadFile(path)
		var entry map[string]any
		if err != nil || json.Unmarshal(raw, &entry) != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		change(entry)
		if raw, err = json.Marshal(entry); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for name, spoil := range map[string]func(t *testing.T, env *statusEnv, dir string, share *IDStatusShare){
		"stamped ahead of the reader's clock": func(t *testing.T, env *statusEnv, dir string, _ *IDStatusShare) {
			rewrite(t, onlyStatusFile(t, dir), func(e map[string]any) { e["fetched_at"] = env.clock.Load() + 5 })
		},
		"of another registry origin": func(_ *testing.T, _ *statusEnv, _ string, share *IDStatusShare) {
			share.Origin = "https://other.registry.test"
		},
		"of another namespace authority": func(_ *testing.T, _ *statusEnv, _ string, share *IDStatusShare) {
			share.Authority.ControllerDID = "did:key:z6MkOther"
		},
		"whose file names another key": func(t *testing.T, _ *statusEnv, dir string, _ *IDStatusShare) {
			rewrite(t, onlyStatusFile(t, dir), func(e map[string]any) { e["key"] = "another" })
		},
		"whose authority is not the share's": func(t *testing.T, _ *statusEnv, dir string, _ *IDStatusShare) {
			rewrite(t, onlyStatusFile(t, dir), func(e map[string]any) {
				e["authority"].(map[string]any)["controller_key"] = "did:key:z6MkOther"
			})
		},
		"of another version": func(t *testing.T, _ *statusEnv, dir string, _ *IDStatusShare) {
			rewrite(t, onlyStatusFile(t, dir), func(e map[string]any) { e["v"] = 2 })
		},
		"that is not JSON": func(t *testing.T, _ *statusEnv, dir string, _ *IDStatusShare) {
			if err := os.WriteFile(onlyStatusFile(t, dir), []byte("{"), 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"in a directory its group can write": func(t *testing.T, _ *statusEnv, dir string, _ *IDStatusShare) {
			if err := os.Chmod(dir, 0o770); err != nil {
				t.Fatal(err)
			}
		},
		"in a directory others can read": func(t *testing.T, _ *statusEnv, dir string, _ *IDStatusShare) {
			if err := os.Chmod(dir, 0o705); err != nil {
				t.Fatal(err)
			}
		},
		"in a file its group can write": func(t *testing.T, _ *statusEnv, dir string, _ *IDStatusShare) {
			if err := os.Chmod(onlyStatusFile(t, dir), 0o620); err != nil {
				t.Fatal(err)
			}
		},
		"in a file others can read": func(t *testing.T, _ *statusEnv, dir string, _ *IDStatusShare) {
			if err := os.Chmod(onlyStatusFile(t, dir), 0o604); err != nil {
				t.Fatal(err)
			}
		},
		"behind a link to the directory": func(t *testing.T, _ *statusEnv, dir string, _ *IDStatusShare) {
			real := dir + "-real"
			if err := os.Rename(dir, real); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(real, dir); err != nil {
				t.Fatal(err)
			}
		},
		"behind a link to the file": func(t *testing.T, _ *statusEnv, dir string, _ *IDStatusShare) {
			path := onlyStatusFile(t, dir)
			real := filepath.Join(filepath.Dir(dir), "entry-elsewhere")
			if err := os.Rename(path, real); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(real, path); err != nil {
				t.Fatal(err)
			}
		},
		"of another owner": func(t *testing.T, _ *statusEnv, _ string, _ *IDStatusShare) {
			was := idStatusFileOwner
			idStatusFileOwner = func() uint32 { return was() + 1 }
			t.Cleanup(func() { idStatusFileOwner = was })
		},
	} {
		t.Run(name, func(t *testing.T) {
			env := newStatusEnv(t)
			t.Cleanup(forgetSharedIDStatus)
			anotherProcess()
			dir := filepath.Join(t.TempDir(), "id-status")
			share := statusDirShare(env, dir)
			env.evidence(env.shared(share))
			anotherProcess()
			env.clock.Add(10)
			spoil(t, env, dir, &share)
			if e := env.evidence(env.shared(share)); ageOf(e) != 0.0 {
				t.Fatalf("an entry %s was presented: age %v", name, ageOf(e))
			}
			if r, _ := env.counts(); r != 2 {
				t.Fatalf("requests=%d: an entry %s served a read", r, name)
			}
		})
	}
}

// TestStatusClientALiveReadNeverReadsTheDirectory: a decision that creates
// authority asks the registry with a fresh entry in the directory, and
// leaves what it read there for the machine's ordinary reads. A client
// whose share names no directory neither reads nor writes one.
func TestStatusClientALiveReadNeverReadsTheDirectory(t *testing.T) {
	env := newStatusEnv(t)
	t.Cleanup(forgetSharedIDStatus)
	anotherProcess()
	dir := filepath.Join(t.TempDir(), "id-status")
	share := statusDirShare(env, dir)
	live := share
	live.Live = true
	env.evidence(env.shared(share))
	anotherProcess()
	env.clock.Add(5)
	env.set(func() { env.status["example.com"] = env.v.Statuses["alice-revoked-now"] })
	if e := env.evidence(env.shared(live)); ageOf(e) != 0.0 || !reflect.DeepEqual(e.Status, env.v.Statuses["alice-revoked-now"]) {
		t.Fatalf("a live read with a fresh entry in the directory: age %v", ageOf(e))
	}
	if r, _ := env.counts(); r != 2 {
		t.Fatalf("requests=%d, want the live read's own", r)
	}
	anotherProcess()
	env.clock.Add(20)
	if e := env.evidence(env.shared(share)); ageOf(e) != 20.0 || !reflect.DeepEqual(e.Status, env.v.Statuses["alice-revoked-now"]) {
		t.Fatalf("an ordinary read in another process after a live one: age %v", ageOf(e))
	}
	if r, _ := env.counts(); r != 2 {
		t.Fatalf("requests=%d: the live read's answer was not left for the others", r)
	}
	// No directory named: nothing read from it, nothing written.
	anotherProcess()
	noDir := share
	noDir.Dir = ""
	env.evidence(env.shared(noDir))
	if r, _ := env.counts(); r != 3 {
		t.Fatalf("requests=%d: a share with no directory read the directory", r)
	}
	// And nothing written: the directory's entry is still the live read's.
	anotherProcess()
	if e := env.evidence(env.shared(share)); ageOf(e) != 20.0 {
		t.Fatalf("after a read that named no directory, the directory's entry has age %v", ageOf(e))
	}
	if r, _ := env.counts(); r != 3 {
		t.Fatalf("requests=%d", r)
	}
}

// TestStatusClientACommandThatWritesNothingReadsTheDirectoryOnly: a share
// that leaves nothing is served what another process left in the directory,
// and when it has to read the registry itself it leaves no file and makes
// no directory.
func TestStatusClientACommandThatWritesNothingReadsTheDirectoryOnly(t *testing.T) {
	env := newStatusEnv(t)
	t.Cleanup(forgetSharedIDStatus)
	anotherProcess()
	dir := filepath.Join(t.TempDir(), "id-status")
	share := statusDirShare(env, dir)
	reads := share
	reads.LeaveNothing = true
	if e := env.evidence(env.shared(reads)); ageOf(e) != 0.0 {
		t.Fatalf("age %v", ageOf(e))
	}
	if _, err := os.Lstat(dir); !os.IsNotExist(err) {
		t.Fatalf("a command that writes nothing made the directory (%v)", err)
	}
	anotherProcess()
	env.evidence(env.shared(share))
	stamp, err := os.ReadFile(onlyStatusFile(t, dir))
	if err != nil {
		t.Fatal(err)
	}
	anotherProcess()
	env.clock.Add(30)
	if e := env.evidence(env.shared(reads)); ageOf(e) != 30.0 {
		t.Fatalf("what another process left was not read: age %v", ageOf(e))
	}
	if r, _ := env.counts(); r != 2 {
		t.Fatalf("requests=%d", r)
	}
	// Past its 60 seconds the command asks the registry, and leaves the
	// directory as it found it.
	anotherProcess()
	env.clock.Add(31)
	if e := env.evidence(env.shared(reads)); ageOf(e) != 0.0 {
		t.Fatalf("age %v", ageOf(e))
	}
	if after, err := os.ReadFile(onlyStatusFile(t, dir)); err != nil || string(after) != string(stamp) {
		t.Fatalf("a command that writes nothing changed the directory's entry (%v)", err)
	}
	if r, _ := env.counts(); r != 3 {
		t.Fatalf("requests=%d", r)
	}
}

// TestStatusClientAMalformedAnswerEndsTheDirectorysEntry: a malformed
// successful answer removes the entry so that no older tree outlives it
// (TestStatusClientAMalformedSuccessfulAnswerIsUnavailableAndEndsTheOldTree),
// and the entry another process left in the directory is that older tree
// too. A client that leaves its reads removes the file; one that writes
// nothing leaves the file and takes it no more.
func TestStatusClientAMalformedAnswerEndsTheDirectorysEntry(t *testing.T) {
	for name, writesNothing := range map[string]bool{"a client that leaves its reads": false, "a client that writes nothing": true} {
		t.Run(name, func(t *testing.T) {
			env := newStatusEnv(t)
			t.Cleanup(forgetSharedIDStatus)
			anotherProcess()
			dir := filepath.Join(t.TempDir(), "id-status")
			share := statusDirShare(env, dir)
			env.evidence(env.shared(share))
			kept := onlyStatusFile(t, dir)

			// Only a read that asks the registry can be answered: a live one.
			anotherProcess()
			env.clock.Add(5)
			env.set(func() { env.rawBody = []byte("[]") })
			live := share
			live.Live, live.LeaveNothing = true, writesNothing
			if e := env.evidence(env.shared(live)); e.AgeSeconds != nil {
				t.Fatalf("a malformed answer was evidence: age %v", ageOf(e))
			}
			env.set(func() { env.rawBody = nil })
			if _, err := os.Lstat(kept); writesNothing != (err == nil) {
				t.Fatalf("the directory's entry after the malformed answer: %v", err)
			}

			// The next ordinary read of this process asks the registry.
			env.clock.Add(5)
			ordinary := share
			ordinary.LeaveNothing = writesNothing
			if e := env.evidence(env.shared(ordinary)); ageOf(e) != 0.0 {
				t.Fatalf("the older tree outlived a malformed answer: age %v", ageOf(e))
			}
			if r, _ := env.counts(); r != 3 {
				t.Fatalf("requests=%d", r)
			}
			if writesNothing {
				return
			}
			// And so does another process's: the file it would have read
			// was removed, and the one there now is the read just made.
			anotherProcess()
			env.clock.Add(5)
			if e := env.evidence(env.shared(share)); ageOf(e) != 5.0 {
				t.Fatalf("another process after the malformed answer: age %v", ageOf(e))
			}
		})
	}
}

// TestStatusClientAMalformedAnswerLeavesANewerObservation: the tree a
// malformed answer ends is the one from before its fetch began. What another
// read fetched after that, in the directory or in this process, is newer
// than the malformed answer and stays.
func TestStatusClientAMalformedAnswerLeavesANewerObservation(t *testing.T) {
	env := newStatusEnv(t)
	t.Cleanup(forgetSharedIDStatus)
	anotherProcess()
	dir := filepath.Join(t.TempDir(), "id-status")
	share := statusDirShare(env, dir)
	live := share
	live.Live = true
	// A read that began 5 seconds after the one that will be malformed.
	env.clock.Add(5)
	env.evidence(env.shared(share))
	env.clock.Add(-5)
	env.set(func() { env.rawBody = []byte("[]") })
	if e := env.evidence(env.shared(live)); e.AgeSeconds != nil {
		t.Fatalf("a malformed answer was evidence: age %v", ageOf(e))
	}
	env.set(func() { env.rawBody = nil })
	env.clock.Add(10)
	// In this process, and in another.
	for _, where := range []string{"this process", "another process"} {
		if e := env.evidence(env.shared(share)); ageOf(e) != 5.0 {
			t.Fatalf("%s: the newer observation did not stay: age %v", where, ageOf(e))
		}
		anotherProcess()
	}
	if r, _ := env.counts(); r != 2 {
		t.Fatalf("requests=%d", r)
	}
}
