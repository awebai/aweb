package standingwake

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// canonicalTempDir resolves the platform's ambient temp symlinks (macOS
// /var -> /private/var) so expected paths compare with resolved ones.
func canonicalTempDir(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

func wantRefusal(t *testing.T, err error, code string) *Refusal {
	t.Helper()
	var refusal *Refusal
	if !errors.As(err, &refusal) {
		t.Fatalf("want refusal %s, got %v", code, err)
	}
	if refusal.Code != code {
		t.Fatalf("want refusal code %s, got %s (%v)", code, refusal.Code, err)
	}
	return refusal
}

func TestSelectOrderIsFlagThenEnvironmentThenFixedDefault(t *testing.T) {
	home := canonicalTempDir(t)
	flag := filepath.Join(home, "flag-store")
	env := filepath.Join(home, "env-store")

	t.Setenv(EnvVar, env)
	got, err := Select(flag, home)
	if err != nil || got != flag {
		t.Fatalf("flag selection: got %q, %v", got, err)
	}
	got, err = Select("", home)
	if err != nil || got != env {
		t.Fatalf("environment selection: got %q, %v", got, err)
	}
	os.Unsetenv(EnvVar)
	got, err = Select("", home)
	want := filepath.Join(home, ".config", "aweb-standing", "wake")
	if err != nil || got != want {
		t.Fatalf("default selection: got %q, %v; want %q", got, err, want)
	}
}

func TestSelectNeverReadsTheFrozenBrokersEnvironment(t *testing.T) {
	home := canonicalTempDir(t)
	t.Setenv("AW_WAKE_STATE_DIR", filepath.Join(home, "frozen-store"))
	os.Unsetenv(EnvVar)
	got, err := Select("", home)
	want := filepath.Join(home, ".config", "aweb-standing", "wake")
	if err != nil || got != want {
		t.Fatalf("got %q, %v; want the fixed standing default %q", got, err, want)
	}
}

func TestSelectRefusesRelativeAndUncleanPaths(t *testing.T) {
	home := canonicalTempDir(t)
	sep := string(filepath.Separator)
	for _, path := range []string{"relative/store", home + sep + "a" + sep + ".." + sep + "store", home + sep + "." + sep + "store", home + sep + sep + "store"} {
		if _, err := Select(path, home); err == nil {
			t.Fatalf("Select(%q) accepted an unusable path", path)
		}
	}
}

func TestSelectRefusesTheFrozenDefaultEvenWhenItDoesNotExist(t *testing.T) {
	home := canonicalTempDir(t)
	frozen := filepath.Join(home, ".config", "aw", "wake")
	if _, err := os.Stat(frozen); !os.IsNotExist(err) {
		t.Fatalf("fixture: %s must not exist yet", frozen)
	}
	_, err := Select(frozen, home)
	wantRefusal(t, err, CodeNotStanding)
	t.Setenv(EnvVar, frozen)
	_, err = Select("", home)
	wantRefusal(t, err, CodeNotStanding)
}

func TestSelectRefusesTheFrozenDefaultThroughASymlinkedAncestor(t *testing.T) {
	home := canonicalTempDir(t)
	if err := os.MkdirAll(filepath.Join(home, ".config", "aw"), 0o700); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(home, "alias")
	if err := os.Symlink(filepath.Join(home, ".config", "aw"), alias); err != nil {
		t.Fatal(err)
	}
	// alias/wake names ~/.config/aw/wake, which does not exist yet.
	_, err := Select(filepath.Join(alias, "wake"), home)
	wantRefusal(t, err, CodeNotStanding)
}

func TestSelectRefusesAStageEvenWithAValidMarker(t *testing.T) {
	home := canonicalTempDir(t)
	stage := filepath.Join(home, ".wake.standing-init-0123456789abcdef")
	if err := os.Mkdir(stage, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := writeMarker(stage, false); err != nil {
		t.Fatal(err)
	}
	_, err := Select(stage, home)
	wantRefusal(t, err, CodeNotStanding)
	t.Setenv(EnvVar, stage)
	_, err = Select("", home)
	wantRefusal(t, err, CodeNotStanding)
	link := filepath.Join(home, "store-link")
	if err := os.Symlink(stage, link); err != nil {
		t.Fatal(err)
	}
	os.Unsetenv(EnvVar)
	_, err = Select(link, home)
	wantRefusal(t, err, CodeNotStanding)
}

func TestOpenReportsAMissingStoreWithoutCreatingIt(t *testing.T) {
	path := filepath.Join(canonicalTempDir(t), "store")
	exists, err := Open(path)
	if err != nil || exists {
		t.Fatalf("Open on a missing store: exists=%v err=%v", exists, err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("Open created the store: %v", err)
	}
}

func TestOpenRefusesAnExistingUnmarkedDirectory(t *testing.T) {
	for _, name := range []string{"empty", "frozen-like"} {
		path := filepath.Join(canonicalTempDir(t), name)
		if err := os.Mkdir(path, 0o700); err != nil {
			t.Fatal(err)
		}
		if name == "frozen-like" {
			if err := os.WriteFile(filepath.Join(path, "status.json"), []byte("{}"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		_, err := Open(path)
		wantRefusal(t, err, CodeNotStanding)
	}
}

func TestInitializePublishesAMarkedStore(t *testing.T) {
	path := filepath.Join(canonicalTempDir(t), "nested", "store")
	if err := Initialize(path); err != nil {
		t.Fatalf("Initialize: %v", err)
	}
	exists, err := Open(path)
	if err != nil || !exists {
		t.Fatalf("Open after Initialize: exists=%v err=%v", exists, err)
	}
	if raw, err := os.ReadFile(filepath.Join(path, MarkerFile)); err != nil || string(raw) != `{"type":"aweb-standing-wake-store","version":1}` {
		t.Fatalf("ordinary store marker changed: %s %v", raw, err)
	}
	if required, err := PermanentHistoryRequired(path); err != nil || required {
		t.Fatalf("ordinary store requires tagged history: %v %v", required, err)
	}
	leftovers, _ := filepath.Glob(filepath.Join(filepath.Dir(path), ".store.standing-init-*"))
	if len(leftovers) != 0 {
		t.Fatalf("Initialize left its stage behind: %v", leftovers)
	}
	// An existing standing store is opened again, not replaced.
	if err := Initialize(path); err != nil {
		t.Fatalf("Initialize on an existing store: %v", err)
	}
}

func TestInitializeFixturePublishesHistoryMarkerOnlyForFreshStore(t *testing.T) {
	path := filepath.Join(canonicalTempDir(t), "store")
	prepare := func(stage string) error {
		required, err := PermanentHistoryRequired(stage)
		if err != nil || !required {
			t.Fatalf("stage has no exact history marker: %v %v", required, err)
		}
		return nil
	}
	if err := InitializeFixture(path, prepare); err != nil {
		t.Fatal(err)
	}
	if required, err := PermanentHistoryRequired(path); err != nil || !required {
		t.Fatalf("tagged store lost its history requirement: %v %v", required, err)
	}
	if err := InitializeFixture(path, func(string) error { t.Fatal("reinitialized existing tagged store"); return nil }); err == nil {
		t.Fatal("existing tagged store did not refuse initialization")
	}
}

func TestInitializeRefusesAPreExistingUnmarkedDirectory(t *testing.T) {
	path := filepath.Join(canonicalTempDir(t), "store")
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	wantRefusal(t, Initialize(path), CodeNotStanding)
	if _, err := os.Stat(filepath.Join(path, MarkerFile)); !os.IsNotExist(err) {
		t.Fatal("Initialize blessed an unmarked directory")
	}
}

func TestInitializeNeverReplacesADestinationThatAppearsBeforePublication(t *testing.T) {
	path := filepath.Join(canonicalTempDir(t), "store")
	t.Cleanup(func() { beforePublish = nil })
	beforePublish = func(stage, dest string) {
		// An empty directory appears at the destination after the first check.
		if err := os.Mkdir(dest, 0o700); err != nil {
			t.Errorf("fixture mkdir: %v", err)
		}
	}
	wantRefusal(t, Initialize(path), CodeNotStanding)
	names, err := os.ReadDir(path)
	if err != nil || len(names) != 0 {
		t.Fatalf("the late destination was replaced or written: %v %v", names, err)
	}
	leftovers, _ := filepath.Glob(filepath.Join(filepath.Dir(path), ".store.standing-init-*"))
	if len(leftovers) != 0 {
		t.Fatalf("the losing attempt left its own stage: %v", leftovers)
	}
}

func TestInitializeRefusesWithoutANoReplaceRename(t *testing.T) {
	path := filepath.Join(canonicalTempDir(t), "store")
	saved := noReplaceRename
	t.Cleanup(func() { noReplaceRename = saved })
	noReplaceRename = func(oldpath, newpath string) error { return errNoReplaceUnsupported }
	wantRefusal(t, Initialize(path), CodeInitUnsupported)
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("a store was published without a no-replace rename: %v", err)
	}
}

func TestInitializeLeavesAStoppedAttemptsStageInert(t *testing.T) {
	parent := canonicalTempDir(t)
	path := filepath.Join(parent, "store")
	// Both kill points: a stage without its marker, and one with it.
	bare := filepath.Join(parent, ".store.standing-init-aaaaaaaaaaaaaaaa")
	marked := filepath.Join(parent, ".store.standing-init-bbbbbbbbbbbbbbbb")
	for _, stage := range []string{bare, marked} {
		if err := os.Mkdir(stage, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := writeMarker(marked, false); err != nil {
		t.Fatal(err)
	}
	if err := Initialize(path); err != nil {
		t.Fatalf("Initialize after stopped attempts: %v", err)
	}
	for _, stage := range []string{bare, marked} {
		if _, err := os.Stat(stage); err != nil {
			t.Fatalf("another attempt's stage %s was touched: %v", stage, err)
		}
	}
	exists, err := Open(path)
	if err != nil || !exists {
		t.Fatalf("the retry did not publish its own store: exists=%v err=%v", exists, err)
	}
}

func TestInitializePausedAfterStagingLosesToAConcurrentRegister(t *testing.T) {
	path := filepath.Join(canonicalTempDir(t), "store")
	release := make(chan struct{})
	paused := make(chan string, 1)
	t.Cleanup(func() { afterStage = nil })
	var once sync.Once
	afterStage = func(stage string) {
		once.Do(func() {
			paused <- stage
			<-release
		})
	}
	first := make(chan error, 1)
	go func() { first <- Initialize(path) }()
	stage := <-paused
	afterStage = nil
	// A second register completes while the first is paused right after mkdir.
	if err := Initialize(path); err != nil {
		t.Fatalf("the concurrent register: %v", err)
	}
	if _, err := os.Stat(stage); err != nil {
		t.Fatalf("the paused attempt's live stage was touched: %v", err)
	}
	close(release)
	if err := <-first; err != nil {
		t.Fatalf("the paused register after losing the rename: %v", err)
	}
	if _, err := os.Stat(stage); !os.IsNotExist(err) {
		t.Fatalf("the losing attempt kept its own stage: %v", err)
	}
	exists, err := Open(path)
	if err != nil || !exists {
		t.Fatalf("the published store: exists=%v err=%v", exists, err)
	}
}

func TestStageNamesUseTheStorePathsLeaf(t *testing.T) {
	if !strings.HasPrefix(stageName("wake"), ".wake.standing-init-") {
		t.Fatalf("stage name %q", stageName("wake"))
	}
	if !isStageName(stageName("wake")) || isStageName("wake") {
		t.Fatal("isStageName does not recognise exactly the stage pattern")
	}
}

func TestSelectRefusesACaseVariantOfTheFrozenDefault(t *testing.T) {
	home := canonicalTempDir(t)
	// The aw parent is missing, then present; the frozen wake directory is
	// missing both times.
	_, err := Select(filepath.Join(home, ".config", "AW", "wake"), home)
	wantRefusal(t, err, CodeNotStanding)
	if err := os.MkdirAll(filepath.Join(home, ".config", "aw"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, spelling := range []string{
		filepath.Join(home, ".config", "AW", "wake"),
		filepath.Join(home, ".config", "aw", "WAKE"),
	} {
		_, err := Select(spelling, home)
		wantRefusal(t, err, CodeNotStanding)
	}
	// A disjoint custom path beside it is a standing store.
	custom := filepath.Join(home, ".config", "aw-custom", "wake")
	if got, err := Select(custom, home); err != nil || got != custom {
		t.Fatalf("disjoint custom path: got %q, %v", got, err)
	}
}

func TestSelectRefusesAPaddedPath(t *testing.T) {
	home := canonicalTempDir(t)
	if _, err := Select(filepath.Join(home, "store")+" ", home); err == nil {
		t.Fatal("a path with trailing space was selected")
	}
}

func TestSelectRefusesAStageNameInAnotherCase(t *testing.T) {
	home := canonicalTempDir(t)
	_, err := Select(filepath.Join(home, ".WAKE.STANDING-INIT-0123456789ABCDEF"), home)
	wantRefusal(t, err, CodeNotStanding)
}

func TestFenceRefusesLinkedStateEntries(t *testing.T) {
	cases := map[string]func(t *testing.T, store, elsewhere string){
		"linked registry.d": func(t *testing.T, store, elsewhere string) {
			if err := os.Symlink(elsewhere, filepath.Join(store, "registry.d")); err != nil {
				t.Fatal(err)
			}
		},
		"linked registration": func(t *testing.T, store, elsewhere string) {
			if err := os.Mkdir(filepath.Join(store, "registry.d"), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(filepath.Join(elsewhere, "r.json"), filepath.Join(store, "registry.d", "r.json")); err != nil {
				t.Fatal(err)
			}
		},
		"linked instances.d": func(t *testing.T, store, elsewhere string) {
			if err := os.Symlink(elsewhere, filepath.Join(store, "instances.d")); err != nil {
				t.Fatal(err)
			}
		},
		"linked delivered": func(t *testing.T, store, elsewhere string) {
			if err := os.Symlink(elsewhere, filepath.Join(store, "delivered")); err != nil {
				t.Fatal(err)
			}
		},
		"linked delivered IDs": func(t *testing.T, store, elsewhere string) {
			if err := os.Mkdir(filepath.Join(store, "delivered"), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(filepath.Join(elsewhere, "d.json"), filepath.Join(store, "delivered", "d.json")); err != nil {
				t.Fatal(err)
			}
		},
		"linked delivery lock": func(t *testing.T, store, elsewhere string) {
			if err := os.Mkdir(filepath.Join(store, "delivered"), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(elsewhere, filepath.Join(store, "delivered", deliveryLock)); err != nil {
				t.Fatal(err)
			}
		},
		"delivery lock holding an entry": func(t *testing.T, store, elsewhere string) {
			lock := filepath.Join(store, "delivered", deliveryLock)
			if err := os.MkdirAll(lock, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(lock, "x"), nil, 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"directory under delivered that is no delivery lock": func(t *testing.T, store, elsewhere string) {
			if err := os.MkdirAll(filepath.Join(store, "delivered", "other.lock"), 0o700); err != nil {
				t.Fatal(err)
			}
		},
		"linked lock": func(t *testing.T, store, elsewhere string) {
			if err := os.Symlink(filepath.Join(elsewhere, "daemon.lock"), filepath.Join(store, "daemon.lock")); err != nil {
				t.Fatal(err)
			}
		},
		"linked lock pid": func(t *testing.T, store, elsewhere string) {
			if err := os.Symlink(filepath.Join(elsewhere, "daemon.lock.pid"), filepath.Join(store, "daemon.lock.pid")); err != nil {
				t.Fatal(err)
			}
		},
		"linked socket": func(t *testing.T, store, elsewhere string) {
			if err := os.Symlink(filepath.Join(elsewhere, "control.sock"), filepath.Join(store, "control.sock")); err != nil {
				t.Fatal(err)
			}
		},
		"hard-linked registration":  hardLinkState(filepath.Join("registry.d", "r.json")),
		"hard-linked instance":      hardLinkState(filepath.Join("instances.d", "i.json")),
		"hard-linked delivered IDs": hardLinkState(filepath.Join("delivered", "d.json")),
		"hard-linked lock":          hardLinkState("daemon.lock"),
		"hard-linked lock pid":      hardLinkState("daemon.lock.pid"),
		"hard-linked status":        hardLinkState("status.json"),
	}
	for name, setup := range cases {
		t.Run(name, func(t *testing.T) {
			root := canonicalTempDir(t)
			store := filepath.Join(root, "store")
			elsewhere := filepath.Join(root, "frozen")
			if err := os.Mkdir(elsewhere, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := Initialize(store); err != nil {
				t.Fatal(err)
			}
			setup(t, store, elsewhere)
			wantRefusal(t, Fence(store, filepath.Join(store, "control.sock")), CodeNotStanding)
		})
	}
	t.Run("ordinary marked store", func(t *testing.T) {
		store := filepath.Join(canonicalTempDir(t), "store")
		if err := Initialize(store); err != nil {
			t.Fatal(err)
		}
		for _, dir := range stateDirs {
			if err := os.Mkdir(filepath.Join(store, dir), 0o700); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(filepath.Join(store, "registry.d", "r.json"), []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := Fence(store, filepath.Join(store, "control.sock")); err != nil {
			t.Fatalf("an ordinary store was fenced: %v", err)
		}
	})
	// The delivery worker's writer (channel-core DeliveryStore.save) locks a
	// delivered IDs file with proper-lockfile: an empty directory beside it,
	// held while a save runs and left behind, aged, when a save is killed. Its
	// atomic write stages a temporary file and a corrupt file is quarantined
	// beside it. That layout is the store's own.
	for name, age := range map[string]time.Duration{"active save": 0, "interrupted save": time.Minute} {
		t.Run(name, func(t *testing.T) {
			store := filepath.Join(canonicalTempDir(t), "store")
			if err := Initialize(store); err != nil {
				t.Fatal(err)
			}
			delivered := filepath.Join(store, "delivered")
			lock := filepath.Join(delivered, deliveryLock)
			if err := os.MkdirAll(lock, 0o755); err != nil {
				t.Fatal(err)
			}
			stem := strings.TrimSuffix(deliveryLock, ".lock")
			for _, file := range []string{stem, stem + ".tmp-1-2-3", stem + ".corrupt-1-2-3"} {
				if err := os.WriteFile(filepath.Join(delivered, file), []byte("{}"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			aged := time.Now().Add(-age)
			if err := os.Chtimes(lock, aged, aged); err != nil {
				t.Fatal(err)
			}
			if err := Fence(store, filepath.Join(store, "control.sock")); err != nil {
				t.Fatalf("the delivery writer's own layout was fenced: %v", err)
			}
		})
	}
}

// deliveryLock is a delivered IDs file's lock, as the wake runner names
// the file (a SHA-256 hex) and proper-lockfile names its lock.
const deliveryLock = "0000000000000000000000000000000000000000000000000000000000000000.json.lock"

// hardLinkState plants name in the store as a hard link to a file of the
// same name in another store.
func hardLinkState(name string) func(t *testing.T, store, elsewhere string) {
	return func(t *testing.T, store, elsewhere string) {
		other := filepath.Join(elsewhere, name)
		if err := os.MkdirAll(filepath.Dir(other), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(other, []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Dir(filepath.Join(store, name)), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Link(other, filepath.Join(store, name)); err != nil {
			t.Fatal(err)
		}
	}
}

// The writer releases its lock and renames its staged file while the fence
// inspects the store: an entry that is gone by the time it is inspected is
// not refused.
func TestFenceToleratesTheWriterRemovingItsEntriesDuringInspection(t *testing.T) {
	store := filepath.Join(canonicalTempDir(t), "store")
	if err := Initialize(store); err != nil {
		t.Fatal(err)
	}
	delivered := filepath.Join(store, "delivered")
	lock := filepath.Join(delivered, deliveryLock)
	staged := filepath.Join(delivered, strings.TrimSuffix(deliveryLock, ".lock")+".tmp-1-2-3")
	if err := os.MkdirAll(lock, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(staged, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	afterStateDirRead = func(dir string) {
		if dir == delivered {
			_ = os.Remove(lock)
			_ = os.Remove(staged)
		}
	}
	t.Cleanup(func() { afterStateDirRead = nil })
	if err := Fence(store, filepath.Join(store, "control.sock")); err != nil {
		t.Fatalf("entries the writer removed during inspection were refused: %v", err)
	}
}

// A delivery lock replaced by a link after the fence listed it is read as the
// link it now is: refused, not followed to an empty directory elsewhere.
func TestFenceRefusesADeliveryLockReplacedByALinkDuringInspection(t *testing.T) {
	store := filepath.Join(canonicalTempDir(t), "store")
	if err := Initialize(store); err != nil {
		t.Fatal(err)
	}
	delivered := filepath.Join(store, "delivered")
	lock := filepath.Join(delivered, deliveryLock)
	if err := os.MkdirAll(lock, 0o755); err != nil {
		t.Fatal(err)
	}
	elsewhere := canonicalTempDir(t)
	afterStateDirRead = func(dir string) {
		if dir != delivered {
			return
		}
		if err := os.Remove(lock); err != nil {
			t.Error(err)
		}
		if err := os.Symlink(elsewhere, lock); err != nil {
			t.Error(err)
		}
	}
	t.Cleanup(func() { afterStateDirRead = nil })
	wantRefusal(t, Fence(store, filepath.Join(store, "control.sock")), CodeNotStanding)
}

// A delivery lock replaced after it was checked as a directory, by a link or
// by another directory, is refused: the directory read is the one checked.
func TestFenceRefusesADeliveryLockReplacedAfterItWasChecked(t *testing.T) {
	for name, replace := range map[string]func(t *testing.T, lock string){
		"by a link": func(t *testing.T, lock string) {
			if err := os.Symlink(canonicalTempDir(t), lock); err != nil {
				t.Error(err)
			}
		},
		"by another directory": func(t *testing.T, lock string) {
			if err := os.Mkdir(lock, 0o755); err != nil {
				t.Error(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			store := filepath.Join(canonicalTempDir(t), "store")
			if err := Initialize(store); err != nil {
				t.Fatal(err)
			}
			lock := filepath.Join(store, "delivered", deliveryLock)
			if err := os.MkdirAll(lock, 0o755); err != nil {
				t.Fatal(err)
			}
			// Keep the checked directory alive elsewhere, so another
			// directory made at the path cannot reuse its identity.
			kept := filepath.Join(canonicalTempDir(t), "kept")
			afterDeliveryLockCheck = func(checked string) {
				if checked != lock {
					return
				}
				if err := os.Rename(lock, kept); err != nil {
					t.Error(err)
				}
				replace(t, lock)
			}
			t.Cleanup(func() { afterDeliveryLockCheck = nil })
			err := Fence(store, filepath.Join(store, "control.sock"))
			wantRefusal(t, err, CodeNotStanding)
			if !strings.Contains(err.Error(), "replaced while it was inspected") {
				t.Fatalf("refused for another reason: %v", err)
			}
		})
	}
}
