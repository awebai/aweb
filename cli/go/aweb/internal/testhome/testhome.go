// Package testhome keeps tests out of the user's home. A test binary that
// imports it starts with a HOME nothing can be read from or written to, so a
// test that keeps anything in a home fails until it sets its own. Nor does it
// inherit a selected identity home: an agent's session has its own live one.
package testhome

import (
	"os"
	"path/filepath"
)

// Unset is the HOME of a test that has not set its own: a path below a file,
// which not even root can make.
const Unset = "/dev/null/tests-set-their-own-HOME"

// realHomeEnv carries Real to the processes a test starts.
const realHomeEnv = "AWEB_TEST_REAL_HOME"

// Real is the user's home and Cache their cache directory.
var Real, Cache string

func init() {
	home := os.Getenv("HOME")
	if Real = os.Getenv(realHomeEnv); Real == "" {
		Real = home
		for _, name := range []string{"AWEB_STANDING_IDENTITY_HOME", "AWEB_IDENTITY_HOME"} {
			if err := os.Unsetenv(name); err != nil {
				panic(err)
			}
		}
	}
	set := func(name, value string) {
		if err := os.Setenv(name, value); err != nil {
			panic(err)
		}
	}
	set("HOME", Real)
	var err error
	if Cache, err = os.UserCacheDir(); err != nil {
		panic(err)
	}
	// What the go command keeps below HOME, for the tests that build.
	for name, value := range map[string]string{"GOPATH": filepath.Join(Real, "go"), "GOCACHE": filepath.Join(Cache, "go-build")} {
		if os.Getenv(name) == "" {
			set(name, value)
		}
	}
	set(realHomeEnv, Real)
	if home == Real {
		home = Unset
	}
	set("HOME", home)
}
