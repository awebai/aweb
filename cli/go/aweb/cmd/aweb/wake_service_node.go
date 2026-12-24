package main

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/awebai/aw/aweb/internal/wake"
)

// kegNode is a path inside a versioned Homebrew keg,
// <prefix>/Cellar/<formula>/<version>/..., which the next upgrade removes
// (framework/lib/stable-node.mjs, KEG).
var kegNode = regexp.MustCompile(`^(.*)/Cellar/([^/]+)/([^/]+)/`)

// pinnedHostNode is the node the wake service pins (aweb-aeih,
// docs/design/aweb-cli.md section 2.8.1, The host interpreter): the node on
// PATH, as the path that survives an upgrade of Node, refused when that path
// goes away with the shell that found it.
func pinnedHostNode() (string, error) {
	real, err := hostNode()
	if err != nil {
		return "", err
	}
	pinned := stableNodePath(real, os.Getenv("PATH"))
	if err := nodeStays(pinned); err != nil {
		return "", err
	}
	return pinned, nil
}

// stableNodePath is the framework's one rule for a node path written into
// something that outlives the process, ported from
// framework/lib/stable-node.mjs stableNode: Homebrew's
// <prefix>/opt/<formula>/bin/node when it resolves to real, else the first
// node on envPath, outside a versioned keg and an agent's .oats/bin, that
// resolves to real, else real itself. The framework's warning for the last
// case has no counterpart: the real path is what a version manager such as
// nvm puts on PATH, and a start refused after that version is removed names
// its repair (wake.ProofRefusal).
func stableNodePath(real, envPath string) string {
	resolvesToReal := func(candidate string) bool {
		resolved, err := filepath.EvalSymlinks(candidate)
		return err == nil && resolved == real
	}
	if keg := kegNode.FindStringSubmatch(real); keg != nil {
		if opt := filepath.Join(keg[1], "opt", keg[2], "bin", "node"); resolvesToReal(opt) {
			return opt
		}
	}
	for _, entry := range filepath.SplitList(envPath) {
		if unitPathHazard(entry) {
			continue
		}
		if candidate := filepath.Join(entry, "node"); resolvesToReal(candidate) {
			return candidate
		}
	}
	return real
}

// unitPathHazard is a PATH entry a unit may not carry
// (framework/lib/stable-node.mjs unitPathEntries): relative or empty, an
// agent's .oats/bin, or inside a versioned keg. The service refuses an
// agent's shell before this runs (outsideInstance), so the instance home
// the framework also drops is never set here.
func unitPathHazard(entry string) bool {
	if entry == "" || !filepath.IsAbs(entry) {
		return true
	}
	segments := strings.Split(entry, string(filepath.Separator))
	for i, segment := range segments {
		if segment == ".oats" && i+1 < len(segments) && segments[i+1] == "bin" {
			return true
		}
	}
	return kegNode.MatchString(strings.TrimSuffix(entry, "/") + "/")
}

// nodeStays refuses a pinned node that goes away before the service does: a
// link fnm makes for one shell (a fnm_multishells directory), or a path in a
// temporary directory. Either would stop the service sooner than the real
// path; the refusal says what to put first on PATH instead.
func nodeStays(pinned string) error {
	if slices.Contains(strings.Split(pinned, string(filepath.Separator)), "fnm_multishells") {
		return refuse(wake.CodeServicePath, "the node on PATH, %s, is a link fnm makes for one shell, and it goes away when that shell ends, which would stop the wake service: put a Node.js that stays first on PATH, such as fnm's default alias ($FNM_DIR/aliases/default/bin), Homebrew's or one from https://nodejs.org/en/download, then rerun", pinned)
	}
	for _, dir := range temporaryDirs() {
		if inside(pinned, dir) {
			return refuse(wake.CodeServicePath, "the node on PATH, %s, is in the temporary directory %s, which is cleared, and that would stop the wake service: put a Node.js that stays first on PATH, such as Homebrew's or one from https://nodejs.org/en/download, then rerun", pinned, dir)
		}
	}
	return nil
}

// temporaryDirs are the directories this machine clears: its temporary
// directory, the usual ones by name, and the user's runtime directory.
func temporaryDirs() []string {
	dirs := []string{os.TempDir(), "/tmp", "/var/tmp", "/var/folders", "/private/tmp", "/private/var/tmp", "/private/var/folders"}
	if runtime := os.Getenv("XDG_RUNTIME_DIR"); filepath.IsAbs(runtime) {
		dirs = append(dirs, runtime)
	}
	for _, dir := range slices.Clone(dirs) {
		if real, err := filepath.EvalSymlinks(dir); err == nil && real != dir {
			dirs = append(dirs, real)
		}
	}
	return dirs
}

// inside reports whether path is dir or below it.
func inside(path, dir string) bool {
	dir = filepath.Clean(dir)
	path = filepath.Clean(path)
	return path == dir || strings.HasPrefix(path, strings.TrimSuffix(dir, string(filepath.Separator))+string(filepath.Separator))
}
