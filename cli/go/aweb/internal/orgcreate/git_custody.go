package orgcreate

import (
	"fmt"
	"github.com/awebai/aw/aweb/internal/githome"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

func protectGitCustody(home string) error {
	probe := home
	for {
		if _, err := os.Stat(probe); err == nil {
			break
		} else if !os.IsNotExist(err) {
			return err
		}
		parent := filepath.Dir(probe)
		if parent == probe {
			return nil
		}
		probe = parent
	}
	// Establish the no-worktree neighbour by a readable filesystem walk, not
	// by treating a missing/broken Git executable as a negative answer.
	physical, err := filepath.EvalSymlinks(probe)
	if err != nil {
		return fmt.Errorf("inspect founder repository context: %w", err)
	}
	hasRepo := false
	for at := physical; ; at = filepath.Dir(at) {
		if _, err := os.Lstat(filepath.Join(at, ".git")); err == nil {
			hasRepo = true
			break
		} else if !os.IsNotExist(err) {
			return fmt.Errorf("inspect founder repository context: %w", err)
		}
		if filepath.Dir(at) == at {
			break
		}
	}
	explicitGit := strings.TrimSpace(os.Getenv("GIT_DIR"))+strings.TrimSpace(os.Getenv("GIT_WORK_TREE"))+strings.TrimSpace(os.Getenv("GIT_COMMON_DIR")) != ""
	if !hasRepo && !explicitGit {
		return nil
	}
	// Git supplies worktree membership and its own relative spelling. Comparing
	// an as-yet nonexistent home to a physical root fails on case-insensitive
	// filesystems and on logical PWD spellings.
	if strings.ContainsAny(probe+home, "\r\n") {
		return fmt.Errorf("Choose a founder home without newline characters")
	}
	answer, err := exec.Command("git", "-C", probe, "rev-parse", "--show-toplevel", "--show-prefix").Output()
	if err != nil {
		return fmt.Errorf("Cannot establish founder-home Git exclusion; repair Git or choose a confirmed outside-worktree home: %w", err)
	}
	lines := strings.Split(strings.TrimSuffix(string(answer), "\n"), "\n")
	if len(lines) != 2 || lines[0] == "" {
		return fmt.Errorf("Git could not establish the private founder-home path; choose --home outside this worktree")
	}
	repo, prefix := lines[0], lines[1]
	tail, err := filepath.Rel(probe, home)
	if err != nil {
		return err
	}
	rel := filepath.Clean(filepath.Join(prefix, tail))
	if rel == "." {
		return fmt.Errorf("The founder home cannot be the Git worktree root; choose a private --home directory")
	}
	if filepath.IsAbs(rel) || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return fmt.Errorf("Git reported a worktree but the founder home could not be safely excluded; choose --home outside it")
	}
	gitHome := filepath.Join(repo, rel)
	tracked, err := exec.Command("git", "-C", repo, "ls-files", "-z", "--", rel).Output()
	if err != nil {
		return err
	}
	if len(tracked) > 0 {
		return fmt.Errorf("The selected founder home contains tracked files; choose an untracked private --home before preparing keys")
	}
	if err := githome.Exclude(repo, gitHome); err != nil {
		return err
	}
	if err := exec.Command("git", "-C", repo, "check-ignore", "--quiet", "--", rel+"/").Run(); err != nil {
		return fmt.Errorf("The founder home could not be excluded from Git; choose a private --home outside the worktree")
	}
	return nil
}

// ignoredByGit has home ignore itself and everything in it, so a repository
// made around it later does not take its keys. A .gitignore already there is
// left as it is.
func ignoredByGit(home string) error {
	f, err := os.OpenFile(filepath.Join(home, ".gitignore"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if os.IsExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	_, err = f.WriteString("*\n")
	if closed := f.Close(); err == nil {
		err = closed
	}
	return err
}
