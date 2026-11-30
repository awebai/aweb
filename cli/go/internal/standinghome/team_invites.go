package standinghome

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/awebai/aw/awconfig"
	"github.com/awebai/aw/awid"
)

// TeamInviteFile keeps aw's controller-owned TeamInvite record and its stable
// invite lock in this standing home, instead of aw's user-state team-invites/
// (awconfig/team_invites.go). WithLock owns each local phase; neither lock
// covers remote work.
// This is distinct from invitations/, the ID parent's exchange records.
type TeamInviteFile struct {
	Home Home
	ID   string
}

func (record TeamInviteFile) file() (awconfig.RecoveryFile, error) {
	id := strings.TrimSpace(record.ID)
	if id == "" || filepath.Base(id) != id || strings.ContainsAny(id, "/\\") {
		return awconfig.RecoveryFile{}, fmt.Errorf("invalid invite ID; use the invitation's original ID, not a file path")
	}
	return awconfig.RecoveryFile{
		Home: awconfig.IdentityHome{Root: record.Home.Root},
		Name: filepath.Join("team-invites", id+".json"),
	}, nil
}

// WithLock runs one local phase under the standing marker and aw's per-invite
// sidecar. Both are released on return, before the caller performs remote work.
// The marker is taken first, including before a new lock file or directory is
// made. A resumed phase reads and rechecks the record inside operation.
func (record TeamInviteFile) WithLock(operation func() error) (resultErr error) {
	file, err := record.file()
	if err != nil {
		return err
	}
	path, err := (awconfig.RecoveryFile{Home: file.Home, Name: strings.TrimSuffix(file.Name, ".json") + ".lock"}).Path()
	if err != nil {
		return err
	}
	homeLock, err := awconfig.TryLockExistingExclusive(filepath.Join(record.Home.Root, MarkerFile))
	if err != nil {
		return fmt.Errorf("lock the invitation's standing home: %w; let the active home operation finish, then retry", err)
	}
	defer func() { resultErr = errors.Join(resultErr, homeLock.Close()) }()
	inviteLock, err := awconfig.LockExclusive(path)
	if err != nil {
		return fmt.Errorf("lock the team invitation: %w; let the active invitation operation finish, then retry", err)
	}
	defer func() { resultErr = errors.Join(resultErr, inviteLock.Close()) }()
	return operation()
}

// Read decodes aw's record through the standing record reader. The shared
// response cap permits the issuance evidence it retains, while a linked or
// special file is refused before it is opened.
func (record TeamInviteFile) Read() (*awconfig.TeamInvite, error) {
	file, err := record.file()
	if err != nil {
		return nil, err
	}
	path, err := file.Path()
	if err != nil {
		return nil, err
	}
	raw, err := ReadRecord(path, awid.MaxResponseSize)
	if err != nil {
		return nil, err
	}
	var invite awconfig.TeamInvite
	if err := json.Unmarshal(raw, &invite); err != nil {
		return nil, fmt.Errorf("read team invitation record: %w; retain the original invitation file for recovery", err)
	}
	if invite.InviteID != strings.TrimSpace(record.ID) {
		return nil, fmt.Errorf("the team invitation file names another invite ID; restore this invitation's original record")
	}
	return &invite, nil
}

// Write is aw's SaveTeamInvite encoding and atomic private writer, with the
// selected home supplying the path. Its caller holds the home marker lock.
func (record TeamInviteFile) Write(invite *awconfig.TeamInvite) error {
	file, err := record.file()
	if err != nil {
		return err
	}
	if invite == nil || invite.InviteID != strings.TrimSpace(record.ID) {
		return fmt.Errorf("the record does not name this invite ID; retain and write the original invitation")
	}
	raw, err := json.MarshalIndent(invite, "", "  ")
	if err != nil {
		return err
	}
	return file.Write(append(raw, '\n'))
}
