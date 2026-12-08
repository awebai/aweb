package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"

	"github.com/awebai/aw/aweb/awconfig"
)

// hostedJoinContext is what a hosted team join pins before sign-in, one per
// invitation: the service, the signed-in address, and whether the person
// joins with an existing ID (and which) or obtains a new one. A resume must
// present the same intent; nothing in it is replaced.
type hostedJoinContext struct {
	V       int                `json:"v"`
	Origin  string             `json:"origin"`
	Address string             `json:"address"`
	Branch  string             `json:"branch"` // "existing" or "new"
	Subject *hostedJoinSubject `json:"subject"`
}

type hostedJoinSubject struct {
	ID     string `json:"did_aw"`
	Key    string `json:"did_key"`
	Domain string `json:"domain"`
}

// hostedJoinStore is the protected file of the invitation token's join. The
// token is a bearer secret: only its digest names the file, and it is never
// written.
func hostedJoinStore(token string) (awconfig.RecoveryFile, error) {
	sum := sha256.Sum256([]byte(token))
	dir, err := awconfig.PathInUserState("hosted-join", hex.EncodeToString(sum[:]))
	if err != nil {
		return awconfig.RecoveryFile{}, err
	}
	return awconfig.RecoveryFile{Home: awconfig.IdentityHome{Root: dir, Source: awconfig.IdentityHomeFlag}, Name: "join.json"}, nil
}

// pinHostedJoin records want as token's join the first time, and afterwards
// returns the pinned intent only when want is the same. A changed address,
// branch, person or key refuses as join_subject_changed with nothing
// replaced.
func pinHostedJoin(token string, want hostedJoinContext) (hostedJoinContext, error) {
	want.V = 1
	store, err := hostedJoinStore(token)
	if err != nil {
		return want, err
	}
	encoded, err := json.Marshal(want)
	if err != nil {
		return want, err
	}
	raw, err := store.ReadBounded(4096)
	if errors.Is(err, os.ErrNotExist) {
		return want, store.Write(encoded)
	}
	if err != nil {
		return want, err
	}
	var pinned hostedJoinContext
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&pinned); err != nil || pinned.V != 1 {
		return want, refuse("join_context_invalid", "the retained join for this invitation is unreadable; nothing was replaced")
	}
	retained, _ := json.Marshal(pinned)
	if !bytes.Equal(retained, encoded) {
		return pinned, refuse("join_subject_changed", "this invitation's join was started for another address, person or key; nothing was replaced. Resume it with its original selection")
	}
	return pinned, nil
}
