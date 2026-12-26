package main

import (
	"context"
	"errors"
	"math"
	"path/filepath"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/awebai/aw/aweb/internal/strictjson"
)

// The harness acts of a machine's owner (docs/machine-act-harness.md;
// aweb-aein.11 and .12): each starts, feeds, reads, ends or undoes a sign-in
// the harness's own command makes. What a command prints leaves the machine
// only sealed to the reply key of the act that asks, and what its owner
// types reaches it only sealed to the machine's own encryption key.

// harnessAct is a run of the closed list for a harness act: the answer of
// one that was carried out, or the refusal or failure of one that was not.
func harnessAct(run func(*machineActs, context.Context, *awid.MachineAct) (awid.MachineActAnswer, error)) func(*machineActs, context.Context, *awid.MachineAct, signedMachineAct) awid.MachineActAnswer {
	return func(m *machineActs, ctx context.Context, act *awid.MachineAct, _ signedMachineAct) awid.MachineActAnswer {
		answer, err := run(m, ctx, act)
		var failed harnessFailure
		switch {
		case err == nil:
			answer.Outcome = awid.MachineActAnswered
			return answer
		case errors.As(err, &failed):
			return ran(awid.MachineActFailed, string(failed))
		case strictjson.Code(err) != "":
			return ran(awid.MachineActRefused, strictjson.Code(err))
		}
		m.logf("machine act %s: %s: %v", act.RequestID, act.Act, err)
		return ran(awid.MachineActFailed, harnessUnanswered)
	}
}

// harnessReplyKey is the key an act's answer is sealed to. One that nothing
// can be sealed to is refused before anything runs.
func harnessReplyKey(act *awid.MachineAct) ([]byte, error) {
	key, err := act.ReplyKey()
	if err != nil {
		return nil, err
	}
	if _, err := awid.SealMachineAct(key, awid.MachineActSeal{}, nil); err != nil {
		return nil, err
	}
	return key, nil
}

// sealHarnessText seals text to key as the answer to act.
func sealHarnessText(act *awid.MachineAct, key []byte, loginID string, after *int64, text []byte) (string, error) {
	return awid.SealMachineAct(key, awid.MachineActSeal{
		ToPage: true, Machine: act.Machine, Owner: act.Owner, Act: act.Act, RequestID: act.RequestID, LoginID: loginID, After: after,
	}, text)
}

// harnessLoginTold is the answer about login: its state, and its command's
// text after the offset after, sealed to key. bound is the `after` the act
// itself names, which its seal binds.
func harnessLoginTold(act *awid.MachineAct, key []byte, login *harnessLogin, after int64, bound *int64) (awid.MachineActAnswer, error) {
	// The state first: an ended command has printed all it will, so an
	// answer that says ended holds the text to its end.
	state, signedIn := login.standing()
	from, text, end := login.output.read(after)
	defer clear(text)
	sealed, err := sealHarnessText(act, key, login.id, bound, text)
	return awid.MachineActAnswer{State: state, SignedIn: signedIn, LoginID: login.id, Sealed: sealed, From: &from, End: &end}, err
}

func (m *machineActs) harnessLoginStart(ctx context.Context, act *awid.MachineAct) (awid.MachineActAnswer, error) {
	key, err := harnessReplyKey(act)
	if err != nil {
		return awid.MachineActAnswer{}, err
	}
	// `replace` is true or absent: the second click of a page that said
	// what signing in again does.
	_, replace := act.Fields["replace"]
	login, err := m.logins.start(ctx, act.Owner, act.String("harness"), act.String("method"), replace)
	if err != nil {
		return awid.MachineActAnswer{}, err
	}
	return harnessLoginTold(act, key, login, 0, nil)
}

func (m *machineActs) harnessLoginInput(_ context.Context, act *awid.MachineAct) (awid.MachineActAnswer, error) {
	key, err := harnessReplyKey(act)
	if err != nil {
		return awid.MachineActAnswer{}, err
	}
	login, err := m.logins.running(act.Owner, act.String("login_id"), false)
	if err != nil {
		return awid.MachineActAnswer{}, err
	}
	line, err := m.harnessTypedLine(act)
	if err != nil {
		return awid.MachineActAnswer{}, err
	}
	// The answer holds what the command printed from here on.
	_, _, before := login.output.read(math.MaxInt64)
	if _, err := m.logins.input(act.Owner, login.id, line); err != nil {
		return awid.MachineActAnswer{}, err
	}
	return harnessLoginTold(act, key, login, before, nil)
}

// harnessTypedLine opens the line an input act carries, sealed to this
// machine's active encryption key for this act and this sign-in. Until that
// key is published at the machine's registry no line is taken. A line
// sealed to a key the machine has since replaced is refused as that, so that
// its page reads the machine's key again. The line is written nowhere.
func (m *machineActs) harnessTypedLine(act *awid.MachineAct) ([]byte, error) {
	root := m.home.Root
	binding := awid.MachineActSeal{Machine: act.Machine, Owner: act.Owner, Act: act.Act, RequestID: act.RequestID, LoginID: act.String("login_id")}
	unavailable := strictjson.Refuse(awid.MachineActSealKeyUnavailable, "this machine's encryption key is not published yet")
	keys, err := awconfig.LoadEncryptionKeyStateFrom(filepath.Join(root, standinghome.KeyringFile))
	if err != nil || keys.ActiveRecord() == nil {
		return nil, unavailable
	}
	published := keys.ActiveRecord().PublishedAt != ""
	for _, record := range keys.Keys {
		key, err := standinghome.LoadEncryptionKey(root, record.KeyID)
		if err != nil {
			continue
		}
		line, err := awid.OpenMachineAct(key.Private, binding, act.String("sealed"))
		switch {
		case err != nil && strictjson.Code(err) != awid.MachineActSealInvalid:
			return nil, err
		case err != nil:
			continue
		case record.KeyID != keys.ActiveKeyID:
			clear(line)
			return nil, strictjson.Refuse(awid.MachineActSealKeyStale, "the line is sealed to a key this machine has replaced")
		case !published:
			clear(line)
			return nil, unavailable
		}
		return line, nil
	}
	if !published {
		return nil, unavailable
	}
	return nil, strictjson.Refuse(awid.MachineActSealInvalid, "the sealed line does not open for this act")
}

func (m *machineActs) harnessLoginStatus(ctx context.Context, act *awid.MachineAct) (awid.MachineActAnswer, error) {
	key, err := harnessReplyKey(act)
	if err != nil {
		return awid.MachineActAnswer{}, err
	}
	if harness := act.String("harness"); harness != "" {
		// A harness's state is from its own status command, with no text.
		state, err := m.logins.signedIn(ctx, harness)
		return awid.MachineActAnswer{State: state}, err
	}
	login, err := m.logins.find(act.Owner, act.String("login_id"))
	if err != nil {
		return awid.MachineActAnswer{}, err
	}
	// The act's reader has checked it; an offset of another kind is
	// refused, never read as 0, since the answer's seal binds it.
	after, integer := act.Fields["after"].(int64)
	if !integer {
		return awid.MachineActAnswer{}, strictjson.Refuse(awid.MachineActMalformed, "after")
	}
	return harnessLoginTold(act, key, login, after, &after)
}

func (m *machineActs) harnessLoginCancel(_ context.Context, act *awid.MachineAct) (awid.MachineActAnswer, error) {
	login, err := m.logins.cancel(act.Owner, act.String("login_id"))
	if err != nil {
		return awid.MachineActAnswer{}, err
	}
	state, signedIn := login.standing()
	return awid.MachineActAnswer{State: state, SignedIn: signedIn, LoginID: login.id}, nil
}

func (m *machineActs) harnessLogout(ctx context.Context, act *awid.MachineAct) (awid.MachineActAnswer, error) {
	key, err := harnessReplyKey(act)
	if err != nil {
		return awid.MachineActAnswer{}, err
	}
	state, text, err := m.logins.logout(ctx, act.String("harness"))
	if err != nil {
		return awid.MachineActAnswer{}, err
	}
	defer clear(text)
	sealed, err := sealHarnessText(act, key, "", nil, text)
	return awid.MachineActAnswer{State: state, Sealed: sealed}, err
}
