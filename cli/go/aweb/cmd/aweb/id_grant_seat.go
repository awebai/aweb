package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/awebai/aw/aweb/internal/termtext"
	"github.com/spf13/cobra"
)

// grantSeatFile is what a holder of a session key gives `aweb id grant seat`
// to write the seat of a grant it did not mint with this client: a service
// that holds the session key of a person's grant (docs/identity.md, "A grant
// held by a service"). Every field is the grant's own, as the team's server
// answered the mint; the session key is the only secret.
type grantSeatFile struct {
	Version             int              `json:"v"`
	GrantID             string           `json:"grant_id"`
	TeamID              string           `json:"team_id"`
	AwebURL             string           `json:"aweb_url"`
	RegistryURL         string           `json:"registry_url"`
	IdentityRegistryURL string           `json:"identity_registry_url"`
	ExpiresAt           string           `json:"expires_at"`
	Scopes              []string         `json:"scopes"`
	Subject             grantSeatSubject `json:"subject"`
	// SessionKey is the 32-byte Ed25519 seed of the grant's session key, in
	// standard base64 without padding.
	SessionKey string `json:"session_key"`
	// CustodySocket, when set, is the socket of the custody that signs mail
	// as the subject. Without it the seat reads and sends nothing.
	CustodySocket string `json:"custody_socket,omitempty"`
	TeamDIDKey    string `json:"team_did_key,omitempty"`
}

type grantSeatSubject struct {
	DIDAW   string `json:"did_aw"`
	DIDKey  string `json:"did_key"`
	Address string `json:"address,omitempty"`
	Alias   string `json:"alias"`
	// Kind is "human" for a person and "agent" for an agent.
	Kind string `json:"kind"`
}

type grantSeatOutput struct {
	GrantID string `json:"grant_id"`
	TeamID  string `json:"team_id"`
	Alias   string `json:"alias"`
	Kind    string `json:"kind"`
	Out     string `json:"out"`
}

const maxGrantSeatFileBytes = 64 << 10

func newIDGrantSeatCommand() *cobra.Command {
	var from, out string
	cmd := &cobra.Command{
		Use:   "seat",
		Short: "Write the seat of a grant whose session key another program holds",
		Long: "Write a grant seat from a file: the seat of a grant that was minted for a\n" +
			"session key this client did not make, such as the grant a service holds for a\n" +
			"person. --from FILE is one JSON object: v (1), grant_id, team_id, aweb_url,\n" +
			"registry_url, identity_registry_url, expires_at, scopes, subject {did_aw,\n" +
			"did_key, address, alias, kind: human or agent}, session_key (the Ed25519 seed,\n" +
			"standard base64 without padding), and optionally custody_socket and\n" +
			"team_did_key. --out DIR must be new or empty. It contacts no service: the\n" +
			"team's server decides at every request whether the grant stands.\n\n" +
			"A seat whose subject is a person reads as that person: `aweb --identity-home\n" +
			"DIR mail sync --json` prints their copy, and without custody_socket every\n" +
			"send is refused (send_needs_own_client).",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			result, err := writeGrantSeatFromFile(from, out)
			if err != nil {
				return err
			}
			return printOutput(cmd, result, formatGrantSeat)
		},
	}
	cmd.Flags().StringVar(&from, "from", "", "The file that describes the grant and holds its session key")
	cmd.Flags().StringVar(&out, "out", "", "The new or empty directory to write the seat to")
	return cmd
}

func formatGrantSeat(v any) string {
	r := v.(grantSeatOutput)
	return fmt.Sprintf("Wrote the seat of grant %s (%s in %s) to %s\n", r.GrantID, termtext.Line(r.Alias), r.TeamID, r.Out)
}

func writeGrantSeatFromFile(from, out string) (grantSeatOutput, error) {
	if strings.TrimSpace(from) == "" {
		return grantSeatOutput{}, usage("--from is required")
	}
	out, err := freshGrantSeat(out)
	if err != nil {
		return grantSeatOutput{}, err
	}
	file, err := readGrantSeatFile(from)
	if err != nil {
		return grantSeatOutput{}, err
	}
	seat, err := file.seat()
	if err != nil {
		return grantSeatOutput{}, err
	}
	if err := writeGrantSeat(out, seat.SessionKey, seat.Service, nil, seat.Grant); err != nil {
		return grantSeatOutput{}, err
	}
	// The seat must read back as this client reads every seat, or it is not one.
	home, err := standinghome.Resolve("", &out)
	if err == nil {
		_, err = standinghome.LoadGrantSeat(home, file.TeamID)
	}
	if err != nil {
		return grantSeatOutput{}, fmt.Errorf("the seat written to %s does not read back: %w; remove the directory and write it again", filepath.ToSlash(out), err)
	}
	return grantSeatOutput{GrantID: file.GrantID, TeamID: file.TeamID, Alias: file.Subject.Alias, Kind: file.Subject.Kind, Out: out}, nil
}

// seat is the grant seat that a checked file describes, in memory.
func (file grantSeatFile) seat() (standinghome.GrantSeat, error) {
	var none standinghome.GrantSeat
	base, audience, err := awid.CanonicalTeamServerURL(file.AwebURL)
	if err != nil || base != file.AwebURL {
		return none, usage("aweb_url %q is not a canonical service base", file.AwebURL)
	}
	seed, err := base64.RawStdEncoding.DecodeString(file.SessionKey)
	if err != nil {
		return none, usage("session_key is not an Ed25519 seed in standard base64 without padding")
	}
	key, err := awid.SigningKeyFromSeed(seed)
	if err != nil {
		return none, usage("session_key: %v", err)
	}
	socket := ""
	if strings.TrimSpace(file.CustodySocket) != "" {
		if socket, err = grantCustodySocket(file.CustodySocket); err != nil {
			return none, err
		}
	}
	kind := ""
	if file.Subject.Kind == awconfig.GrantSubjectHuman {
		kind = awconfig.GrantSubjectHuman
	}
	state := &awconfig.GrantHome{
		Version: awconfig.GrantHomeSchemaVersion,
		GrantID: file.GrantID,
		TeamID:  file.TeamID,
		Subject: awconfig.GrantSubject{
			DIDAW: file.Subject.DIDAW, DIDKey: file.Subject.DIDKey,
			Address: file.Subject.Address, Alias: file.Subject.Alias, Kind: kind,
		},
		Scopes:     file.Scopes,
		ExpiresAt:  file.ExpiresAt,
		AwebURL:    base,
		MintedAt:   time.Now().UTC().Format(time.RFC3339),
		TeamDIDKey: file.TeamDIDKey,
	}
	state.Custody.SocketPath = socket
	return standinghome.GrantSeat{
		Grant: state, SessionKey: key,
		Service: standinghome.Service{Base: base, Audience: audience, Registry: file.RegistryURL, IdentityRegistry: file.IdentityRegistryURL, Team: file.TeamID},
	}, nil
}

func readGrantSeatFile(path string) (grantSeatFile, error) {
	raw, err := readFileBounded(path, maxGrantSeatFileBytes)
	if err != nil {
		return grantSeatFile{}, err
	}
	return parseGrantSeatFile(raw, path)
}

// parseGrantSeatFile reads and checks a seat file's bytes; path names them in
// a refusal.
func parseGrantSeatFile(raw []byte, path string) (grantSeatFile, error) {
	var file grantSeatFile
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&file); err != nil {
		return file, usage("%s is not a grant seat file: %v", path, err)
	}
	if err := decoder.Decode(new(json.RawMessage)); err != io.EOF {
		return file, usage("%s must hold one JSON object", path)
	}
	missing := ""
	for name, value := range map[string]string{
		"grant_id": file.GrantID, "team_id": file.TeamID, "aweb_url": file.AwebURL, "registry_url": file.RegistryURL,
		"identity_registry_url": file.IdentityRegistryURL, "expires_at": file.ExpiresAt, "session_key": file.SessionKey,
		"subject.did_key": file.Subject.DIDKey, "subject.alias": file.Subject.Alias,
	} {
		if strings.TrimSpace(value) == "" && (missing == "" || name < missing) {
			missing = name
		}
	}
	switch {
	case file.Version != 1:
		return file, usage("%s: v must be 1", path)
	case missing != "":
		return file, usage("%s: %s is required", path, missing)
	case len(file.Scopes) == 0:
		return file, usage("%s: scopes is required", path)
	case file.Subject.Kind != awconfig.GrantSubjectHuman && file.Subject.Kind != "agent":
		return file, usage("%s: subject.kind must be human or agent", path)
	case file.Subject.Kind == awconfig.GrantSubjectHuman && strings.TrimSpace(file.Subject.DIDAW) == "":
		return file, usage("%s: a person's subject.did_aw is required", path)
	}
	for _, key := range []struct{ name, value string }{{"subject.did_key", file.Subject.DIDKey}, {"team_did_key", file.TeamDIDKey}} {
		if _, err := awid.ExtractPublicKey(key.value); key.value != "" && err != nil {
			return file, usage("%s: %s is not a did:key", path, key.name)
		}
	}
	// The pins are where the seat verifies senders and reads the subject's
	// ID: each is a registry origin, stored exactly as its canonical form.
	for _, pin := range []struct{ name, value string }{{"registry_url", file.RegistryURL}, {"identity_registry_url", file.IdentityRegistryURL}} {
		if origin, err := awid.CanonicalRegistryServerOrigin(pin.value); err != nil || origin != pin.value {
			return file, usage("%s: %s is not a canonical registry origin", path, pin.name)
		}
	}
	if err := checkGrantExpiry(file.ExpiresAt, time.Now()); err != nil {
		return file, usage("%s: expires_at: %v", path, err)
	}
	return file, nil
}
