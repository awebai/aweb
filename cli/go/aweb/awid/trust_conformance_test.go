package awid

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"testing"
	"time"
)

type recipientBindingVectorFile struct {
	Schema  string                   `json:"schema"`
	Vectors []recipientBindingVector `json:"vectors"`
}

type recipientBindingVector struct {
	Name           string `json:"name"`
	InitialStatus  string `json:"initial_status"`
	SelfDID        string `json:"self_did"`
	SelfStableID   string `json:"self_stable_id"`
	ToDID          string `json:"to_did"`
	ToStableID     string `json:"to_stable_id"`
	ExpectedStatus string `json:"expected_status"`
}

type cryptoSignatureVectorFile struct {
	Schema  string                  `json:"schema"`
	Vectors []cryptoSignatureVector `json:"vectors"`
}

type cryptoSignatureVector struct {
	Name           string  `json:"name"`
	SignedPayload  string  `json:"signed_payload"`
	Signature      string  `json:"signature"`
	FromDID        string  `json:"from_did"`
	SigningKeyID   *string `json:"signing_key_id"`
	ExpectedStatus string  `json:"expected_status"`
}

type registryVectorFile struct {
	Schema  string           `json:"schema"`
	Vectors []registryVector `json:"vectors"`
}

type registryVector struct {
	Name                        string                               `json:"name"`
	InitialStatus               string                               `json:"initial_status"`
	TrustAddress                string                               `json:"trust_address"`
	FromDID                     string                               `json:"from_did"`
	FromStableID                string                               `json:"from_stable_id"`
	RegistryState               map[string]registryStateVerification `json:"registry_state"`
	ExpectedStatus              string                               `json:"expected_status"`
	ExpectedConfirmedCurrentKey bool                                 `json:"expected_confirmed_current_key"`
}

type registryStateVerification struct {
	Outcome       string `json:"outcome"`
	CurrentDIDKey string `json:"current_did_key"`
}

type conformanceRegistryResolver struct {
	state map[string]registryStateVerification
}

func (r *conformanceRegistryResolver) Resolve(context.Context, string) (*ResolvedIdentity, error) {
	return nil, fmt.Errorf("not implemented")
}

func (r *conformanceRegistryResolver) VerifyStableIdentity(_ context.Context, _ string, stableID string) *StableIdentityVerification {
	entry, ok := r.state[stableID]
	if !ok {
		return &StableIdentityVerification{Outcome: StableIdentityHardError, Error: "unexpected registry lookup"}
	}
	switch entry.Outcome {
	case "verified":
		return &StableIdentityVerification{
			Outcome:       StableIdentityVerified,
			CurrentDIDKey: entry.CurrentDIDKey,
		}
	case "hard_error":
		return &StableIdentityVerification{Outcome: StableIdentityHardError}
	case "ok_degraded":
		return &StableIdentityVerification{Outcome: StableIdentityDegraded}
	default:
		return &StableIdentityVerification{Outcome: StableIdentityHardError, Error: "unknown registry outcome"}
	}
}

type tofuVectorFile struct {
	Schema  string       `json:"schema"`
	Vectors []tofuVector `json:"vectors"`
}

type tofuVector struct {
	Name                        string                         `json:"name"`
	InitialStatus               string                         `json:"initial_status"`
	RawAddress                  string                         `json:"raw_address"`
	TrustAddress                string                         `json:"trust_address"`
	FromDID                     string                         `json:"from_did"`
	FromStableID                string                         `json:"from_stable_id"`
	RotationAnnouncement        *rotationAnnouncementVector    `json:"rotation_announcement"`
	ReplacementAnnouncement     *replacementAnnouncementVector `json:"replacement_announcement"`
	AgentMeta                   tofuAgentMeta                  `json:"agent_meta"`
	RegistryConfirmedCurrentKey bool                           `json:"registry_confirmed_current_key"`
	RegistryNamesKey            bool                           `json:"registry_names_key"`
	PinStoreBefore              pinStoreVector                 `json:"pin_store_before"`
	ExpectedStatus              string                         `json:"expected_status"`
	ExpectedPinStoreAfter       *pinStoreVector                `json:"expected_pin_store_after"`
}

type tofuAgentMeta struct {
	Lifetime      string `json:"lifetime"`
	Custody       string `json:"custody"`
	ControllerDID string `json:"controller_did"`
}

type rotationAnnouncementVector struct {
	Mode                  string `json:"mode"`
	OldDID                string `json:"old_did"`
	NewDID                string `json:"new_did"`
	TimestampDeltaSeconds int    `json:"timestamp_delta_seconds"`
	OldSeedByte           int    `json:"old_seed_byte"`
	CorruptSignature      bool   `json:"corrupt_signature"`
}

type replacementAnnouncementVector struct {
	Mode                  string `json:"mode"`
	Address               string `json:"address"`
	OldDID                string `json:"old_did"`
	NewDID                string `json:"new_did"`
	ControllerDID         string `json:"controller_did"`
	TimestampDeltaSeconds int    `json:"timestamp_delta_seconds"`
	ControllerSeedByte    int    `json:"controller_seed_byte"`
}

type pinStoreVector struct {
	Pins      map[string]pinVector `json:"pins"`
	Addresses map[string]string    `json:"addresses"`
}

type pinVector struct {
	Address     string `json:"address"`
	StableID    string `json:"stable_id"`
	DIDKey      string `json:"did_key"`
	ConfirmedBy string `json:"confirmed_by"`
	FirstSeen   string `json:"first_seen"`
	LastSeen    string `json:"last_seen"`
	Server      string `json:"server"`
}

type conformanceTOFUResolver struct {
	controllerDID string
}

func (r *conformanceTOFUResolver) Resolve(context.Context, string) (*ResolvedIdentity, error) {
	return &ResolvedIdentity{ControllerDID: r.controllerDID}, nil
}

func TestCryptoSignatureConformanceVectors(t *testing.T) {
	path := filepath.Join("..", "..", "..", "..", "test-vectors", "trust", "crypto-sig-v1.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	var vectors cryptoSignatureVectorFile
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatal(err)
	}
	if vectors.Schema != "aweb.trust.crypto-sig.v1" {
		t.Fatalf("schema=%q", vectors.Schema)
	}

	for _, vector := range vectors.Vectors {
		t.Run(vector.Name, func(t *testing.T) {
			signingKeyID := ""
			if vector.SigningKeyID != nil {
				signingKeyID = *vector.SigningKeyID
			}
			got, _ := VerifySignedPayload(
				vector.SignedPayload,
				vector.Signature,
				vector.FromDID,
				signingKeyID,
			)
			if got != VerificationStatus(vector.ExpectedStatus) {
				t.Fatalf("status=%q, want %q", got, vector.ExpectedStatus)
			}
		})
	}
}

func TestRegistryConformanceVectors(t *testing.T) {
	path := filepath.Join("..", "..", "..", "..", "test-vectors", "trust", "registry-v1.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	var vectors registryVectorFile
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatal(err)
	}
	if vectors.Schema != "aweb.trust.registry.v1" {
		t.Fatalf("schema=%q", vectors.Schema)
	}

	for _, vector := range vectors.Vectors {
		t.Run(vector.Name, func(t *testing.T) {
			client := &Client{}
			client.SetResolver(&conformanceRegistryResolver{state: vector.RegistryState})

			evidence := client.checkStableIdentityRegistry(
				context.Background(),
				VerificationStatus(vector.InitialStatus),
				vector.TrustAddress,
				vector.FromDID,
				vector.FromStableID,
				"",
			)
			gotStatus, gotConfirmed := evidence.status, evidence.currentKeyConfirmed
			if gotStatus != VerificationStatus(vector.ExpectedStatus) {
				t.Fatalf("status=%q, want %q", gotStatus, vector.ExpectedStatus)
			}
			if gotConfirmed != vector.ExpectedConfirmedCurrentKey {
				t.Fatalf("confirmedCurrentKey=%v, want %v", gotConfirmed, vector.ExpectedConfirmedCurrentKey)
			}
		})
	}
}

func TestTOFUConformanceVectors(t *testing.T) {
	path := filepath.Join("..", "..", "..", "..", "test-vectors", "trust", "tofu-v2.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	var vectors tofuVectorFile
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatal(err)
	}
	if vectors.Schema != "aweb.trust.tofu.v2" {
		t.Fatalf("schema=%q", vectors.Schema)
	}

	for _, vector := range vectors.Vectors {
		t.Run(vector.Name, func(t *testing.T) {
			pins := pinStoreFromVector(vector.PinStoreBefore)
			client := &Client{pinStore: pins}
			client.SetResolver(&conformanceTOFUResolver{controllerDID: vector.AgentMeta.ControllerDID})

			rotation := buildRotationAnnouncement(t, vector.RotationAnnouncement)
			replacement := buildReplacementAnnouncement(t, vector.ReplacementAnnouncement)
			meta := &agentMeta{
				IdentityScope: IdentityScopeFromLegacyLifetime(vector.AgentMeta.Lifetime),
				Custody:       vector.AgentMeta.Custody,
				Resolved:      true,
				Authoritative: true,
			}
			if vector.RegistryNamesKey {
				meta.DID = vector.FromDID
			}

			// The pin check runs under the sender-trust owner's rule for a
			// legacy-format signature (checkedAsVerified).
			got, _ := checkedAsVerified(VerificationStatus(vector.InitialStatus), func(status VerificationStatus) (VerificationStatus, *bool) {
				return client.checkResolvedSenderPin(context.Background(), resolvedSenderPinCheck{
					Status: status, RawAddress: vector.RawAddress,
					TrustAddress: vector.TrustAddress, FromDID: vector.FromDID, FromStableID: vector.FromStableID,
					Rotation: rotation, Replacement: replacement, Metadata: meta,
					Registry: registryEvidence{status: status, currentKeyConfirmed: vector.RegistryConfirmedCurrentKey},
				}), nil
			})
			if got != VerificationStatus(vector.ExpectedStatus) {
				t.Fatalf("status=%q, want %q", got, vector.ExpectedStatus)
			}

			expected := &vector.PinStoreBefore
			if vector.ExpectedPinStoreAfter != nil {
				expected = vector.ExpectedPinStoreAfter
			}
			assertPinStoreMatchesVector(t, pins, *expected, vector.PinStoreBefore)
		})
	}
}

type localSenderVectorFile struct {
	Schema  string              `json:"schema"`
	Vectors []localSenderVector `json:"vectors"`
}

type localSenderVector struct {
	Name                  string          `json:"name"`
	RawAddress            string          `json:"raw_address"`
	TrustAddress          string          `json:"trust_address"`
	FromDID               string          `json:"from_did"`
	RosterDID             string          `json:"roster_did"`
	PinStoreBefore        pinStoreVector  `json:"pin_store_before"`
	ExpectedStatus        string          `json:"expected_status"`
	ExpectedPinStoreAfter *pinStoreVector `json:"expected_pin_store_after"`
}

func TestLocalSenderConformanceVectors(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "test-vectors", "trust", "local-sender-v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vectors localSenderVectorFile
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatal(err)
	}
	if vectors.Schema != "aweb.trust.local-sender.v1" {
		t.Fatalf("schema=%q", vectors.Schema)
	}
	for _, vector := range vectors.Vectors {
		t.Run(vector.Name, func(t *testing.T) {
			pins := pinStoreFromVector(vector.PinStoreBefore)
			client := &Client{pinStore: pins}
			roster := &agentMeta{DID: vector.RosterDID, IdentityScope: IdentityModeLocal, Resolved: true, Authoritative: true}
			got := client.verifyResolvedLocalSender(roster, vector.RawAddress, vector.TrustAddress, vector.FromDID, "", Verified)
			if got != VerificationStatus(vector.ExpectedStatus) {
				t.Fatalf("status=%q, want %q", got, vector.ExpectedStatus)
			}
			expected := &vector.PinStoreBefore
			if vector.ExpectedPinStoreAfter != nil {
				expected = vector.ExpectedPinStoreAfter
			}
			assertPinStoreMatchesVector(t, pins, *expected, vector.PinStoreBefore)
		})
	}
}

type localSenderV2Vector struct {
	Name                  string           `json:"name"`
	RawAddress            string           `json:"raw_address"`
	TrustAddress          string           `json:"trust_address"`
	FromDID               string           `json:"from_did"`
	SelectedTeam          string           `json:"selected_team"`
	SenderMembership      SenderMembership `json:"sender_membership"`
	PinStoreBefore        pinStoreVector   `json:"pin_store_before"`
	ExpectedStatus        string           `json:"expected_status"`
	ExpectedPath          string           `json:"expected_path"`
	ExpectedPinStoreAfter *pinStoreVector  `json:"expected_pin_store_after"`
}

// TestLocalSenderV2ConformanceVectors: a same-team local sender settled by the
// read's membership projection, with no roster read (aweb-aegq.3.1).
func TestLocalSenderV2ConformanceVectors(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "test-vectors", "trust", "local-sender-v2.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vectors struct {
		Schema  string                `json:"schema"`
		Vectors []localSenderV2Vector `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatal(err)
	}
	if vectors.Schema != "aweb.trust.local-sender.v2" {
		t.Fatalf("schema=%q", vectors.Schema)
	}
	for _, vector := range vectors.Vectors {
		t.Run(vector.Name, func(t *testing.T) {
			pins := pinStoreFromVector(vector.PinStoreBefore)
			client := &Client{pinStore: pins, teamID: vector.SelectedTeam,
				resolver: &ChainResolver{Team: &TeamRosterResolver{TeamID: vector.SelectedTeam}}}
			if got := client.canonicalTrustAddress(vector.RawAddress); got != vector.TrustAddress {
				t.Fatalf("trust address=%q, want %q", got, vector.TrustAddress)
			}
			member := vector.SenderMembership
			binding := ReceivedSenderBinding{ProjectedDID: vector.FromDID}
			crossStatus, crossTeam := client.receivedLocalSenderTrust(Verified, vector.RawAddress, vector.FromDID, &member, binding)
			got, settled := client.projectedSameTeamSenderTrust(Verified, vector.RawAddress, vector.FromDID, &member, binding)
			switch vector.ExpectedPath {
			case "cross_team":
				if !crossTeam || settled {
					t.Fatalf("cross-team=%v (%q), projection settled=%v; want the cross-team rule only", crossTeam, crossStatus, settled)
				}
				if vector.ExpectedStatus != "" && crossStatus != VerificationStatus(vector.ExpectedStatus) {
					t.Fatalf("cross-team status=%q, want %q", crossStatus, vector.ExpectedStatus)
				}
				return
			case "roster", "global":
				if crossTeam || settled {
					t.Fatalf("cross-team=%v, projection settled=%v (%q); want the %s path", crossTeam, settled, got, vector.ExpectedPath)
				}
				assertPinStoreMatchesVector(t, pins, vector.PinStoreBefore, vector.PinStoreBefore)
				return
			case "":
			default:
				t.Fatalf("unknown expected_path %q", vector.ExpectedPath)
			}
			if crossTeam || !settled {
				t.Fatalf("cross-team=%v, projection settled=%v; want the projection to settle it", crossTeam, settled)
			}
			if got != VerificationStatus(vector.ExpectedStatus) {
				t.Fatalf("status=%q, want %q", got, vector.ExpectedStatus)
			}
			expected := &vector.PinStoreBefore
			if vector.ExpectedPinStoreAfter != nil {
				expected = vector.ExpectedPinStoreAfter
			}
			assertPinStoreMatchesVector(t, pins, *expected, vector.PinStoreBefore)
		})
	}
}

func TestRowSenderConformanceVectors(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "test-vectors", "trust", "row-sender-v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Schema  string `json:"schema"`
		Vectors []struct {
			Name     string           `json:"name"`
			Signer   E2EEIdentityRef  `json:"signer"`
			Row      E2EEIdentityRef  `json:"row"`
			Expected *E2EEIdentityRef `json:"expected"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	if file.Schema != "aweb.trust.row-sender.v1" || len(file.Vectors) == 0 {
		t.Fatalf("schema=%q with %d vectors", file.Schema, len(file.Vectors))
	}
	for _, vector := range file.Vectors {
		t.Run(vector.Name, func(t *testing.T) {
			got, ok := vector.Signer.confirms(vector.Row)
			if ok != (vector.Expected != nil) || ok && got != *vector.Expected {
				t.Fatalf("confirms %+v (%v), want %+v", got, ok, vector.Expected)
			}
		})
	}
}

func TestRecipientBindingConformanceVectors(t *testing.T) {
	path := filepath.Join("..", "..", "..", "..", "test-vectors", "trust", "recipient-binding-v1.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	var vectors recipientBindingVectorFile
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatal(err)
	}
	if vectors.Schema != "aweb.trust.recipient-binding.v1" {
		t.Fatalf("schema=%q", vectors.Schema)
	}

	for _, vector := range vectors.Vectors {
		t.Run(vector.Name, func(t *testing.T) {
			client := &Client{
				did:      vector.SelfDID,
				stableID: vector.SelfStableID,
			}
			got := client.NormalizeRecipientBinding(
				VerificationStatus(vector.InitialStatus),
				vector.ToDID,
				vector.ToStableID,
			)
			if got != VerificationStatus(vector.ExpectedStatus) {
				t.Fatalf("status=%q, want %q", got, vector.ExpectedStatus)
			}
		})
	}
}

func pinStoreFromVector(vector pinStoreVector) *PinStore {
	store := NewPinStore()
	for key, pin := range vector.Pins {
		store.Pins[key] = &Pin{
			Address:     pin.Address,
			StableID:    pin.StableID,
			DIDKey:      pin.DIDKey,
			ConfirmedBy: pin.ConfirmedBy,
			FirstSeen:   pin.FirstSeen,
			LastSeen:    pin.LastSeen,
			Server:      pin.Server,
		}
	}
	for address, key := range vector.Addresses {
		store.Addresses[address] = key
	}
	return store
}

func buildRotationAnnouncement(t *testing.T, vector *rotationAnnouncementVector) *RotationAnnouncement {
	t.Helper()
	if vector == nil {
		return nil
	}
	if vector.Mode != "runtime_generated" {
		t.Fatalf("unsupported rotation announcement mode %q", vector.Mode)
	}
	key := privateKeyFromSeedByte(vector.OldSeedByte)
	if got := ComputeDIDKey(key.Public().(ed25519.PublicKey)); got != vector.OldDID {
		t.Fatalf("old seed did=%q, want %q", got, vector.OldDID)
	}
	timestamp := time.Now().UTC().Add(time.Duration(vector.TimestampDeltaSeconds) * time.Second).Format(time.RFC3339)
	signature, err := SignRotation(key, vector.OldDID, vector.NewDID, timestamp)
	if err != nil {
		t.Fatal(err)
	}
	if vector.CorruptSignature {
		signature = corruptBase64Signature(signature)
	}
	return &RotationAnnouncement{
		OldDID:          vector.OldDID,
		NewDID:          vector.NewDID,
		Timestamp:       timestamp,
		OldKeySignature: signature,
	}
}

func corruptBase64Signature(signature string) string {
	decoded, err := base64.RawStdEncoding.DecodeString(signature)
	if err != nil || len(decoded) == 0 {
		return signature
	}
	decoded[0] ^= 0x01
	return base64.RawStdEncoding.EncodeToString(decoded)
}

func buildReplacementAnnouncement(t *testing.T, vector *replacementAnnouncementVector) *ReplacementAnnouncement {
	t.Helper()
	if vector == nil {
		return nil
	}
	if vector.Mode != "runtime_generated" {
		t.Fatalf("unsupported replacement announcement mode %q", vector.Mode)
	}
	key := privateKeyFromSeedByte(vector.ControllerSeedByte)
	if got := ComputeDIDKey(key.Public().(ed25519.PublicKey)); got != vector.ControllerDID {
		t.Fatalf("controller seed did=%q, want %q", got, vector.ControllerDID)
	}
	timestamp := time.Now().UTC().Add(time.Duration(vector.TimestampDeltaSeconds) * time.Second).Format(time.RFC3339)
	payload := CanonicalReplacementJSON(vector.Address, vector.ControllerDID, vector.OldDID, vector.NewDID, timestamp)
	signature := base64.RawStdEncoding.EncodeToString(ed25519.Sign(key, []byte(payload)))
	return &ReplacementAnnouncement{
		Address:             vector.Address,
		OldDID:              vector.OldDID,
		NewDID:              vector.NewDID,
		ControllerDID:       vector.ControllerDID,
		Timestamp:           timestamp,
		ControllerSignature: signature,
	}
}

func privateKeyFromSeedByte(seedByte int) ed25519.PrivateKey {
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(seedByte)
	}
	return ed25519.NewKeyFromSeed(seed)
}

// retiredAddressPattern is a retired pin's address: the released address and
// when it was released. A vector writes it as $RETIRED:<address>.
var retiredAddressPattern = regexp.MustCompile(`^retired:(.+)@(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z)$`)

func vectorAddress(address string) string {
	if m := retiredAddressPattern.FindStringSubmatch(address); m != nil {
		return "$RETIRED:" + m[1]
	}
	return address
}

func assertPinStoreMatchesVector(t *testing.T, got *PinStore, expected pinStoreVector, before pinStoreVector) {
	t.Helper()
	addresses := make(map[string]string, len(got.Addresses))
	for address, pinKey := range got.Addresses {
		addresses[vectorAddress(address)] = pinKey
	}
	if !reflect.DeepEqual(addresses, expected.Addresses) {
		t.Fatalf("addresses=%#v, want %#v", got.Addresses, expected.Addresses)
	}
	if len(got.Pins) != len(expected.Pins) {
		t.Fatalf("pin count=%d, want %d: %#v", len(got.Pins), len(expected.Pins), got.Pins)
	}
	for key, expectedPin := range expected.Pins {
		gotPin, ok := got.Pins[key]
		if !ok {
			t.Fatalf("missing pin %q", key)
		}
		beforePin := before.Pins[key]
		assertPinField(t, key, "address", vectorAddress(gotPin.Address), expectedPin.Address, beforePin.Address)
		assertPinField(t, key, "stable_id", gotPin.StableID, expectedPin.StableID, beforePin.StableID)
		assertPinField(t, key, "did_key", gotPin.DIDKey, expectedPin.DIDKey, beforePin.DIDKey)
		assertPinField(t, key, "confirmed_by", gotPin.ConfirmedBy, expectedPin.ConfirmedBy, beforePin.ConfirmedBy)
		assertPinField(t, key, "first_seen", gotPin.FirstSeen, expectedPin.FirstSeen, beforePin.FirstSeen)
		assertPinField(t, key, "last_seen", gotPin.LastSeen, expectedPin.LastSeen, beforePin.LastSeen)
		assertPinField(t, key, "server", gotPin.Server, expectedPin.Server, beforePin.Server)
	}
}

func assertPinField(t *testing.T, pinKey, field, got, expected, before string) {
	t.Helper()
	switch expected {
	case "$ANY_TIMESTAMP":
		if _, err := time.Parse(time.RFC3339, got); err != nil {
			t.Fatalf("%s.%s=%q is not RFC3339: %v", pinKey, field, got, err)
		}
	case "$CHANGED_TIMESTAMP":
		if _, err := time.Parse(time.RFC3339, got); err != nil {
			t.Fatalf("%s.%s=%q is not RFC3339: %v", pinKey, field, got, err)
		}
		if got == before {
			t.Fatalf("%s.%s=%q, want changed from before", pinKey, field, got)
		}
	default:
		if got != expected {
			t.Fatalf("%s.%s=%q, want %q", pinKey, field, got, expected)
		}
	}
}
