package awid

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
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
				nil,
			)
			gotStatus, gotConfirmed := evidence.status, evidence.currentKeyConfirmed
			if want := replacedRow(t, "registry-v1.json", vector.Name, VerificationStatus(vector.ExpectedStatus)); gotStatus != want {
				t.Fatalf("status=%q, want %q", gotStatus, want)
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
			want := replacedRow(t, "tofu-v2.json", vector.Name, VerificationStatus(vector.ExpectedStatus))
			if got != want {
				t.Fatalf("status=%q, want %q", got, want)
			}

			expected := &vector.PinStoreBefore
			if vector.ExpectedPinStoreAfter != nil && want == VerificationStatus(vector.ExpectedStatus) {
				expected = vector.ExpectedPinStoreAfter
			}
			assertPinStoreMatchesVector(t, pins, *expected, vector.PinStoreBefore)
		})
	}
}

// A sender who claims no permanent ID, as the two clients read and show them.
func TestSenderLabelConformanceVectors(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "test-vectors", "trust", "sender-label-v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	type text = *string
	var file struct {
		Schema       string `json:"schema"`
		SelectedTeam string `json:"selected_team"`
		Vectors      []struct {
			Name             string            `json:"name"`
			FromDID          string            `json:"from_did"`
			FromStableID     text              `json:"from_stable_id"`
			RowAlias         string            `json:"row_alias"`
			RowAddress       text              `json:"row_address"`
			SignedFrom       text              `json:"signed_from"`
			SignedTeam       text              `json:"signed_team"`
			SenderMembership *SenderMembership `json:"sender_membership"`
			Stored           *struct {
				Address  string `json:"address"`
				StableID text   `json:"stable_id"`
				DIDKey   string `json:"did_key"`
			} `json:"stored"`
			Roster *struct {
				Answer string `json:"answer"`
				DIDKey string `json:"did_key"`
			} `json:"roster"`
			Expected struct {
				Status      VerificationStatus `json:"status"`
				Name        string             `json:"name"`
				Team        text               `json:"team"`
				FromAddress text               `json:"from_address"`
			} `json:"expected"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	if file.Schema != "aweb.trust.sender-label.v1" || len(file.Vectors) == 0 {
		t.Fatalf("schema=%q with %d vectors", file.Schema, len(file.Vectors))
	}
	value := func(v text) string {
		if v == nil {
			return ""
		}
		return *v
	}
	for _, vector := range file.Vectors {
		if hasPermanentID(value(vector.FromStableID)) {
			// The control's status is the registry's to give, not this rule's.
			continue
		}
		t.Run(vector.Name, func(t *testing.T) {
			reads := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				reads++
				if vector.Roster == nil {
					t.Errorf("a read of %s", r.URL)
					return
				}
				switch vector.Roster.Answer {
				case "member":
					_ = json.NewEncoder(w).Encode(map[string]any{"alias": vector.RowAlias, "did_key": vector.Roster.DIDKey, "identity_scope": "local", "team_id": file.SelectedTeam, "standing": "active"})
				case "absent":
					w.WriteHeader(http.StatusNotFound)
					_, _ = w.Write([]byte(`{"detail":{"code":"member_not_found"}}`))
				case "unreadable":
					w.WriteHeader(http.StatusInternalServerError)
				default:
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			defer server.Close()
			_, key, err := ed25519.GenerateKey(nil)
			if err != nil {
				t.Fatal(err)
			}
			cert, err := SignTeamCertificate(key, TeamCertificateFields{Team: file.SelectedTeam, MemberDIDKey: ComputeDIDKey(key.Public().(ed25519.PublicKey)), Alias: "reader", IdentityScope: IdentityModeLocal})
			if err != nil {
				t.Fatal(err)
			}
			client, err := NewWithCertificate(server.URL, key, cert)
			if err != nil {
				t.Fatal(err)
			}
			store, before := NewPinStore(), NewPinStore()
			if stored := vector.Stored; stored != nil {
				for _, pins := range []*PinStore{store, before} {
					key := firstNonEmpty(value(stored.StableID), stored.DIDKey)
					pins.StorePin(key, stored.Address, "", "")
					*pins.Pins[key] = Pin{Address: stored.Address, StableID: value(stored.StableID), DIDKey: stored.DIDKey, FirstSeen: "2026-01-01T00:00:00Z", LastSeen: "2026-01-01T00:00:00Z"}
				}
			}
			client.SetPinStore(store, "")
			client.SetResolver(&ChainResolver{Team: &TeamRosterResolver{Client: client, TeamID: file.SelectedTeam}})
			row := receivedMessage{kind: receivedMail, fromStableID: value(vector.FromStableID), fromAlias: vector.RowAlias, fromDID: vector.FromDID, fromAddress: value(vector.RowAddress),
				signedFrom: value(vector.SignedFrom), senderMembership: vector.SenderMembership}
			status := client.receivedSenderStatus(context.Background(), &row, Verified, ReceivedSenderBinding{ProjectedDID: vector.FromDID, TeamID: value(vector.SignedTeam)})
			row.show(client.readerTeam())
			name := vector.Expected.Name
			if team := value(vector.Expected.Team); team != "" && team != file.SelectedTeam {
				_, slug, _ := ParseTeamID(team)
				name = slug + "~" + name
			}
			if status != vector.Expected.Status || row.senderName != name || row.shownAddress != value(vector.Expected.FromAddress) {
				t.Errorf("%s, %q, address %q; want %+v", status, row.senderName, row.shownAddress, vector.Expected)
			}
			if vector.Roster == nil && reads != 0 || !reflect.DeepEqual(store.Pins, before.Pins) || !reflect.DeepEqual(store.Addresses, before.Addresses) {
				t.Errorf("%d roster reads, stored entries %+v", reads, store)
			}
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
