package awid

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"testing"

	"github.com/awebai/aw/aweb/internal/strictjson"
)

func sealTestKey(t *testing.T) *ecdh.PrivateKey {
	t.Helper()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func sealTestBinding() MachineActSeal {
	after := int64(12)
	return MachineActSeal{
		ToPage: true, Machine: "did:aw:machine", Owner: "did:aw:owner", Act: "harness.login.status",
		RequestID: "0b35d75f-ab5a-42e2-9a6c-82af36df759f", LoginID: "AAAAAAAAAAAAAAAAAAAAAA", After: &after,
	}
}

func TestAMachineActSealOpensOnlyForItsKeyAndItsAct(t *testing.T) {
	page, other := sealTestKey(t), sealTestKey(t)
	text := []byte("Open this link in your browser\n   https://auth.example/device\n")
	binding := sealTestBinding()
	sealed, err := SealMachineAct(page.PublicKey().Bytes(), binding, text)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := base64.RawStdEncoding.DecodeString(sealed)
	if err != nil {
		t.Fatalf("a sealed body is unpadded standard base64: %v", err)
	}
	if bytes.Contains(raw, []byte("auth.example")) {
		t.Fatal("the sealed body holds its text in clear")
	}
	opened, err := OpenMachineAct(page, binding, sealed)
	if err != nil || !bytes.Equal(opened, text) {
		t.Fatalf("opened %q, %v", opened, err)
	}
	again, err := SealMachineAct(page.PublicKey().Bytes(), binding, text)
	if err != nil || again == sealed {
		t.Fatalf("each seal has a key of its own: the same text sealed twice gave the same bytes (%v)", err)
	}

	if _, err := OpenMachineAct(other, binding, sealed); strictjson.Code(err) != MachineActSealInvalid {
		t.Fatalf("another private key: %v, want %s", err, MachineActSealInvalid)
	}
	one, two := int64(13), int64(12)
	moved := map[string]func(*MachineActSeal){
		"another request_id": func(b *MachineActSeal) { b.RequestID = "1b35d75f-ab5a-42e2-9a6c-82af36df759f" },
		"another login_id":   func(b *MachineActSeal) { b.LoginID = "BAAAAAAAAAAAAAAAAAAAAA" },
		"no login_id":        func(b *MachineActSeal) { b.LoginID = "" },
		"another after":      func(b *MachineActSeal) { b.After = &one },
		"no after":           func(b *MachineActSeal) { b.After = nil },
		"another machine":    func(b *MachineActSeal) { b.Machine = "did:aw:machine2" },
		"another owner":      func(b *MachineActSeal) { b.Owner = "did:aw:owner2" },
		"another act":        func(b *MachineActSeal) { b.Act = "harness.login.start" },
		"the other way":      func(b *MachineActSeal) { b.ToPage = false },
	}
	for name, move := range moved {
		elsewhere := sealTestBinding()
		move(&elsewhere)
		if _, err := OpenMachineAct(page, elsewhere, sealed); strictjson.Code(err) != MachineActSealInvalid {
			t.Errorf("a body sealed for one act, opened under %s: %v, want %s", name, err, MachineActSealInvalid)
		}
	}
	// The same binding, built again, is the same binding.
	same := sealTestBinding()
	same.After = &two
	if _, err := OpenMachineAct(page, same, sealed); err != nil {
		t.Fatalf("the same binding did not open: %v", err)
	}

	raw[len(raw)-1] ^= 1
	if _, err := OpenMachineAct(page, binding, base64.RawStdEncoding.EncodeToString(raw)); strictjson.Code(err) != MachineActSealInvalid {
		t.Fatalf("a changed body: %v, want %s", err, MachineActSealInvalid)
	}
}

func TestAMachineActSealRefusesAKeyItCannotSealTo(t *testing.T) {
	binding := sealTestBinding()
	for name, key := range map[string][]byte{
		"31 bytes": make([]byte, 31),
		"33 bytes": make([]byte, 33),
		"empty":    nil,
		// The all-zero point gives an all-zero shared secret.
		"an all-zero shared secret": make([]byte, 32),
	} {
		_, err := SealMachineAct(key, binding, []byte("text"))
		if strictjson.Code(err) != MachineActMalformed {
			t.Errorf("%s: sealed with %v, want %s", name, err, MachineActMalformed)
		}
	}
	page := sealTestKey(t)
	for name, sealed := range map[string]string{
		"not base64":                   "***",
		"padded":                       base64.StdEncoding.EncodeToString(make([]byte, 49)),
		"shorter than a key and a tag": base64.RawStdEncoding.EncodeToString(make([]byte, 47)),
	} {
		if _, err := OpenMachineAct(page, binding, sealed); strictjson.Code(err) != MachineActMalformed {
			t.Errorf("%s: opened with %v, want %s", name, err, MachineActMalformed)
		}
	}
}

const machineActSealVectorPath = "../../../../docs/vectors/machine-act-seal-v1.json"

type machineActSealVector struct {
	Name  string `json:"name"`
	Cases []struct {
		Name                string `json:"name"`
		RecipientPrivateKey string `json:"recipient_private_key_b64"`
		RecipientPublicKey  string `json:"recipient_public_key_b64"`
		Binding             struct {
			Dir       string `json:"dir"`
			Machine   string `json:"machine"`
			Owner     string `json:"owner"`
			Act       string `json:"act"`
			RequestID string `json:"request_id"`
			LoginID   string `json:"login_id"`
			After     *int64 `json:"after"`
		} `json:"binding"`
		Context   string `json:"context"`
		Plaintext string `json:"plaintext"`
		Sealed    string `json:"sealed"`
		// Code is the refusal of a case that must not open.
		Code string `json:"code"`
	} `json:"cases"`
}

// The vector is what a page's sealing is built against: each case's context
// is the exact info and associated data, and its sealed body opens, or is
// refused, as the case says.
func TestMachineActSealVectors(t *testing.T) {
	data, err := os.ReadFile(machineActSealVectorPath)
	if err != nil {
		t.Fatal(err)
	}
	var vector machineActSealVector
	if err := json.Unmarshal(data, &vector); err != nil {
		t.Fatal(err)
	}
	if vector.Name != MachineActSealType || len(vector.Cases) < 5 {
		t.Fatalf("vector %q with %d cases", vector.Name, len(vector.Cases))
	}
	refused := 0
	for _, c := range vector.Cases {
		raw, err := base64.RawStdEncoding.DecodeString(c.RecipientPrivateKey)
		if err != nil {
			t.Fatal(c.Name, err)
		}
		key, err := ecdh.X25519().NewPrivateKey(raw)
		if err != nil {
			t.Fatal(c.Name, err)
		}
		if public := base64.RawStdEncoding.EncodeToString(key.PublicKey().Bytes()); public != c.RecipientPublicKey {
			t.Errorf("%s: the public key is %s", c.Name, public)
		}
		binding := MachineActSeal{
			ToPage: c.Binding.Dir == "to-page", Machine: c.Binding.Machine, Owner: c.Binding.Owner, Act: c.Binding.Act,
			RequestID: c.Binding.RequestID, LoginID: c.Binding.LoginID, After: c.Binding.After,
		}
		context, err := binding.context()
		if err != nil || string(context) != c.Context {
			t.Errorf("%s: the context is %s (%v), want %s", c.Name, context, err, c.Context)
		}
		opened, err := OpenMachineAct(key, binding, c.Sealed)
		if c.Code != "" {
			refused++
			if strictjson.Code(err) != c.Code {
				t.Errorf("%s: %v, want %s", c.Name, err, c.Code)
			}
			continue
		}
		if err != nil || string(opened) != c.Plaintext {
			t.Errorf("%s: opened %q, %v", c.Name, opened, err)
		}
	}
	if refused == 0 {
		t.Error("the vector has no case that must not open")
	}
}
