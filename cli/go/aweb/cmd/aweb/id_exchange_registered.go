package main

import (
	"context"
	"errors"
	"fmt"
	"reflect"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/registrysel"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// importRegisteredSubject completes a registered machine's import of the
// certificate its person issued, in the fixed order aweb-cli.md:786-794
// sets, so an interrupted import resumes from what it recorded:
//
//  1. the verified response is recorded in the request's record;
//  2. the machine registers that exact leaf with its own key, as aw's import
//     does (cmd/aw/id_parent.go:520-548);
//  3. it reads the registry's current head back, and settles only when the
//     head is registered and valid for this subject, key and person parent,
//     and its certificate is the issued leaf (aweb-cli.md:624);
//  4. it installs the chain and marks the request imported.
//
// Registry requests are made without the standing-home lock; each local
// write rechecks under it that the home still holds the selected identity.
func importRegisteredSubject(ctx context.Context, home standinghome.Home, r *requester, store awconfig.IDRequestFileStore, outgoing *awconfig.IDOutgoingRequest, raw []byte, request awid.IDCertificateRequestView, chain map[string]any, registryURL string) (idParentImportOutput, error) {
	requestID := outgoing.RequestID
	if err := withHomeLock(home, func() error {
		current, err := currentOutstanding(r, store, outgoing, raw)
		if err != nil {
			return err
		}
		if current.Response == string(raw) {
			return nil
		}
		current.Response, current.Registration = string(raw), "pending"
		return store.Put(current)
	}); err != nil {
		return idParentImportOutput{}, err
	}

	registry, err := registrysel.Client(r.resolver, registryURL)
	if err != nil {
		return idParentImportOutput{}, err
	}
	signer := r.signer("register its did:aw at " + registryURL)
	// An identity created at this registry is registered there already.
	if record := r.standing.record; record.RegistryStatus != "registered" || !awid.SameRegistryOrigin(record.RegistryURL, registryURL) {
		err = registry.RegisterIdentitySigned(ctx, registryURL, r.didKey, r.id, signer)
		var already *awid.AlreadyRegisteredError
		if errors.As(err, &already) && already.ExistingDIDKey == r.didKey {
			err = nil
		}
		if err != nil {
			return idParentImportOutput{}, fmt.Errorf("register %s (run import again to retry): %w", r.id, err)
		}
	}
	invitationID := outgoing.InvitationID
	// A move registers at the head it replaces; a retry sends the same bytes,
	// which the registry answers with the first receipt (id-certificates.md
	// "A byte-identical retry").
	var expectedHead *string
	if replaces := outgoing.ReplacesCertificateID; replaces != "" {
		expectedHead = &replaces
	}
	receipt, err := registry.RegisterIDCertificateAt(ctx, registryURL, chain, signer, expectedHead, &invitationID)
	if err != nil {
		return idParentImportOutput{}, fmt.Errorf("register the certificate of %s (run import again to retry): %w", r.id, err)
	}
	if err := readBackRegisteredLeaf(ctx, r, request, chain, registryURL); err != nil {
		return idParentImportOutput{}, fmt.Errorf("%w (run import again to retry)", err)
	}
	registeredAt, _ := receipt["registered_at"].(string)

	if err := withHomeLock(home, func() error {
		current, err := currentOutstanding(r, store, outgoing, raw)
		if err != nil {
			return err
		}
		if current.Response != string(raw) {
			return &awid.IDCertificateError{Code: "request_binding_mismatch"}
		}
		if err := installChain(home.Root, requestID, raw, chain); err != nil {
			return err
		}
		current.State, current.Registration, current.RegisteredAt = awconfig.IDRequestImported, "registered", registeredAt
		return store.Put(current)
	}); err != nil {
		return idParentImportOutput{}, err
	}
	return idParentImportOutput{RequestID: requestID, ID: r.id, Registration: "registered", RegisteredAt: registeredAt}, nil
}

// currentOutstanding is the request's record under the lock, still
// outstanding for the same request, in a home that still holds the selected
// identity, with no other response recorded.
func currentOutstanding(r *requester, store awconfig.IDRequestFileStore, outgoing *awconfig.IDOutgoingRequest, raw []byte) (*awconfig.IDOutgoingRequest, error) {
	if err := r.unchanged(); err != nil {
		return nil, err
	}
	current, err := store.Request(outgoing.RequestID)
	if err != nil {
		return nil, err
	}
	if current == nil || current.Request != outgoing.Request || current.State != awconfig.IDRequestOutstanding ||
		(current.Response != "" && current.Response != string(raw)) {
		return nil, &awid.IDCertificateError{Code: "request_binding_mismatch"}
	}
	return current, nil
}

// readBackRegisteredLeaf holds when the registry's current head for the
// subject, read fresh at registryURL, verifies as this subject and key under
// the requested parent, and its current certificate is the issued leaf.
func readBackRegisteredLeaf(ctx context.Context, r *requester, request awid.IDCertificateRequestView, chain map[string]any, registryURL string) error {
	certificates, _ := chain["certificates"].([]any)
	if len(certificates) == 0 {
		return errors.New("the issued chain is empty")
	}
	signed, _ := certificates[len(certificates)-1].(map[string]any)
	leaf, _ := signed["certificate"].(map[string]any)
	if leaf == nil || leaf["id"] != r.id || !reflect.DeepEqual(leaf["parent"], request.Parent().Fields()) {
		return errors.New("the issued leaf is not this subject's under the requested parent")
	}
	issued, err := awid.IDCertificateID(leaf)
	if err != nil {
		return err
	}
	status, err := pinnedStatus(ctx, r.resolver, r.domain, registryURL)
	if err != nil {
		return err
	}
	subject := awid.IDChainSubject{ID: r.id, DIDKey: r.didKey}
	evidence := status.IDChainEvidence(ctx, chain, subject, r.domain)
	verdict := awid.VerifyIDChain(chain, subject, evidence, r.domain)
	if verdict.IdentityValid == nil || !*verdict.IdentityValid {
		return fmt.Errorf("the registered certificate of %s does not verify: %s", r.id, verdict.Reason)
	}
	head, err := awid.RegisteredIDHead(evidence, r.domain, r.id)
	if err != nil {
		return fmt.Errorf("read back the registered certificate of %s: %w", r.id, err)
	}
	if head != issued {
		return fmt.Errorf("the registry's current certificate for %s is %s, not the issued %s", r.id, head, issued)
	}
	return nil
}
