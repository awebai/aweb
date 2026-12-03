package main

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/registrysel"
)

// executePersonImport is aw's executeIDParentImport (cmd/aw/id_parent.go:
// 430-545 at 81d110e41c) for a person prepared on this machine, importing
// the certificate their namespace root issued and registering it with their
// own key. It carries no adoption (:452-462, :494-496) and no --no-register
// (:512). It differs from aw where the clean client does:
//   - the registry is chosen by personImportRegistry and status is read
//     through pinnedStatus, which refuse the frozen registry and a registry
//     the domain's _awid record contradicts, before any registry request;
//   - the verified import is written under the person's lock after the
//     recheck that the person is unchanged, and the registry it chose is
//     pinned in the still-prepared record there, before the first registry
//     write, as aw's root path pins it before registering (cmd/aw/
//     id_human.go:171-207, 329-366); a retry registers only there;
//   - after the receipt is recorded and before the record is finished
//     (:532-542), a stop leaves the person prepared and import fails; run
//     again, it finishes the record from the receipt, with nothing signed
//     or registered again.
func executePersonImport(ctx context.Context, raw []byte, in idParentImportInput) (idParentImportOutput, error) {
	response, err := awid.DecodeIDCertificateResponse(raw)
	if err != nil {
		return idParentImportOutput{}, err
	}
	requestID := response.RequestID()
	r, err := selectPersonRequester(in.Person, in.Domain, in.Resolver)
	if err != nil {
		return idParentImportOutput{}, err
	}
	defer r.close()
	store := r.requests()
	outgoing, err := store.Request(requestID)
	if err != nil {
		return idParentImportOutput{}, err
	}
	if outgoing == nil {
		return idParentImportOutput{}, &awid.IDCertificateError{Code: "request_binding_mismatch"}
	}
	registryURL, err := personImportRegistry(ctx, r, in.Registry)
	if err != nil {
		return idParentImportOutput{}, err
	}
	status, err := pinnedStatus(ctx, r.resolver, r.domain, registryURL)
	if err != nil {
		return idParentImportOutput{}, err
	}

	chain := response.Chain().Bundle()
	if outgoing.Response != "" && outgoing.Response != string(raw) {
		return idParentImportOutput{}, &awid.IDCertificateError{Code: "request_binding_mismatch"}
	}
	if outgoing.State == awconfig.IDRequestOutstanding {
		signed, err := awid.DecodeIDCertificateRequest([]byte(outgoing.Request))
		if err != nil {
			return idParentImportOutput{}, err
		}
		subject := awid.IDChainSubject{ID: r.id, DIDKey: r.didKey}
		evidence := status.IDChainEvidence(ctx, chain, subject, r.domain)
		imported, err := awid.ImportIDCertificateResponse(signed.Signed(), raw, evidence, r.domain)
		if err != nil {
			return idParentImportOutput{}, err
		}
		if err := r.lock(func() error {
			current, err := currentPersonRequest(r, store, outgoing, raw)
			if err != nil {
				return err
			}
			// aw's validateParentReplacement (:549-564) for a request that
			// replaces nothing: no chain is installed, or this one is, from
			// an install interrupted before the request was saved.
			installed, err := awconfig.LoadInstalledIDChain(r.dir)
			if err != nil {
				return err
			}
			if installed != nil && !reflect.DeepEqual(installed.Bundle, imported.Chain) {
				return &awid.IDCertificateError{Code: "request_binding_mismatch"}
			}
			if strings.TrimSpace(r.prepared.record.RegistryURL) == "" {
				pinned := *r.prepared.record
				pinned.RegistryURL = registryURL
				if err := awconfig.SaveHumanRecord(&pinned); err != nil {
					return err
				}
			}
			if err := installChain(r.dir, requestID, raw, imported.Chain); err != nil {
				return err
			}
			current.State, current.Response = awconfig.IDRequestImported, string(raw)
			if imported.RegistrationPending {
				current.Registration = "pending"
			}
			if err := store.Put(current); err != nil {
				return err
			}
			*outgoing = *current
			return r.reselect()
		}); err != nil {
			return idParentImportOutput{}, err
		}
	} else if outgoing.Response != string(raw) {
		return idParentImportOutput{}, &awid.IDCertificateError{Code: "request_binding_mismatch"}
	}

	out := idParentImportOutput{RequestID: requestID, ID: r.id, Registration: outgoing.Registration, RegisteredAt: outgoing.RegisteredAt}
	if outgoing.Registration == "registered" {
		return out, finishRegisteredPerson(r, registryURL, outgoing.RegisteredAt)
	}
	if outgoing.Registration != "pending" {
		return out, nil
	}
	registry, err := registrysel.Client(r.resolver, registryURL)
	if err != nil {
		return out, err
	}
	err = registry.RegisterIdentitySigned(ctx, registryURL, r.didKey, r.id, r.signer("register its did:aw at "+registryURL))
	var already *awid.AlreadyRegisteredError
	if errors.As(err, &already) && already.ExistingDIDKey == r.didKey {
		err = nil
	}
	if err != nil {
		return out, fmt.Errorf("register %s (run import again to retry): %w", r.id, err)
	}
	invitationID := outgoing.InvitationID
	receipt, err := registry.RegisterIDCertificateAt(ctx, registryURL, chain, r.signer("register its certificate at "+registryURL), nil, &invitationID)
	if err != nil {
		return out, fmt.Errorf("register the certificate of %s (run import again to retry): %w", r.id, err)
	}
	registeredAt, _ := receipt["registered_at"].(string)
	if err := r.lock(func() error {
		current, err := currentPersonRequest(r, store, outgoing, raw)
		if err != nil {
			return err
		}
		if current.State != awconfig.IDRequestImported || current.Registration != "pending" {
			return &awid.IDCertificateError{Code: "request_binding_mismatch"}
		}
		current.Registration, current.RegisteredAt = "registered", registeredAt
		return store.Put(current)
	}); err != nil {
		return out, err
	}
	out.Registration, out.RegisteredAt = "registered", registeredAt
	return out, finishRegisteredPerson(r, registryURL, registeredAt)
}

// personImportRegistry is the registry a person's import registers at: aw's
// rule (cmd/aw/id_human.go:243-249) through the clean client's
// registrysel.DomainRegistry. It is the registry the domain's _awid record
// names; when the record names none, the registry the person's import
// already pinned, or else --registry. A --registry other than the pin, or a
// pin or --registry the record contradicts, is refused before any registry
// request, and so is the frozen registry.
func personImportRegistry(ctx context.Context, r *requester, flag string) (string, error) {
	pin := strings.TrimSpace(r.prepared.record.RegistryURL)
	if flag = strings.TrimSpace(flag); flag != "" {
		origin, err := awid.CanonicalRegistryServerOrigin(flag)
		if err != nil {
			return "", usage("--registry: %v", err)
		}
		if registrysel.Frozen(origin) {
			return "", usage("--registry names the frozen registry %s, which the clean client never uses", origin)
		}
		if pin != "" && !awid.SameRegistryOrigin(pin, origin) {
			return "", usage("--registry %s is not %s, the registry this person's import chose; nothing was sent", origin, pin)
		}
		flag = origin
	}
	chosen := pin
	if chosen == "" {
		chosen = flag
	}
	registry, err := registrysel.DomainRegistry(ctx, r.resolver, r.domain, chosen)
	var unnamed *awid.RegistryURLRefusal
	if chosen == "" && errors.As(err, &unnamed) {
		return "", usage("--registry is required: the _awid record for %s names no registry", r.domain)
	}
	if err != nil {
		return "", err
	}
	if chosen != "" && !awid.SameRegistryOrigin(chosen, registry) {
		return "", usage("the _awid record for %s names the registry %s, not %s; nothing was sent", r.domain, registry, chosen)
	}
	return registry, nil
}

// currentPersonRequest is the request's record under the person's lock, for
// a person still as selected, with no other response recorded.
func currentPersonRequest(r *requester, store awconfig.IDRequestFileStore, outgoing *awconfig.IDOutgoingRequest, raw []byte) (*awconfig.IDOutgoingRequest, error) {
	if err := r.unchanged(); err != nil {
		return nil, err
	}
	current, err := store.Request(outgoing.RequestID)
	if err != nil {
		return nil, err
	}
	if current == nil || current.Request != outgoing.Request || current.State != outgoing.State ||
		(current.Response != "" && current.Response != string(raw)) {
		return nil, &awid.IDCertificateError{Code: "request_binding_mismatch"}
	}
	return current, nil
}

// finishRegisteredPerson records the person as registered at registryURL
// with the receipt's time, as aw does after the receipt (cmd/aw/
// id_parent.go:537-542), unless the record already says so.
func finishRegisteredPerson(r *requester, registryURL, registeredAt string) error {
	return r.lock(func() error {
		if err := r.unchanged(); err != nil {
			return err
		}
		record := *r.prepared.record
		if record.State == awconfig.HumanRegistered {
			return nil
		}
		if !awid.SameRegistryOrigin(record.RegistryURL, registryURL) {
			return &awid.IDCertificateError{Code: "request_binding_mismatch"}
		}
		record.State, record.RegisteredAt = awconfig.HumanRegistered, registeredAt
		if err := awconfig.SaveHumanRecord(&record); err != nil {
			return err
		}
		return r.reselect()
	})
}

// reselect takes the person's record and chain as this command has just
// written them as the selection later writes recheck against. The caller
// holds the person's lock.
func (r *requester) reselect() error {
	current, err := loadPreparedPerson(r.domain, r.id, r.dir)
	if err != nil {
		return err
	}
	r.prepared = current
	return nil
}
