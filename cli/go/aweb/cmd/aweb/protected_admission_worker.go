package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/registrysel"
	"github.com/spf13/cobra"
)

// The protected holder starts this worker with private stdin/stdout pipes.
// Only the holder can satisfy the typed calls on those pipes.
func newProtectedAdmissionWorker() *cobra.Command {
	var root, teamID, teamKey, pin, serviceBase string
	cmd := &cobra.Command{
		Use:    "protected-admission-worker",
		Hidden: true,
		Args:   cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if !filepath.IsAbs(root) {
				return fmt.Errorf("protected admission state must have an absolute path")
			}
			base, origin, err := awid.CanonicalTeamServerURL(serviceBase)
			if err != nil {
				return err
			}
			worker := protectedAdmission{
				held:     heldTeam{home: root, id: teamID, didKey: teamKey, registryURL: pin},
				service:  heldService{base: base, origin: origin},
				bridge:   newProtectedAdmissionBridge(cmd.Context(), cmd.OutOrStdout(), os.Stdin),
				resolver: net.DefaultResolver,
			}
			return worker.run(cmd.Context(), func(err error) { fmt.Fprintln(cmd.ErrOrStderr(), err) })
		},
	}
	cmd.Flags().StringVar(&root, "state", "", "Private admission journal")
	cmd.Flags().StringVar(&teamID, "team-id", "", "Exact team")
	cmd.Flags().StringVar(&teamKey, "controller", "", "Current team key")
	cmd.Flags().StringVar(&pin, "registry-origin", "", "Pinned registry")
	cmd.Flags().StringVar(&serviceBase, "service-base", "", "Pinned service")
	return cmd
}

type protectedAdmission struct {
	held     heldTeam
	service  heldService
	bridge   *protectedAdmissionBridge
	resolver awid.TXTResolver
}

func (p protectedAdmission) run(ctx context.Context, log func(error)) error {
	domain, name, err := awid.ParseTeamID(p.held.id)
	if err != nil {
		return err
	}
	if _, err := awid.ExtractPublicKey(p.held.didKey); err != nil {
		return err
	}
	lock, err := awconfig.TryLockExclusive(filepath.Join(p.held.home, "worker.lock"))
	if err != nil {
		return fmt.Errorf("lock protected admission worker: %w", err)
	}
	defer lock.Close()
	var pause holderPause
	for {
		began := time.Now()
		if err := p.poll(ctx, domain, name, log); err == nil {
			pause = holderPause{until: began.Add(keyHolderAsks)}
		} else {
			select {
			case <-p.bridge.closed:
				return p.bridge.err
			default:
			}
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrClosedPipe) || errors.Is(err, syscall.EPIPE) {
				return err
			}
			log(err)
			pause = pause.longer()
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Until(pause.until)):
		}
	}
}

func (p protectedAdmission) verifyService(ctx context.Context, domain, name string) error {
	if _, err := registrysel.CheckPin(ctx, p.resolver, domain, p.held.registryURL); err != nil {
		return err
	}
	verified, err := readTeamServerWith(ctx, p.resolver, p.held.registryURL, domain, name, p.held.id,
		func(ctx context.Context, _ *awid.RegistryClient, _ string) (*awid.RegistryTeam, error) {
			var team awid.RegistryTeam
			err := p.bridge.call(ctx, "team_read", nil, &team)
			if err == nil && team.TeamDIDKey != p.held.didKey {
				err = fmt.Errorf("protected admission controller is no longer current for %s", p.held.id)
			}
			return &team, err
		})
	if err != nil {
		return err
	}
	base, _, err := awid.CanonicalTeamServerURL(verified.ServerURL)
	if err != nil || base != p.service.base {
		return fmt.Errorf("protected admission service no longer matches the signed team route for %s", p.held.id)
	}
	return nil
}

func (p protectedAdmission) poll(ctx context.Context, domain, name string, log func(error)) error {
	if err := p.verifyService(ctx, domain, name); err != nil {
		return err
	}
	waiting, err := p.queue(ctx)
	if err != nil {
		return err
	}
	for _, signed := range waiting {
		if err := p.verifyService(ctx, domain, name); err != nil {
			return err
		}
		answer, err := p.decide(ctx, signed)
		if err != nil {
			log(err)
			continue
		}
		if _, err := p.queue(ctx, answer); err != nil {
			return err
		}
	}
	return nil
}

func (p protectedAdmission) queue(ctx context.Context, answers ...signedAnswer) ([]string, error) {
	var listed struct {
		Statement string
		Signature string
	}
	if err := p.bridge.call(ctx, "admission_list", nil, &listed); err != nil {
		return nil, err
	}
	body, err := signedHolderQueue(listed.Statement, listed.Signature, answers)
	if err != nil {
		return nil, err
	}
	if len(answers) > 0 {
		return nil, postHolderAnswer(ctx, p.service, body)
	}
	return postHolderQueue(ctx, p.service, body)
}

func (p protectedAdmission) decide(ctx context.Context, signed string) (signedAnswer, error) {
	var result teamAdmissionAnswer
	var requester string
	var err error
	if asksToLeave([]byte(signed)) {
		var leave *agentLeaveRequest
		leave, err = readTeamLeaveRequest([]byte(signed))
		if err == nil {
			err = p.held.mustBe(leave.team, leave.teamDIDKey)
		}
		if err == nil {
			err = requestLive(leave.ends)
		}
		if err == nil {
			base, _, routeErr := awid.CanonicalTeamServerURL(leave.team.APIBase)
			if routeErr != nil || base != p.service.base {
				return signedAnswer{}, seatBindingMismatch("the leave names another team service")
			}
			var cancel context.CancelFunc
			ctx, cancel = context.WithDeadline(ctx, leave.ends)
			defer cancel()
			requester = leave.cert.MemberDIDKey
			header, encodeErr := awid.EncodeTeamCertificateHeader(leave.cert)
			if encodeErr != nil {
				return signedAnswer{}, encodeErr
			}
			err = p.bridge.call(ctx, "certificate_revoke", map[string]string{"certificate": header}, nil)
		}
	} else {
		var request *teamAdmissionRequest
		request, err = readTeamAdmissionRequest([]byte(signed))
		if err == nil {
			base, _, routeErr := awid.CanonicalTeamServerURL(request.effect.binding.Team.APIBase)
			if routeErr != nil || base != p.service.base {
				return signedAnswer{}, seatBindingMismatch("the admission names another team service")
			}
			var cancel context.CancelFunc
			ctx, cancel = context.WithDeadline(ctx, request.ends)
			defer cancel()
			requester = request.effect.binding.Issuer.DIDKey
			result, err = answerTeamAdmissionWith(ctx, p.held, request, p.resolver, p.keeper())
		}
	}
	if err != nil {
		return signedAnswer{}, err
	}
	text, err := encodeHolderAnswer(p.held.id, p.service.origin, signed, result)
	if err != nil {
		return signedAnswer{}, err
	}
	var answer signedAnswer
	err = p.bridge.call(ctx, "admission_answer", map[string]string{"answer": text, "requester": requester}, &answer)
	return answer, err
}

func (p protectedAdmission) keeper() admissionKeeper {
	return admissionKeeper{
		root: p.held.home, admissible: handedOffAdmissible,
		issuer: func(ctx context.Context, b seatBinding, key string, resolver awid.TXTResolver) (teamMembershipIssuer, func(), error) {
			if err := p.held.mustBe(b.Team, key); err != nil {
				return teamMembershipIssuer{}, nil, err
			}
			registry, err := currentCertificateRegistry(ctx, resolver, b.Team.Namespace, p.held.registryURL)
			if err != nil {
				return teamMembershipIssuer{}, nil, err
			}
			issuer := teamMembershipIssuer{
				TeamID: p.held.id, RegistryURL: p.held.registryURL, Registry: registry,
				signMember: func(member awid.TeamCertificateFields) (*awid.TeamCertificate, error) {
					var reply struct {
						EncodedCertificate string `json:"encoded_certificate"`
					}
					if err := p.bridge.call(ctx, "certificate_issue", map[string]string{"member_did_key": member.MemberDIDKey, "alias": member.Alias}, &reply); err != nil {
						return nil, err
					}
					cert, err := awid.DecodeTeamCertificateHeader(reply.EncodedCertificate)
					if err != nil {
						return nil, err
					}
					if cert.Team != p.held.id || cert.MemberDIDKey != member.MemberDIDKey || cert.Alias != member.Alias || cert.IdentityScope != awid.IdentityModeLocal {
						return nil, seatBindingMismatch("the protected holder returned another certificate")
					}
					return cert, awid.CheckDecodedTeamCertificate(cert, p.held.didKey)
				},
				registerMember: func(ctx context.Context, cert *awid.TeamCertificate) error {
					header, err := awid.EncodeTeamCertificateHeader(cert)
					if err != nil {
						return err
					}
					return p.bridge.call(ctx, "certificate_register", map[string]string{"encoded_certificate": header}, nil)
				},
				listMembers: func(ctx context.Context) ([]awid.RegistryCertificate, error) {
					var members []awid.RegistryCertificate
					err := p.bridge.call(ctx, "certificate_list", nil, &members)
					return members, err
				},
			}
			return issuer, func() {}, nil
		},
		signing:    func(_ seatBinding, _ teamMembershipIssuer, keep func() error) error { return keep() },
		registered: func(record *admissionRecord) error { return markKeptRegistered(p.held.home, record) },
		recovered:  func(_ context.Context, record *admissionRecord) error { return markKeptRegistered(p.held.home, record) },
	}
}
