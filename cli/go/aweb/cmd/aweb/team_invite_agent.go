package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/agentinvitation"
	"github.com/awebai/aw/aweb/internal/atomicfile"
	"github.com/awebai/aw/aweb/internal/idexchange"
	"github.com/awebai/aw/aweb/internal/registrysel"
	"github.com/spf13/cobra"
)

// agentInviteRequest is a hosted team's invitation for one agent: the
// subject is prepared from the agent's request and its issuer's response,
// the files of the exchange that issued it, and the invitation is minted by
// a person who is a member of Team at Service. Out is where the token goes.
type agentInviteRequest struct {
	Team, Service, Name, Request, Response, Out string
}

type agentInviteOutput struct {
	Status         string `json:"status"`
	InviteID       string `json:"invite_id"`
	TeamID         string `json:"team_id"`
	SubjectID      string `json:"subject_id"`
	AliasHint      string `json:"alias_hint,omitempty"`
	ExpiresAt      string `json:"expires_at"`
	InvitationFile string `json:"invitation_file"`
}

func newTeamInviteAgentCmd() *cobra.Command {
	var req agentInviteRequest
	var human, humanDomain, ownerAct string
	cmd := &cobra.Command{
		Use:   "invite-agent",
		Short: "Mint a hosted team's invitation for one agent you issued",
		Long: "Mint a hosted team's invitation for one agent you issued.\n\n" +
			"The agent is named by the request it made for its certificate (--request) and\n" +
			"its issuer's response (--response). You mint as the person --human and\n" +
			"--human-domain select, a member of --team (its canonical ID), signing with that\n" +
			"membership at the team's service (--service, its API base). The invitation is\n" +
			"written to --out at mode 0600 and never printed; the agent accepts it with\n" +
			"`aweb id team accept-invitation`.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			req.Team = selectedTeam(cmd)
			if cmd.Flags().Changed("owner-act") {
				for _, flag := range []string{"human", "human-domain", "request", "response", "name"} {
					if cmd.Flags().Changed(flag) {
						return usage("--owner-act does not take --%s: the invitation is the one the service gave with the act", flag)
					}
				}
				acts, err := machineActsOfThisMachine(teamServiceResolver)
				if err != nil {
					return err
				}
				out, err := acts.handedInvitation(cmd.Context(), ownerAct, req.Team, req.Service, req.Out)
				if err != nil {
					return err
				}
				return printOutput(cmd, out, formatAgentInvite)
			}
			p, err := selectPerson(cmd, human, humanDomain)
			if err != nil {
				return err
			}
			if err := personAtTerminal(p); err != nil {
				return err
			}
			out, err := executeAgentInvite(cmd.Context(), p, req, teamServiceResolver)
			if err != nil {
				return err
			}
			return printOutput(cmd, out, formatAgentInvite)
		},
	}
	cmd.Flags().StringVar(&req.Service, "service", "", "The hosted service's API base")
	cmd.Flags().StringVar(&req.Request, "request", "", "The agent's certificate request file")
	cmd.Flags().StringVar(&req.Response, "response", "", "Its issuer's response file")
	cmd.Flags().StringVar(&req.Out, "out", "", "The new file the invitation is written to")
	cmd.Flags().StringVar(&req.Name, "name", "", "Fix the agent's name in the team")
	cmd.Flags().StringVar(&ownerAct, "owner-act", "", "In place of minting: write the invitation the service gave with the act this machine handed to the start")
	addPersonFlags(cmd, &human, &humanDomain, "Invite")
	return cmd
}

// executeAgentInvite mints req's invitation for one agent at a hosted team's
// service as the person p, a member of the team. The agent is the subject
// its request and its issuer's response prepare. The mint is signed once, through p's custody,
// with p's membership of the team (its certificate and p's chain), after
// checking that the team's server record names exactly the service. The
// answer must be the invitation of exactly that agent, its creator and
// issuer domain, to that team at that service. The token is written to a
// new file at req.Out, mode 0600, and never printed. Nothing is retried. For
// a person whose key their service holds, the service signs the mint
// (heldAgentInvite).
func executeAgentInvite(ctx context.Context, p *personSelection, req agentInviteRequest, resolver awid.TXTResolver) (agentInviteOutput, error) {
	var none agentInviteOutput
	m, err := checkAgentMint(req)
	if err != nil {
		return none, err
	}
	defer m.file.discard()
	return byCustody(ctx, p, resolver, func(held servedPerson) (agentInviteOutput, error) {
		return heldAgentInvite(ctx, held.signIn, held.selection, m, resolver)
	}, func() (agentInviteOutput, error) {
		return ownAgentInvite(ctx, p, m, resolver)
	})
}

// personAtTeamService is the client of the person p, with the key on this
// computer, for one request to the service base of teamID, a team they are a
// member of: it signs as them, with their certificate and chain, after
// checking that the team's server record names exactly that service. The
// person reads operation. done ends their signing session.
func personAtTeamService(ctx context.Context, p *personSelection, teamID, base, operation string, resolver awid.TXTResolver) (client *awid.Client, done func(), err error) {
	custody, err := openPersonCustody(ctx, p)
	if err != nil {
		return nil, nil, err
	}
	done = custody.close
	defer func() {
		if err != nil {
			done()
		}
	}()
	personDomain := awconfig.NormalizeDomain(p.Domain)
	selected, err := loadHumanParent(personDomain, strings.TrimSpace(p.ID))
	if err != nil {
		return nil, nil, err
	}
	membership, err := readPersonMembership(selected, teamID)
	if err != nil {
		return nil, nil, err
	}
	if membership.awebURL != "" && membership.awebURL != base {
		return nil, nil, fmt.Errorf("human %s's membership of %s records another service; a membership is bound to one service", selected.record.StableID, membership.teamID)
	}
	if _, err := registrysel.CheckPin(ctx, resolver, membership.domain, membership.pin); err != nil {
		return nil, nil, err
	}
	session, err := custody.session(p, selected)
	if err != nil {
		return nil, nil, err
	}
	done = func() { session.close(); custody.close() }
	session.operation = operation + " at " + base + " as " + membership.cert.Alias
	session.watchSignals()
	sign := personSigner(session, personDomain, selected)
	if _, err := verifyTeamServerRead(ctx, resolver, membership.pin, membership.domain, membership.team, membership.teamID, base, personTeamRead(membership, selected.record.DIDKey, sign)); err != nil {
		return nil, nil, err
	}
	if client, err = awid.NewWithInteractiveSigner(base, selected.record.DIDKey, membership.cert, sign); err != nil {
		return nil, nil, err
	}
	if err := client.SetIDChain(selected.chain); err != nil {
		return nil, nil, err
	}
	client.SetHTTPClient(&http.Client{Timeout: 30 * time.Second, Transport: awid.NewAPITransport()})
	return client, done, nil
}

// ownAgentInvite is executeAgentInvite with the key on this computer.
func ownAgentInvite(ctx context.Context, p *personSelection, m *agentMint, resolver awid.TXTResolver) (agentInviteOutput, error) {
	var none agentInviteOutput
	subject := m.prepared.Subject()
	client, done, err := personAtTeamService(ctx, p, m.teamID, m.base, "invite agent "+subject.ID+" to "+m.teamID, resolver)
	if err != nil {
		return none, err
	}
	defer done()
	answer, err := client.PostAgentInvitation(ctx, awid.AgentInvitationMint, m.request.Body())
	if err != nil {
		return none, fmt.Errorf("the agent invitation's mint has no confirmed result, and the service cannot give its token again; have an operator of %s check for an outstanding invitation of %s before minting another: %w", m.base, subject.ID, err)
	}
	reply, err := awid.DecodeAgentInvitationResponse(awid.AgentInvitationMint, answer.StatusCode(), answer.Body())
	if err != nil {
		return none, refuse("invitation_answer_invalid", "the service's answer is not an agent invitation this client knows; nothing was written")
	}
	fields := reply.Fields()
	if reply.Kind() == awid.AgentInvitationReplyCodeOnly {
		if text := serviceRefusalText(answer.Body()); text != "" {
			return none, refuse(fields.Code, "%s", text)
		}
		return none, refuse(fields.Code, "the service refused the agent invitation (HTTP %d)", fields.HTTPStatus)
	}
	return m.commit(reply)
}

// agentMint is a checked `team invite-agent`: the team and the service the
// invitation is for, the name it fixes, the agent its request and response
// files prepare, the mint's request, and the new file its token goes to.
type agentMint struct {
	teamID, domain, team, base, name, out string
	prepared                              idexchange.AdmissionSubject
	request                               agentinvitation.Request
	file                                  *invitationFile
}

// checkAgentMint checks req and readies the invitation's file, which the
// caller discards. Nothing has reached a registry or a service.
func checkAgentMint(req agentInviteRequest) (*agentMint, error) {
	m := &agentMint{teamID: strings.TrimSpace(req.Team), name: strings.TrimSpace(req.Name), out: strings.TrimSpace(req.Out)}
	var err error
	if m.domain, m.team, err = awid.ParseTeamID(m.teamID); err != nil || awid.BuildTeamID(m.domain, m.team) != m.teamID {
		return nil, usage("--team must be a canonical team ID, name:domain")
	}
	if m.out == "" {
		return nil, usage("--out is required: the new file the invitation is written to")
	}
	if m.base, err = checkServiceBase(req.Service); err != nil {
		return nil, err
	}
	// The token can be given only once, so its file is ready before the mint.
	if m.file, err = prepareInvitationFile(m.out); err != nil {
		return nil, err
	}
	if m.prepared, err = preparedAgent(req.Request, req.Response); err != nil {
		m.file.discard()
		return nil, err
	}
	if m.request, err = agentinvitation.BuildMint(m.prepared, agentinvitation.MintOptions{AliasHint: req.Name}); err != nil {
		m.file.discard()
		return nil, usage("%v", err)
	}
	return m, nil
}

// commit writes the token of reply, a mint's answer, to m's file once it is
// the invitation of exactly m's agent, its creator and issuer domain, to
// the team at the service, under the name m fixes.
func (m *agentMint) commit(reply awid.AgentInvitationReply) (agentInviteOutput, error) {
	var none agentInviteOutput
	subject := m.prepared.Subject()
	token, ok := reply.MintToken()
	c := reply.Fields().Commitment
	if !ok || c.TeamID != m.teamID || c.ServerURL != m.base || c.SubjectID != subject.ID || c.SubjectDIDKey != subject.DIDKey ||
		c.CreatorID != m.prepared.Creator() || c.SubjectIssuerDomain != m.prepared.Domain() || !token.MatchesService(m.base) {
		return none, refuse("invitation_answer_invalid", "the service's answer is not an invitation of agent %s to %s at %s; nothing was written", subject.ID, m.teamID, m.base)
	}
	if (m.name == "") != c.AliasHint.Null || (m.name != "" && c.AliasHint.Value != m.name) {
		return none, refuse("invitation_answer_invalid", "the service's invitation does not carry the name you fixed; nothing was written")
	}
	if err := m.file.commit(token.Encoded()); err != nil {
		return none, err
	}
	result := agentInviteOutput{Status: "invited", InviteID: c.InviteID, TeamID: c.TeamID, SubjectID: c.SubjectID, ExpiresAt: c.ExpiresAt, InvitationFile: m.out}
	if !c.AliasHint.Null {
		result.AliasHint = c.AliasHint.Value
	}
	return result, nil
}

// preparedAgent is the agent the request and response files name, issued by
// the request's parent. The service checks that it is current.
func preparedAgent(requestFile, responseFile string) (idexchange.AdmissionSubject, error) {
	var none idexchange.AdmissionSubject
	read := func(flag, path string) ([]byte, error) {
		if strings.TrimSpace(path) == "" {
			return nil, usage("--%s is required", flag)
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, usage("--%s: %v", flag, err)
		}
		if len(raw) > awid.MaxResponseSize {
			return nil, usage("--%s is larger than an exchange file", flag)
		}
		return raw, nil
	}
	requestRaw, err := read("request", requestFile)
	if err != nil {
		return none, err
	}
	responseRaw, err := read("response", responseFile)
	if err != nil {
		return none, err
	}
	request, err := awid.DecodeIDCertificateRequest(requestRaw)
	if err != nil {
		return none, usage("--request: %v", err)
	}
	prepared, err := idexchange.OfferedAdmissionSubject(requestRaw, responseRaw, request.Parent().ID())
	if err != nil {
		return none, fmt.Errorf("the request and response do not name an agent issued by %s: %w", request.Parent().ID(), err)
	}
	return prepared, nil
}

// invitationFile is the new file an invitation token goes to, prepared
// before the mint: a mode 0600 file under a temporary name in the target
// directory, which commit fills and links into place.
type invitationFile struct {
	path, temp string
	handle     *os.File
	kept       bool
}

// prepareInvitationFile refuses, before anything is minted, a path that
// exists or whose directory cannot take the file.
func prepareInvitationFile(path string) (*invitationFile, error) {
	if _, err := os.Lstat(path); err == nil {
		return nil, usage("refusing to overwrite %s", path)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, usage("--out %s: %v", path, err)
	}
	handle, err := os.CreateTemp(filepath.Dir(path), ".invitation-*")
	if err != nil {
		return nil, usage("--out %s cannot be written: %v", path, err)
	}
	if err := handle.Chmod(0o600); err != nil {
		handle.Close()
		os.Remove(handle.Name())
		return nil, usage("--out %s cannot be written at mode 0600: %v", path, err)
	}
	return &invitationFile{path: path, temp: handle.Name(), handle: handle}, nil
}

// commit writes token, syncs it and links it into place, so the file
// appears whole and an existing one is never replaced. It runs after the
// mint, so a token it cannot put in place stays in the temporary file, its
// only copy, which the error names.
func (f *invitationFile) commit(token string) error {
	kept := func(err error) error {
		f.kept = true
		return fmt.Errorf("the invitation was minted but could not be put in %s, and the service cannot give it again; what was written is in %s (mode 0600): %w", f.path, f.temp, err)
	}
	if _, err := f.handle.WriteString(token + "\n"); err != nil {
		return kept(err)
	}
	if err := f.handle.Sync(); err != nil {
		return kept(err)
	}
	err := f.handle.Close()
	f.handle = nil
	if err != nil {
		return kept(err)
	}
	if err := os.Link(f.temp, f.path); err != nil {
		return kept(err)
	}
	f.kept = true
	if err := os.Remove(f.temp); err != nil {
		return err
	}
	return atomicfile.SyncDir(filepath.Dir(f.path))
}

// discard removes the temporary file unless commit kept it.
func (f *invitationFile) discard() {
	if f.handle != nil {
		f.handle.Close()
	}
	if !f.kept {
		os.Remove(f.temp)
	}
}

func formatAgentInvite(v any) string {
	out := v.(agentInviteOutput)
	var b strings.Builder
	fmt.Fprintf(&b, "Invited agent %s to %s (until %s)\n", out.SubjectID, out.TeamID, out.ExpiresAt)
	if out.AliasHint != "" {
		fmt.Fprintf(&b, "  name in the team: %s\n", out.AliasHint)
	}
	fmt.Fprintf(&b, "The invitation is in %s; the agent accepts it with `aweb id team accept-invitation`.\n", out.InvitationFile)
	return b.String()
}
