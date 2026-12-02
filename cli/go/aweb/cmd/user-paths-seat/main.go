// Command user-paths-seat prepares one team member's standing home on the
// user-paths lane's stack, for cases that run the built aweb against it.
//
// It does what aweb cannot yet do itself: register a namespace (publishing its
// _awid TXT record in the stack's zone file), create a team, admit a local
// member, register the team with the service and publish its server record.
// It then writes the member's standing home in aw's own formats. Each step is
// the library call cmd/aweb's tests use, so the home is the one aweb reads.
//
// It is a test tool for that lane only, never a way to make a member home
// outside it. Task aweb-aedb deletes it in the head where aweb id create
// --local and aweb id team create land; the lane then makes members through
// those commands.
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/signaturewire"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/awebai/aw/aweb/internal/standingregistry"
)

type seat struct {
	Home     string `json:"home"`
	Domain   string `json:"domain"`
	TeamID   string `json:"team_id"`
	Alias    string `json:"alias"`
	DID      string `json:"did"`
	Service  string `json:"service"`
	Registry string `json:"registry"`
	// Teammates are further members admitted to the same team, each with
	// its own standing home, for cases between members of one team.
	Teammates []teammate `json:"teammates,omitempty"`
}

type teammate struct {
	Home  string `json:"home"`
	Alias string `json:"alias"`
	DID   string `json:"did"`
}

func main() {
	home := flag.String("home", "", "Directory to create the standing home in")
	zone := flag.String("zone", "", "The stack's DNS zone file")
	registry := flag.String("registry", "", "The stack's AWID origin")
	service := flag.String("service", "", "The stack's aweb server origin")
	alias := flag.String("alias", "seat", "The member's alias")
	teammates := flag.String("teammates", "", "Comma-separated aliases of further members of the same team, each given a home at <home>-<alias>")
	flag.Parse()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	var others []string
	for _, other := range strings.Split(*teammates, ",") {
		if other = strings.TrimSpace(other); other != "" {
			others = append(others, other)
		}
	}
	result, err := prepare(ctx, *home, *zone, *registry, *service, *alias, others)
	if err != nil {
		fmt.Fprintln(os.Stderr, "user-paths-seat:", err)
		os.Exit(1)
	}
	if err := json.NewEncoder(os.Stdout).Encode(result); err != nil {
		os.Exit(1)
	}
}

func prepare(ctx context.Context, home, zone, registryURL, serviceURL, alias string, teammates []string) (seat, error) {
	if home == "" || zone == "" || registryURL == "" || serviceURL == "" {
		return seat{}, fmt.Errorf("--home, --zone, --registry and --service are required")
	}
	suffix := make([]byte, 6)
	if _, err := rand.Read(suffix); err != nil {
		return seat{}, err
	}
	domain := "seat-" + hex.EncodeToString(suffix) + ".test"
	namespaceKey, teamKey, memberKey, err := keys()
	if err != nil {
		return seat{}, err
	}
	if err := publishNamespace(ctx, zone, domain, didOf(namespaceKey), registryURL); err != nil {
		return seat{}, err
	}
	resolver := &awid.NetTXTResolver{}
	client := awid.NewAWIDRegistryClient(nil, resolver)
	if err := client.TrustRegistryOrigin(registryURL); err != nil {
		return seat{}, err
	}
	if _, err := client.RegisterNamespaceAt(ctx, registryURL, domain, didOf(namespaceKey), namespaceKey); err != nil {
		return seat{}, fmt.Errorf("register the namespace: %w", err)
	}
	const team = "crew"
	if _, err := standingregistry.CreateTeam(ctx, resolver, registryURL, domain, team, "Crew", didOf(teamKey), namespaceKey); err != nil {
		return seat{}, fmt.Errorf("create the team: %w", err)
	}
	teamID := awid.BuildTeamID(domain, team)
	cert, err := awid.SignTeamCertificate(teamKey, awid.TeamCertificateFields{
		Team: teamID, MemberDIDKey: didOf(memberKey), Alias: alias, IdentityScope: awid.IdentityModeLocal,
	})
	if err != nil {
		return seat{}, err
	}
	if err := client.RegisterCertificate(ctx, registryURL, domain, team, cert, teamKey); err != nil {
		return seat{}, fmt.Errorf("register the member's certificate: %w", err)
	}
	if err := registerService(ctx, teamKey, teamID, serviceURL); err != nil {
		return seat{}, err
	}
	record := awid.NewTeamServerRecord(teamID, didOf(teamKey), serviceURL, time.Now())
	signature, err := awid.SignTeamServerRecord(teamKey, record)
	if err != nil {
		return seat{}, err
	}
	if _, err := client.PublishTeamServerRecord(ctx, registryURL, domain, team, record, signature); err != nil {
		return seat{}, fmt.Errorf("publish the team server record: %w", err)
	}
	if err := writeHome(home, teamID, alias, registryURL, memberKey, cert); err != nil {
		return seat{}, err
	}
	result := seat{Home: home, Domain: domain, TeamID: teamID, Alias: alias, DID: didOf(memberKey), Service: serviceURL, Registry: registryURL}
	for _, other := range teammates {
		_, key, err := awid.GenerateKeypair()
		if err != nil {
			return seat{}, err
		}
		cert, err := awid.SignTeamCertificate(teamKey, awid.TeamCertificateFields{
			Team: teamID, MemberDIDKey: didOf(key), Alias: other, IdentityScope: awid.IdentityModeLocal,
		})
		if err != nil {
			return seat{}, err
		}
		if err := client.RegisterCertificate(ctx, registryURL, domain, team, cert, teamKey); err != nil {
			return seat{}, fmt.Errorf("register %s's certificate: %w", other, err)
		}
		otherHome := home + "-" + other
		if err := writeHome(otherHome, teamID, other, registryURL, key, cert); err != nil {
			return seat{}, err
		}
		result.Teammates = append(result.Teammates, teammate{Home: otherHome, Alias: other, DID: didOf(key)})
	}
	return result, nil
}

func keys() (ed25519.PrivateKey, ed25519.PrivateKey, ed25519.PrivateKey, error) {
	generated := make([]ed25519.PrivateKey, 3)
	for i := range generated {
		_, key, err := awid.GenerateKeypair()
		if err != nil {
			return nil, nil, nil, err
		}
		generated[i] = key
	}
	return generated[0], generated[1], generated[2], nil
}

func didOf(key ed25519.PrivateKey) string {
	return awid.ComputeDIDKey(key.Public().(ed25519.PublicKey))
}

var serial = regexp.MustCompile(`\((\d+) 1 1 1 1\)`)

// publishNamespace adds the namespace's _awid record to the stack's zone,
// advancing its serial, and waits until DNS answers with it.
func publishNamespace(ctx context.Context, zone, domain, controllerDID, registryURL string) error {
	text, err := os.ReadFile(zone)
	if err != nil {
		return err
	}
	advanced := serial.ReplaceAllStringFunc(string(text), func(match string) string {
		value, _ := strconv.Atoi(serial.FindStringSubmatch(match)[1])
		return fmt.Sprintf("(%d 1 1 1 1)", value+1)
	})
	value := fmt.Sprintf("awid=v1; controller=%s; registry=%s;", controllerDID, registryURL)
	record := fmt.Sprintf("_awid.%s. 1 IN TXT %q\n", domain, value)
	if err := os.WriteFile(zone, []byte(advanced+record), 0o644); err != nil {
		return err
	}
	resolver := &awid.NetTXTResolver{}
	for {
		answers, err := resolver.LookupTXT(ctx, "_awid."+domain)
		if err == nil {
			for _, answer := range answers {
				if strings.Contains(answer, controllerDID) {
					return nil
				}
			}
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("DNS never answered with _awid.%s: %w", domain, ctx.Err())
		case <-time.After(200 * time.Millisecond):
		}
	}
}

// registerService registers the team with the service, signed by the team key.
func registerService(ctx context.Context, teamKey ed25519.PrivateKey, teamID, serviceURL string) error {
	timestamp := time.Now().UTC().Format(time.RFC3339)
	canonical, err := awid.CanonicalJSONValue(map[string]any{
		"operation":    "team_service_register",
		"awid_team_id": teamID,
		"service_url":  serviceURL,
		"dry_run":      false,
		"timestamp":    timestamp,
	})
	if err != nil {
		return err
	}
	body, err := json.Marshal(map[string]any{
		"awid_team_id":         teamID,
		"service_url":          serviceURL,
		"dry_run":              false,
		"timestamp":            timestamp,
		"controller_signature": signaturewire.SignStd(teamKey, []byte(canonical)),
	})
	if err != nil {
		return err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, serviceURL+"/v1/teams/service-register", bytes.NewReader(body))
	if err != nil {
		return err
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		return fmt.Errorf("register the team with the service: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		var detail bytes.Buffer
		_, _ = detail.ReadFrom(response.Body)
		return fmt.Errorf("register the team with the service: %d %s", response.StatusCode, detail.String())
	}
	return nil
}

// writeHome writes an ordinary local seat's standing home in aw's formats:
// its marker, signing key and identity, and its one membership.
func writeHome(root, teamID, alias, registryURL string, key ed25519.PrivateKey, cert *awid.TeamCertificate) error {
	if err := standinghome.WriteMarker(root); err != nil {
		return err
	}
	if err := awid.SaveSigningKey(filepath.Join(root, "signing.key"), key); err != nil {
		return err
	}
	identity := awconfig.WorktreeIdentity{
		DID:           didOf(key),
		Custody:       awid.CustodySelf,
		IdentityScope: awid.IdentityModeLocal,
		CreatedAt:     time.Now().UTC().Format(time.RFC3339),
	}
	if err := awconfig.SaveWorktreeIdentityTo(filepath.Join(root, "identity.yaml"), &identity); err != nil {
		return err
	}
	certPath, err := awconfig.SaveTeamCertificateForTeamToIdentityHome(root, teamID, cert)
	if err != nil {
		return err
	}
	return awconfig.SaveTeamStateToIdentityHome(root, &awconfig.TeamState{
		ActiveTeam: teamID,
		Memberships: []awconfig.TeamMembership{{
			TeamID: teamID, Alias: alias, CertPath: certPath, RegistryURL: registryURL,
			JoinedAt: time.Now().UTC().Format(time.RFC3339),
		}},
	})
}
