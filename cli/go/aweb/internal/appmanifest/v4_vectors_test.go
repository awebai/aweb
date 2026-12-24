package appmanifest

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"reflect"
	"sort"
	"testing"
)

// v4VectorFile is test-vectors/app-manifests/app-manifest-v4-v1.json, the
// identity auth mode's contract shared with naapp-lib (awebai/naapp #159 at
// 33bb80c5, whose loader reads the same bytes).
type v4VectorFile struct {
	Schema        string                     `json:"schema"`
	BaseManifests map[string]json.RawMessage `json:"base_manifests"`
	Cases         []struct {
		Name      string       `json:"name"`
		Base      string       `json:"base"`
		Mutations []v2Mutation `json:"mutations"`
		Expected  struct {
			Accepted           bool                `json:"accepted"`
			Error              *string             `json:"error"`
			InvocationContexts map[string][]string `json:"invocation_contexts"`
		} `json:"expected"`
	} `json:"cases"`
	ProjectionCases []struct {
		Base     string            `json:"base"`
		Expected map[string]string `json:"expected"`
	} `json:"projection_cases"`
	DiscoveryCases []struct {
		Supported []int    `json:"supported"`
		Selected  int      `json:"selected"`
		Tools     []string `json:"tools"`
	} `json:"discovery_cases"`
}

func loadV4Vectors(t *testing.T) v4VectorFile {
	t.Helper()
	var vectors v4VectorFile
	readAppManifestVectors(t, "app-manifest-v4-v1.json", &vectors)
	if vectors.Schema != "aweb.app-manifest.v4.v1" {
		t.Fatalf("schema=%q", vectors.Schema)
	}
	return vectors
}

// effectiveContexts is the resolved manifest's invocation contexts of tool,
// sorted.
func effectiveContexts(resolved *Resolved, tool string) []string {
	contexts := []string{}
	for context, tools := range map[string][]string{
		ContextAgent: resolved.AgentTools, ContextSurface: resolved.SurfaceTools, ContextHook: resolved.HookTools,
	} {
		for _, name := range tools {
			if name == tool {
				contexts = append(contexts, context)
			}
		}
	}
	sort.Strings(contexts)
	return contexts
}

// Each case's canonical mutated manifest is accepted with the given
// effective contexts, or refused with the exact code.
func TestManifestV4Vectors(t *testing.T) {
	vectors := loadV4Vectors(t)
	for _, tc := range vectors.Cases {
		t.Run(tc.Name, func(t *testing.T) {
			base, ok := vectors.BaseManifests[tc.Base]
			if !ok {
				t.Fatalf("unknown base %q", tc.Base)
			}
			resolved, err := Load(mutatedManifest(t, base, tc.Mutations), nil)
			if !tc.Expected.Accepted {
				if tc.Expected.Error == nil {
					t.Fatal("a refused case names no code")
				}
				if err == nil {
					t.Fatalf("loaded; want %s", *tc.Expected.Error)
				}
				if code := ErrorCode(err); code != *tc.Expected.Error {
					t.Fatalf("error code %q want %q (%v)", code, *tc.Expected.Error, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("refused (%s): %v", ErrorCode(err), err)
			}
			for tool, want := range tc.Expected.InvocationContexts {
				sorted := append([]string(nil), want...)
				sort.Strings(sorted)
				if got := effectiveContexts(resolved, tool); !reflect.DeepEqual(got, sorted) {
					t.Fatalf("tool %s contexts %v, want %v", tool, got, sorted)
				}
			}
		})
	}
}

// Discovery over the published variants: a consumer selects the highest
// version it supports, so one without version 4 gets a variant with no
// identity tool. The variants are the projection's exact bytes, served as
// published, under a catalog of their SHA-256.
func TestManifestV4DiscoveryVectors(t *testing.T) {
	vectors := loadV4Vectors(t)
	var projection map[string]string
	for _, p := range vectors.ProjectionCases {
		if p.Base == "v4" {
			projection = p.Expected
		}
	}
	if projection == nil {
		t.Fatal("no projection of base v4")
	}
	var base struct {
		App struct {
			ID     string `json:"id"`
			Origin string `json:"origin"`
		} `json:"app"`
	}
	if err := json.Unmarshal(vectors.BaseManifests["v4"], &base); err != nil {
		t.Fatal(err)
	}
	catalog := catalogDocument{CatalogVersion: 1, AppID: base.App.ID}
	responses := map[string][]byte{}
	for _, version := range []int{2, 3, 4} {
		path := fmt.Sprintf("/manifests/v%d.json", version)
		body, ok := projection[path]
		if !ok {
			t.Fatalf("the projection has no %s", path)
		}
		sum := sha256.Sum256([]byte(body))
		responses[path] = []byte(body)
		catalog.Variants = append(catalog.Variants, catalogVariant{ManifestVersion: version, URL: path, Digest: "sha256:" + hex.EncodeToString(sum[:])})
	}
	catalogBody, err := json.Marshal(catalog)
	if err != nil {
		t.Fatal(err)
	}
	responses[DiscoveryCatalogPath] = catalogBody
	fetch := func(path string, maxBytes int64) (int, []byte, error) {
		body, ok := responses[path]
		if !ok {
			return 404, nil, nil
		}
		if int64(len(body)) > maxBytes {
			return 0, nil, fmt.Errorf("%s exceeds %d bytes", path, maxBytes)
		}
		return 200, body, nil
	}
	for _, tc := range vectors.DiscoveryCases {
		t.Run(fmt.Sprint(tc.Supported), func(t *testing.T) {
			chosen, err := SelectVariant(base.App.Origin, tc.Supported, fetch)
			if err != nil {
				t.Fatalf("refused (%s): %v", ErrorCode(err), err)
			}
			if chosen.ManifestVersion != tc.Selected {
				t.Fatalf("selected version %d, want %d", chosen.ManifestVersion, tc.Selected)
			}
			resolved, err := Load(chosen.Bytes, nil)
			if err != nil {
				t.Fatalf("load the selected variant (%s): %v", ErrorCode(err), err)
			}
			tools := []string{}
			for _, tool := range resolved.Manifest.Tools {
				tools = append(tools, tool.Name)
			}
			if !reflect.DeepEqual(tools, tc.Tools) {
				t.Fatalf("selected variant's tools %v, want %v", tools, tc.Tools)
			}
		})
	}
}

// Every published variant of each projection loads in this reader, and the
// one with owner_acts keeps them from version 3 on.
func TestManifestV4ProjectionVariantsLoad(t *testing.T) {
	vectors := loadV4Vectors(t)
	for _, p := range vectors.ProjectionCases {
		for path, body := range p.Expected {
			t.Run(p.Base+path, func(t *testing.T) {
				resolved, err := Load([]byte(body), nil)
				if err != nil {
					t.Fatalf("load (%s): %v", ErrorCode(err), err)
				}
				if p.Base == "with_owner_acts" && (resolved.ManifestVersion >= 3) != (resolved.OwnerActs != nil) {
					t.Fatalf("version %d owner_acts %+v", resolved.ManifestVersion, resolved.OwnerActs)
				}
			})
		}
	}
}
