package wake

import (
	"regexp"
	"strings"
	"testing"
)

// The embedded channel-core build is the clean client's (aweb-cli.md §3): every
// resolver it creates passes defaultRegistryURL: null, so a missing _awid record
// or an omitted registry= names no registry and the former default is refused.
// channel-core's tests hold the rule's behaviour; the bundle freshness check
// holds this bundle to its entry and channel-core source.
func TestTheEmbeddedChannelBuildHasNoDefaultRegistry(t *testing.T) {
	raw, err := channelCoreRunnerFS.ReadFile("channel_core_runner_bundle.mjs")
	if err != nil {
		t.Fatal(err)
	}
	bundle := string(raw)
	calls := regexp.MustCompile(`(?m)^.*\bcreateRegistryResolver\(.*$`).FindAllString(bundle, -1)
	resolvers := 0
	for _, line := range calls {
		if strings.Contains(line, "function createRegistryResolver(") {
			continue
		}
		resolvers++
		if !strings.Contains(line, "createRegistryResolver({ ...config, defaultRegistryURL: null })") {
			t.Errorf("a resolver is created with the default registry: %s", strings.TrimSpace(line))
		}
	}
	if resolvers == 0 {
		t.Fatal("the bundle creates no registry resolver")
	}
	if !strings.Contains(bundle, "function selectedRegistryAuthority(") {
		t.Error("the bundle does not carry the clean client's registry rule")
	}
}
