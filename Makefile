# Only the internal-network Docker runner clears this prefix. Native suites use
# the proxy; the hard runner instead preserves DNS/connection error semantics.
TEST_EGRESS_RUNNER ?= python3 $(abspath scripts/test-egress/native.py) --
# Parallel server execution is opt-in and needs the owned worker service plan.
SERVER_TEST_WORKERS ?= $(or $(AWEB_SERVER_TEST_WORKERS),0)
SERVER_PYTEST_PARALLEL = $(if $(filter-out 0,$(SERVER_TEST_WORKERS)),-n $(SERVER_TEST_WORKERS) --dist loadscope --max-worker-restart=0,)

.PHONY: help clean test test-shipping production-awid-sync test-server test-awid test-awid-pooler test-key-holder test-mailbox-verifier test-hermes-platform test-hermes-platform-standing test-hermes-platform-source test-cli test-aweb-cli test-cli-auth-v2 test-node-deps test-channel test-channel-standing test-channel-core test-wake-channel-core-bundle test-aweb-channel-stdio-bundle test-aweb-wake-runner-bundle test-channel-core-process-guard test-pi-extension test-pi-standing candidate-gate test-candidate-ledger release-candidate release-publish release test-sot-source-inventories test-vector-provenance test-federation-error-reference regenerate-federation-error-reference test-cli-reference regenerate-cli-reference test-mcp-tools-reference prepare-oats-test-root check-oats-launch-environment-contract check-oats-pi-launch-order test-oats test-oats-proof-helpers test-tmux-guard test-a2a test-e2e test-e2e-controls test-e2e-oss-journey test-federation-harness test-federation-e2e test-federation-authority-e2e test-federation-oss-e2e test-native-federation-e2e test-a2a-gateway-e2e check-a2a-copy-guardrails build \
	freshness check-go-vulnerability-audit check-node-audit test-go-vulnerability-audit \
	awid-prod-verify awid-prod-dump awid-prod-restore awid-prod-migrate \
	check-aw-commit-repo-stamp check-cli-go-tidy check-cli-release-vcs-stamps \
	test-channel-integration \
	sync-doc-copies sync-skill-copies list-awid-site-docs sync-awid-site-docs check-awid-site-docs verify-site deploy-site \
	test-npm-exact-publish test-pypi-exact-publish test-oci-exact-publish \
	_candidate-gate-docker-boundaries _candidate-gate-compose-adoption _candidate-channel-version _candidate-node-deps \
	_candidate-unit-channel _candidate-unit-channel-core _candidate-unit-pi _candidate-oats _candidate-oats-proof-helpers \
	_candidate-artifact-server _candidate-artifact-awid-package _candidate-artifact-awid-image \
	_candidate-artifact-channel _candidate-artifact-pi _candidate-artifact-skills _candidate-artifact-a2a-image

SERVER_VERSION := $(shell sed -n 's/^version = "\(.*\)"/\1/p' server/pyproject.toml | head -n 1)
AWID_VERSION := $(shell sed -n 's/^version = "\(.*\)"/\1/p' awid/pyproject.toml | head -n 1)
CHANNEL_VERSION := $(shell node -p "const v = require('./packages/channel/package.json').version; typeof v === 'string' ? v : ''" 2>/dev/null)
CHANNEL_PLUGIN_VERSION := $(shell node -p "const v = require('./packages/channel/.claude-plugin/plugin.json').version; typeof v === 'string' ? v : ''" 2>/dev/null)
# The gateway is a Go artifact with independent patch history.
A2A_GATEWAY_VERSION ?= $(shell python3 scripts/next_tag_version.py a2a-gw-v)
# OATS seam tests default to an immutable reviewed upstream commit materialized
# under this repository's ignored cache. That makes local and CI runs consume the
# same clean input instead of a colleague's mutable sibling checkout. Deliberate
# early integration remains opt-in: OATS_TEST_ROOT=/path/to/local/oats make test-oats.
OATS_PIN_FILE := $(CURDIR)/oats/upstream-test-pin.json
OATS_PINNED_ROOT := $(CURDIR)/.cache/oats-pinned
OATS_TEST_ROOT ?= $(OATS_PINNED_ROOT)

# Canonical docs generated into the public AWID site before builds/deploys.
# The sync step and publication-context link checks consume the same list.
AWID_SITE_DOC_NAMES := identity-guide.md trust-model.md hosted-global-bootstrap.md
AWID_SITE_DOC_SOURCE_DIR ?= docs
AWID_SITE_DOC_MIRROR_DIR ?= awid/site/static
CODEX_SKILL_COPY_DIR ?= packages/codex-plugin/skills
OATS_TASK_SKILL_COPY_DIR ?= oats/.agents/capabilities/owned/aweb-tasks/skills
AWID_SITE_DOC_MIRRORS := $(addprefix $(AWID_SITE_DOC_MIRROR_DIR)/,$(AWID_SITE_DOC_NAMES))
SITE_DEPLOY_BRANCH ?= deploy-awid-landing

help:
	@echo "Targets:"
	@echo "  build        Build the aw CLI binary"
	@echo "  test         Run all tests (server + CLI + channel + awid)"
	@echo "  test-server  Run server tests"
	@echo "  test-awid    Run awid service tests"
	@echo "  test-key-holder Run the key holder's tests (PostgreSQL and REDIS_URL)"
	@echo "  test-mailbox-verifier Run the mailbox verifier's tests (a local SMTP server; no database)"
	@echo "  test-hermes-platform Run the Hermes plugin's tests on Hermes's own locked environment (release precondition)"
	@echo "  test-hermes-platform-standing Run the standing Hermes plugin's tests on the same environment"
	@echo "  test-cli     Run the Go tests, all but those of cmd/aweb"
	@echo "  test-aweb-cli  Run the tests of cmd/aweb, in parts"
	@echo "  prepare-native-cli-tests  Install the locked native CLI test dependencies"
	@echo "  test-cli-released-home  Verify the prepared released aw against the current home reader"
	@echo "  test-channel Run channel tests"
	@echo "  test-channel-core Run channel-core tests"
	@echo "  test-channel-core-process-guard Run the multi-process DeliveryStore guard (release path)"
	@echo "  test-pi-extension Run pi-extension tests"
	@echo "  test-pi-standing Run the standing Pi edition's tests"
	@echo "  check-aw-frozen Check frozen aw paths in HEAD against the landing base (override with AW_FROZEN_BASE)"
	@echo "  check-custody-companion Build the managed custody companion for native and linux/amd64"
	@echo "  test-sot-source-inventories Verify canonical SOT tables and REST routers against source"
	@echo "  test-vector-provenance Enforce root-only public conformance vectors and consumer paths"
	@echo "  test-federation-error-reference Verify generated stable error/status/retryability reference"
	@echo "  regenerate-federation-error-reference Regenerate the stable federation error reference"
	@echo "  test-cli-reference Verify generated CLI help and root-command completeness"
	@echo "  regenerate-cli-reference Regenerate the CLI reference from live Cobra help"
	@echo "  test-mcp-tools-reference Verify the generated MCP inventory against live registration"
	@echo "  regenerate-mcp-tools-reference Regenerate the MCP inventory from live registration"
	@echo "  prepare-oats-test-root Materialize the clean committed OATS test pin"
	@echo "  check-oats-launch-environment-contract Verify the pinned OATS seam dependency"
	@echo "  check-oats-pi-launch-order Prove pinned Pi command construction; real execution is opt-in"
	@echo "    real execution: OATS_RUN_REAL_PI_LAUNCH_ORDER=1 make test-oats"
	@echo "    opt-in local OATS: make test-oats OATS_TEST_ROOT=/path/to/local/oats"
	@echo "  freshness    Regenerate committed artifacts and fail on drift"
	@echo "  sync-doc-copies Generate Codex/OATS skills and AWID site docs from their sources"
	@echo "  check-node-audit Audit Node dependencies for known vulnerabilities"
	@echo "  check-go-vulnerability-audit Audit Go dependencies (pinned toolchain)"
	@echo "  test-a2a     Run A2A conformance, gateway, AWID lookup, and CLI command gates"
	@echo "  test-oats-proof-helpers Run attached-principal proof filesystem guard tests"
	@echo "  test-tmux-guard Run the tmux guard refusal and PATH-alias regressions"
	@echo "  test-e2e     Run the end-to-end user journey and its mutation guard (requires Docker)"
	@echo "  test-federation-harness Validate the 51-row direct-core historical inventory and mutations"
	@echo "  test-federation-e2e Run the direct/non-ingress historical topology and OSS federation journeys (requires Docker)"
	@echo "  test-a2a-gateway-e2e Run the A2A gateway Docker journey against real aweb+awid"
	@echo "  check-a2a-copy-guardrails Block premature A2A trust/E2EE copy"
	@echo ""
	@echo "  awid-prod-verify    Print awid prod table row counts"
	@echo "  awid-prod-dump      Dump awid prod data to /tmp (--column-inserts)"
	@echo "  awid-prod-restore   Restore a dump into awid prod (DUMP=path)"
	@echo "  awid-prod-migrate   Apply pending migrations to awid prod"
	@echo ""
	@echo "  RELEASING - test locally, then push the exact local tags:"
	@echo "    make release-candidate TAGS='server-vX.Y.Z awid-service-vX.Y.Z ...'"
	@echo "    git push origin refs/tags/<tag> [...]"
	@echo "    make release-publish TAG=<tag>   # runnerless registry publisher"
	@echo "    docs/release.md is the authoritative specification."
	@echo ""
	@echo "  verify-site  Verify the awid.ai Hugo site without deploying"
	@echo "  deploy-site  Advance the verified origin/main commit to $(SITE_DEPLOY_BRANCH)"
	@echo "  release-candidate TAGS='...'          complete missing Docker stages, then create local tags"
	@echo "  release-publish TAG=<tag>             publish one local tag without GitHub Actions"
	@echo "  clean        Remove all build artifacts and caches"

.PHONY: e2e-folio-wakes e2e-folio-wakes-native e2e-tasks-wakes-native
e2e-folio-wakes:
	bash scripts/e2e-folio-wakes.sh

# The same lane with the native aweb client on the normal registry profile.
e2e-folio-wakes-native:
	FOLIO_WAKES_NATIVE_ONLY=1 bash scripts/e2e-folio-wakes.sh

# App-to-harness delivery requires the installed pair on a private systemd
# guest, where the ordinary and permanent agents actually run.
e2e-tasks-wakes-native:
	@test "$$(uname -s)" = Linux
	@: "$${AWEB_PERMANENT_JOURNEY_PAIR:?set the installed pair directory}" \
	   "$${AWEB_PERMANENT_JOURNEY_HOME:?set the guest login home}" \
	   "$${AWEB_PERMANENT_JOURNEY_RECEIPT:?set the receipt path}"
	cd cli/go && go test ./aweb/cmd/aweb -v -count=1 -timeout=15m -run '^TestInstalledPairAgentsWakeByTasks$$'

build: sync-doc-copies
	cd cli/go && $(MAKE) build

# Every check that needs no database, Redis, container, pinned release toolchain
# or live advisory feed: the one list. Run `make -k check-static` before landing;
# .github/workflows/test.yml runs the same target. Add a new such check here.
# It is not an offline target: a check installs its own locked dependencies (uv,
# npm, Go modules, uvx), so a clean machine needs the network the first time.
STATIC_CHECKS := \
	check-custody-companion check-aw-frozen check-product-table-writes \
	test-identity-primitives test-sot-source-inventories test-vector-provenance \
	check-private-boundary check-doc-paths check-doc-links test-changelog-entries \
	test-commit-hook check-aw-commit-repo-stamp check-cli-go-tidy test-python-locks \
	check-generated-copies test-generated-copies _candidate-channel-version \
	test-cli-reference test-mcp-tools-reference test-federation-error-reference \
	check-federation-harness test-hermes-platform-source check-a2a-copy-guardrails \
	test-wake-channel-core-bundle test-aweb-channel-stdio-bundle \
	test-aweb-wake-runner-bundle test-go-vulnerability-audit test-egress-controls \
	test-tmux-guard test-npm-exact-publish test-pypi-exact-publish \
	test-oci-exact-publish check-framework-static

.PHONY: check-static list-static-checks check-doc-paths check-doc-links
check-static: $(STATIC_CHECKS)

list-static-checks:
	@printf '%s\n' $(STATIC_CHECKS)

check-doc-paths:
	scripts/check-doc-paths.sh --self-test
	scripts/check-doc-paths.sh

check-doc-links:
	python3 scripts/check-doc-links.py --self-test
	python3 scripts/check-doc-links.py

# ORDER IS LOAD-BEARING FOR THE FIRST FOUR - do not sort this list.
#
# These cheap committed-source controls run first on every ordinary test run.
# The expensive complete release proof is owned by the clean local-Docker gate.
test: test-egress-controls check-aw-commit-repo-stamp check-cli-go-tidy test-identity-primitives test-scripts test-python-locks test-sot-source-inventories test-vector-provenance test-federation-error-reference test-federation-authority-mutations test-federation-harness test-cli-reference test-mcp-tools-reference test-server test-awid test-key-holder test-mailbox-verifier test-hermes-platform-source test-cli test-aweb-cli test-framework check-framework test-server-wheel test-channel test-channel-standing test-channel-core test-wake-channel-core-bundle test-aweb-channel-stdio-bundle test-aweb-wake-runner-bundle test-pi-extension test-pi-standing test-oats test-oats-proof-helpers test-tmux-guard test-npm-exact-publish test-pypi-exact-publish test-oci-exact-publish test-go-vulnerability-audit

# Discover the host/script controls together, including generators that import
# the server's MCP registration. Use the locked server environment rather than
# whichever Python happens to be installed on the host.
.PHONY: test-scripts
test-scripts:
	PYTHONPYCACHEPREFIX=/tmp/pycache uv run --frozen --project server python -m unittest discover -s scripts -p 'test_*.py' -v
	PYTHONPYCACHEPREFIX=/tmp/pycache uv run --frozen --project server python -m unittest discover -s scripts/test-egress -p 'test_*.py' -v

.PHONY: check-aw-frozen
AW_FROZEN_MODE ?= --frozen-aw-only
check-aw-frozen:
	@scripts/vm-gate/check-landing.sh "$(AW_FROZEN_MODE)" . HEAD $(if $(AW_FROZEN_BASE),"$(AW_FROZEN_BASE)")

# Package configurations own rules; the root owner compares raw findings once.
# AST-only test-state ceiling; no package preparation, services or network.
.PHONY: check-product-table-writes
check-product-table-writes:
	python3 scripts/product_table_writes.py $(PRODUCT_TABLE_WRITE_ARGS)

test-shipping: test-scripts
	$(MAKE) test-vm-gate

.PHONY: test-server-image-build
test-server-image-build:
	AWEB_TEST_SERVER_IMAGE_BUILD=1 python3 scripts/test_server_image_publish.py ServerPlatformBuildTests -v

# Installs merak's root-owned egress helper from this checkout's
# merak_egress.py and checks the installed digest equals the file's. Any change
# to that file needs this reinstall: guest admission requires the two digests
# to match. Asks for the operator's sudo password on merak. The staged copy
# stays at one fixed path on the host and is replaced by the next install.
MERAK ?= merak
.PHONY: merak-egress-install
merak-egress-install:
	@set -eu; want="$$(shasum -a 256 scripts/vm-gate/vm_gate/merak_egress.py | cut -d' ' -f1)"; \
	scp -q scripts/vm-gate/vm_gate/merak_egress.py "$(MERAK):/tmp/aweb-merak-egress-install.py"; \
	ssh -t "$(MERAK)" 'sudo /usr/bin/python3 -I /tmp/aweb-merak-egress-install.py install'; \
	got="$$(ssh "$(MERAK)" sha256sum /usr/local/sbin/aweb-merak-egress | cut -d' ' -f1)"; \
	test "$$got" = "$$want" || { echo "merak's egress helper is $$got, expected $$want" >&2; exit 1; }; \
	echo "merak egress helper installed: $$want"

.PHONY: test-vm-gate
test-vm-gate:
	PYTHONPATH=scripts/vm-gate uv run --no-project --python 3.12 --with-requirements scripts/vm-gate/requirements.txt python -m unittest discover -s scripts/vm-gate/tests -v

# Run before uv-based checks so a cache-path regression cannot hide in setup.
.PHONY: test-uv-cache
test-uv-cache:
	python3 scripts/check_uv_cache.py
	python3 -m unittest discover -s scripts -p "test_uv_cache.py" -v

# AWID metadata is repeated in every committed Python lock that takes the in-repo
# awid (awid and server). Check them all without repair,
# then prove stale and missing dependent-lock entries are rejected.
test-python-locks: test-uv-cache
	bash scripts/check-python-locks.sh
	bash scripts/check-python-locks.sh --self-test

# Canonical implementation SOT inventories are derived from ordered migrations
# and FastAPI mounts. The unit suite includes source-addition and stale-doc
# negative controls so this gate proves it can fail rather than only matching
# today's tree.
.PHONY: test-sot-source-inventories
test-sot-source-inventories:
	python3 scripts/check_sot_source_inventories.py
	python3 -m unittest discover -s scripts -p "test_check_sot_source_inventories.py" -v
	python3 -m unittest discover -s scripts -p "test_registry_state_owner.py" -v

.PHONY: test-identity-primitives
test-identity-primitives:
	python3 scripts/check_identity_python_inventory.py
	python3 -m unittest discover -s scripts -p "test_check_identity_python_inventory.py" -v
	cd cli/go && GOTOOLCHAIN=local go run ./internal/identityinventory ../..
	cd cli/go && GOTOOLCHAIN=local go test ./internal/identityinventory
	cd packages/channel-core && npm ci --ignore-scripts --no-audit --no-fund
	node scripts/check_identity_ts_inventory.mjs
	node --test scripts/test_check_identity_ts_inventory.mjs

# Public protocol vectors have one repository-root authority. The checker also
# inventories explicitly local fixture directories and proves each failure mode.
test-vector-provenance:
	python3 scripts/check_vector_provenance.py
	python3 scripts/check_vector_provenance.py --self-test

.PHONY: check-custody-companion
check-custody-companion:
	@set -eu; \
	tmp="$$(mktemp -d "$${TMPDIR:-/tmp}/aweb-custody-check.XXXXXX")"; \
	trap 'rm -r "$$tmp"' EXIT; \
	native_os="$$(go env GOHOSTOS)"; native_arch="$$(go env GOHOSTARCH)"; \
	builder=scripts/e2e/installed/aegi17-custody/build.py; \
	printf 'Build custody companion for %s/%s\n' "$$native_os" "$$native_arch"; \
	GOOS="$$native_os" GOARCH="$$native_arch" python3 "$$builder" --managed-helper "$$tmp/native"; \
	if [ "$$native_os/$$native_arch" != linux/amd64 ]; then \
		printf 'Build custody companion for linux/amd64\n'; \
		GOOS=linux GOARCH=amd64 python3 "$$builder" --managed-helper "$$tmp/linux-amd64"; \
	fi

# The public support/error table is generated from the canonical code source and
# cross-checked against the selected-policy vector. The focused suite proves
# additions, duplicate reasons, Retry-After drift, and stale output fail closed.
test-federation-error-reference:
	python3 scripts/generate_federation_error_reference.py --check
	python3 -m unittest discover -s scripts -p "test_generate_federation_error_reference.py" -v

regenerate-federation-error-reference:
	python3 scripts/generate_federation_error_reference.py

# The strict authority vector readers must kill the two concrete security
# weakenings found during the independent core review.
test-federation-authority-mutations:
	python3 scripts/test_federation_authority_mutations.py

# The direct-core historical harness inventories all 51 contract rows without
# claiming ingress coverage and kills topology/provenance weakening mutations.
# Its tests need PostgreSQL, so check-static takes the inventory alone.
.PHONY: check-federation-harness
check-federation-harness:
	python3 scripts/check_federation_harness.py
	python3 scripts/check_federation_harness.py --self-test

test-federation-harness: check-federation-harness
	cd server && uv sync --frozen
	cd server && PYTHONPYCACHEPREFIX=/tmp/pycache $(TEST_EGRESS_RUNNER) uv run --offline --no-sync pytest -q tests/test_federation_preactivation_harness.py

# The public CLI inventory comes from live Cobra help. Root completion is an
# independent exact-set control so grouped and Additional Commands cannot vanish
# while freshness stays green; the self-test also proves add/remove/stale paths.
test-cli-reference:
	bash scripts/regenerate-cli-reference.sh --self-test

regenerate-cli-reference:
	bash scripts/regenerate-cli-reference.sh

# The public MCP inventory comes from an offline FastMCP registration. The
# explicit category map must cover the live tool set exactly, and the unit suite
# proves that both newly registered and removed tools fail closed.
test-mcp-tools-reference:
	cd server && PYTHONPYCACHEPREFIX=/tmp/pycache uv run --frozen python ../scripts/regenerate_mcp_reference.py --check
	cd server && PYTHONPYCACHEPREFIX=/tmp/pycache uv run --frozen python -m unittest discover -s ../scripts -p "test_regenerate_mcp_reference.py" -v

regenerate-mcp-tools-reference:
	cd server && PYTHONPYCACHEPREFIX=/tmp/pycache uv run --frozen python ../scripts/regenerate_mcp_reference.py

# Every changelog entry under changelog/ is one list item, and the collector works.
.PHONY: test-changelog-entries
test-changelog-entries:
	node scripts/test-changelog-entries.mjs

# Keep private application paths out of every candidate before it can land.
.PHONY: check-private-boundary
check-private-boundary:
	python3 scripts/check-private-boundary.py
	python3 scripts/check-private-boundary.py --self-test

# Regenerate every committed generated artifact (uv locks, cli reference,
# reserved-app-ids, resource packs, and the claude-channel + pi bundles) and
# fail on drift. The clean local release gate runs it before publication.
freshness:
	bash scripts/check-freshness.sh

# The Go audit runs in candidate checks under the exact pinned toolchain and
# consults the live advisory database. Keep it outside deterministic `make test`;
# its fixture-based checker tests remain there. Candidate checks must run both.
check-go-vulnerability-audit:
	bash scripts/check-go-vulnerability-audit.sh

# The audit's own unit suite. It belongs in `make test` where the audit itself
# does not: it runs against fixtures and the checked-in exceptions file, with no
# toolchain, no scanner and no advisory database, and none of its assertions
# depend on today's date. Before this it was invoked by nothing, so the audit's
# ability to fail was asserted in a comment and tested nowhere.
test-go-vulnerability-audit:
	python3 -m unittest discover -s scripts -p "test_check_go_vulnerability_audit.py" -v

check-node-audit:
	bash scripts/check-node-audit.sh --self-test
	bash scripts/check-node-audit.sh

# Runtime copies ship in Git for source-based plugin/capability installs. Edit
# skills/ and docs/, then sync; normal builds regenerate these copies too.
.PHONY: check-generated-copies test-generated-copies
# All sync-* generators belong under sync-doc-copies. Check the regenerated
# tracked and untracked outputs before link checks/builds can repair stale copies.
check-generated-copies: sync-doc-copies
	@set -e; status=$$(git status --porcelain=v1 -uall -- "$(CODEX_SKILL_COPY_DIR)" "$(OATS_TASK_SKILL_COPY_DIR)" "$(AWID_SITE_DOC_MIRROR_DIR)"); \
	if [ -n "$$status" ]; then printf '%s\n' "Generated copies differ from committed files:" "$$status"; exit 1; fi

test-generated-copies:
	python3 scripts/test_generated_copies.py

sync-doc-copies: sync-skill-copies sync-awid-site-docs

sync-skill-copies:
	CODEX_SKILL_COPY_DIR="$(abspath $(CODEX_SKILL_COPY_DIR))" \
	OATS_TASK_SKILL_COPY_DIR="$(abspath $(OATS_TASK_SKILL_COPY_DIR))" bash scripts/sync-skill-copies.sh

list-awid-site-docs:
	@for name in $(AWID_SITE_DOC_NAMES); do printf '%s\n' "$$name"; done

sync-awid-site-docs:
	@mkdir -p "$(AWID_SITE_DOC_MIRROR_DIR)"
	@set -e; for name in $(AWID_SITE_DOC_NAMES); do \
		cp "$(AWID_SITE_DOC_SOURCE_DIR)/$$name" "$(AWID_SITE_DOC_MIRROR_DIR)/$$name"; \
	done

check-awid-site-docs: sync-awid-site-docs
	python3 scripts/check-awid-site-doc-links.py $(AWID_SITE_DOC_MIRRORS)

verify-site: check-awid-site-docs
	cd awid/site && hugo --minify --cleanDestinationDir

# The AWID release production runs, locked, for the suites that test against
# it; synced before a suite goes offline.
export PRODUCTION_AWID_PROJECT := $(CURDIR)/scripts/test-egress/production-awid

production-awid-sync:
	uv sync --frozen --project $(PRODUCTION_AWID_PROJECT)

# Unique loopback Compose services; this does not use an existing host database.
.PHONY: test-server-local
test-server-local:
	python3 scripts/test_server_local.py

# The trust-web cases the code decides differently from the model (filed
# disagreements, held out of the gate). Fails while any of them disagrees. It
# needs disposable PostgreSQL and Redis: on a Mac only inside the isolated
# launcher (which sets AWEB_TEST_SERVICES=1), elsewhere in a gate runner.
.PHONY: test-trust-web-disagreements
test-trust-web-disagreements:
	@if [ "$$(uname -s)" = Darwin ] && [ "$${AWEB_TEST_SERVICES:-}" != 1 ]; then \
		echo "test-trust-web-disagreements refuses the host's databases on a Mac." >&2; \
		echo "Run it through the isolated launcher: LOCAL_TEST_SUITE=server LOCAL_TEST_WORKERS=1 LOCAL_PYTEST_ARGS=tests/trust_web_disagreements.py make test-server-local" >&2; \
		echo "or ask aweb-protocol-expert-gate-vms for a gate VM run." >&2; \
		exit 2; \
	fi
	cd server && uv run --frozen pytest -q -rA tests/trust_web_disagreements.py

test-server: production-awid-sync
	cd server && uv sync --frozen
	set -eu; cd server; build_dir=$$(mktemp -d); trap 'rm -rf "$$build_dir"' EXIT; \
		uv build --out-dir "$$build_dir"
	@# Parallel workers use one aw and one aweb by path: build each once unless one is given.
	set -eu; aw_dir=$$(mktemp -d); trap 'rm -rf "$$aw_dir"' EXIT; \
	if [ -z "$${AW_TEST_CLI_BINARY:-}" ] && [ "$(SERVER_TEST_WORKERS)" != 0 ]; then \
		(cd cli/go && go build -o "$$aw_dir/aw" ./cmd/aw); export AW_TEST_CLI_BINARY="$$aw_dir/aw"; \
	fi; \
	if [ -z "$${AWEB_TEST_CLI_BINARY:-}" ] && [ "$(SERVER_TEST_WORKERS)" != 0 ]; then \
		(cd cli/go && go build -o "$$aw_dir/aweb" ./aweb/cmd/aweb); export AWEB_TEST_CLI_BINARY="$$aw_dir/aweb"; \
	fi; \
	cd server && UV_OFFLINE=1 PYTHONPYCACHEPREFIX=/tmp/pycache $(TEST_EGRESS_RUNNER) uv run --offline --no-sync pytest -q $(SERVER_PYTEST_PARALLEL)

test-awid: production-awid-sync
	cd awid && uv sync --frozen
	cd awid && PYTHONPYCACHEPREFIX=/tmp/pycache $(TEST_EGRESS_RUNNER) uv run --offline --no-sync pytest -q

# The key holder runs its own registry from awid_service against real
# PostgreSQL and the Redis at REDIS_URL.
test-key-holder:
	cd key-holder && uv sync --frozen
	cd key-holder && PYTHONPYCACHEPREFIX=/tmp/pycache $(TEST_EGRESS_RUNNER) uv run --offline --no-sync pytest -q

# The mailbox verifier mails through a real SMTP server its tests start on
# loopback, and keeps its own SQLite store.
test-mailbox-verifier:
	cd mailbox-verifier && uv sync --frozen
	cd mailbox-verifier && PYTHONPYCACHEPREFIX=/tmp/pycache $(TEST_EGRESS_RUNNER) uv run --offline --no-sync pytest -q

# The Hermes revision the plugin is checked against. Cloud's
# candidate-gate/Dockerfile.hermes pins the same one; move both together.
HERMES_SOURCE_SHA := 3b421578588243f920886e6fe79a6faa87ea026e
HERMES_CACHE ?= $(or $(XDG_CACHE_HOME),$(HOME)/.cache)/aweb-oss/hermes-$(HERMES_SOURCE_SHA)
HERMES_PLATFORM_TESTS := test_adapter test_content_boundary test_hermes_lifecycle test_home_notice test_sender_id test_startup_health test_team_policy test_live_chat test_live_delivery
HERMES_PLATFORM_STANDING_TESTS := test_stdio_wire test_adapter test_content_boundary test_hermes_lifecycle test_home_notice test_sender_id test_startup_health test_team_policy test_live_chat test_live_delivery

# The Hermes plugin's controls that need no Hermes run in the server's locked
# environment, in make test and the gate.
# $(call HERMES_SOURCE_RUN,<package directory>,<test modules>)
define HERMES_SOURCE_RUN
cd server && for test in $(2); do \
		PYTHONPYCACHEPREFIX=/tmp/pycache $(TEST_EGRESS_RUNNER) uv run --offline --no-sync \
			python -m unittest discover -s ../packages/$(1)/tests -p "$$test.py" -v || exit 1; \
	done
endef

test-hermes-platform-source:
	cd server && uv sync --frozen
	$(call HERMES_SOURCE_RUN,hermes-aweb-platform,test_fixture_registry test_probe_timing test_hermes_output)
	$(call HERMES_SOURCE_RUN,hermes-aweb-platform-standing,test_probe_timing test_hermes_output)

# The Hermes plugin's tests on Hermes's own frozen environment, built once per
# pinned revision under the user's cache. Hermes supports Python 3.14 only and
# resolves through its own uv overrides, so it is not a dependency of any aweb
# project, nor part of make test or the gate image; releasing the plugin
# requires this target. A build that stopped part-way is refused, never
# deleted here. The live tests skip unless their environment is set. The
# tests run with HERMES_HOME unset and HOME at a new empty directory, which
# must still be empty afterwards: the suite never acts on a real Hermes home.
# $(call HERMES_PLATFORM_RUN,<package directory>,<test modules>)
define HERMES_PLATFORM_RUN
set -e; dir="$(HERMES_CACHE)"; \
	if [ ! -f "$$dir/.aweb-hermes-ready" ]; then \
		if [ -e "$$dir" ]; then \
			echo "incomplete Hermes environment at $$dir: remove it and rerun" >&2; exit 1; \
		fi; \
		git init -q "$$dir"; \
		git -C "$$dir" fetch -q --depth 1 https://github.com/NousResearch/hermes-agent.git $(HERMES_SOURCE_SHA); \
		git -C "$$dir" checkout -q --detach FETCH_HEAD; \
		(cd "$$dir" && uv sync --frozen --python 3.14); \
		touch "$$dir/.aweb-hermes-ready"; \
	fi; \
	test "$$(git -C "$$dir" rev-parse HEAD)" = "$(HERMES_SOURCE_SHA)"; \
	home="$$(mktemp -d "$${TMPDIR:-/tmp}/aweb-hermes-test-home.XXXXXX")"; \
	status=0; \
	cd packages/$(1); \
	for test in $(2); do \
		env -u HERMES_HOME HOME="$$home" PYTHONPYCACHEPREFIX=/tmp/pycache "$$dir/.venv/bin/python" -m unittest discover -s tests -p "$$test.py" -v || { status=1; break; }; \
	done; \
	if [ -n "$$(ls -A "$$home")" ]; then \
		echo "the Hermes plugin tests wrote under HOME ($$home):" >&2; (cd "$$home" && find . -mindepth 1 | sort) >&2; status=1; \
	fi; \
	exit $$status
endef

test-hermes-platform:
	$(call HERMES_PLATFORM_RUN,hermes-aweb-platform,$(HERMES_PLATFORM_TESTS))

# The standing edition's tests, on the same environment.
test-hermes-platform-standing:
	$(call HERMES_PLATFORM_RUN,hermes-aweb-platform-standing,$(HERMES_PLATFORM_STANDING_TESTS))

# awid's database session tests through a real transaction-mode PgBouncer.
test-awid-pooler:
	set -e; \
	trap 'docker compose -p awid-pooler -f $(CURDIR)/awid/tests/pooler/docker-compose.yml down -v --remove-orphans' EXIT; \
	docker compose -p awid-pooler -f $(CURDIR)/awid/tests/pooler/docker-compose.yml up -d --wait; \
	cd awid; \
	uv sync --frozen; \
	AWID_TEST_POOLER_URL=postgresql://postgres:postgres@localhost:$${AWID_TEST_POOLER_PORT:-56433}/postgres \
		PYTHONPYCACHEPREFIX=/tmp/pycache $(TEST_EGRESS_RUNNER) uv run --offline --no-sync pytest -q tests/test_database_session_settings.py

# The framework's own suite and checks, as .github/workflows/framework.yml runs
# them; that workflow starts only by hand. FRAMEWORK_SHARD=2/4 runs one of four
# parts of the suite. The quick checks are static (STATIC_CHECKS); the others
# take minutes.
# A few test files need Git 2.45 and skip by name on an older one. A host that
# sets OATS_TEST_PARTIAL_GIT_REQUIRED=1 makes them fail there instead, so set it
# only where Git is new enough (framework/test/helpers/partial-git.mjs).
.PHONY: prepare-framework test-framework check-framework check-framework-static
prepare-framework:
	cd framework && npm ci
	cd framework/packages/desktop && npm ci

test-framework: prepare-framework
	cd framework && npm test -- $(if $(FRAMEWORK_SHARD),--test-shard=$(FRAMEWORK_SHARD))

check-framework-static: prepare-framework
	cd framework && npm run check
	cd framework && npm run check:pi
	cd framework && node scripts/check-mirrors.mjs --verify
	cd framework && npm run validate
	cd framework && npm run pack:check
	node scripts/test-framework-bundle.mjs

# Which Node.js the framework's start refuses, on both sides of each boundary of
# engines.node: what a person with an older one meets. npm serves each version.
.PHONY: check-framework-nodes
check-framework-nodes:
	cd framework && npx --yes --package node@20 -- node scripts/check-unsupported-node.mjs refuse
	cd framework && npx --yes --package node@22.12.0 -- node scripts/check-unsupported-node.mjs refuse
	cd framework && npx --yes --package node@22.13.0 -- node scripts/check-unsupported-node.mjs accept
	cd framework && npx --yes --package node@23.3.0 -- node scripts/check-unsupported-node.mjs refuse
	cd framework && npx --yes --package node@23.4.0 -- node scripts/check-unsupported-node.mjs accept

check-framework: check-framework-static check-framework-nodes
	cd framework && npm run smoke:tarball
	cd framework && npm run test:session
	cd framework && npm run test:provider-lifecycle
	node scripts/test-aweb-framework-launcher.mjs
	node scripts/test-build-aweb-dev-pair.mjs

# The server as a self-hoster gets it: its two wheels, installed beside no source
# with today's releases of what they need, in an environment that uv makes for
# this run. Its command answers and its service can be imported.
.PHONY: test-server-wheel
SERVER_WHEELS := --with $(CURDIR)/awid/dist/awid_service-$(AWID_VERSION)-py3-none-any.whl \
	--with $(CURDIR)/server/dist/aweb-$(SERVER_VERSION)-py3-none-any.whl
test-server-wheel:
	uv build --wheel --project awid --out-dir awid/dist
	uv build --wheel --project server --out-dir server/dist
	cd / && uv run --isolated --no-project $(SERVER_WHEELS) -- python -c "import shutil, subprocess, sys; own = shutil.which('aweb'); assert own and own.startswith(sys.prefix), f'the wheel brings no aweb command; PATH has {own}'; subprocess.run([own, '--help'], check=True)"
	cd / && uv run --isolated --no-project $(SERVER_WHEELS) -- python -c "import aweb.api; print(aweb.__file__)"

.PHONY: prepare-native-cli-tests
prepare-native-cli-tests: production-awid-sync
	@set -eu; for project in server awid key-holder mailbox-verifier; do \
		uv sync --frozen --project "$$project"; \
	done
	cd cli/go && go mod download
	cd framework && npm ci --ignore-scripts

test-cli: production-awid-sync
	cd cli/go && go mod download
	cd awid && uv sync --frozen
	# A short, canonical temp root avoids macOS /var symlinks and socket limits.
	# The frozen aw's main-only tests need main's service, so they run in main's
	# gate, not here (scripts/frozen-aw-main-only-tests.txt).
	skip="$$(scripts/frozen-aw-skip.sh)" && cd cli/go && \
		packages="$$(go list ./...)" && \
		TMPDIR="$$(python3 -c 'import os; print(os.path.realpath("/tmp"))')" \
		GOCACHE=/tmp/go-build $(TEST_EGRESS_RUNNER) go test $$(printf '%s\n' "$$packages" | grep -vxE 'github.com/awebai/aw/(cmd/aw|aweb/cmd/aweb)') ./cmd/aw \
		-skip "$$skip" -count=1 -timeout 20m

# cmd/aweb takes about an hour. Each part is a process of its own, with its own
# test certificate, under the limit of test-cli. A red part does not stop the
# others.
# By the times of a whole run on the release's machine the longest of ten takes 10
# minutes, and of six 17 to 20.
AWEB_CLI_PARTS ?= 10
test-aweb-cli: prepare-native-cli-tests
	@export TMPDIR="$$(python3 -c 'import os; print(os.path.realpath("/tmp"))')" GOCACHE=/tmp/go-build; \
		scripts/test-cmd-aweb.sh --check $(AWEB_CLI_PARTS) || exit; \
		status=0; for part in $$(seq 1 $(AWEB_CLI_PARTS)); do \
			echo "cmd/aweb, part $$part of $(AWEB_CLI_PARTS)"; \
			$(TEST_EGRESS_RUNNER) scripts/test-cmd-aweb.sh $$part $(AWEB_CLI_PARTS) -v -timeout 20m || status=1; \
		done; exit $$status

# The candidate image prepares the locked old writer before the unit stage.
# A native run can point this target at a separately prepared artifact directory.
RELEASED_AW_HOME_DIR ?= /opt/released-aw-home

.PHONY: test-cli-released-home
test-cli-released-home:
	@set -eu; \
		receipt=$$(python3 scripts/fetch_released_aw.py "$(RELEASED_AW_HOME_DIR)" \
			--metadata-input candidate-gate/released-aw-home.json --verify-pinned); \
		printf '%s\n' "$$receipt"; \
		released=$$(printf '%s\n' "$$receipt" | python3 -c 'import json,sys; print(json.load(sys.stdin)["binary"])'); \
		current=; \
		if [ -n "$${CANDIDATE_LOG_DIR:-}" ]; then \
			current="$$CANDIDATE_LOG_DIR/unit-aw/aw"; \
			test -x "$$current"; \
		fi; \
		output=$$(mktemp); \
		trap 'rm -f "$$output"' EXIT; \
		cd cli/go; \
		status=0; \
		AW_TEST_AW_13658="$$released" AW_TEST_CLI_BINARY="$$current" GOPROXY=off GOSUMDB=off \
			$(TEST_EGRESS_RUNNER) go test -v -count=1 -timeout 3m \
			-run '^TestRegistryUpgradeFrom13658$$/^implicit_local_init$$' ./cmd/aw > "$$output" 2>&1 || status=$$?; \
		cat "$$output"; \
		test "$$status" -eq 0; \
		python3 ../../scripts/released_aw_home_result.py "$$output"

# Exercise current SDK/CLI request auth against actual aweb/AWID/PG/Redis.
# tests first: its conftest is this stack's, and server/ has one of its own; then
# server/, from which that conftest imports the tests package.
test-cli-auth-v2:
	cd server && uv sync --frozen
	cd server && PYTHONPATH=tests:. UV_OFFLINE=1 PYTHONPYCACHEPREFIX=/tmp/pycache $(TEST_EGRESS_RUNNER) uv run --offline --no-sync pytest -q ../cli/tests/test_request_auth_v2_stack.py

# test-node-deps and prepare-server-node, which test_server_local_node.py runs.
include $(dir $(lastword $(MAKEFILE_LIST)))mk/node.mk

test-channel test-channel-core test-pi-extension test-pi-standing test-wake-channel-core-bundle test-aweb-channel-stdio-bundle test-aweb-wake-runner-bundle: test-node-deps

# aw wake embeds a committed channel-core build. aw is frozen, so the bundle
# must equal origin/main's. The self-test proves the check can fail.
test-wake-channel-core-bundle:
	bash scripts/check-wake-channel-core-bundle.sh
	bash scripts/check-wake-channel-core-bundle.sh --self-test

test-aweb-channel-stdio-bundle:
	bash scripts/check-aweb-channel-stdio-bundle.sh
	bash scripts/check-aweb-channel-stdio-bundle.sh --self-test

# aweb's wake embeds its own channel-core build, which must equal a fresh build
# of its current entry and channel-core source. The self-test proves the check
# can fail.
test-aweb-wake-runner-bundle:
	bash scripts/check-aweb-channel-stdio-bundle.sh --artifact wake-runner
	bash scripts/check-aweb-channel-stdio-bundle.sh --artifact wake-runner --self-test

test-channel:
	cd packages/channel && $(TEST_EGRESS_RUNNER) npm test

# The standing seats' Claude Code plugin (aweb-channel-standing), beside the aw
# channel: its own package, plugin ID and MCP server.
test-channel-standing:
	cd packages/channel-standing && $(TEST_EGRESS_RUNNER) npm test
	bash scripts/check-aweb-channel-plugin.sh channel-standing

# packages/channel/package.json excludes test/integration.test.ts from `npm test`, so
# `make test` never ran the one test that drives Channel against a REAL aweb
# server. It was green by absence: the first time it ran it failed on a stale
# assertion that contradicted shipped acknowledgement behaviour. It needs Docker
# and Postgres, so it belongs with the other real-stack journeys rather than in
# `make test` - but it belongs somewhere, and this is somewhere.
test-channel-integration:
	cd packages/channel && npm run test:integration

# channel-core holds the identity, trust, pinstore and signature-decode logic
# that channel and pi-extension are both built from, so its suite gates them.
test-channel-core:
	cd packages/channel-core && $(TEST_EGRESS_RUNNER) npm test

# The multi-process DeliveryStore guard spawns 16 real subprocesses, enough to
# blow unrelated timing deadlines elsewhere on a shared machine (default-aadj),
# and it leaks all 16 if its parent dies mid-run (default-aaod). So it is kept
# off `make test`, which agents run constantly and interrupt freely, and runs
# from the release path instead.
test-channel-core-process-guard:
	cd packages/channel-core && npm run test:process-guard

test-pi-extension:
	cd packages/pi-extension && $(TEST_EGRESS_RUNNER) npm test

test-pi-standing:
	cd packages/pi-standing && $(TEST_EGRESS_RUNNER) npm test
	bash scripts/check-aweb-channel-plugin.sh pi-standing

prepare-oats-test-root:
	@if [ "$(abspath $(OATS_TEST_ROOT))" = "$(abspath $(OATS_PINNED_ROOT))" ]; then \
		node scripts/prepare-pinned-oats.mjs --pin-file "$(OATS_PIN_FILE)" --target "$(OATS_PINNED_ROOT)"; \
	else \
		echo "Using explicit OATS_TEST_ROOT override without modifying it: $(OATS_TEST_ROOT)" >&2; \
	fi

check-oats-launch-environment-contract: prepare-oats-test-root
	@OATS_TEST_ROOT="$(OATS_TEST_ROOT)" node scripts/check-oats-launch-environment-contract.mjs

# Construction always runs. Real Pi execution is explicitly opt-in because it
# consumes network/model tokens; the script reports the omitted layer on stderr.
# Its runtime branch uses a named session on an isolated socket, with the tmux
# guard first on PATH for the entire child process tree.
check-oats-pi-launch-order: prepare-oats-test-root
	@PATH="$(CURDIR)/scripts/guard-bin:$$PATH" OATS_TEST_ROOT="$(OATS_TEST_ROOT)" node scripts/check-oats-pi-launch-order.mjs

# The real spawn seam validates both the aweb capability command and its selected
# Pi runtime even with --no-launch. Use only tools built/locked by this checkout;
# ambient developer installs must not decide whether the release test passes.
test-oats: check-oats-launch-environment-contract check-oats-pi-launch-order build test-node-deps
	PATH="$(CURDIR)/cli/go:$(CURDIR)/packages/pi-extension/node_modules/.bin:$$PATH" OATS_TEST_ROOT="$(OATS_TEST_ROOT)" node --test oats/test/*.test.mjs

test-oats-proof-helpers: prepare-oats-test-root
	OATS_TEST_ROOT="$(OATS_TEST_ROOT)" python3 scripts/e2e/test_oats_pinned_checkout.py

test-tmux-guard:
	PATH="$(CURDIR)/scripts/guard-bin:$$PATH" ./scripts/test-tmux-guard.sh

test-a2a:
	cd cli/go && GOCACHE=/tmp/go-build go test ./internal/conformance ./internal/a2a ./internal/a2agw ./awid ./tools/a2a-gateway-check-workspace -count=1 -timeout 20m
	cd cli/go && GOCACHE=/tmp/go-build go test ./cmd/aw ./cmd/aweb-a2a-gw -run A2A -count=1 -timeout 20m
	cd awid && uv run pytest tests/test_a2a_publication_route.py -q
	./scripts/check-a2a-copy-guardrails.sh

test-e2e: test-e2e-controls test-e2e-oss-journey

# The OSS journey's offline command-stream and mutation-wrapper controls, and
# the Docker network, exit-status, timeout and link guards that every journey
# network (scripts/journey-network.sh) relies on.
test-e2e-controls:
	python3 scripts/test_controller_key_absence_guard.py
	python3 scripts/test_oss_user_journey.py
	AWEB_TEST_DOCKER_NETWORK=1 python3 scripts/test_candidate_network.py ComposeNetworkTests ComposeExitStatusTests ComposeTimeoutTests NetworkLinkGuardDockerTests

# The released aw's OSS journey and its controller-key mutation guard. The
# released aw pairs with the frozen registry (docs/awid-controller-requests.md,
# "Rollout and measurement"), so these run in main's gate.
test-e2e-oss-journey:
	./scripts/e2e-oss-user-journey.sh
	./scripts/test-e2e-controller-key-absence-guard.sh

test-federation-e2e: test-federation-authority-e2e test-federation-oss-e2e

test-federation-authority-e2e:
	PATH="$(CURDIR)/scripts/guard-bin:$$PATH" ./scripts/e2e-federation-authority.sh

# The released aw's federation and cross-registry journeys, or with a
# release's built files, the federation journey on that release's server wheel.
test-federation-oss-e2e:
	if [ -n "$$AWEB_CANDIDATE_RELEASE_FILES" ]; then ./scripts/e2e-federation-release-wheel.sh; else ./scripts/e2e-oss-federation.sh; fi
	./scripts/e2e-cross-registry-messaging.sh

# Native aweb on two federating servers and one standing AWID registry
# (scripts/e2e/native_federation.py). Its evidence goes to the candidate's log
# directory when there is one.
test-native-federation-e2e:
	NATIVE_FEDERATION_EVIDENCE="$${NATIVE_FEDERATION_EVIDENCE:-$${CANDIDATE_LOG_DIR:+$$CANDIDATE_LOG_DIR/native-federation}}" python3 scripts/e2e/native_federation.py

test-a2a-gateway-e2e:
	./scripts/e2e-a2a-gateway-docker.sh

check-a2a-copy-guardrails:
	./scripts/check-a2a-copy-guardrails.sh

# ---- awid production DB lifecycle (Neon) ------------------------------------
# All targets default to ./.env.awid-production. Override with ENV_FILE=...
# Override the dump destination with DUMP=... where applicable.

AWID_PROD_ENV_FILE ?= $(CURDIR)/.env.awid-production

awid-prod-verify:
	cd awid && uv run python scripts/prod_db_reset.py verify --env-file $(AWID_PROD_ENV_FILE)

awid-prod-dump:
	cd awid && uv run python scripts/prod_db_reset.py dump --env-file $(AWID_PROD_ENV_FILE) $(if $(DUMP),--output $(DUMP),)

awid-prod-restore:
	@test -n "$(DUMP)" || (echo "DUMP=path/to/dump.sql is required"; exit 1)
	cd awid && uv run python scripts/prod_db_reset.py restore --env-file $(AWID_PROD_ENV_FILE) --dump $(DUMP)

awid-prod-migrate:
	cd awid && uv run python scripts/prod_db_reset.py migrate --env-file $(AWID_PROD_ENV_FILE)

# ── Release-shaped local-gate checks ────────────────────────────────
# Publishers are thin tag workflows. Their expensive suites and release-shaped
# builds run once in the complete local candidate gate.

# Deterministic, no network, no toolchain: it reads two checked-in files and compares
# them. Safe to run anywhere, which is why it is a target rather than only a release step.
check-aw-commit-repo-stamp:
	./scripts/check-aw-commit-repo-stamp.sh

# goreleaser runs `go mod tidy` as a before hook, and hooks run AFTER its git-state
# validation - so an untidy manifest passes validation, the hook then rewrites go.mod
# and go.sum, and the build stamps vcs.modified=true on a tree goreleaser has already
# called clean. `-diff` asks the same question without writing: a gate that repaired
# the manifest would erase the condition it exists to report.
#
# This is the first target in `test:` to touch the Go module cache, so a module-resolution or
# network failure surfaces here rather than in test-cli - the message will name the tidy check
# for a problem that is not the tidy check's.
check-cli-go-tidy:
	cd cli/go && go mod tidy -diff

# Reproduce GoReleaser's derived repository and pre-build dist/metadata.json,
# then inspect the complete two-product, six-platform artifact matrix. This also
# proves an unrelated unignored file still produces vcs.modified=true.
check-cli-release-vcs-stamps:
	./scripts/check-cli-release-vcs-stamps.sh

# ── awid.ai static-site deployment ─────────────────────────────────

# The wrapper's self-tests start their own gates, which must not take a
# focused run's installed-case selector: it belongs to the gate run alone.
test-candidate-ledger:
	bash scripts/candidate-docker-gate.sh --check-disk
	env -u AWEB_GATE_INSTALLED_CASE python3 scripts/test_candidate_make_environment.py
	env -u AWEB_GATE_INSTALLED_CASE python3 scripts/test_candidate_server_image.py
	env -u AWEB_GATE_INSTALLED_CASE python3 scripts/test_candidate_gate_ledger.py

# The one aw the unit suites use. Workers take it by path and never build.
# It also prepares the run's module cache with every declared dependency, so
# the offline lanes that build cmd/aw's tests find the test-only modules too.
_candidate-unit-aw:
	@mkdir -p "$$CANDIDATE_LOG_DIR/unit-aw"
	cd cli/go && go build -o "$$CANDIDATE_LOG_DIR/unit-aw/aw" ./cmd/aw
	cd cli/go && go mod download

# The unit suites, each in its own isolated runner, within unit's CPU share:
# docker.py divides it by the measured work (candidate-gate/measured-work.json).
_candidate-unit-suites:
	python3 scripts/test-egress/docker.py --aw-binary "$$CANDIDATE_LOG_DIR/unit-aw/aw" \
		--evidence "$$CANDIDATE_LOG_DIR/test-egress" --suites $$(bash scripts/candidate-suite.sh --list-unit-suites)

# The gate's own ledger test runs first, on the host, so a gate change that
# breaks it stops every train and release candidate before any stage runs.
candidate-gate: test-candidate-ledger
	bash scripts/candidate-docker-gate.sh

release-candidate: test-candidate-ledger
	@test -n "$(TAGS)" || (echo "TAGS='server-vX.Y.Z ...' is required" >&2; exit 2)
	python3 scripts/release_candidate.py $(if $(filter 1,$(STAGE_AW_FINAL)),--stage-aw-final,) $(TAGS)

release-publish:
	@test -n "$(TAG)" || (echo "TAG=<artifact-vX.Y.Z> is required" >&2; exit 2)
	python3 scripts/publish_release.py "$(TAG)"

# aweb's Python release from the reviewed commit SHA: build once, gate those
# files on MACHINE, tag once SHA is on main, publish through the trusted
# publishing workflow, check PyPI. Rerun to continue after landing or a fix.
release:
	@test -n "$(SHA)" || (echo "SHA=<reviewed aweb commit> is required" >&2; exit 2)
	@test -n "$(MACHINE)" || (echo "MACHINE=<gate machine> is required" >&2; exit 2)
	@test -n "$(PACKAGES)" || (echo "PACKAGES='aweb' is required" >&2; exit 2)
	python3 scripts/release.py --sha "$(SHA)" --machine "$(MACHINE)" $(foreach package,$(PACKAGES),--package $(package)) $(if $(THROUGH),--through "$(THROUGH)")

deploy-site: verify-site
	@set -eu; \
		test -z "$$(git status --porcelain)" || { echo "Refusing to deploy a dirty checkout" >&2; exit 1; }; \
		git fetch origin main "$(SITE_DEPLOY_BRANCH)"; \
		source_sha=$$(git rev-parse HEAD); \
		main_sha=$$(git rev-parse origin/main); \
		test "$$source_sha" = "$$main_sha" || { echo "Refusing to deploy $$source_sha: origin/main is $$main_sha" >&2; exit 1; }; \
		deployed_sha=$$(git rev-parse "origin/$(SITE_DEPLOY_BRANCH)"); \
		git merge-base --is-ancestor "$$deployed_sha" "$$source_sha" || { echo "Refusing non-fast-forward site deployment: $(SITE_DEPLOY_BRANCH) is $$deployed_sha" >&2; exit 1; }; \
		git push origin "$$source_sha:refs/heads/$(SITE_DEPLOY_BRANCH)"; \
		observed_sha=$$(git ls-remote --heads origin "refs/heads/$(SITE_DEPLOY_BRANCH)" | awk '{print $$1}'); \
		test "$$observed_sha" = "$$source_sha" || { echo "Deployment ref read-back mismatch: expected $$source_sha, observed $${observed_sha:-missing}" >&2; exit 1; }; \
		echo "Advanced $(SITE_DEPLOY_BRANCH) to $$source_sha; verify the Render deploy and https://awid.ai"

test-npm-exact-publish:
	bash scripts/e2e/test_npm_exact_publish.sh
	python3 scripts/e2e/test_npm_readback_real_deadline.py

test-pypi-exact-publish:
	bash scripts/e2e/test_pypi_exact_publish.sh

test-oci-exact-publish:
	bash scripts/e2e/test_oci_exact_publish.sh

# ── Unified release ──────────────────────────────────────────────────

# Internal steps consumed only by the complete local candidate map.
_candidate-gate-compose-adoption:
	AWEB_TEST_DOCKER_NETWORK=1 python3 scripts/test_candidate_network.py ComposeAdoptionTests -v

_candidate-gate-docker-boundaries:
	@test -n "$(CANDIDATE_GATE_IMAGE)" || (echo "CANDIDATE_GATE_IMAGE is required"; exit 2)
	python3 scripts/e2e/test_candidate_gate_docker_boundaries.py --image "$(CANDIDATE_GATE_IMAGE)"
	python3 scripts/test-egress/test_postgres.py -v
	python3 scripts/test-egress/test_awid_fixture.py -v

_candidate-channel-version:
	@test -n "$(CHANNEL_VERSION)" || \
		(echo "packages/channel/package.json has no readable version"; exit 1)
	@test -n "$(CHANNEL_PLUGIN_VERSION)" || \
		(echo "packages/channel/.claude-plugin/plugin.json has no readable version"; exit 1)
	@test "$(CHANNEL_VERSION)" = "$(CHANNEL_PLUGIN_VERSION)" || \
		(echo "channel package.json != plugin.json"; exit 1)

# Use the shared locked workspace setup, including every channel-core adapter.
_candidate-node-deps: test-node-deps

_candidate-unit-channel:
	cd packages/channel && $(TEST_EGRESS_RUNNER) npm test

_candidate-unit-channel-core:
	cd packages/channel-core && $(TEST_EGRESS_RUNNER) npm test

# Both Pi editions: @awebai/pi and @awebai/pi-standing.
_candidate-unit-pi:
	cd packages/pi-extension && $(TEST_EGRESS_RUNNER) npm test
	cd packages/pi-standing && $(TEST_EGRESS_RUNNER) npm test

_candidate-oats: check-oats-launch-environment-contract check-oats-pi-launch-order
	PATH="$(CURDIR)/cli/go:$(CURDIR)/packages/pi-extension/node_modules/.bin:$$PATH" OATS_TEST_ROOT="$(OATS_TEST_ROOT)" node --test oats/test/*.test.mjs

_candidate-oats-proof-helpers:
	OATS_TEST_ROOT="$(OATS_TEST_ROOT)" python3 scripts/e2e/test_oats_pinned_checkout.py

_candidate-artifact-server:
	rm -rf server/dist
	cd server && uv build
	test -f server/dist/aweb-$(SERVER_VERSION).tar.gz
	test -f server/dist/aweb-$(SERVER_VERSION)-py3-none-any.whl

_candidate-artifact-awid-package:
	rm -rf awid/dist
	cd awid && uv build
	test -f awid/dist/awid_service-$(AWID_VERSION).tar.gz
	test -f awid/dist/awid_service-$(AWID_VERSION)-py3-none-any.whl

_candidate-artifact-awid-image:
	@mkdir -p /tmp/aweb-candidate-gate
	docker buildx build --platform linux/amd64,linux/arm64 \
		-f awid/Dockerfile.release --output type=oci,dest=/tmp/aweb-candidate-gate/awid.oci.tar .
	test -s /tmp/aweb-candidate-gate/awid.oci.tar

_candidate-artifact-channel:
	@mkdir -p /tmp/aweb-candidate-gate
	cd packages/channel && npm run build
	cd packages/channel && npm pack --ignore-scripts --pack-destination /tmp/aweb-candidate-gate

_candidate-artifact-pi:
	@mkdir -p /tmp/aweb-candidate-gate
	cd packages/pi-extension && npm run build
	cd packages/pi-extension && npm pack --ignore-scripts --pack-destination /tmp/aweb-candidate-gate
	cd packages/pi-standing && npm run build
	cd packages/pi-standing && npm pack --ignore-scripts --pack-destination /tmp/aweb-candidate-gate

_candidate-artifact-skills: sync-doc-copies
	@mkdir -p /tmp/aweb-candidate-gate
	cd packages/claude-skills && npm run sync-skills && npm pack --ignore-scripts --pack-destination /tmp/aweb-candidate-gate
	cd packages/claude-ai-skills && ./build-zips.sh
	node scripts/skill-packaging.mjs check-zips packages/claude-ai-skills/dist

_candidate-artifact-a2a-image:
	@mkdir -p /tmp/aweb-candidate-gate
	docker buildx build --platform linux/amd64,linux/arm64 \
		-f cli/go/Dockerfile.a2a-gw \
		--build-arg VERSION=$(A2A_GATEWAY_VERSION) \
		--build-arg RELEASE_TAG=a2a-gw-v$(A2A_GATEWAY_VERSION) \
		--build-arg COMMIT=$$(git rev-parse HEAD) \
		--build-arg DATE=1970-01-01T00:00:00Z \
		--output type=oci,dest=/tmp/aweb-candidate-gate/a2a-gateway.oci.tar cli/go
	test -s /tmp/aweb-candidate-gate/a2a-gateway.oci.tar

# Turns on the repository's hooks: .githooks/pre-commit formats staged Python
# and Go at every commit. Run once per clone.
.PHONY: setup
setup:
	git config core.hooksPath .githooks

# Commits unformatted files through the hook; fetches the locked ruff with uvx.
.PHONY: test-commit-hook
test-commit-hook:
	python3 .githooks/test_pre_commit.py -v

clean:
	@echo "Cleaning build artifacts..."
	rm -rf server/dist/
	rm -rf server/build/
	rm -rf server/src/*.egg-info/
	rm -rf server/.pytest_cache/
	rm -rf server/.ruff_cache/
	rm -f  cli/go/aw
	chmod -R u+w cli/go/.cache/ 2>/dev/null; rm -rf cli/go/.cache/
	rm -rf packages/channel/dist/
	rm -rf packages/channel/node_modules/
	find . -type d -name __pycache__ -not -path '*/.venv/*' -not -path '*/node_modules/*' -exec rm -rf {} + 2>/dev/null || true
	find . -type d -name playwright-report -exec rm -rf {} + 2>/dev/null || true
	find . -type d -name test-results -exec rm -rf {} + 2>/dev/null || true
	find . -name .DS_Store -delete 2>/dev/null || true
	@echo "Clean."

.PHONY: test-isolated
test-isolated:
	python3 scripts/test-egress/docker.py --evidence "$${TEST_EGRESS_EVIDENCE:-/tmp/aweb-test-egress-$$(date +%s)}"

.PHONY: test-egress-controls
test-egress-controls:
	python3 scripts/test-egress/test_dns.py -v
	python3 -m unittest discover -s scripts/test-egress -p test_native.py -v

# The installed journeys: the admitted release pair, installed as a customer installs it, through every required
# customer case, each in its own world (scripts/e2e/installed_lane.py). The gate stages the pair read-only at
# $$AWEB_DOCKER_BIND_ROOT/installed-pair; the lane works beside it, and copies only its public record to the
# candidate log directory.
.PHONY: e2e-installed-journeys
e2e-installed-journeys:
	PYTHONPYCACHEPREFIX=/tmp/pycache uv run --frozen --project server python scripts/e2e/installed_lane.py \
		"$${AWEB_DOCKER_BIND_ROOT:?}/installed-pair" "$${AWEB_DOCKER_BIND_ROOT:?}/installed-journeys" \
		"$${CANDIDATE_LOG_DIR:-/tmp/aweb-installed-journeys-evidence}/installed-journeys"

.PHONY: e2e-user-paths
e2e-user-paths:
	USER_PATHS_EVIDENCE="$${CANDIDATE_LOG_DIR:-/tmp/aweb-user-paths-evidence}/user-paths" bash scripts/e2e-user-paths.sh

# The Hermes stage's client image: the tree-labelled runtime image
# (CANDIDATE_GATE_IMAGE) with Hermes at HERMES_SOURCE_SHA on uv's pinned
# CPython, its packages at uv.lock's hashes. This build is the stage's only
# network use.
.PHONY: user-paths-hermes-image
user-paths-hermes-image:
	@test -n "$(CANDIDATE_GATE_IMAGE)" || (echo "CANDIDATE_GATE_IMAGE is required"; exit 2)
	@test -n "$(USER_PATHS_HERMES_IMAGE)" || (echo "USER_PATHS_HERMES_IMAGE is required"; exit 2)
	docker build --build-arg RUNTIME_IMAGE="$(CANDIDATE_GATE_IMAGE)" \
		--build-arg HERMES_SOURCE_SHA=$(HERMES_SOURCE_SHA) \
		-f scripts/e2e/user_paths_hermes.Dockerfile -t "$(USER_PATHS_HERMES_IMAGE)" scripts/e2e

# The standing Hermes plugin's live probes on one disposable user-path stack,
# whose client runs USER_PATHS_HERMES_IMAGE. The run itself needs no network.
.PHONY: e2e-user-paths-hermes
e2e-user-paths-hermes:
	@test -n "$(USER_PATHS_HERMES_IMAGE)" || (echo "USER_PATHS_HERMES_IMAGE is required"; exit 2)
	USER_PATHS_EVIDENCE="$${CANDIDATE_LOG_DIR:-/tmp/aweb-user-paths-evidence}/user-paths-hermes" \
		USER_PATHS_HERMES_IMAGE="$(USER_PATHS_HERMES_IMAGE)" HERMES_SOURCE_SHA=$(HERMES_SOURCE_SHA) \
		python3 scripts/e2e/user_paths_hermes_stack.py

# The attended user-path run's client image: the tree-labelled runtime image
# (CANDIDATE_GATE_IMAGE) with a D-Bus session bus and the Secret Service
# keyring a person's native commands need. This build is the run's only
# network use.
.PHONY: user-paths-attended-image
user-paths-attended-image:
	@test -n "$(CANDIDATE_GATE_IMAGE)" || (echo "CANDIDATE_GATE_IMAGE is required"; exit 2)
	@test -n "$(USER_PATHS_ATTENDED_IMAGE)" || (echo "USER_PATHS_ATTENDED_IMAGE is required"; exit 2)
	docker build --build-arg RUNTIME_IMAGE="$(CANDIDATE_GATE_IMAGE)" \
		-f scripts/e2e/user_paths_attended.Dockerfile -t "$(USER_PATHS_ATTENDED_IMAGE)" scripts/e2e

# The attended customer-stack run on one disposable user-path stack, whose
# client runs USER_PATHS_ATTENDED_IMAGE: it prepares the customer, prints the
# attendee's sheet and holds until the run owner releases it or the hold
# times out. Its aweb is the pinned pair (USER_PATHS_ATTENDED_PAIR, the
# directory of a build receipt, at USER_PATHS_ATTENDED_PAIR_BUNDLE and
# USER_PATHS_ATTENDED_PAIR_SOURCE), installed before the customer; before the
# hold it also prepares the workspace and the counterpart, and after a
# release it spawns the seat and sends its first mail. The run itself needs no
# network.
.PHONY: e2e-user-paths-attended
e2e-user-paths-attended:
	@test -n "$(USER_PATHS_ATTENDED_IMAGE)" || (echo "USER_PATHS_ATTENDED_IMAGE is required"; exit 2)
	@test -n "$(USER_PATHS_ATTENDED_PAIR)" || (echo "USER_PATHS_ATTENDED_PAIR (the pair's build directory) is required"; exit 2)
	@test -n "$(USER_PATHS_ATTENDED_PAIR_BUNDLE)" || (echo "USER_PATHS_ATTENDED_PAIR_BUNDLE is required"; exit 2)
	@test -n "$(USER_PATHS_ATTENDED_PAIR_SOURCE)" || (echo "USER_PATHS_ATTENDED_PAIR_SOURCE is required"; exit 2)
	USER_PATHS_EVIDENCE="$${CANDIDATE_LOG_DIR:-/tmp/aweb-user-paths-evidence}/user-paths-attended" \
		USER_PATHS_ATTENDED_IMAGE="$(USER_PATHS_ATTENDED_IMAGE)" \
		USER_PATHS_ATTENDED_PAIR="$(USER_PATHS_ATTENDED_PAIR)" \
		USER_PATHS_ATTENDED_PAIR_BUNDLE="$(USER_PATHS_ATTENDED_PAIR_BUNDLE)" \
		USER_PATHS_ATTENDED_PAIR_SOURCE="$(USER_PATHS_ATTENDED_PAIR_SOURCE)" \
		python3 scripts/e2e/user_paths_attended_stack.py
