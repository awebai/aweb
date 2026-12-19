"""The mixed federation probe runs released artifacts only: a self-hosted
server image, the hosted image the gate loads, and the released aw."""

import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
SOURCE_SHA = "22b6d2b32c4c894057f7031eba5d4bf3fcedb311"


def load(name):
    sys.path.insert(0, str(ROOT / "scripts/e2e"))
    try:
        spec = importlib.util.spec_from_file_location(
            name, ROOT / f"scripts/e2e/{name}.py"
        )
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module
    finally:
        sys.path.remove(str(ROOT / "scripts/e2e"))


probe = load("mixed_federation")
native = load("native_federation")

ALPHA_IMAGE = (
    "ghcr.io/awebai/aweb-server@sha256:"
    "8e80fb151d466e57fda07912b777bf76a879573bc6cba608f67d617010736597"
)
HOSTED_INDEX = "sha256:d914f16d55c5bffe7d0fd4840a0c8c5eeedf562d1babe81108742e13ec5df85d"
HOSTED_MANIFEST = (
    "sha256:ffda59e598ccbd1969a559147c6214c5387a840d1fe89da29b9dd973a9206ae7"
)
HOSTED_REVISION = "254c98ce087f5ce95ad57b7485b341309ea711ee"
HOSTED_ORIGIN = "http://hosted.localhost:8000"
HOSTED_NAME = "aeen-cloud:254c98ce"
CANDIDATE_INDEX = (
    "sha256:bf0da2be214d2729926142b6f02c402a73852295d6045f7b09e8c41f7ccf7ac1"
)
CANDIDATE_MANIFEST = (
    "sha256:841b5152ed3c4218616354455e28a7212846476b50d13f7f285619ef2f5b183c"
)
CANDIDATE_REVISION = "c2189d713a139a437e8778c8cc742977e0d68958"
PINNED = {
    "dns": "coredns/coredns:1.11.3@sha256:9caabbf6238b189a65d0d6e6ac138de60d6a1c419e5a341fbbb7c78382559c6e",
    "postgres": "postgres:16-alpine@sha256:f2f98726820d0342055351c6e9d36e705f5bfffb3dd53ff556325114b08afb6d",
    "redis": "redis:7-alpine@sha256:7f7d30b7fdd09467bac58198a1f166dd69789d348d4fe859cccb20e0cf287fbe",
}
# The hosted release's own gate qualifies its migrations on this store.
RELEASE_COMMIT = "584ca030e636671ac290673e6e9935353653bebc"
HOSTED_STORE = "postgres:17.12-alpine@sha256:f9cf3e1f0066f0eb0c48707d864f0ac5941e9ff454a072077d97a4d278d07d73"


class MixedFederationStack(unittest.TestCase):
    def configuration(self, dns=None):
        return probe.configuration(
            Path("/work"), SOURCE_SHA, dns, probe.HOSTED["v0.1.0"]
        )

    def test_alpha_is_the_released_server_image_by_digest(self):
        alpha = self.configuration()["services"]["aweb-alpha"]
        self.assertEqual(alpha["image"], ALPHA_IMAGE)
        self.assertNotIn("build", alpha)
        self.assertEqual(
            alpha["environment"]["AWEB_PUBLIC_ORIGIN"], probe.ORIGINS["alpha"]
        )

    def test_the_hosted_participant_is_the_loaded_image_never_pulled(self):
        hosted = self.configuration()["services"]["aweb-beta"]
        self.assertEqual(hosted["image"], HOSTED_NAME)
        self.assertEqual(hosted["pull_policy"], "never")
        self.assertEqual(hosted["platform"], "linux/amd64")
        self.assertNotIn("build", hosted)
        self.assertNotIn("command", hosted)
        self.assertNotIn("entrypoint", hosted)
        self.assertEqual(
            hosted["networks"], {"default": {"aliases": ["hosted.localhost"]}}
        )

    def test_the_hosted_service_gets_exactly_the_agreed_settings(self):
        hosted = self.configuration()["services"]["aweb-beta"]
        self.assertEqual(
            hosted["environment"],
            {
                "AWEB_CLOUD_ENVIRONMENT": "development",
                "APP_ENV": "development",
                "AWEB_FEDERATION_TEST": "1",
                "AWEB_CLOUD_DATABASE_URL": "postgresql://aweb:disposable@postgres-beta:5432/aweb",
                "AWEB_CLOUD_REDIS_URL": "redis://redis-beta:6379/0",
                "AWEB_CLOUD_AWID_REGISTRY_URL": native.REGISTRY,
                "AWEB_CLOUD_AWID_SERVICE_TOKEN": native.SERVICE_TOKEN,
                "AWEB_CLOUD_PUBLIC_ORIGIN": HOSTED_ORIGIN,
                "AWEB_REQUIRE_REGISTERED_CERTIFICATES": "true",
                "AWEB_ENFORCE_TEAM_KEY_PINS": "true",
            },
        )

    def test_the_registry_and_stores_are_the_fixtures_own_pinned_by_digest(self):
        mixed = self.configuration()["services"]
        fixture = native.configuration(Path("/work"), SOURCE_SHA, None)["services"]
        self.assertEqual(mixed["awid"]["environment"], fixture["awid"]["environment"])
        for name, kind in (
            ("dns", "dns"),
            ("postgres-awid", "postgres"),
            ("redis-awid", "redis"),
            ("postgres-alpha", "postgres"),
            ("redis-alpha", "redis"),
            ("redis-beta", "redis"),
        ):
            self.assertEqual(mixed[name]["image"], PINNED[kind], name)
            self.assertEqual(
                {**mixed[name], "image": None}, {**fixture[name], "image": None}, name
            )
            self.assertTrue(
                PINNED[kind].startswith(fixture[name]["image"] + "@sha256:")
            )

    def test_the_hosted_store_is_the_postgres_its_release_gate_qualifies(self):
        mixed = self.configuration()["services"]["postgres-beta"]
        fixture = native.configuration(Path("/work"), SOURCE_SHA, None)["services"]
        self.assertEqual(mixed["image"], HOSTED_STORE)
        self.assertEqual(
            {**mixed, "image": None}, {**fixture["postgres-beta"], "image": None}
        )

    def test_the_client_is_the_released_aw_pinned_to_the_test_registry(self):
        cli = self.configuration()["services"]["cli"]
        self.assertEqual(
            cli["build"],
            {
                "context": str(ROOT),
                "dockerfile": "scripts/e2e/mixed-federation.Dockerfile",
            },
        )
        self.assertEqual(
            cli["environment"],
            {
                "HOME": f"{native.HOMES}/user",
                "APP_ENV": "development",
                "AWID_REGISTRY_URL": native.REGISTRY,
            },
        )

    def test_dns_reaches_every_resolver_only_once_known(self):
        services = self.configuration()["services"]
        resolvers = ("awid", "aweb-alpha", "aweb-beta", "cli")
        for name in resolvers:
            self.assertNotIn("dns", services[name])
        services = self.configuration("10.0.0.2")["services"]
        for name in resolvers:
            self.assertEqual(services[name]["dns"], ["10.0.0.2"], name)

    def test_the_network_is_internal_and_no_service_publishes_a_port(self):
        configuration = self.configuration("10.0.0.2")
        self.assertEqual(configuration["networks"], {"default": {"internal": True}})
        for name, service in configuration["services"].items():
            self.assertNotIn("ports", service, name)

    def test_the_stack_carries_no_skip_or_insecure_exception(self):
        text = json.dumps(self.configuration("10.0.0.2"))
        for exception in ("SKIP_DNS", "INSECURE", "RATE_LIMIT", "skip-dns"):
            self.assertNotIn(exception, text)


class MixedFederationRegistry(unittest.TestCase):
    """The registry is the one the released client was gated against: AWID
    at the client's release commit, started as its image starts."""

    def test_the_registry_is_built_from_the_client_release_source(self):
        awid = probe.configuration(
            Path("/work"), SOURCE_SHA, None, probe.HOSTED["v0.1.0"]
        )["services"]["awid"]
        self.assertEqual(probe.REGISTRY_SOURCE, RELEASE_COMMIT)
        self.assertEqual(
            awid["build"],
            dict(context="/work/registry-source", dockerfile="awid/Dockerfile"),
        )
        self.assertNotIn("entrypoint", awid)
        self.assertNotIn("volumes", awid)

    def test_the_build_context_holds_exactly_that_commits_registry(self):
        import tempfile

        with tempfile.TemporaryDirectory() as work:
            context = probe.registry_source(Path(work))
            self.assertEqual(context, Path(work) / "registry-source")
            self.assertEqual(
                sorted(p.name for p in context.iterdir()), ["awid", "server"]
            )
            for path in ("awid/Dockerfile", "awid/src/awid_service/routes/teams.py"):
                shown = subprocess.run(
                    ["git", "-C", str(ROOT), "show", f"{RELEASE_COMMIT}:{path}"],
                    check=True,
                    capture_output=True,
                ).stdout
                self.assertEqual((context / path).read_bytes(), shown, path)
            self.assertEqual(
                sorted(p.name for p in Path(work).iterdir()), ["registry-source"]
            )


class RegistryWorld:
    """A customer's namespace and team setup: aw answers in order, and the
    registry's store holds the given team rows."""

    def __init__(self, teams):
        self.facts = dict(alpha={})
        self.teams = teams
        self.answers = [
            dict(
                status="prepared",
                registry_url=probe.REGISTRY,
                dns_name="_awid.alpha.test.local",
                dns_value="v=awid1;",
                controller_did="did:key:controller",
            ),
            dict(
                status="created",
                team_id="alpha:alpha.test.local",
                team_did_key="did:key:team",
            ),
        ]

    def aw(self, home, *args):
        return native.Result(0, json.dumps(self.answers.pop(0)), "")

    def publish(self, name, value):
        pass

    def await_record(self, name, value):
        pass

    def registry_rows(self, sql, *values):
        return [row for row in self.teams if values[0] in row.values()]


class MixedFederationNamespaceTeam(unittest.TestCase):
    TEAM = dict(domain="alpha.test.local", name="alpha", team_did_key="did:key:team")

    def test_the_registry_store_holds_the_created_team_key(self):
        world = RegistryWorld([dict(self.TEAM)])
        result = probe.namespace_team(world, "alpha")
        self.assertEqual(result["registry_team"], [self.TEAM])
        self.assertEqual(world.facts["alpha"]["team_did_key"], "did:key:team")

    def test_a_registry_team_under_another_key_fails(self):
        world = RegistryWorld([dict(self.TEAM, team_did_key="did:key:other")])
        with self.assertRaisesRegex(AssertionError, "registry holds"):
            probe.namespace_team(world, "alpha")

    def test_a_team_the_registry_lacks_fails(self):
        world = RegistryWorld([])
        with self.assertRaisesRegex(AssertionError, "registry holds"):
            probe.namespace_team(world, "alpha")


class MixedFederationClientBuild(unittest.TestCase):
    def test_the_client_is_the_released_tarball_checked_by_digest(self):
        text = (ROOT / "scripts/e2e/mixed-federation.Dockerfile").read_text()
        self.assertIn(
            "https://registry.npmjs.org/@awebai/aw-linux-x64/-/aw-linux-x64-1.36.60.tgz",
            text,
        )
        self.assertIn(
            "3d0eb42070c13798c697c77ffb39986803e6a4bb264b2a7acb9d251f39048f3a", text
        )
        self.assertRegex(text, r"sha256sum -c")
        self.assertRegex(text, r"RUN aw version")
        self.assertNotRegex(text, r"go build|COPY cli/")


class MixedFederationArtifacts(unittest.TestCase):
    def record(self, **changes):
        record = dict(
            id=HOSTED_INDEX,
            top=HOSTED_INDEX,
            manifest=HOSTED_MANIFEST,
            platform_id=HOSTED_MANIFEST,
            descriptor={
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "digest": HOSTED_MANIFEST,
                "size": 1234,
            },
            revision=HOSTED_REVISION,
        )
        record.update(changes)
        return record

    def test_the_gates_load_record_names_the_agreed_image(self):
        self.assertEqual(
            probe.hosted_record_findings(self.record(), probe.HOSTED["v0.1.0"]), []
        )

    def test_any_other_loaded_image_is_a_finding(self):
        for field, value in (
            ("id", "sha256:" + "0" * 64),
            ("descriptor", "sha256:" + "1" * 64),
            ("revision", "0" * 40),
            ("platform_id", "sha256:" + "3" * 64),
            ("top", "sha256:" + "4" * 64),
            ("manifest", "sha256:" + "5" * 64),
            ("descriptor", {"digest": "sha256:" + "6" * 64}),
            ("descriptor", HOSTED_MANIFEST),
        ):
            findings = probe.hosted_record_findings(
                self.record(**{field: value}), probe.HOSTED["v0.1.0"]
            )
            self.assertEqual(len(findings), 1, field)
            self.assertIn(field, findings[0])

    def test_a_record_without_the_fields_is_a_finding(self):
        for record in ({}, None):
            self.assertTrue(
                probe.hosted_record_findings(record, probe.HOSTED["v0.1.0"])
            )

    def test_the_local_name_is_the_loaded_index_and_its_amd64_manifest(self):
        v010 = probe.HOSTED["v0.1.0"]
        self.assertEqual(
            probe.hosted_name_findings(v010, HOSTED_INDEX, HOSTED_MANIFEST), []
        )
        self.assertEqual(
            len(
                probe.hosted_name_findings(v010, "sha256:" + "7" * 64, HOSTED_MANIFEST)
            ),
            1,
        )
        self.assertEqual(
            len(probe.hosted_name_findings(v010, HOSTED_INDEX, "sha256:" + "8" * 64)),
            1,
        )

    def test_the_hosted_image_is_named_from_its_index_then_inspected(self):
        commands = []

        def runner(args, input=None, timeout=None):
            commands.append(list(args))
            if args[:3] == ("docker", "image", "inspect"):
                platform = "--platform" in args
                return native.Result(
                    0, (HOSTED_MANIFEST if platform else HOSTED_INDEX) + "\n", ""
                )
            return native.Result(0, "", "")

        named = probe.Probe(
            Path("/e"), Path("/w"), SOURCE_SHA, runner, hosted=probe.HOSTED["v0.1.0"]
        ).name_hosted_image()
        self.assertEqual(
            commands,
            [
                ["docker", "image", "tag", HOSTED_INDEX, HOSTED_NAME],
                ["docker", "image", "inspect", "-f", "{{.Id}}", HOSTED_NAME],
                [
                    "docker",
                    "image",
                    "inspect",
                    "--platform",
                    "linux/amd64",
                    "-f",
                    "{{.Id}}",
                    HOSTED_NAME,
                ],
            ],
        )
        self.assertEqual(
            named, dict(name=HOSTED_NAME, id=HOSTED_INDEX, platform_id=HOSTED_MANIFEST)
        )

    def test_the_client_is_the_released_version(self):
        self.assertEqual(
            probe.client_version_findings(
                "aw 1.36.60\n  commit: 81e1f4ef9b1ca1f1e7cdd5611d4f5f80df1dbab5 (github.com/awebai/aw)\n"
            ),
            [],
        )
        self.assertTrue(probe.client_version_findings("aw 1.36.61\n"))
        self.assertTrue(probe.client_version_findings("aweb dev\n"))

    def test_the_self_hosted_server_runs_the_released_digest(self):
        self.assertEqual(probe.alpha_image_findings([ALPHA_IMAGE]), [])
        self.assertTrue(
            probe.alpha_image_findings(
                ["ghcr.io/awebai/aweb-server@sha256:" + "2" * 64]
            )
        )
        self.assertTrue(probe.alpha_image_findings([]))


class MixedFederationEvidence(unittest.TestCase):
    def test_the_kept_compose_file_carries_no_service_token(self):
        import tempfile

        with tempfile.TemporaryDirectory() as root:
            evidence, work = Path(root) / "evidence", Path(root) / "work"
            evidence.mkdir()
            work.mkdir()

            def runner(args, input=None, timeout=None):
                return native.Result(0, "", "")

            kept = probe.Probe(
                evidence, work, SOURCE_SHA, runner, hosted=probe.HOSTED["v0.1.0"]
            )
            kept.write_configuration("10.0.0.2")
            self.assertIn(native.SERVICE_TOKEN, kept.compose_file.read_text())
            receipt = kept.teardown()
            text = (evidence / "compose.json").read_text()
            self.assertNotIn(native.SERVICE_TOKEN, text)
            self.assertIn(probe.REDACTED, text)
            self.assertTrue(receipt["clean"])


class MixedFederationRefusal(unittest.TestCase):
    """The v0.1.0 hosted service does not serve /v1/federation/ at its root,
    so a self-hosted sender's delivery is relayed as an untyped peer 404."""

    OBSERVED = json.dumps(
        {
            "error": {
                "code": "http_error",
                "message": "send failed",
                "http_status": 404,
                "detail": f"Federated mail delivery to {HOSTED_ORIGIN} failed: HTTP 404",
            }
        }
    )

    def result(self, stdout, code=1):
        return native.Result(code, stdout, "")

    def test_the_relayed_peer_404_is_the_hosted_gap(self):
        error = probe.hosted_gap_refusal(self.result(self.OBSERVED))
        self.assertEqual(error["http_status"], 404)

    def test_any_other_outcome_is_not_the_hosted_gap(self):
        def changed(**fields):
            envelope = json.loads(self.OBSERVED)
            envelope["error"].update(fields)
            return json.dumps(envelope)

        for stdout, code in (
            (changed(http_status=424), 1),
            (changed(http_status=404.0), 1),
            (changed(http_status=True), 1),
            (
                changed(
                    detail="Federated mail delivery to http://alpha.localhost:8000 failed: HTTP 404"
                ),
                1,
            ),
            (changed(detail="recipient_route_missing"), 1),
            (changed(code="error"), 1),
            (changed(reason="recipient_route_missing"), 1),
            ("not json", 1),
            (json.dumps({"status": "delivered"}), 0),
            (self.OBSERVED, 0),
        ):
            with self.assertRaises(AssertionError, msg=stdout):
                probe.hosted_gap_refusal(self.result(stdout, code))

    SENT = [
        dict(message_id="m1", conversation_id="c1", body="from hosted bob\n"),
        dict(message_id="m2", conversation_id="c1", body="bob again\n"),
    ]

    def store(self, messages=None):
        return dict(hosted_messages=list(self.SENT if messages is None else messages))

    def verdict(self, results, after):
        return probe.hosted_gap_verdict(results, after, baseline=self.store())

    def test_an_unchanged_hosted_store_is_no_finding(self):
        errors, _ = self.verdict([self.result(self.OBSERVED)] * 2, self.store())
        self.assertEqual(errors, [])

    def test_a_reply_stored_under_another_conversation_is_a_finding(self):
        stray = dict(message_id="m3", conversation_id="c9", body="alice answers\n")
        errors, _ = self.verdict(
            [self.result(self.OBSERVED)] * 2, self.store(self.SENT + [stray])
        )
        self.assertEqual(len(errors), 1)
        self.assertIn("hosted store", errors[0])

    def test_a_retained_row_changed_in_place_is_a_finding(self):
        changed = [self.SENT[0], dict(self.SENT[1], body="alice answers\n")]
        errors, _ = self.verdict([self.result(self.OBSERVED)] * 2, self.store(changed))
        self.assertEqual(len(errors), 1)
        self.assertIn("hosted store", errors[0])

    def test_each_refusal_and_each_read_is_its_own_finding(self):
        delivered = self.result(json.dumps({"status": "delivered"}), 0)
        errors, evidence = self.verdict([delivered, delivered], self.store(messages=[]))
        self.assertEqual(len(errors), 3)
        self.assertEqual(evidence["after"]["hosted_messages"], [])
        self.assertEqual(evidence["baseline"], self.store())


class HostedWorld:
    """A probe whose servers hold their baseline tables until alice's first
    send, and the given tables from it; a read filtered by a value sees only
    the rows it names, as Postgres would."""

    def __init__(
        self,
        hosted_messages,
        release="v0.1.0",
        sends=None,
        inbox=(),
        alpha_messages=None,
        interrupted_at=None,
    ):
        self.hosted = probe.HOSTED[release]
        self.sends = list(sends or [])
        self.interrupted_at = interrupted_at
        self.send_calls = 0
        self.observed = []
        self.inbox = list(inbox)
        self.before = dict(
            beta=list(MixedFederationRefusal.SENT),
            alpha=list(MixedFederationRefusal.SENT),
        )
        self.after = dict(
            beta=list(hosted_messages),
            alpha=list(
                MixedFederationRefusal.SENT
                if alpha_messages is None
                else alpha_messages
            ),
        )
        self.tables = self.before
        self.facts = dict(
            alpha=dict(member=dict(home="alpha-alice", did_aw="did:aw:alice")),
            beta=dict(
                member=dict(
                    home="beta-bob",
                    alias="bob",
                    address="beta.test.local/bob",
                    did_aw="did:aw:bob",
                )
            ),
            exchange=dict(
                conversation_id="c1",
                message_ids=["m1", "m2"],
            ),
        )

    def baseline(self, messages):
        """The hosted store before alice's sends."""
        self.before["beta"] = list(messages)

    def aw(self, home, *args):
        if "inbox" in args:
            return native.Result(0, json.dumps(dict(messages=self.inbox)), "")
        self.tables = self.after
        call, self.send_calls = self.send_calls, self.send_calls + 1
        if call == self.interrupted_at:
            raise subprocess.TimeoutExpired(["aw", *args], 120)
        if self.sends:
            return native.Result(0, json.dumps(self.sends.pop(0)), "")
        return native.Result(1, MixedFederationRefusal.OBSERVED, "")

    def body(self, text):
        return "/work/homes/body.md"

    def observe(self, record):
        self.observed.append(record)

    def rows(self, side, sql, *values):
        """The rows a query sees: filtered by its value, and only the columns
        its select list names, as Postgres would return them."""
        rows = self.tables[side]
        if values:
            rows = [r for r in rows if values[0] in r.values()]
        selected = sql.split("SELECT", 1)[1].split("FROM", 1)[0].strip()
        if selected == "*":
            return [dict(r) for r in rows]
        names = [column.strip() for column in selected.split(",")]
        return [{name: r.get(name) for name in names} for r in rows]


class MixedFederationHostedReadback(unittest.TestCase):
    def test_a_retained_row_changed_in_any_column_fails_the_case(self):
        signed = [
            dict(row, signed_payload="as sent") for row in MixedFederationRefusal.SENT
        ]
        world = HostedWorld([signed[0], dict(signed[1], signed_payload="rewritten")])
        world.baseline(signed)
        with self.assertRaisesRegex(AssertionError, "hosted store"):
            probe.self_hosted_to_hosted(world)

    def test_the_refused_legs_pass_on_an_unchanged_hosted_store(self):
        world = HostedWorld(list(MixedFederationRefusal.SENT))
        evidence = probe.self_hosted_to_hosted(world)
        self.assertEqual(len(evidence["refused"]), 2)

    def test_a_reply_kept_under_another_conversation_fails_the_case(self):
        stray = dict(message_id="m3", conversation_id="c9", body="alice answers\n")
        world = HostedWorld(list(MixedFederationRefusal.SENT) + [stray])
        with self.assertRaisesRegex(AssertionError, "hosted store"):
            probe.self_hosted_to_hosted(world)

    def test_without_an_exchange_the_direction_is_recorded_as_not_attempted(self):
        world = HostedWorld(list(MixedFederationRefusal.SENT))
        del world.facts["exchange"]
        with self.assertRaisesRegex(AssertionError, "no message to answer"):
            probe.self_hosted_to_hosted(world)
        (record,) = world.observed
        self.assertEqual(
            (record["direction"], record["sends"], record["not_attempted"]),
            (
                "self-hosted-to-hosted",
                [],
                "hosted-to-self-hosted left no message to answer",
            ),
        )
        self.assertEqual(world.send_calls, 0)

    def test_the_exchange_is_kept_when_a_later_read_fails(self):
        world = HostedWorld(
            list(MixedFederationRefusal.SENT),
            sends=[
                dict(status="delivered", message_id="m1", conversation_id="c1"),
                dict(status="delivered", message_id="m2", conversation_id="c1"),
            ],
            inbox=[
                dict(message_id="m1", body="from hosted bob\n"),
                dict(message_id="m2", body="bob again\n"),
            ],
        )
        del world.facts["exchange"]
        world.facts["alpha"]["member"].update(
            alias="alice", address="alpha.test.local/alice"
        )
        with self.assertRaisesRegex(AssertionError, "alpha stores the conversation"):
            probe.hosted_to_self_hosted(world)
        self.assertEqual(
            world.facts["exchange"],
            dict(conversation_id="c1", message_ids=["m1", "m2"]),
        )


class MixedFederationIndependentDirections(unittest.TestCase):
    """A failed read in one direction leaves the other direction able to
    run, and every direction that sends nothing says why."""

    def forward_world(self, inbox):
        world = HostedWorld(
            list(MixedFederationRefusal.SENT),
            sends=[
                dict(status="delivered", message_id="m1", conversation_id="c1"),
                dict(status="delivered", message_id="m2", conversation_id="c1"),
            ],
            inbox=inbox,
        )
        del world.facts["exchange"]
        world.facts["alpha"]["member"].update(
            alias="alice", address="alpha.test.local/alice"
        )
        return world

    def test_a_failed_first_inbox_read_still_lets_the_reverse_direction_send(self):
        world = self.forward_world(inbox=[])
        with self.assertRaisesRegex(AssertionError, "alice's inbox holds"):
            probe.hosted_to_self_hosted(world)
        self.assertEqual(world.send_calls, 2)
        self.assertEqual(
            world.facts["exchange"],
            dict(conversation_id="c1", message_ids=["m1", "m2"]),
        )
        self.assertEqual(
            [s["outcome"] for s in world.observed[0]["sends"]],
            ["delivered", "delivered"],
        )
        probe.self_hosted_to_hosted(world)
        self.assertEqual(world.send_calls, 4)
        self.assertEqual(
            [s["outcome"] for s in world.observed[1]["sends"]],
            ["refused", "refused"],
        )

    def test_a_failed_baseline_read_is_recorded_as_not_attempted(self):
        world = HostedWorld(list(MixedFederationRefusal.SENT))

        def unreadable(side, sql, *values):
            raise OSError("store unreachable")

        world.rows = unreadable
        with self.assertRaisesRegex(OSError, "store unreachable"):
            probe.self_hosted_to_hosted(world)
        (record,) = world.observed
        self.assertEqual(
            (record["direction"], record["sends"], world.send_calls),
            ("self-hosted-to-hosted", [], 0),
        )
        self.assertIn("OSError('store unreachable')", record["not_attempted"])
        self.assertNotIn("outcome", record)


class MixedFederationCommandReceipt(unittest.TestCase):
    def receipts(self, *calls):
        import tempfile

        with tempfile.TemporaryDirectory() as root:
            evidence = Path(root)

            def runner(args, input=None, timeout=None):
                return native.Result(0, "{}", "")

            kept = native.Probe(evidence, evidence, SOURCE_SHA, runner)
            for argv, workdir in calls:
                kept.client(*argv, workdir=workdir)
            return [
                json.loads(line)
                for line in (evidence / "commands.jsonl").read_text().splitlines()
            ]

    def test_two_homes_with_the_same_arguments_are_told_apart(self):
        argv = ["aw", "--json", "whoami"]
        first, second = self.receipts(
            (argv, "/work/homes/alpha-alice"), (argv, "/work/homes/beta-bob")
        )
        self.assertEqual(first["workdir"], "/work/homes/alpha-alice")
        self.assertEqual(second["workdir"], "/work/homes/beta-bob")
        self.assertEqual(first["argv"], second["argv"])

    def test_a_command_without_a_workdir_keeps_the_native_receipt(self):
        (receipt,) = self.receipts((["aweb", "--json", "whoami"], None))
        self.assertEqual(set(receipt), {"argv", "code", "stdout", "stderr"})


class MixedFederationJourney(unittest.TestCase):
    names = [name for name, _ in probe.cases()]

    def test_each_direction_needs_only_the_provisioning(self):
        setup = tuple(self.names[: self.names.index("hosted-to-self-hosted")])
        self.assertEqual(
            probe.needs(),
            {"hosted-to-self-hosted": setup, "self-hosted-to-hosted": setup},
        )
        self.assertEqual(self.names[len(setup) :], list(probe.DIRECTIONS))

    def test_the_artifacts_are_checked_before_anything_else(self):
        self.assertEqual(self.names[0], "artifacts")

    def test_both_origins_are_set_before_any_cross_server_mail(self):
        last_origin = max(
            i for i, n in enumerate(self.names) if n.endswith("/delivery_origin")
        )
        first_cross = self.names.index("hosted-to-self-hosted")
        self.assertLess(last_origin, first_cross)

    def test_the_hosted_outbound_leg_runs_before_the_refused_legs(self):
        self.assertEqual(
            self.names[-2:], ["hosted-to-self-hosted", "self-hosted-to-hosted"]
        )

    def test_each_side_is_provisioned_by_the_customer_path(self):
        for step in (
            "namespace_team",
            "addressed_member",
            "team_service",
            "workspace_binding",
            "delivery_origin",
        ):
            for side in ("alpha", "beta"):
                self.assertIn(f"{side}/{step}", self.names)


class MixedFederationServiceURLs(unittest.TestCase):
    def test_the_hosted_service_is_reached_under_its_mount(self):
        self.assertEqual(probe.ORIGINS["beta"], HOSTED_ORIGIN)
        self.assertEqual(probe.SERVICE_URLS["beta"], HOSTED_ORIGIN + "/api")
        self.assertEqual(probe.REGISTRATION_URLS["beta"], HOSTED_ORIGIN)

    def test_the_self_hosted_service_is_reached_at_its_origin(self):
        for urls in (probe.SERVICE_URLS, probe.REGISTRATION_URLS):
            self.assertEqual(urls["alpha"], probe.ORIGINS["alpha"])

    def test_no_origin_carries_a_path(self):
        for origin in probe.ORIGINS.values():
            self.assertRegex(origin, r"^http://[a-z]+\.localhost:8000$")


class MixedFederationRelease(unittest.TestCase):
    def test_each_release_names_its_own_image_and_inbound_outcome(self):
        v010, candidate = probe.HOSTED["v0.1.0"], probe.HOSTED["v0.1.1-candidate"]
        self.assertEqual(
            (v010.index, v010.manifest, v010.revision, v010.name, v010.inbound),
            (HOSTED_INDEX, HOSTED_MANIFEST, HOSTED_REVISION, HOSTED_NAME, "refused"),
        )
        self.assertEqual(
            (
                candidate.index,
                candidate.manifest,
                candidate.revision,
                candidate.name,
                candidate.inbound,
            ),
            (
                CANDIDATE_INDEX,
                CANDIDATE_MANIFEST,
                CANDIDATE_REVISION,
                "aeen-cloud:c2189d71",
                "accepted",
            ),
        )
        self.assertEqual(set(probe.HOSTED), {"v0.1.0", "v0.1.1-candidate"})

    def test_the_candidate_stack_runs_the_candidate_image(self):
        hosted = probe.configuration(
            Path("/work"), SOURCE_SHA, None, probe.HOSTED["v0.1.1-candidate"]
        )["services"]["aweb-beta"]
        self.assertEqual(hosted["image"], "aeen-cloud:c2189d71")
        self.assertEqual(hosted["pull_policy"], "never")

    def test_the_candidate_record_is_checked_against_the_candidate(self):
        candidate = probe.HOSTED["v0.1.1-candidate"]
        record = dict(
            id=CANDIDATE_INDEX,
            top=CANDIDATE_INDEX,
            manifest=CANDIDATE_MANIFEST,
            platform_id=CANDIDATE_MANIFEST,
            descriptor={"digest": CANDIDATE_MANIFEST},
            revision=CANDIDATE_REVISION,
        )
        self.assertEqual(probe.hosted_record_findings(record, candidate), [])
        self.assertTrue(probe.hosted_record_findings(record, probe.HOSTED["v0.1.0"]))

    def test_a_run_names_its_hosted_release_or_is_refused(self):
        self.assertIs(
            probe.selected_hosted({"MIXED_FEDERATION_HOSTED": "v0.1.0"}),
            probe.HOSTED["v0.1.0"],
        )
        for environment in (
            {},
            {"MIXED_FEDERATION_HOSTED": ""},
            {"MIXED_FEDERATION_HOSTED": "latest"},
        ):
            with self.assertRaises(SystemExit):
                probe.selected_hosted(environment)


class MixedFederationHostedInbound(unittest.TestCase):
    """On a release that serves federation at its root, alice's reply and
    fresh send are delivered, and the hosted store gains exactly them."""

    SENDS = [
        dict(status="delivered", message_id="m3", conversation_id="c1"),
        dict(status="delivered", message_id="m4", conversation_id="c2"),
    ]

    def inbound(self, message_id, conversation_id, body):
        return dict(
            message_id=message_id,
            conversation_id=conversation_id,
            from_did="did:aw:alice",
            to_did="did:aw:bob",
            body=body + "\n",
        )

    def outgoing(self, message_id, conversation_id, body, mode="legacy_plaintext_v1"):
        return dict(
            message_id=message_id,
            conversation_id=conversation_id,
            body=body + "\n",
            content_mode=mode,
        )

    def world(self, messages=None, sends=None, alpha=None):
        good_messages = list(MixedFederationRefusal.SENT) + [
            self.inbound("m3", "c1", probe.REPLY_BODY),
            self.inbound("m4", "c2", probe.FRESH_BODY),
        ]
        inbox = [
            dict(message_id="m3", body=probe.REPLY_BODY + "\n"),
            dict(message_id="m4", body=probe.FRESH_BODY + "\n"),
        ]
        return HostedWorld(
            good_messages if messages is None else messages,
            release="v0.1.1-candidate",
            sends=[dict(s) for s in (self.SENDS if sends is None else sends)],
            inbox=inbox,
            alpha_messages=list(MixedFederationRefusal.SENT)
            + [
                self.outgoing("m3", "c1", probe.REPLY_BODY),
                self.outgoing("m4", "c2", probe.FRESH_BODY),
            ]
            if alpha is None
            else alpha,
        )

    def test_a_missing_outgoing_row_on_alices_server_fails(self):
        alpha = list(MixedFederationRefusal.SENT) + [
            self.outgoing("m3", "c1", probe.REPLY_BODY)
        ]
        with self.assertRaisesRegex(AssertionError, "alpha store"):
            probe.self_hosted_to_hosted(self.world(alpha=alpha))

    def test_an_outgoing_row_in_another_mode_fails(self):
        alpha = list(MixedFederationRefusal.SENT) + [
            self.outgoing("m3", "c1", probe.REPLY_BODY),
            self.outgoing("m4", "c2", probe.FRESH_BODY, mode="e2ee_v1"),
        ]
        with self.assertRaisesRegex(AssertionError, "alpha store"):
            probe.self_hosted_to_hosted(self.world(alpha=alpha))

    def test_both_sends_delivered_and_stored_once_each_pass(self):
        evidence = probe.self_hosted_to_hosted(self.world())
        self.assertEqual([s["message_id"] for s in evidence["sent"]], ["m3", "m4"])

    def test_a_delivered_send_the_hosted_store_lacks_fails(self):
        messages = list(MixedFederationRefusal.SENT) + [
            self.inbound("m3", "c1", probe.REPLY_BODY)
        ]
        with self.assertRaisesRegex(AssertionError, "hosted store"):
            probe.self_hosted_to_hosted(self.world(messages=messages))

    def test_an_inbound_row_naming_another_sender_fails(self):
        messages = list(MixedFederationRefusal.SENT) + [
            self.inbound("m3", "c1", probe.REPLY_BODY),
            dict(self.inbound("m4", "c2", probe.FRESH_BODY), from_did="did:aw:mallory"),
        ]
        with self.assertRaisesRegex(AssertionError, "hosted store"):
            probe.self_hosted_to_hosted(self.world(messages=messages))

    def test_a_baseline_row_changed_fails(self):
        messages = [
            MixedFederationRefusal.SENT[0],
            dict(MixedFederationRefusal.SENT[1], body="changed\n"),
            self.inbound("m3", "c1", probe.REPLY_BODY),
            self.inbound("m4", "c2", probe.FRESH_BODY),
        ]
        with self.assertRaisesRegex(AssertionError, "hosted store"):
            probe.self_hosted_to_hosted(self.world(messages=messages))

    def test_a_refused_send_on_the_candidate_fails(self):
        with self.assertRaisesRegex(AssertionError, "send 1"):
            probe.self_hosted_to_hosted(self.world(sends=self.SENDS[:1]))

    def test_a_delivered_send_missing_from_bobs_inbox_fails(self):
        world = self.world()
        world.inbox = world.inbox[:1]
        with self.assertRaisesRegex(AssertionError, "inbox"):
            probe.self_hosted_to_hosted(world)

    def test_the_reply_must_stay_in_bobs_conversation(self):
        sends = [dict(self.SENDS[0], conversation_id="c9"), self.SENDS[1]]
        with self.assertRaisesRegex(AssertionError, "conversation"):
            probe.self_hosted_to_hosted(self.world(sends=sends))


class MixedFederationObserved(unittest.TestCase):
    """Each direction is recorded as it was observed, whatever the verdict."""

    def test_a_delivered_send_is_described_by_its_ids(self):
        result = native.Result(
            0,
            json.dumps(dict(status="delivered", message_id="m3", conversation_id="c1")),
            "",
        )
        self.assertEqual(
            probe.described_send(result),
            dict(outcome="delivered", message_id="m3", conversation_id="c1"),
        )

    def test_a_refused_send_is_described_by_its_status_reason_and_detail(self):
        result = native.Result(1, MixedFederationRefusal.OBSERVED, "")
        self.assertEqual(
            probe.described_send(result),
            dict(
                outcome="refused",
                http_status=404,
                reason=None,
                detail=f"Federated mail delivery to {HOSTED_ORIGIN} failed: HTTP 404",
            ),
        )

    def test_anything_else_is_described_as_it_came(self):
        described = probe.described_send(native.Result(2, "not json", "boom"))
        self.assertEqual(described["outcome"], "unrecognised")
        self.assertEqual(described["code"], 2)

    def test_the_refused_direction_is_recorded_even_when_the_case_fails(self):
        stray = dict(message_id="m3", conversation_id="c9", body="alice answers\n")
        world = HostedWorld(list(MixedFederationRefusal.SENT) + [stray])
        with self.assertRaises(AssertionError):
            probe.self_hosted_to_hosted(world)
        (record,) = world.observed
        self.assertEqual(record["direction"], "self-hosted-to-hosted")
        self.assertEqual(record["release"], "v0.1.0")
        self.assertEqual(
            [send["outcome"] for send in record["sends"]], ["refused", "refused"]
        )
        self.assertEqual(record["sends"][0]["http_status"], 404)

    def test_a_refused_hosted_send_is_recorded_before_the_case_fails(self):
        world = HostedWorld(list(MixedFederationRefusal.SENT))
        world.facts["alpha"]["member"]["address"] = "alpha.test.local/alice"
        with self.assertRaises(AssertionError):
            probe.hosted_to_self_hosted(world)
        (record,) = world.observed
        self.assertEqual(
            (record["direction"], record["release"]),
            ("hosted-to-self-hosted", "v0.1.0"),
        )
        self.assertEqual(
            [(s["outcome"], s["http_status"]) for s in record["sends"]],
            [("refused", 404)],
        )

    def test_an_interrupted_second_send_is_recorded_as_indeterminate(self):
        world = HostedWorld(list(MixedFederationRefusal.SENT), interrupted_at=1)
        with self.assertRaises(subprocess.TimeoutExpired):
            probe.self_hosted_to_hosted(world)
        (record,) = world.observed
        self.assertEqual(record["direction"], "self-hosted-to-hosted")
        self.assertEqual(
            [s["outcome"] for s in record["sends"]], ["refused", "indeterminate"]
        )
        self.assertIn("TimeoutExpired", record["sends"][1]["error"])

    def test_an_interrupted_hosted_send_is_recorded_as_indeterminate(self):
        world = HostedWorld(list(MixedFederationRefusal.SENT), interrupted_at=0)
        world.facts["alpha"]["member"]["address"] = "alpha.test.local/alice"
        with self.assertRaises(subprocess.TimeoutExpired):
            probe.hosted_to_self_hosted(world)
        (record,) = world.observed
        self.assertEqual(
            (record["direction"], [s["outcome"] for s in record["sends"]]),
            ("hosted-to-self-hosted", ["indeterminate"]),
        )

    def test_the_accepted_direction_is_recorded_with_its_ids(self):
        world = MixedFederationHostedInbound().world()
        probe.self_hosted_to_hosted(world)
        (record,) = world.observed
        self.assertEqual(record["release"], "v0.1.1-candidate")
        self.assertEqual(
            [(s["outcome"], s["message_id"]) for s in record["sends"]],
            [("delivered", "m3"), ("delivered", "m4")],
        )

    def test_the_probe_keeps_each_observation_in_its_evidence(self):
        import tempfile

        with tempfile.TemporaryDirectory() as root:
            kept = probe.Probe(
                Path(root), Path(root), SOURCE_SHA, hosted=probe.HOSTED["v0.1.0"]
            )
            kept.observe(dict(direction="d1", sends=[]))
            kept.observe(dict(direction="d2", sends=[]))
            lines = (Path(root) / "observed.jsonl").read_text().splitlines()
        self.assertEqual([json.loads(l)["direction"] for l in lines], ["d1", "d2"])


if __name__ == "__main__":
    unittest.main()
