"""The native federation probe owns a strict two-server stack and a stamped aweb."""

import importlib.util
import contextlib
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest
import unittest.mock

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


probe = load("native_federation")


class NativeFederationStack(unittest.TestCase):
    def configuration(self, dns=None):
        return probe.configuration(Path("/work"), SOURCE_SHA, dns)

    def test_the_stack_carries_no_skip_or_insecure_exception(self):
        text = json.dumps(self.configuration("10.0.0.2"))
        for exception in (
            "SKIP_DNS",
            "INSECURE",
            "RATE_LIMIT",
            "skip-dns",
        ):
            self.assertNotIn(exception, text)

    def test_services_build_from_this_checkout_and_the_client_is_stamped(self):
        services = self.configuration()["services"]
        self.assertEqual(
            services["awid"]["build"],
            {"context": str(ROOT), "dockerfile": "awid/Dockerfile"},
        )
        for side in ("alpha", "beta"):
            self.assertEqual(
                services[f"aweb-{side}"]["build"],
                {"context": str(ROOT), "dockerfile": "server/Dockerfile"},
            )
        self.assertEqual(
            services["cli"]["build"],
            {
                "context": str(ROOT),
                "dockerfile": "scripts/e2e/native-federation.Dockerfile",
                "args": {"SOURCE_SHA": SOURCE_SHA},
            },
        )

    def test_each_server_has_its_own_store_and_loopback_origin(self):
        services = self.configuration()["services"]
        for side in ("alpha", "beta"):
            server = services[f"aweb-{side}"]
            origin = probe.ORIGINS[side]
            self.assertEqual(origin, f"http://{side}.localhost:8000")
            self.assertEqual(server["environment"]["AWEB_PUBLIC_ORIGIN"], origin)
            self.assertEqual(
                server["networks"], {"default": {"aliases": [f"{side}.localhost"]}}
            )
            self.assertIn(
                f"@postgres-{side}:5432/", server["environment"]["AWEB_DATABASE_URL"]
            )
            self.assertIn(f"redis-{side}:6379", server["environment"]["AWEB_REDIS_URL"])
            self.assertEqual(server["environment"]["AWID_REGISTRY_URL"], probe.REGISTRY)

    def test_the_registry_runs_the_real_app_with_its_own_standing_signer(self):
        awid = self.configuration()["services"]["awid"]
        self.assertEqual(
            awid["entrypoint"], ["python", "/launch/native_federation_registry.py"]
        )
        self.assertEqual(awid["environment"]["AWID_PUBLIC_ORIGINS"], probe.REGISTRY)
        launcher = (ROOT / "scripts/e2e/native_federation_registry.py").read_text()
        self.assertIn("from awid_service.main import create_app", launcher)
        self.assertIn("StandingSigner(", launcher)
        self.assertIn('"http://awid:8010"', launcher)

    def test_dns_reaches_every_resolver_only_once_known(self):
        without = self.configuration()["services"]
        for name in ("awid", "aweb-alpha", "aweb-beta", "cli"):
            self.assertNotIn("dns", without[name])
        resolved = self.configuration("10.0.0.2")["services"]
        for name in ("awid", "aweb-alpha", "aweb-beta", "cli"):
            self.assertEqual(resolved[name]["dns"], ["10.0.0.2"])

    def test_the_client_runs_in_explicit_development_mode_and_nothing_else(self):
        cli = self.configuration("10.0.0.2")["services"]["cli"]
        self.assertEqual(
            cli["environment"], {"HOME": "/work/homes/user", "APP_ENV": "development"}
        )

    def test_the_journey_checks_the_clients_actual_environment_first(self):
        self.assertEqual(probe.cases()[0][0], "head-build")
        source = Path(probe.__file__).read_text()
        body = source.split("def head_build", 1)[1].split("\ndef ", 1)[0]
        self.assertIn('"printenv"', body)
        self.assertIn('"APP_ENV"', body)

    def test_no_service_publishes_a_host_port(self):
        for name, service in self.configuration("10.0.0.2")["services"].items():
            self.assertNotIn("ports", service, name)


class NativeFederationZone(unittest.TestCase):
    def test_the_zone_serves_each_published_record_under_a_new_serial(self):
        first = probe.zone_text(1, {})
        second = probe.zone_text(
            2, {"_awid.alpha.test.local": "awid=v1; controller=did:key:z6Mk;"}
        )
        self.assertIn("(1 1 1 1 1)", first)
        self.assertIn("(2 1 1 1 1)", second)
        self.assertIn(
            '_awid.alpha.test.local. 1 IN TXT "awid=v1; controller=did:key:z6Mk;"',
            second,
        )
        self.assertTrue(second.startswith("$ORIGIN test.local.\n"))


class NativeFederationRefusal(unittest.TestCase):
    BOB = "did:aw:4DwoKWEcKo5DCoVSPsDasujZugRr"
    CONTROLLER = "did:key:z6MkController"
    # The CLI envelope run 47475225339 returned for the absent route, with the
    # reason the contract names for an unrouted recipient (aweb-aeeo).
    OBSERVED = {
        "error": {
            "code": "http_error",
            "message": 'aweb: http 424: {"detail":"recipient_route_missing","reason":"recipient_route_missing","retryable":false,"correlation_id":"d9650635-c462-4a86-984a-6d9fed22b75d","did_aw":"did:aw:4DwoKWEcKo5DCoVSPsDasujZugRr"}',
            "http_status": 424,
            "detail": "recipient_route_missing",
            "reason": "recipient_route_missing",
        }
    }

    def result(self, code, payload):
        return probe.Result(code, json.dumps(payload), "")

    def error(self, **fields):
        return {"error": dict(self.OBSERVED["error"], **fields)}

    def test_the_observed_structured_refusal_is_the_absent_route(self):
        refused = probe.absent_delivery_origin_refusal(self.result(2, self.OBSERVED))
        self.assertEqual(
            (
                refused["code"],
                refused["http_status"],
                refused["reason"],
                refused["detail"],
            ),
            ("http_error", 424, "recipient_route_missing", "recipient_route_missing"),
        )

    def test_the_recipients_route_is_not_reported_as_the_senders(self):
        with self.assertRaises(AssertionError):
            probe.absent_delivery_origin_refusal(
                self.result(
                    2,
                    self.error(
                        reason="sender_route_missing", detail="sender_route_missing"
                    ),
                )
            )

    def test_prose_is_no_pass_criterion(self):
        refused = probe.absent_delivery_origin_refusal(
            self.result(2, self.error(message="anything at all"))
        )
        self.assertEqual(refused["reason"], "recipient_route_missing")

    def test_any_other_outcome_is_not_the_negative_control(self):
        without_reason = {"error": dict(self.OBSERVED["error"])}
        del without_reason["error"]["reason"]
        without_status = {"error": dict(self.OBSERVED["error"])}
        del without_status["error"]["http_status"]
        without_code = {"error": dict(self.OBSERVED["error"])}
        del without_code["error"]["code"]
        without_detail = {"error": dict(self.OBSERVED["error"])}
        del without_detail["error"]["detail"]
        for code, payload in (
            (0, {"conversation_id": "c"}),
            (1, self.OBSERVED),
            (2, self.error(http_status=422)),
            (2, self.error(http_status="424")),
            (2, self.error(http_status=424.0)),
            (2, self.error(http_status=True)),
            (2, without_status),
            (2, without_reason),
            (2, self.error(reason="recipient_identity_not_found")),
            (2, self.error(reason="")),
            (2, without_code),
            (2, self.error(code="refusal")),
            (2, without_detail),
            (2, self.error(detail="recipient_identity_not_found")),
        ):
            with self.assertRaises(AssertionError):
                probe.absent_delivery_origin_refusal(self.result(code, payload))

    def reads(self, **changes):
        reads = dict(
            stored={"alpha": [], "beta": []},
            address={
                "did_aw": self.BOB,
                "delivery": {"origin": None, "source": "namespace"},
            },
            namespace={
                "controller_did": self.CONTROLLER,
                "default_delivery_origin": None,
            },
        )
        reads.update(changes)
        return reads

    def verdict(self, result, reads):
        return probe.absent_route_verdict(
            result, reads, recipient_did_aw=self.BOB, controller_did=self.CONTROLLER
        )

    def test_the_observed_run_with_its_reads_passes_on_structure_and_reads(self):
        errors, evidence = self.verdict(self.result(2, self.OBSERVED), self.reads())
        self.assertEqual(errors, [])
        self.assertEqual(evidence["reads"], self.reads())
        self.assertEqual(set(evidence), {"refused", "reads"})

    def test_a_wrong_refusal_still_carries_every_independent_read(self):
        errors, evidence = self.verdict(
            self.result(2, self.error(reason="recipient_identity_not_found")),
            self.reads(),
        )
        self.assertEqual(len(errors), 1)
        self.assertIn("recipient_identity_not_found", errors[0])
        self.assertEqual(evidence["reads"], self.reads())

    def test_each_independent_read_is_its_own_finding(self):
        for changes, word in (
            (dict(stored={"alpha": [{"message_id": "m"}], "beta": []}), "alpha"),
            (dict(stored={"alpha": [], "beta": [{"message_id": "m"}]}), "beta"),
            (dict(address=None), "address"),
            (
                dict(
                    address={
                        "did_aw": "did:aw:other",
                        "delivery": {"origin": None, "source": "namespace"},
                    }
                ),
                "address",
            ),
            (
                dict(
                    address={
                        "did_aw": self.BOB,
                        "delivery": {
                            "origin": "http://beta.localhost:8000",
                            "source": "namespace",
                        },
                    }
                ),
                "address",
            ),
            (
                dict(
                    namespace={
                        "controller_did": self.CONTROLLER,
                        "default_delivery_origin": "http://x",
                    }
                ),
                "namespace",
            ),
            (
                dict(
                    namespace={
                        "controller_did": "did:key:other",
                        "default_delivery_origin": None,
                    }
                ),
                "namespace",
            ),
            (dict(stored={"alpha": "unread: boom", "beta": []}), "alpha"),
        ):
            errors, _ = self.verdict(
                self.result(2, self.OBSERVED), self.reads(**changes)
            )
            self.assertEqual(len(errors), 1, changes)
            self.assertIn(word, errors[0])

    def test_a_namespace_must_state_its_origin_as_null(self):
        errors, _ = self.verdict(
            self.result(2, self.OBSERVED),
            self.reads(namespace={"controller_did": self.CONTROLLER}),
        )
        self.assertEqual(len(errors), 1)
        self.assertIn("namespace", errors[0])

    def test_a_malformed_envelope_is_a_finding_that_keeps_the_reads(self):
        for stdout in (
            json.dumps({"error": None}),
            json.dumps({"error": "refused"}),
            json.dumps(["error"]),
            json.dumps({}),
            "not json",
        ):
            errors, evidence = self.verdict(probe.Result(2, stdout, ""), self.reads())
            self.assertEqual(len(errors), 1, stdout)
            self.assertIn("refusal", errors[0])
            self.assertEqual(evidence["reads"], self.reads())

    def test_prose_naming_another_identity_does_not_decide_the_verdict(self):
        message = self.OBSERVED["error"]["message"].replace(self.BOB, "did:aw:other")
        errors, evidence = self.verdict(
            self.result(2, self.error(message=message)), self.reads()
        )
        self.assertEqual(errors, [])
        self.assertEqual(evidence["refused"]["message"], message)
        unbound = dict(
            address={
                "did_aw": "did:aw:other",
                "delivery": {"origin": None, "source": "namespace"},
            }
        )
        errors, _ = self.verdict(self.result(2, self.OBSERVED), self.reads(**unbound))
        self.assertEqual(len(errors), 1)
        self.assertIn("registry address", errors[0])


class NativeFederationOneSideRouted(unittest.TestCase):
    """alpha's namespace has its origin and beta's has none yet."""

    ALPHA = "http://alpha.localhost:8000"

    def result(self, code, error):
        return probe.Result(code, json.dumps({"error": error}), "")

    def reads(self, **changes):
        reads = dict(
            stored={"alpha": [], "beta": []},
            origins={"alpha": self.ALPHA, "beta": None},
        )
        reads.update(changes)
        return reads

    RECIPIENT = dict(
        code="http_error",
        message="aweb: http 424",
        http_status=424,
        reason="recipient_route_missing",
        detail="recipient_route_missing",
    )
    SENDER = dict(
        code="http_error",
        message="aweb: http 424",
        http_status=424,
        detail="Federated mail delivery to http://alpha.localhost:8000 failed: sender_route_missing",
    )

    def verdict(self, error, reads, refusal, code=2):
        return probe.one_side_routed_verdict(
            self.result(code, error), reads, refusal=refusal
        )

    def test_an_unrouted_recipient_is_refused_as_the_recipients_route(self):
        errors, evidence = self.verdict(
            self.RECIPIENT, self.reads(), probe.RECIPIENT_UNROUTED
        )
        self.assertEqual(errors, [])
        self.assertEqual(evidence["refused"]["reason"], "recipient_route_missing")

    def test_an_unrouted_sender_is_refused_by_the_recipients_server(self):
        errors, evidence = self.verdict(
            self.SENDER, self.reads(), probe.SENDER_UNROUTED
        )
        self.assertEqual(errors, [])
        self.assertNotIn("reason", evidence["refused"])

    def test_each_party_is_not_the_other(self):
        for error, refusal in (
            (self.RECIPIENT, probe.SENDER_UNROUTED),
            (self.SENDER, probe.RECIPIENT_UNROUTED),
            (
                dict(self.RECIPIENT, reason="sender_route_missing"),
                probe.RECIPIENT_UNROUTED,
            ),
            (dict(self.SENDER, reason="sender_route_missing"), probe.SENDER_UNROUTED),
            (dict(self.SENDER, http_status=502), probe.SENDER_UNROUTED),
        ):
            errors, _ = self.verdict(error, self.reads(), refusal)
            self.assertEqual(len(errors), 1, (error, refusal))
            self.assertIn("refusal", errors[0])

    def test_each_independent_read_is_its_own_finding(self):
        for changes, word in (
            (dict(stored={"alpha": [{"message_id": "m"}], "beta": []}), "alpha store"),
            (dict(stored={"alpha": [], "beta": "unread: boom"}), "beta store"),
            (dict(origins={"alpha": None, "beta": None}), "alpha namespace"),
            (dict(origins={"alpha": self.ALPHA, "beta": self.ALPHA}), "beta namespace"),
            (dict(origins={"alpha": "unread: boom", "beta": None}), "alpha namespace"),
        ):
            errors, evidence = self.verdict(
                self.RECIPIENT, self.reads(**changes), probe.RECIPIENT_UNROUTED
            )
            self.assertEqual(len(errors), 1, changes)
            self.assertIn(word, errors[0])
            self.assertEqual(evidence["reads"], self.reads(**changes))

    def test_a_delivered_send_is_no_refusal_and_keeps_the_reads(self):
        errors, evidence = probe.one_side_routed_verdict(
            probe.Result(0, json.dumps({"status": "delivered"}), ""),
            self.reads(),
            refusal=probe.RECIPIENT_UNROUTED,
        )
        self.assertEqual(len(errors), 1)
        self.assertEqual(evidence["reads"], self.reads())


class NativeFederationUnknownRecipient(unittest.TestCase):
    ERROR = dict(
        code="http_error",
        message="aweb: http 404",
        http_status=404,
        reason="recipient_identity_not_found",
        detail="Recipient address not found: beta.test.local/nobody. Check the address and try again.",
    )

    def verdict(self, error, reads):
        return probe.unknown_recipient_verdict(
            probe.Result(2, json.dumps({"error": error}), ""),
            reads,
            address="beta.test.local/nobody",
        )

    def reads(self, **changes):
        reads = dict(stored={"alpha": [], "beta": []}, address=None)
        reads.update(changes)
        return reads

    def test_an_unregistered_name_is_refused_as_not_found(self):
        errors, _ = self.verdict(self.ERROR, self.reads())
        self.assertEqual(errors, [])

    def test_another_refusal_or_a_registered_name_is_a_finding(self):
        for error, reads, word in (
            (dict(self.ERROR, http_status=424), self.reads(), "refusal"),
            (
                dict(self.ERROR, reason="recipient_route_missing"),
                self.reads(),
                "refusal",
            ),
            (
                dict(self.ERROR, detail="Recipient address not found"),
                self.reads(),
                "refusal",
            ),
            (
                self.ERROR,
                self.reads(address={"did_aw": "did:aw:x"}),
                "registry address",
            ),
            (
                self.ERROR,
                self.reads(stored={"alpha": [], "beta": [{"m": 1}]}),
                "beta store",
            ),
        ):
            errors, _ = self.verdict(error, reads)
            self.assertEqual(len(errors), 1, (error, reads))
            self.assertIn(word, errors[0])


class NativeFederationJourney(unittest.TestCase):
    def names(self):
        return [name for name, _ in probe.cases()]

    def test_one_side_routed_controls_run_while_only_alpha_has_its_origin(self):
        names = self.names()
        for control in ("recipient-unrouted", "sender-unrouted"):
            self.assertLess(names.index("alpha/delivery_origin"), names.index(control))
            self.assertLess(names.index(control), names.index("beta/delivery_origin"))

    def test_the_unknown_recipient_runs_last_after_the_exchange(self):
        names = self.names()
        self.assertEqual(names[-1], "unknown-recipient")
        self.assertLess(
            names.index("cross-server-mail"), names.index("unknown-recipient")
        )

    def test_the_missing_origin_negative_runs_before_either_origin_is_set(self):
        names = self.names()
        self.assertLess(
            names.index("absent-cross-server-route"),
            min(
                names.index("alpha/delivery_origin"),
                names.index("beta/delivery_origin"),
            ),
        )

    def test_cross_server_mail_runs_once_both_origins_are_set(self):
        names = self.names()
        self.assertLess(
            max(
                names.index("alpha/delivery_origin"),
                names.index("beta/delivery_origin"),
            ),
            names.index("cross-server-mail"),
        )


class NativeFederationJourneyOrder(unittest.TestCase):
    """By default a case needs every case before it; a case may instead name
    the cases it needs, and then runs whatever else failed."""

    def run_journey(self, failing, needs=None):
        ran = []

        def case(name):
            def run(probe):
                ran.append(name)
                if name in failing:
                    raise AssertionError(name)
                return name

            return run

        steps = lambda: [(name, case(name)) for name in ("a", "b", "c", "d")]
        printed = io.StringIO()
        with contextlib.redirect_stdout(printed):
            outcomes = probe.journey(None, steps, "test", needs)
        status = {row["case"]: row["status"] for row in outcomes}
        self.assertEqual(
            printed.getvalue().splitlines(),
            [f"test {name}: {status[name]}" for name in ran],
        )
        return ran, status

    def test_by_default_the_first_failure_ends_the_journey(self):
        ran, status = self.run_journey({"b"})
        self.assertEqual(ran, ["a", "b"])
        self.assertEqual(status, dict(a="PASSED", b="FAILED", c="NOT_RUN", d="NOT_RUN"))

    def test_a_case_naming_its_needs_runs_after_an_unrelated_failure(self):
        ran, status = self.run_journey({"c"}, needs=dict(c=("a",), d=("a",)))
        self.assertEqual(ran, ["a", "b", "c", "d"])
        self.assertEqual(status, dict(a="PASSED", b="PASSED", c="FAILED", d="PASSED"))

    def test_a_case_whose_need_failed_is_not_run(self):
        ran, status = self.run_journey({"a"}, needs=dict(c=("a",), d=("b",)))
        self.assertEqual(ran, ["a"])
        self.assertEqual(
            status, dict(a="FAILED", b="NOT_RUN", c="NOT_RUN", d="NOT_RUN")
        )

    def test_a_default_case_after_a_failure_is_not_run(self):
        ran, status = self.run_journey({"b"}, needs=dict(d=("a",)))
        self.assertEqual(ran, ["a", "b", "d"])
        self.assertEqual(status, dict(a="PASSED", b="FAILED", c="NOT_RUN", d="PASSED"))


class NativeFederationBuild(unittest.TestCase):
    def test_the_client_is_built_as_the_candidate_gate_builds_aweb(self):
        dockerfile = (ROOT / "scripts/e2e/native-federation.Dockerfile").read_text()
        gate = (ROOT / "candidate-gate/Dockerfile").read_text()
        build = r"go build -trimpath\s+(?:\\\s+)?-ldflags \"([^\"]+)\"\s+(?:\\\s+)?-o (\S+) ./aweb/cmd/aweb"
        gate_build = re.search(build, gate)
        self.assertIsNotNone(gate_build)
        ours = re.search(build, dockerfile)
        self.assertIsNotNone(ours)
        self.assertEqual(ours.group(2), "/out/aweb")
        self.assertEqual(
            ours.group(1),
            gate_build.group(1).replace("USER_PATHS_SOURCE_SHA", "SOURCE_SHA"),
        )
        self.assertIn("CGO_ENABLED=0", dockerfile)


class NativeFederationProbeWorkflow(unittest.TestCase):
    def setUp(self):
        self.text = (ROOT / ".github/workflows/native-federation-probe.yml").read_text()

    def test_only_a_push_to_the_probe_ref_runs_it(self):
        trigger = self.text.split("\non:\n", 1)[1].split("\npermissions:", 1)[0]
        self.assertEqual(
            trigger.strip(), "push:\n    branches: [probe/native-federation]"
        )

    def test_it_holds_no_secret_and_reads_only(self):
        self.assertNotIn("secrets.", self.text)
        self.assertIn("permissions:\n  contents: read\n", self.text)

    def test_it_runs_the_probe_and_keeps_its_evidence_whatever_the_outcome(self):
        self.assertIn("run: python3 scripts/e2e/native_federation.py", self.text)
        upload = self.text.split("uses: actions/upload-artifact@", 1)[1]
        self.assertIn(
            "if: always()",
            self.text.split("uses: actions/upload-artifact@", 1)[0].rsplit(
                "- name:", 1
            )[1],
        )
        self.assertIn("path: ${{ runner.temp }}/native-federation-evidence", upload)


class NativeFederationEvidence(unittest.TestCase):
    def test_an_existing_evidence_path_is_refused_and_left_as_it_was(self):
        with tempfile.TemporaryDirectory() as directory:
            evidence, nothing = (
                Path(directory) / "evidence",
                Path(directory) / "empty-path",
            )
            nothing.mkdir()
            evidence.mkdir()
            (evidence / "results.json").write_text("an earlier receipt\n")
            (evidence / "decoy").write_text("not the probe's\n")
            before = {p.name: p.read_text() for p in evidence.iterdir()}
            run = subprocess.run(
                [sys.executable, str(ROOT / "scripts/e2e/native_federation.py")],
                env=dict(
                    os.environ,
                    PATH=str(nothing),
                    NATIVE_FEDERATION_EVIDENCE=str(evidence),
                ),
                capture_output=True,
                text=True,
                timeout=60,
            )
            self.assertNotEqual(run.returncode, 0)
            self.assertIn(str(evidence), run.stderr)
            self.assertEqual(
                {p.name: p.read_text() for p in evidence.iterdir()}, before
            )

    def test_an_existing_dangling_link_is_refused_and_its_target_never_made(self):
        with tempfile.TemporaryDirectory() as directory:
            evidence, target = (
                Path(directory) / "evidence",
                Path(directory) / "elsewhere",
            )
            nothing = Path(directory) / "empty-path"
            nothing.mkdir()
            evidence.symlink_to(target)
            run = subprocess.run(
                [sys.executable, str(ROOT / "scripts/e2e/native_federation.py")],
                env=dict(
                    os.environ,
                    PATH=str(nothing),
                    NATIVE_FEDERATION_EVIDENCE=str(evidence),
                ),
                capture_output=True,
                text=True,
                timeout=60,
            )
            self.assertNotEqual(run.returncode, 0)
            self.assertIn(str(evidence), run.stderr)
            self.assertTrue(evidence.is_symlink())
            self.assertEqual(os.readlink(evidence), str(target))
            self.assertFalse(target.exists())
            with self.assertRaises(FileExistsError):
                probe.claim_evidence(evidence)
            self.assertFalse(target.exists())

    def test_a_new_evidence_path_is_claimed_for_this_run(self):
        with tempfile.TemporaryDirectory() as directory:
            evidence = Path(directory) / "nested" / "evidence"
            probe.claim_evidence(evidence)
            self.assertTrue(evidence.is_dir())
            self.assertEqual(list(evidence.iterdir()), [])
            with self.assertRaises(FileExistsError):
                probe.claim_evidence(evidence)


class Commands:
    """Fault injection for teardown: each docker command is recorded and
    answers as told, so the teardown's ordering under failure is observable
    without a daemon."""

    def __init__(self, fail=()):
        self.fail = dict(fail)
        self.calls = []

    def __call__(self, args, input=None, timeout=None):
        self.calls.append(list(args))
        for word, error in self.fail.items():
            if word in args:
                raise error
        return probe.Result(0, "", "")

    def ran(self, word):
        return any(word in call for call in self.calls)


class NativeFederationTeardown(unittest.TestCase):
    def teardown(
        self, commands, compose_is_directory=False, receipt_is_directory=False
    ):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            evidence, work = root / "evidence", root / "work"
            evidence.mkdir()
            if receipt_is_directory:
                (evidence / "cleanup.json").mkdir()
            (work / "homes/owner").mkdir(parents=True)
            (work / "homes/owner/signing.key").write_text("private\n")
            if compose_is_directory:
                (work / "compose.json").mkdir()
            else:
                (work / "compose.json").write_text("{}\n")
            subject = probe.Probe(evidence, work, SOURCE_SHA, runner=commands)
            receipt = subject.teardown()
            written = evidence / "cleanup.json"
            recorded = json.loads(written.read_text()) if written.is_file() else None
            return receipt, recorded, work.exists()

    def test_a_clean_teardown_is_reported_clean(self):
        commands = Commands()
        receipt, recorded, work_left = self.teardown(commands)
        self.assertTrue(receipt["clean"])
        self.assertEqual(receipt["errors"], [])
        self.assertFalse(work_left)
        self.assertEqual(recorded, receipt)

    def test_a_failed_log_read_still_tears_down_and_removes_the_homes(self):
        commands = Commands(fail={"logs": subprocess.TimeoutExpired("docker", 120)})
        receipt, recorded, work_left = self.teardown(commands)
        self.assertTrue(commands.ran("down"))
        self.assertFalse(work_left)
        self.assertFalse(receipt["clean"])
        self.assertIn("logs", json.dumps(receipt["errors"]))
        self.assertEqual(recorded, receipt)

    def test_a_failed_receipt_copy_still_tears_down_and_removes_the_homes(self):
        commands = Commands()
        receipt, _, work_left = self.teardown(commands, compose_is_directory=True)
        self.assertTrue(commands.ran("down"))
        self.assertFalse(work_left)
        self.assertFalse(receipt["clean"])
        self.assertIn("compose receipt", json.dumps(receipt["errors"]))

    def test_an_unwritten_cleanup_receipt_is_not_clean_and_fails_the_run(self):
        commands = Commands()
        receipt, recorded, work_left = self.teardown(
            commands, receipt_is_directory=True
        )
        self.assertIsNone(recorded)
        self.assertFalse(work_left)
        self.assertTrue(commands.ran("down"))
        self.assertFalse(receipt["clean"])
        self.assertIn("cleanup receipt", json.dumps(receipt["errors"]))
        self.assertEqual(probe.exit_status(True, receipt), 1)

    def test_only_passed_cases_with_a_clean_receipt_exit_zero(self):
        clean = dict(clean=True, work_removed=True)
        self.assertEqual(probe.exit_status(True, clean), 0)
        self.assertEqual(probe.exit_status(False, clean), 1)
        self.assertEqual(probe.exit_status(True, dict(clean, clean=False)), 1)
        self.assertEqual(probe.exit_status(True, dict(clean, work_removed=False)), 1)

    def test_a_failed_down_still_checks_what_is_left_and_removes_the_homes(self):
        commands = Commands(fail={"down": OSError("docker is gone")})
        receipt, recorded, work_left = self.teardown(commands)
        self.assertFalse(work_left)
        self.assertFalse(receipt["clean"])
        self.assertIn("docker is gone", json.dumps(receipt["errors"]))
        for kind in ("ps", "volume", "network", "images"):
            self.assertTrue(commands.ran(kind), kind)
        self.assertEqual(recorded, receipt)


class BuildSourceIsClean(unittest.TestCase):
    """The build must be this checkout's source. The candidate gate's lane HOME
    (candidate-docker-gate.sh: $checkout/.candidate-home, created after it
    proved the clone clean) is the one untracked entry the check accepts, and
    only when it is this process's HOME."""

    LANE_HOME = probe.REPO / ".candidate-home"

    def test_a_clean_checkout_has_nothing_unaccounted(self):
        self.assertEqual(probe.unaccounted_changes("", self.LANE_HOME), [])

    def test_the_gate_lane_home_is_accepted_only_as_this_processs_home(self):
        self.assertEqual(
            probe.unaccounted_changes("?? .candidate-home/", self.LANE_HOME), []
        )
        self.assertEqual(
            probe.unaccounted_changes("?? .candidate-home/", Path("/home/other")),
            ["?? .candidate-home/"],
        )

    def test_any_other_change_beside_the_lane_home_is_unaccounted(self):
        status = "?? .candidate-home/\n M Makefile\n?? stray.go"
        self.assertEqual(
            probe.unaccounted_changes(status, self.LANE_HOME),
            [" M Makefile", "?? stray.go"],
        )

    def test_only_the_exact_lane_home_entry_is_accepted(self):
        for line in (
            "?? .candidate-home-other/",
            "?? .candidate-home",
            "?? x/.candidate-home/",
        ):
            self.assertEqual(
                probe.unaccounted_changes(line, self.LANE_HOME), [line], line
            )

    def test_a_tracked_change_under_the_lane_home_name_is_unaccounted(self):
        self.assertEqual(
            probe.unaccounted_changes(" M .candidate-home/x", self.LANE_HOME),
            [" M .candidate-home/x"],
        )


class DaemonVisibleBindInputs(unittest.TestCase):
    """Inside the candidate gate the probe talks to the guest's Docker daemon,
    which sees only AWEB_DOCKER_BIND_ROOT, not the lane's /tmp or its
    checkout volume (candidate-docker-gate.sh). Every bind source must lie
    under the probe's work dir, made under that root."""

    def test_every_bind_source_is_under_the_work_dir(self):
        work = Path("/bind-root/aweb-native-fed-x")
        services = probe.configuration(work, SOURCE_SHA, None)["services"]
        for name, service in services.items():
            for volume in service.get("volumes", []):
                source = volume.split(":", 1)[0]
                self.assertTrue(
                    source == str(work) or source.startswith(str(work) + "/"),
                    f"{name} binds {source}, not under the work dir",
                )
                self.assertFalse(source.startswith(str(probe.REPO)), source)

    def test_the_registry_launcher_is_copied_into_the_work_dir(self):
        with tempfile.TemporaryDirectory() as root:
            work = Path(root)
            probe.stage_launcher(work)
            copied = work / "launch" / "native_federation_registry.py"
            self.assertEqual(
                copied.read_bytes(),
                (ROOT / "scripts/e2e/native_federation_registry.py").read_bytes(),
            )

    def test_the_work_dir_is_made_under_the_gate_bind_root(self):
        with tempfile.TemporaryDirectory() as root:
            resolved = Path(root).resolve()
            with unittest.mock.patch.dict(
                os.environ, {"AWEB_DOCKER_BIND_ROOT": str(resolved)}
            ):
                work = probe.work_dir()
            try:
                self.assertEqual(work.parent, resolved)
                self.assertTrue(work.name.startswith("aweb-native-fed-"))
                # Services that run as another user traverse it by name only.
                self.assertEqual(work.stat().st_mode & 0o777, 0o711)
            finally:
                work.rmdir()


if __name__ == "__main__":
    unittest.main()
