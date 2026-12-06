"""Controls for the link entry's stack side."""

import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from test_user_paths_gate import load
from test_user_paths_person import load_user_paths_aweb


def load_stage(directory):
    """The link entry as a run imports it, over its own evidence."""
    env = dict(
        USER_PATHS_EVIDENCE=str(Path(directory) / "evidence"),
        AWEB_DOCKER_BIND_ROOT=directory,
        AWEB_BIN="/unused",
    )
    shared = ("user_paths_stack", "user_paths_attended_stack")
    with mock.patch.dict(os.environ, env):
        for name in shared:
            sys.modules.pop(name, None)
        try:
            return load("user_paths_link_stack")
        finally:
            for name in shared:
                sys.modules.pop(name, None)


def git(directory, *args):
    return subprocess.run(
        ["git", "-C", str(directory), *args],
        check=True,
        capture_output=True,
        text=True,
        env=dict(
            os.environ,
            GIT_AUTHOR_NAME="control",
            GIT_AUTHOR_EMAIL="control@example.test",
            GIT_COMMITTER_NAME="control",
            GIT_COMMITTER_EMAIL="control@example.test",
        ),
    ).stdout.strip()


def repository(directory, files):
    """A real repository holding files in one commit. -> its HEAD."""
    directory.mkdir(parents=True)
    git(directory, "init", "-q")
    for relative, text in files.items():
        path = directory / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    git(directory, "add", ".")
    git(directory, "commit", "-q", "-m", "fixture")
    return git(directory, "rev-parse", "HEAD")


class ServerRowDatabase(unittest.TestCase):
    """server_row reads the aweb database unless told the link database; the
    connection it runs names exactly that database, and no other name is
    accepted."""

    def setUp(self):
        self.lane = load_user_paths_aweb()
        self.ran = []
        self.saved = self.lane.subprocess.run

        def record(argv, **_):
            self.ran.append(argv)
            return subprocess.CompletedProcess(argv, 0, stdout="null\n", stderr="")

        self.lane.subprocess.run = record

    def tearDown(self):
        self.lane.subprocess.run = self.saved

    def connected_to(self):
        program = self.ran[-1][2]
        return program.split("postgres:5432/", 1)[1].split("'", 1)[0]

    def test_the_default_is_the_aweb_database(self):
        self.lane.server_row("SELECT 1")
        self.assertEqual(self.connected_to(), "aweb")

    def test_the_link_database_is_selected_by_name(self):
        self.lane.server_row("SELECT $1::text", "x", database="link")
        self.assertEqual(self.connected_to(), "link")
        self.assertEqual(self.ran[-1][3:], ["SELECT $1::text", "x"])

    def test_no_other_database_is_accepted(self):
        with self.assertRaises(ValueError):
            self.lane.server_row("SELECT 1", database="postgres")
        self.assertEqual(self.ran, [])


class Stage(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.root = Path(self.directory.name)
        self.stage = load_stage(self.directory.name)

    def tearDown(self):
        self.directory.cleanup()


class LinkPort(Stage):
    """P is one free, non-default port on the host's loopback."""

    def test_a_free_non_default_port_is_taken(self):
        self.assertEqual(self.stage.link_port("8443", free=lambda port: True), 8443)

    def test_the_default_https_port_is_refused(self):
        with self.assertRaises(ValueError):
            self.stage.link_port("443", free=lambda port: True)

    def test_a_port_in_use_is_refused(self):
        with self.assertRaises(ValueError):
            self.stage.link_port("8443", free=lambda port: False)

    def test_a_missing_or_malformed_or_privileged_port_is_refused(self):
        for value in (None, "", "https", "80", "70000"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                self.stage.link_port(value, free=lambda port: True)

    def test_free_binds_the_loopback_once(self):
        import socket

        held = socket.socket()
        held.bind(("127.0.0.1", 0))
        held.listen()
        try:
            self.assertFalse(self.stage.port_is_free(held.getsockname()[1]))
        finally:
            held.close()


class Sources(Stage):
    """The service checkout is clean and its head is what the image must
    report; the sink is the committed file of an ac checkout at or after
    its floor."""

    def test_a_clean_service_checkout_gives_its_head(self):
        head = repository(self.root / "cloud", {"backend/x": "x"})
        self.assertEqual(self.stage.service_source(self.root / "cloud"), head)

    def test_a_dirty_service_checkout_is_refused(self):
        repository(self.root / "cloud", {"backend/x": "x"})
        (self.root / "cloud/backend/x").write_text("changed")
        with self.assertRaises(RuntimeError):
            self.stage.service_source(self.root / "cloud")

    def sink_checkout(self):
        sink = "print('sink')\n"
        floor = repository(self.root / "ac", {"scripts/journey_mail_sink.py": sink})
        (self.root / "ac/later").write_text("later")
        git(self.root / "ac", "add", "later")
        git(self.root / "ac", "commit", "-q", "-m", "later")
        return floor, sink

    def test_the_sink_is_copied_with_its_source_recorded(self):
        floor, sink = self.sink_checkout()
        copied = self.root / "work-sink"
        recorded = self.stage.sink_source(self.root / "ac", copied, floor=floor)
        self.assertEqual(recorded["ac_sha"], git(self.root / "ac", "rev-parse", "HEAD"))
        self.assertEqual(
            recorded["sink_sha256"], hashlib.sha256(sink.encode()).hexdigest()
        )
        self.assertEqual((copied / "journey_mail_sink.py").read_text(), sink)

    def test_a_checkout_before_the_floor_is_refused(self):
        floor, _ = self.sink_checkout()
        git(self.root / "ac", "checkout", "-q", "--detach", "HEAD~1")
        # The floor is now the later commit, which HEAD does not contain.
        newest = git(self.root / "ac", "rev-parse", "HEAD@{1}")
        with self.assertRaises(RuntimeError):
            self.stage.sink_source(self.root / "ac", self.root / "s", floor=newest)

    def test_a_modified_sink_is_refused(self):
        floor, _ = self.sink_checkout()
        (self.root / "ac/scripts/journey_mail_sink.py").write_text("changed")
        with self.assertRaises(RuntimeError):
            self.stage.sink_source(self.root / "ac", self.root / "s", floor=floor)


SECRETS = dict(ring="r" * 43, email_hash_key="e" * 43)
ORIGIN = "https://link.localhost:8443"


class Environments(Stage):
    """Each service gets its own environment; the web never holds a
    worker-only value; the one-off environment has no outbox yet."""

    def test_the_web_holds_no_worker_only_value(self):
        env = self.stage.service_env(ORIGIN, SECRETS, outbox=("1", "pub"))
        for name in env["web"]:
            self.assertFalse(name.startswith(self.stage.WEB_REFUSES), name)
        self.assertEqual(env["web"]["AWEB_CLOUD_PUBLIC_ORIGIN"], ORIGIN)
        self.assertEqual(env["web"]["AWEB_CLOUD_DASHBOARD_ORIGIN"], ORIGIN)
        self.assertEqual(
            env["web"]["AWEB_CLOUD_OUTBOX_PUBLIC_KEYS"], json.dumps({"1": "pub"})
        )
        self.assertEqual(env["web"]["AWEB_CLOUD_OUTBOX_ACTIVE_KEY_ID"], "1")

    def test_the_worker_sends_to_the_sink_with_the_ring(self):
        worker = self.stage.service_env(ORIGIN, SECRETS, outbox=("1", "pub"))["worker"]
        self.assertEqual(worker["AWEB_CLOUD_SES_ENDPOINT_URL"], "http://mail-sink:8025")
        self.assertEqual(
            worker["AWEB_CLOUD_STORED_KEY_RING"], json.dumps({"1": "r" * 43})
        )
        self.assertEqual(worker["AWEB_CLOUD_STORED_KEY_ACTIVE_KEY_ID"], "1")
        self.assertEqual(
            worker["AWEB_CLOUD_DATABASE_URL"],
            "postgresql://aweb:disposable@postgres:5432/link",
        )
        self.assertEqual(worker["AWEB_CLOUD_REDIS_URL"], "redis://redis:6379/3")
        self.assertEqual(worker["AWEB_CLOUD_AWID_REGISTRY_URL"], "http://awid:8010")

    def test_the_one_off_environment_has_no_outbox(self):
        env = self.stage.service_env(ORIGIN, SECRETS, outbox=None)
        self.assertNotIn("web", env)
        self.assertFalse(
            any(name.startswith("AWEB_CLOUD_OUTBOX") for name in env["worker"])
        )

    def test_an_environment_file_is_the_owners_alone(self):
        path = self.root / "worker.env"
        self.stage.write_env(path, dict(A="1", B="two words"))
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        self.assertEqual(path.read_text(), "A=1\nB=two words\n")

    def test_an_existing_readable_file_is_rewritten_as_the_owners_alone(self):
        path = self.root / "web.env"
        path.write_text("")
        path.chmod(0o644)
        self.stage.write_env(path, dict(A="1"))
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)

    def test_a_value_with_a_newline_is_refused(self):
        with self.assertRaises(ValueError):
            self.stage.write_env(self.root / "x.env", dict(A="1\nB=2"))


class Configuration(Stage):
    """The lane's stack plus the service's web and worker and the sink; the
    web's HTTPS front is the only port the host sees, on its loopback."""

    def configured(self):
        base = dict(
            services=dict(cli=dict(image="runtime"), awid=dict(image="runtime")),
            networks={"default": {"internal": True}},
            volumes={"identities": {}},
        )
        return self.stage.link_configuration(
            base,
            port=8443,
            service_image="service",
            runtime_image="runtime",
            dns="10.0.0.2",
        )

    def test_only_the_relay_publishes_and_only_on_loopback(self):
        services = self.configured()["services"]
        published = {
            name: s.get("ports") for name, s in services.items() if s.get("ports")
        }
        self.assertEqual(published, {"link-front": ["127.0.0.1:8443:8443"]})

    def test_the_web_is_on_the_internal_network_only(self):
        web = self.configured()["services"]["link-web"]
        self.assertEqual(web["networks"], {"default": {"aliases": ["link.localhost"]}})
        self.assertNotIn("ports", web)

    def test_the_relay_has_a_fixed_destination_and_nothing_else(self):
        front = self.configured()["services"]["link-front"]
        self.assertEqual(front["image"], "runtime")
        self.assertEqual(front["entrypoint"], ["python3", "/front.py", "8443"])
        self.assertEqual(len(front["volumes"]), 1)
        self.assertTrue(
            front["volumes"][0].endswith("/user_paths_link_front.py:/front.py:ro")
        )
        for absent in ("env_file", "environment", "dns", "command"):
            self.assertNotIn(absent, front)
        self.assertEqual(set(front["networks"]), {"default", "front"})

    def test_the_front_network_does_not_masquerade(self):
        self.assertEqual(
            self.configured()["networks"]["front"],
            {
                "driver_opts": {
                    "com.docker.network.bridge.enable_ip_masquerade": "false"
                }
            },
        )

    def test_the_web_serves_tls_on_p_at_its_alias(self):
        web = self.configured()["services"]["link-web"]
        self.assertIn("--port", web["command"])
        self.assertEqual(web["command"][web["command"].index("--port") + 1], "8443")
        self.assertEqual(
            web["command"][-4:],
            ["--ssl-certfile", "/tls/chain.crt", "--ssl-keyfile", "/tls/leaf.key"],
        )
        self.assertTrue(web["volumes"][0].endswith("/link-tls:/tls:ro"))
        self.assertEqual(web["dns"], ["10.0.0.2"])

    def test_only_the_web_mounts_the_key(self):
        services = self.configured()["services"]
        for name, service in services.items():
            if name != "link-web":
                self.assertFalse(
                    any("link-tls" in v for v in service.get("volumes", [])), name
                )

    def test_the_sink_is_internal_and_reads_its_copy(self):
        sink = self.configured()["services"]["mail-sink"]
        self.assertNotIn("ports", sink)
        self.assertEqual(sink["image"], "runtime")
        self.assertTrue(sink["volumes"][0].endswith("/sink:/sink:ro"))
        self.assertNotIn("front", sink.get("networks", {}))

    def test_the_front_network_carries_only_the_relay(self):
        configured = self.configured()
        self.assertEqual(configured["networks"]["default"], {"internal": True})
        on_front = [
            n
            for n, s in configured["services"].items()
            if "front" in s.get("networks", {})
        ]
        self.assertEqual(on_front, ["link-front"])

    def test_each_service_has_its_own_environment_file(self):
        services = self.configured()["services"]
        self.assertTrue(services["link-web"]["env_file"][0].endswith("/link/web.env"))
        self.assertTrue(
            services["link-worker"]["env_file"][0].endswith("/link/worker.env")
        )
        self.assertEqual(services["link-worker"]["command"], ["aweb-cloud", "worker"])

    def test_the_base_is_not_changed(self):
        base = dict(
            services=dict(cli=dict(image="runtime")),
            networks={"default": {"internal": True}},
            volumes={},
        )
        before = json.dumps(base, sort_keys=True)
        self.stage.link_configuration(
            base, port=8443, service_image="s", runtime_image="r", dns="d"
        )
        self.assertEqual(json.dumps(base, sort_keys=True), before)


class Parsing(Stage):
    def test_the_outbox_key_line(self):
        line = '{"did_key": "did:key:z6Mk", "key_id": 1, "public_key": "abc"}\n'
        self.assertEqual(self.stage.outbox_key(line), ("1", "abc"))

    def test_an_outbox_answer_that_is_not_one_line_is_refused(self):
        with self.assertRaises(ValueError):
            self.stage.outbox_key('{"key_id": 1, "public_key": "a"}\n{"key_id": 2}\n')

    def test_the_registry_a_namespace_publishes(self):
        zone = (
            "$ORIGIN test.\n"
            '_awid.other.test. 1 IN TXT "awid=v1; registry=http://elsewhere:1"\n'
            '_awid.acme.test. 1 IN TXT "awid=v1; controller=did:key:z; registry=http://awid:8010"\n'
        )
        self.assertEqual(
            self.stage.published_registry(zone, "acme.test"), "http://awid:8010"
        )

    def test_a_namespace_with_no_record_has_none(self):
        self.assertIsNone(self.stage.published_registry("$ORIGIN test.\n", "acme.test"))


class ConfigurationReadback(Stage):
    """The web's configured origin and registry, read from its container's
    environment, are verified against the run's own; only those two values
    are kept, and a missing one or a mismatch fails."""

    def environment(self, **values):
        env = [
            "AWEB_CLOUD_DATABASE_URL=postgresql://aweb:disposable@postgres:5432/link",
            "AWEB_CLOUD_EMAIL_HASH_KEY=secret",
        ]
        env += [f"{name}={value}" for name, value in values.items()]
        return env

    def test_matching_values_are_configuration_verified(self):
        check = self.stage.configured_audience(
            self.environment(
                AWEB_CLOUD_PUBLIC_ORIGIN=ORIGIN,
                AWEB_CLOUD_AWID_REGISTRY_URL="http://awid:8010",
            ),
            ORIGIN,
            "http://awid:8010",
        )
        self.assertTrue(check["ok"])
        self.assertEqual(check["kind"], "configuration verified")
        self.assertEqual(
            check["detail"],
            dict(
                AWEB_CLOUD_PUBLIC_ORIGIN=ORIGIN,
                AWEB_CLOUD_AWID_REGISTRY_URL="http://awid:8010",
            ),
        )

    def test_nothing_else_of_the_environment_is_kept(self):
        check = self.stage.configured_audience(
            self.environment(AWEB_CLOUD_PUBLIC_ORIGIN=ORIGIN),
            ORIGIN,
            "http://awid:8010",
        )
        self.assertNotIn("secret", json.dumps(check))
        self.assertNotIn("postgresql", json.dumps(check))

    def test_a_mismatch_or_a_missing_value_fails(self):
        for values in (
            dict(
                AWEB_CLOUD_PUBLIC_ORIGIN="https://link.localhost",
                AWEB_CLOUD_AWID_REGISTRY_URL="http://awid:8010",
            ),
            dict(
                AWEB_CLOUD_PUBLIC_ORIGIN=ORIGIN,
                AWEB_CLOUD_AWID_REGISTRY_URL="https://api.awid.ai",
            ),
            dict(AWEB_CLOUD_PUBLIC_ORIGIN=ORIGIN),
        ):
            with self.subTest(values=values):
                check = self.stage.configured_audience(
                    self.environment(**values), ORIGIN, "http://awid:8010"
                )
                self.assertFalse(check["ok"])


class Inputs(Stage):
    """Every input is checked before anything is allocated; a refused input
    leaves no scratch directory and records why."""

    def test_a_refused_input_removes_the_scratch_and_records_it(self):
        def refuse():
            raise ValueError("LINK_PORT None is not a port number")

        with self.assertRaises(RuntimeError) as raised:
            self.stage.admit_inputs(refuse)
        self.assertIn("LINK_PORT", str(raised.exception))
        self.assertFalse(self.stage.stack.WORK.exists())
        recorded = json.loads(
            (self.stage.stack.EVIDENCE / "infrastructure.json").read_text()
        )
        self.assertEqual(recorded["status"], "FAILED")
        self.assertIn("LINK_PORT", recorded["error"])

    def test_admitted_inputs_are_returned(self):
        self.assertEqual(self.stage.admit_inputs(lambda: "admitted"), "admitted")
        self.assertTrue(self.stage.stack.WORK.exists())

    def test_a_missing_checkout_is_named(self):
        with self.assertRaises(RuntimeError) as raised:
            self.stage.service_source(None)
        self.assertIn("LINK_SERVICE_CHECKOUT", str(raised.exception))
        with self.assertRaises(RuntimeError) as raised:
            self.stage.sink_source(None, self.root / "s")
        self.assertIn("LINK_SINK_CHECKOUT", str(raised.exception))


class LinkDatabase(Stage):
    """The service's database is made as the lane makes the peer's, in
    init.sql, with the same extension."""

    def test_init_sql_also_makes_the_link_database(self):
        (self.stage.stack.WORK / "init.sql").write_text("CREATE DATABASE peer;\n")
        self.stage.add_link_database()
        text = (self.stage.stack.WORK / "init.sql").read_text()
        self.assertTrue(text.startswith("CREATE DATABASE peer;\n"))
        self.assertIn(
            "CREATE DATABASE link;\n\\connect link\nCREATE EXTENSION pgcrypto WITH SCHEMA public;\n",
            text,
        )


class Listeners(Stage):
    """The published ports compose reports, in either of its formats."""

    WEB = {
        "Service": "link-web",
        "Publishers": [{"URL": "127.0.0.1", "PublishedPort": 8443, "TargetPort": 8443}],
    }
    CLI = {
        "Service": "cli",
        "Publishers": [{"URL": "", "PublishedPort": 0, "TargetPort": 0}],
    }

    def test_lines_or_an_array_are_read_alike(self):
        lines = json.dumps(self.WEB) + "\n" + json.dumps(self.CLI) + "\n"
        array = json.dumps([self.WEB, self.CLI])
        for listed in (lines, array):
            with self.subTest(listed=listed[:10]):
                self.assertEqual(
                    self.stage.published_ports(listed),
                    [("link-web", "127.0.0.1", 8443)],
                )

    def test_another_listener_is_seen(self):
        sink = {
            "Service": "mail-sink",
            "Publishers": [{"URL": "0.0.0.0", "PublishedPort": 8025}],
        }
        listed = json.dumps([self.WEB, sink])
        self.assertEqual(
            self.stage.published_ports(listed),
            [("link-web", "127.0.0.1", 8443), ("mail-sink", "0.0.0.0", 8025)],
        )


class NetworkMembership(Stage):
    """link-web is on the stack's internal network alone; the relay is on it
    and the front network, whose address is its one routable interface."""

    def test_the_expected_membership_works_and_records_the_relay_interface(self):
        check = self.stage.membership_check(
            web={"p_default": "172.20.0.5"},
            front={"p_default": "172.20.0.9", "p_front": "172.21.0.2"},
            project="p",
        )
        self.assertTrue(check["ok"])
        self.assertEqual(check["detail"]["relay_routable"], {"p_front": "172.21.0.2"})

    def test_the_web_on_any_other_network_fails(self):
        check = self.stage.membership_check(
            web={"p_default": "172.20.0.5", "p_front": "172.21.0.3"},
            front={"p_default": "172.20.0.9", "p_front": "172.21.0.2"},
            project="p",
        )
        self.assertFalse(check["ok"])

    def test_the_relay_on_another_network_fails(self):
        check = self.stage.membership_check(
            web={"p_default": "172.20.0.5"},
            front={
                "p_default": "172.20.0.9",
                "p_front": "172.21.0.2",
                "bridge": "172.17.0.4",
            },
            project="p",
        )
        self.assertFalse(check["ok"])


def observed(destination, comparison, web):
    return dict(destination=destination, comparison=comparison, web=web)


class Egress(Stage):
    """A destination is blocked for link-web only when the relay, on the
    routable network, reached it in the same run; otherwise it proves
    nothing and stays unverified."""

    def test_reached_by_the_relay_and_not_by_the_web_is_blocked(self):
        check = self.stage.egress_check([observed("gate:9", True, False)])
        self.assertIs(check["ok"], True)
        self.assertEqual(check["detail"]["blocked"], ["gate:9"])

    def test_reached_by_the_web_fails(self):
        check = self.stage.egress_check(
            [
                observed("gate:9", True, False),
                observed("host.docker.internal:9", True, True),
            ]
        )
        self.assertIs(check["ok"], False)
        self.assertEqual(check["detail"]["reached_by_web"], ["host.docker.internal:9"])

    def test_a_comparison_that_failed_proves_nothing(self):
        check = self.stage.egress_check([observed("gate:9", False, False)])
        self.assertIsNone(check["ok"])
        self.assertEqual(check["detail"]["unverified"], ["gate:9"])
        self.assertEqual(check["detail"]["blocked"], [])

    def test_no_destination_is_unverified(self):
        check = self.stage.egress_check([])
        self.assertIsNone(check["ok"])

    def test_one_unverified_beside_one_blocked_is_still_unverified(self):
        check = self.stage.egress_check(
            [observed("gate:9", True, False), observed("other:9", False, False)]
        )
        self.assertIsNone(check["ok"])

    def test_the_controls_are_read_from_their_list(self):
        self.assertEqual(
            self.stage.egress_destinations("gate.test:9, host.docker.internal:7"),
            [("gate.test", 9), ("host.docker.internal", 7)],
        )
        self.assertEqual(self.stage.egress_destinations(None), [])
        with self.assertRaises(ValueError):
            self.stage.egress_destinations("gate.test")


class Attended(Stage):
    """The attended phase, only after a READY readiness and only when asked
    for: a fixture address per run, Dashboard's record, the sheet, the
    attended stack's own hold and release, and a verdict of its own."""

    def test_it_is_asked_for_only_by_one_exact_value(self):
        self.assertIs(self.stage.attended_requested("1"), True)
        for off in (None, ""):
            self.assertIs(self.stage.attended_requested(off), False)
        for wrong in ("0", "yes", "true", " 1"):
            with self.assertRaises(ValueError):
                self.stage.attended_requested(wrong)

    def test_an_earlier_runs_release_is_removed_before_this_run(self):
        self.assertIn("release", self.stage.STAGE_OUTPUTS)
        self.assertEqual(
            self.stage.attended.RELEASE, self.stage.stack.EVIDENCE / "release"
        )
        self.stage.attended.RELEASE.parent.mkdir(parents=True, exist_ok=True)
        self.stage.attended.RELEASE.touch()
        self.stage.begin()
        self.assertFalse(self.stage.attended.RELEASE.exists())

    def test_each_run_has_its_own_fixture_address(self):
        first, second = self.stage.fixture_address(), self.stage.fixture_address()
        self.assertNotEqual(first, second)
        for address in (first, second):
            self.assertTrue(address.endswith("@example.test"), address)
            self.assertNotEqual(address, self.stage.READINESS_ADDRESS)

    def test_the_deadline_is_the_hold_unless_the_certificate_ends_first(self):
        self.assertEqual(
            self.stage.browser_deadline(
                now=1000.5, hold_seconds=2400, certificate_until=9000
            ),
            3400,
        )
        self.assertEqual(
            self.stage.browser_deadline(
                now=1000, hold_seconds=2400, certificate_until=2000.9
            ),
            2000,
        )

    def test_dashboard_gets_origin_pin_and_deadline_only(self):
        (self.stage.stack.EVIDENCE / "link").mkdir(parents=True)
        record = self.stage.browser_record("https://link.localhost:8443", "pin=", 3400)
        self.assertEqual(
            record,
            dict(origin="https://link.localhost:8443", pin="pin=", deadline=3400),
        )
        written = self.stage.stack.EVIDENCE / "link/browser.json"
        self.assertEqual(json.loads(written.read_text()), record)

    def sheet(self):
        self.stage.stack.EVIDENCE.mkdir(parents=True, exist_ok=True)
        (self.stage.stack.EVIDENCE / "link").mkdir(exist_ok=True)
        record = dict(origin="https://link.localhost:8443", pin="pin=", deadline=3400)
        return self.stage.link_sheet("person-ab12@example.test", record)

    def test_the_sheet_gives_the_attendee_every_command_in_order(self):
        text = self.sheet()
        expected = [
            self.stage.attended.attach_command(),
            "python3 /work/user_paths_attended_keyring.py",
            "python3 /work/user_paths_link_steps.py next",
            "https://link.localhost:8443",
            "person-ab12@example.test",
            "python3 /work/user_paths_link_code.py person-ab12@example.test",
            "pin=",
            f"touch {self.stage.attended.RELEASE}",
        ]
        positions = [text.index(line) for line in expected]
        self.assertEqual(positions, sorted(positions))
        self.assertEqual(
            (self.stage.stack.EVIDENCE / "link/sheet.txt").read_text(), text
        )

    def test_only_the_person_answers_and_confirms(self):
        text = self.sheet()
        self.assertIn("Only you answer", text)
        self.assertIn("displayed ID", text)
        for forbidden in ("--yes", "passphrase=", "expect", "AWEB_PASSPHRASE"):
            self.assertNotIn(forbidden, text)

    def test_the_attendee_scripts_reach_the_client(self):
        for script in (
            "scripts/e2e/user_paths_attended_steps.py",
            "scripts/e2e/user_paths_attended_keyring.py",
            "scripts/e2e/user_paths_link_steps.py",
            "scripts/e2e/user_paths_link_readback.py",
            "scripts/e2e/user_paths_link_code.py",
        ):
            self.assertIn(script, self.stage.SCRIPTS)

    def verdict(self, outcome, rows, cleanup_errors=()):
        self.stage.stack.EVIDENCE.mkdir(parents=True, exist_ok=True)
        (self.stage.stack.EVIDENCE / "link").mkdir(exist_ok=True)
        return self.stage.attended_verdict(outcome, rows, cleanup_errors)

    def test_a_hold_no_one_released_is_not_attended(self):
        verdict = self.verdict("not attended", [])
        self.assertEqual(verdict["status"], "NOT ATTENDED")
        self.assertEqual(verdict["credited"], [])

    def test_every_row_without_a_fault_passes_and_the_receipt_stays_external(self):
        verdict = self.verdict("released", [["a", []], ["b", []]])
        self.assertEqual(verdict["status"], "PASSED")
        self.assertEqual(verdict["credited"], ["a", "b"])
        self.assertEqual(verdict["external"], self.stage.ATTENDED_EXTERNAL)
        written = json.loads(
            (self.stage.stack.EVIDENCE / "link/attended.json").read_text()
        )
        self.assertEqual(written, verdict)

    def test_one_row_with_a_fault_fails(self):
        verdict = self.verdict("released", [["a", []], ["b", ["wrong account"]]])
        self.assertEqual(verdict["status"], "FAILED")
        self.assertEqual(verdict["credited"], ["a"])
        self.assertEqual(verdict["not_credited"], {"b": ["wrong account"]})

    def test_no_rows_fails(self):
        self.assertEqual(self.verdict("released", [])["status"], "FAILED")

    def test_a_cleanup_failure_fails_the_attended_run(self):
        verdict = self.verdict("released", [["a", []]], ["compose down failed"])
        self.assertEqual(verdict["status"], "FAILED")
        self.assertEqual(verdict["cleanup_errors"], ["compose down failed"])


class Readiness(Stage):
    """READY only when every piece worked; what needs a person is pending."""

    def checks(self, failing=()):
        return {
            name: dict(ok=name not in failing, kind=kind, detail="")
            for name, kind in self.stage.READINESS
        }

    def test_every_piece_working_is_ready_with_attendance_pending(self):
        verdict = self.stage.readiness(self.checks())
        self.assertEqual(verdict["status"], "READY")
        self.assertEqual(verdict["pending_attendance"], self.stage.PENDING_ATTENDANCE)

    def test_one_failed_piece_is_not_ready_and_named(self):
        name = self.stage.READINESS[0][0]
        verdict = self.stage.readiness(self.checks(failing=[name]))
        self.assertEqual(verdict["status"], "FAILED")
        self.assertEqual(verdict["failed"], [name])

    def test_a_missing_piece_is_not_ready(self):
        checks = self.checks()
        checks.pop(self.stage.READINESS[-1][0])
        self.assertEqual(self.stage.readiness(checks)["status"], "FAILED")

    def test_an_unverified_piece_is_listed_and_does_not_fail(self):
        checks = self.checks()
        name = self.stage.READINESS[-1][0]
        checks[name]["ok"] = None
        verdict = self.stage.readiness(checks)
        self.assertEqual(verdict["status"], "READY")
        self.assertEqual(verdict["unverified"], [name])
        self.assertEqual(verdict["failed"], [])

    def test_a_cleanup_failure_is_not_ready(self):
        verdict = self.stage.readiness(
            self.checks(), cleanup_errors=["compose down: x"]
        )
        self.assertEqual(verdict["status"], "FAILED")
        self.assertEqual(verdict["cleanup_errors"], ["compose down: x"])


if __name__ == "__main__":
    unittest.main()
