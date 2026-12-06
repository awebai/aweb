"""Controls for the link entry's stack side."""

import hashlib
import io
import json
import os
from pathlib import Path
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import time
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
        # The stage prints its verdict and the sheet for the run owner.
        printed = mock.patch("sys.stdout", new_callable=io.StringIO)
        printed.start()
        self.addCleanup(printed.stop)
        self.directory = tempfile.TemporaryDirectory()
        self.root = Path(self.directory.name)
        self.stage = load_stage(self.directory.name)

    def tearDown(self):
        self.directory.cleanup()


class LinkPort(Stage):
    """P is fixed at 18443, the port the origin and audience name; it must
    be free on the host's loopback at start, and no other is chosen."""

    def test_18443_free_is_taken(self):
        self.assertEqual(self.stage.link_port("18443", free=lambda port: True), 18443)

    def test_18443_in_use_is_refused(self):
        with self.assertRaises(ValueError):
            self.stage.link_port("18443", free=lambda port: False)

    def test_any_other_value_is_refused(self):
        for value in (None, "", "https", "8443", "443", "018443", " 18443"):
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

    def test_the_web_requires_registered_certificates_and_key_pins(self):
        # The cloud web refuses to start unless both are true (6a7bdda1
        # main.py lifespan; Pilot d12dfb89). Only the web reads them.
        env = self.stage.service_env(ORIGIN, SECRETS, outbox=("1", "pub"))
        self.assertEqual(env["web"]["AWEB_REQUIRE_REGISTERED_CERTIFICATES"], "true")
        self.assertEqual(env["web"]["AWEB_ENFORCE_TEAM_KEY_PINS"], "true")

    def test_the_web_sends_no_mail_events(self):
        # SES region and events topic are optional on the web, and only as
        # a pair; this run's web sets neither.
        web = self.stage.service_env(ORIGIN, SECRETS, outbox=("1", "pub"))["web"]
        self.assertNotIn("AWEB_CLOUD_SES_REGION", web)
        self.assertNotIn("AWEB_CLOUD_SES_EVENTS_TOPIC_ARN", web)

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

    def test_a_new_file_is_the_owners_alone_while_its_values_are_written(self):
        # The values are written before the chmod, so the mode the file is
        # created with is what guards them meanwhile.
        path = self.root / "fresh.env"
        modes = []
        real_fdopen = os.fdopen

        def watched(descriptor, *args, **kwargs):
            modes.append(stat.S_IMODE(os.fstat(descriptor).st_mode))
            return real_fdopen(descriptor, *args, **kwargs)

        with mock.patch.object(self.stage.os, "fdopen", watched):
            self.stage.write_env(path, dict(A="1"))
        self.assertEqual(modes, [0o600])

    def test_an_existing_readable_file_is_rewritten_as_the_owners_alone(self):
        path = self.root / "web.env"
        path.write_text("")
        path.chmod(0o644)
        self.stage.write_env(path, dict(A="1"))
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)

    def test_a_value_with_a_newline_is_refused(self):
        with self.assertRaises(ValueError):
            self.stage.write_env(self.root / "x.env", dict(A="1\nB=2"))


NETWORK = {
    "internal": True,
    "enable_ipv6": False,
    "driver_opts": {"com.docker.network.bridge.gateway_mode_ipv4": "isolated"},
}


class Configuration(Stage):
    """The lane's stack plus the service's web, worker and one-offs, the
    sink and the relay, all on one internal network with an isolated gateway
    and no IPv6; nothing is published, and every service but the resolver
    resolves through it."""

    def base(self):
        return dict(
            services=dict(
                dns=dict(image="runtime"),
                cli=dict(image="runtime"),
                awid=dict(image="runtime"),
            ),
            networks={"default": {"internal": True}},
            volumes={"identities": {}},
        )

    def configured(self):
        return self.stage.link_configuration(
            self.base(),
            port=18443,
            service_image="service",
            runtime_image="runtime",
            dns="10.0.0.2",
        )

    def test_the_one_network_is_internal_isolated_and_without_ipv6(self):
        self.assertEqual(self.configured()["networks"], {"default": NETWORK})

    def test_nothing_is_published(self):
        for name, service in self.configured()["services"].items():
            self.assertNotIn("ports", service, name)

    def test_every_service_is_on_the_one_network_only(self):
        for name, service in self.configured()["services"].items():
            self.assertLessEqual(
                set(service.get("networks", {"default": {}})), {"default"}, name
            )

    def test_every_service_but_the_resolver_resolves_through_it(self):
        services = self.configured()["services"]
        self.assertNotIn("dns", services["dns"])
        for name, service in services.items():
            if name != "dns":
                self.assertEqual(service.get("dns"), ["10.0.0.2"], name)

    def test_the_relay_idles_with_its_fixed_argv_mounted_and_nothing_else(self):
        relay = self.configured()["services"]["link-relay"]
        self.assertEqual(relay["image"], "runtime")
        self.assertEqual(relay["entrypoint"], ["sleep", "infinity"])
        self.assertEqual(len(relay["volumes"]), 1)
        self.assertTrue(
            relay["volumes"][0].endswith("/user_paths_link_relay.py:/relay/pipe.py:ro")
        )
        for absent in ("env_file", "environment", "command", "ports"):
            self.assertNotIn(absent, relay)
        self.assertEqual(self.stage.RELAY_ARGV, ["python3", "/relay/pipe.py", "18443"])

    def test_the_web_serves_tls_on_p_at_its_alias(self):
        web = self.configured()["services"]["link-web"]
        self.assertEqual(web["networks"], {"default": {"aliases": ["link.localhost"]}})
        self.assertEqual(web["command"][web["command"].index("--port") + 1], "18443")
        self.assertEqual(
            web["command"][-4:],
            ["--ssl-certfile", "/tls/chain.crt", "--ssl-keyfile", "/tls/leaf.key"],
        )
        self.assertTrue(web["volumes"][0].endswith("/link-tls:/tls:ro"))

    def test_only_the_web_mounts_the_key(self):
        services = self.configured()["services"]
        for name, service in services.items():
            if name != "link-web":
                self.assertFalse(
                    any("link-tls" in v for v in service.get("volumes", [])), name
                )

    def test_the_sink_reads_its_copy(self):
        sink = self.configured()["services"]["mail-sink"]
        self.assertEqual(sink["image"], "runtime")
        self.assertTrue(sink["volumes"][0].endswith("/sink:/sink:ro"))

    def test_each_service_has_its_own_environment_file(self):
        services = self.configured()["services"]
        self.assertTrue(services["link-web"]["env_file"][0].endswith("/link/web.env"))
        self.assertTrue(
            services["link-worker"]["env_file"][0].endswith("/link/worker.env")
        )
        self.assertEqual(services["link-worker"]["command"], ["aweb-cloud", "worker"])

    def test_the_base_is_not_changed(self):
        base = self.base()
        before = json.dumps(base, sort_keys=True)
        self.stage.link_configuration(
            base, port=18443, service_image="s", runtime_image="r", dns="d"
        )
        self.assertEqual(json.dumps(base, sort_keys=True), before)

    def test_before_the_resolver_is_known_only_the_network_is_shaped(self):
        base = self.base()
        shaped = self.stage.link_network(base, None)
        self.assertEqual(shaped["networks"], {"default": NETWORK})
        self.assertEqual(shaped["services"], base["services"])
        self.assertEqual(base["networks"], {"default": {"internal": True}})


class Resolver(Stage):
    """The link entry's CoreDNS answers its zone and refuses everything
    else, logging every query; it forwards nothing, so it makes no lookups
    of its own."""

    def test_the_zone_is_served_as_the_lane_serves_it(self):
        corefile = self.stage.link_corefile()
        self.assertIn(
            "test:53 {\n log\n file /zones/test.zone { reload 1s }\n}\n", corefile
        )

    def test_everything_else_is_refused_and_logged(self):
        corefile = self.stage.link_corefile()
        self.assertIn(".:53 {\n log\n acl {\n  block\n }\n}\n", corefile)

    def test_nothing_is_forwarded(self):
        corefile = self.stage.link_corefile()
        for directive in ("forward", "proxy", "127.0.0.11"):
            self.assertNotIn(directive, corefile)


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

    def test_running_services_are_named(self):
        listed = json.dumps(self.WEB) + "\n" + json.dumps(self.CLI) + "\n"
        self.assertEqual(self.stage.running_services(listed), ["cli", "link-web"])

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


class NetworkBoundary(Stage):
    """The one network as Docker reads it back: internal, isolated, no IPv6
    and no gateway in any IPAM entry (Dispatch's run-1 fields)."""

    INSPECTED = {
        "Name": "p_default",
        "Driver": "bridge",
        "Internal": True,
        "EnableIPv4": True,
        "EnableIPv6": False,
        "IPAM": {
            "Driver": "default",
            "Options": {},
            "Config": [{"Subnet": "172.25.0.0/16"}],
        },
        "Options": {
            "com.docker.network.bridge.gateway_mode_ipv4": "isolated",
            "com.docker.network.enable_ipv4": "true",
        },
        "Labels": {"com.docker.compose.network": "default"},
    }

    def check(self, **changes):
        inspected = json.loads(json.dumps(self.INSPECTED))
        inspected.update(changes)
        return self.stage.network_check(inspected)

    def test_run_ones_readback_is_configuration_verified(self):
        check = self.check()
        self.assertIs(check["ok"], True)
        self.assertEqual(check["kind"], "configuration verified")
        self.assertEqual(check["detail"]["subnets"], ["172.25.0.0/16"])

    def test_each_field_is_required(self):
        gateway = {
            "Driver": "default",
            "Config": [{"Subnet": "172.25.0.0/16", "Gateway": "172.25.0.1"}],
        }
        for changes in (
            dict(Internal=False),
            dict(EnableIPv6=True),
            dict(Options={"com.docker.network.bridge.gateway_mode_ipv4": "nat"}),
            dict(Options={}),
            dict(IPAM=gateway),
        ):
            with self.subTest(changes=changes):
                self.assertIs(self.check(**changes)["ok"], False)


class Placement(Stage):
    """Every container on the one network only, and nothing published."""

    def test_one_network_and_nothing_published(self):
        check = self.stage.placement_check(
            dict(web=["p_default"], relay=["p_default"]), "p_default", []
        )
        self.assertIs(check["ok"], True)

    def test_a_second_network_fails(self):
        check = self.stage.placement_check(
            dict(web=["p_default"], relay=["p_default", "bridge"]), "p_default", []
        )
        self.assertIs(check["ok"], False)

    def test_a_published_port_fails(self):
        check = self.stage.placement_check(
            dict(web=["p_default"]), "p_default", [("web", "127.0.0.1", 18443)]
        )
        self.assertIs(check["ok"], False)

    def test_no_containers_fails(self):
        self.assertIs(self.stage.placement_check({}, "p_default", [])["ok"], False)


def seen(**changes):
    observed = dict(
        route_read="read",
        routes=[["eth0", "172.25.0.0/16", "0.0.0.0"]],
        default_route=False,
        ipv6_read="read",
        ipv6=["::1"],
        public_tcp="ENETUNREACH",
        proxy_names=[],
        ext_servers=["172.25.0.2"],
        query=dict(name="probe-1.link-refused.example", answer="SERVFAIL"),
    )
    observed.update(changes)
    return observed


class Boundary(Stage):
    """On link-web and the relay: no default route, IPv6 loopback only, no
    public TCP, no proxy variables."""

    def test_run_ones_observations_pass(self):
        check = self.stage.boundary_check({"link-web": seen(), "link-relay": seen()})
        self.assertIs(check["ok"], True)
        self.assertIn("scope", check["detail"])

    def test_each_observation_is_required(self):
        for changes in (
            dict(default_route=True),
            dict(ipv6=["::1", "fd00::5"]),
            dict(public_tcp="connected"),
            dict(proxy_names=["HTTPS_PROXY"]),
        ):
            with self.subTest(changes=changes):
                check = self.stage.boundary_check(
                    {"link-web": seen(), "link-relay": seen(**changes)}
                )
                self.assertIs(check["ok"], False)
                self.assertEqual(check["detail"]["failed"], ["link-relay"])

    def test_only_a_blocked_connect_counts(self):
        # The network-only boundary leaves no route: unreachable or a
        # timeout. A refusal or a permission error is something answering.
        for answer in ("ENETUNREACH", "EHOSTUNREACH", "timeout"):
            with self.subTest(answer=answer):
                check = self.stage.boundary_check(
                    {"link-web": seen(), "link-relay": seen(public_tcp=answer)}
                )
                self.assertIs(check["ok"], True)
        for answer in (
            "connected",
            "ECONNREFUSED",
            "EACCES",
            "EPERM",
            "ECONNRESET",
            "something",
        ):
            with self.subTest(answer=answer):
                check = self.stage.boundary_check(
                    {"link-web": seen(), "link-relay": seen(public_tcp=answer)}
                )
                self.assertIs(check["ok"], False)

    def test_an_observation_the_probe_could_not_make_fails(self):
        for changes in (
            dict(route_read="unreadable", routes=None, default_route=None),
            dict(route_read="absent", routes=None, default_route=None),
            dict(route_read="malformed", routes=None, default_route=None),
            dict(ipv6_read="unreadable", ipv6=None),
            dict(ipv6_read="malformed", ipv6=None),
        ):
            with self.subTest(changes=changes):
                check = self.stage.boundary_check(
                    {"link-web": seen(), "link-relay": seen(**changes)}
                )
                self.assertIs(check["ok"], False)
                self.assertEqual(check["detail"]["failed"], ["link-relay"])

    def test_no_one_field_vouches_for_the_route_table_alone(self):
        for changes in (
            dict(route_read="unreadable", default_route=False),
            dict(route_read="read", default_route=None),
        ):
            with self.subTest(changes=changes):
                check = self.stage.boundary_check(
                    {"link-web": seen(), "link-relay": seen(**changes)}
                )
                self.assertIs(check["ok"], False)

    def test_no_ipv6_stack_at_all_holds(self):
        check = self.stage.boundary_check(
            {"link-web": seen(), "link-relay": seen(ipv6_read="absent", ipv6=[])}
        )
        self.assertIs(check["ok"], True)

    def test_both_services_must_be_observed(self):
        self.assertIs(self.stage.boundary_check({"link-web": seen()})["ok"], False)


LOG = (
    '[INFO] 172.25.0.5:41234 - 1 "A IN probe-1.link-refused.example. udp 46 false 512" REFUSED qr,rd 46 0.0001s\n'
    '[INFO] 172.25.0.6:41235 - 2 "A IN probe-2.link-refused.example. udp 46 false 512" REFUSED qr,rd 46 0.0001s\n'
)


class ScopedDns(Stage):
    """Each service's embedded resolver forwards to CoreDNS only. A direct
    query for an external name is refused by CoreDNS (its log names it), so
    the embedded resolver, having no other upstream, answers SERVFAIL.
    Services without an interpreter are judged by their upstreams alone.
    CoreDNS's own container is the named exception: no forwarding in what
    it serves, coredns its only process, its upstream recorded unjudged."""

    def resolver(self, **changes):
        observed = dict(
            ext_servers=["host(192.168.65.7)"],
            processes=[[1, ["/opt/user-paths/coredns", "-conf", "/zones/Corefile"]]],
            corefile=self.stage.link_corefile(),
        )
        observed.update(changes)
        return observed

    def services(self, **second):
        relay = dict(query=dict(name="probe-2.link-refused.example", answer="SERVFAIL"))
        relay.update(second)
        return {"link-web": seen(), "link-relay": seen(**relay)}

    def check(self, services=None, resolver=None, log=LOG):
        return self.stage.dns_check(
            services if services is not None else self.services(),
            resolver if resolver is not None else self.resolver(),
            "172.25.0.2",
            log,
        )

    def test_the_scoped_resolver_passes_and_the_exception_is_recorded(self):
        check = self.check()
        self.assertIs(check["ok"], True)
        self.assertEqual(
            check["detail"]["resolver"]["ext_servers_unjudged"], ["host(192.168.65.7)"]
        )
        self.assertEqual(
            check["detail"]["services"]["link-web"]["log"],
            LOG.splitlines()[0],
        )

    def test_a_host_upstream_on_a_service_fails(self):
        check = self.check(self.services(ext_servers=["host(192.168.65.7)"]))
        self.assertIs(check["ok"], False)

    def test_another_answer_fails(self):
        # NXDOMAIN or NOERROR: another upstream answered; REFUSED: the
        # embedded resolver did not forward.
        for answer in ("NXDOMAIN", "NOERROR", "REFUSED", "timeout"):
            with self.subTest(answer=answer):
                services = self.services(
                    query=dict(name="probe-2.link-refused.example", answer=answer)
                )
                self.assertIs(self.check(services)["ok"], False)

    def test_a_service_without_an_interpreter_is_judged_by_its_upstreams(self):
        services = self.services()
        services["postgres"] = dict(ext_servers=["172.25.0.2"], query=None)
        check = self.check(services)
        self.assertIs(check["ok"], True)
        self.assertEqual(check["detail"]["services"]["postgres"]["query"], None)
        services["postgres"] = dict(ext_servers=["host(192.168.65.7)"], query=None)
        self.assertIs(self.check(services)["ok"], False)

    def test_only_the_declared_services_may_go_unqueried(self):
        services = self.services()
        services["link-relay"] = dict(services["link-relay"], query=None)
        self.assertIs(self.check(services)["ok"], False)

    def test_a_refusal_not_in_coredns_log_fails(self):
        self.assertIs(self.check(log=LOG.splitlines()[0] + "\n")["ok"], False)

    def test_a_log_line_with_another_answer_fails(self):
        answered = LOG.replace('udp 46 false 512" REFUSED', 'udp 46 false 512" NOERROR')
        self.assertNotEqual(answered, LOG)
        self.assertIs(self.check(log=answered)["ok"], False)

    def test_a_forwarding_corefile_fails(self):
        forwarding = self.stage.link_corefile() + ".:53 {\n forward . 127.0.0.11\n}\n"
        self.assertIs(
            self.check(resolver=self.resolver(corefile=forwarding))["ok"], False
        )

    def test_any_corefile_but_the_entrys_fails(self):
        widened = self.stage.link_corefile() + "example:53 {\n log\n}\n"
        check = self.check(resolver=self.resolver(corefile=widened))
        self.assertIs(check["ok"], False)
        self.assertIs(check["detail"]["resolver"]["serves_link_corefile"], False)

    def test_another_process_beside_coredns_fails(self):
        extra = [
            [1, ["/opt/user-paths/coredns", "-conf", "/zones/Corefile"]],
            [7, ["sh"]],
        ]
        self.assertIs(self.check(resolver=self.resolver(processes=extra))["ok"], False)

    def test_coredns_not_pid_1_fails(self):
        moved = [[7, ["/opt/user-paths/coredns", "-conf", "/zones/Corefile"]]]
        self.assertIs(self.check(resolver=self.resolver(processes=moved))["ok"], False)

    def test_no_services_fails(self):
        self.assertIs(self.check(services={})["ok"], False)


def openssl(*args, cwd):
    return subprocess.run(["openssl", *args], cwd=cwd, check=True, capture_output=True)


class Certificate(Stage):
    """The leaf's pin and fingerprint, and a TLS handshake through the
    relay's stdin and stdout, against a throwaway certificate openssl makes
    for link.localhost; openssl computes the expected values on its own."""

    def setUp(self):
        super().setUp()
        self.cwd = self.root
        openssl(
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-nodes",
            "-keyout",
            "leaf.key",
            "-out",
            "leaf.crt",
            "-days",
            "1",
            "-subj",
            "/CN=link.localhost",
            "-addext",
            "subjectAltName=DNS:link.localhost",
            cwd=self.cwd,
        )
        spki = subprocess.run(
            "openssl x509 -in leaf.crt -pubkey -noout | openssl pkey -pubin -outform der"
            " | openssl dgst -sha256 -binary | openssl base64",
            shell=True,
            cwd=self.cwd,
            check=True,
            capture_output=True,
            text=True,
        )
        self.pin = spki.stdout.strip()
        fingerprint = openssl(
            "x509", "-in", "leaf.crt", "-noout", "-fingerprint", "-sha256", cwd=self.cwd
        )
        self.fingerprint = fingerprint.stdout.decode().strip().split("=", 1)[1]
        self.pem = (self.cwd / "leaf.crt").read_text()

    def test_pin_and_fingerprint_match_openssl(self):
        der = ssl.PEM_cert_to_DER_cert(self.pem)
        self.assertEqual(self.stage.spki_pin(der), self.pin)
        self.assertEqual(
            self.stage.leaf_fingerprint(self.pem + self.pem), self.fingerprint
        )

    def serve(
        self,
        answer=b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    ):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(self.cwd / "leaf.crt", self.cwd / "leaf.key")
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        requests = []
        self.server_errors = []

        def run():
            raw, _ = listener.accept()
            try:
                with context.wrap_socket(raw, server_side=True) as conn:
                    requests.append(conn.recv(4096))
                    conn.sendall(answer)
            except (ssl.SSLError, OSError) as error:
                # The client refusing the handshake ends it here.
                self.server_errors.append(error)
            finally:
                listener.close()

        threading.Thread(target=run, daemon=True).start()
        port = listener.getsockname()[1]

        def open_stream():
            raw = socket.create_connection(("127.0.0.1", port))
            return (
                raw.makefile("wb", buffering=0),
                raw.makefile("rb", buffering=0),
                raw.close,
            )

        return open_stream, requests

    def test_a_handshake_through_the_stream_checks_name_trust_and_pin(self):
        open_stream, requests = self.serve()
        result = self.stage.relay_tls(
            open_stream,
            host="link.localhost",
            port=18443,
            ca_file=self.cwd / "leaf.crt",
            pin=self.pin,
        )
        self.assertIs(result["ok"], True)
        self.assertEqual(result["status"], "HTTP/1.1 200 OK")
        self.assertEqual(result["fingerprint"], self.fingerprint)
        self.assertTrue(
            requests[0].startswith(
                b"GET /ready HTTP/1.1\r\nHost: link.localhost:18443\r\n"
            )
        )

    def test_another_pin_fails(self):
        open_stream, _ = self.serve()
        result = self.stage.relay_tls(
            open_stream,
            host="link.localhost",
            port=18443,
            ca_file=self.cwd / "leaf.crt",
            pin="AAAA",
        )
        self.assertIs(result["ok"], False)

    def test_an_untrusted_certificate_fails_without_a_request(self):
        open_stream, requests = self.serve()
        other = self.cwd / "other"
        other.mkdir()
        openssl(
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-nodes",
            "-keyout",
            "k",
            "-out",
            "c",
            "-days",
            "1",
            "-subj",
            "/CN=link.localhost",
            "-addext",
            "subjectAltName=DNS:link.localhost",
            cwd=other,
        )
        result = self.stage.relay_tls(
            open_stream,
            host="link.localhost",
            port=18443,
            ca_file=other / "c",
            pin=self.pin,
        )
        self.assertIs(result["ok"], False)
        self.assertIn("certificate verify failed", result["error"])
        self.assertEqual(requests, [])

    def test_a_writer_taking_part_of_each_write_gets_everything(self):
        open_stream, requests = self.serve()

        class Trickle:
            def __init__(self, raw):
                self.raw = raw

            def write(self, data):
                return self.raw.write(bytes(data[:7]))

        def trickling():
            writer, reader, close = open_stream()
            return Trickle(writer), reader, close

        result = self.stage.relay_tls(
            trickling,
            host="link.localhost",
            port=18443,
            ca_file=self.cwd / "leaf.crt",
            pin=self.pin,
        )
        self.assertIs(result["ok"], True)
        self.assertTrue(requests[0].startswith(b"GET /ready HTTP/1.1\r\n"))

    def test_a_stream_that_never_answers_fails_by_its_deadline(self):
        silent = socket.socket()
        silent.bind(("127.0.0.1", 0))
        silent.listen()
        self.addCleanup(silent.close)

        def open_stream():
            raw = socket.create_connection(silent.getsockname())
            self.addCleanup(raw.close)
            return (
                raw.makefile("wb", buffering=0),
                raw.makefile("rb", buffering=0),
                lambda: raw.shutdown(socket.SHUT_RDWR),
            )

        started = time.monotonic()
        result = self.stage.relay_tls(
            open_stream,
            host="link.localhost",
            port=18443,
            ca_file=self.cwd / "leaf.crt",
            pin=self.pin,
            timeout=0.5,
        )
        self.assertIs(result["ok"], False)
        self.assertLess(time.monotonic() - started, 5)

    def test_a_non_200_answer_fails(self):
        open_stream, _ = self.serve(
            answer=b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n"
        )
        result = self.stage.relay_tls(
            open_stream,
            host="link.localhost",
            port=18443,
            ca_file=self.cwd / "leaf.crt",
            pin=self.pin,
        )
        self.assertIs(result["ok"], False)
        self.assertEqual(result["status"], "HTTP/1.1 503 Service Unavailable")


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

    def test_the_browser_gets_origin_pin_fingerprint_and_deadline_only(self):
        (self.stage.stack.EVIDENCE / "link").mkdir(parents=True)
        record = self.stage.browser_record(
            "https://link.localhost:18443", "pin=", "AB:CD", 3400
        )
        self.assertEqual(
            record,
            dict(
                origin="https://link.localhost:18443",
                pin="pin=",
                fingerprint="AB:CD",
                deadline=3400,
            ),
        )
        written = self.stage.stack.EVIDENCE / "link/browser.json"
        self.assertEqual(json.loads(written.read_text()), record)

    def test_the_relay_is_named_exactly_for_the_wrapper(self):
        (self.stage.stack.EVIDENCE / "link").mkdir(parents=True)
        record = self.stage.relay_record("project-1", "c0ffee")
        self.assertEqual(
            record,
            dict(
                project="project-1",
                container="c0ffee",
                argv=["python3", "/relay/pipe.py", "18443"],
            ),
        )
        written = self.stage.stack.EVIDENCE / "link/relay.json"
        self.assertEqual(json.loads(written.read_text()), record)

    def test_the_hand_over_writes_ready_after_everything_the_wrapper_reads(self):
        link = self.stage.stack.EVIDENCE / "link"
        link.mkdir(parents=True)
        present_at_ready = []
        real = self.stage.mark_ready

        def watched(verdict):
            present_at_ready.extend(sorted(p.name for p in link.iterdir()))
            return real(verdict)

        verdict = dict(
            status="READY", unverified=[], failed=[], checks={}, pending_attendance=[]
        )
        with mock.patch.object(self.stage, "mark_ready", watched):
            self.stage.hand_over(
                verdict,
                relay=("project-1", "c0ffee"),
                browser=("https://link.localhost:18443", "pin=", "AB:CD", 3400),
                address="person-ab12@example.test",
            )
        self.assertEqual(
            present_at_ready,
            [
                "browser.json",
                "readiness.json",
                "relay.json",
                "sheet.txt",
                "summary.txt",
            ],
        )
        self.assertTrue((link / "ready").exists())

    def test_ready_is_withdrawn_and_withdrawing_twice_is_harmless(self):
        (self.stage.stack.EVIDENCE / "link").mkdir(parents=True)
        self.stage.mark_ready(dict(status="READY", unverified=[]))
        self.stage.withdraw_ready()
        self.assertFalse((self.stage.stack.EVIDENCE / "link/ready").exists())
        self.stage.withdraw_ready()

    def test_ready_is_marked_only_for_ready_with_nothing_unverified(self):
        (self.stage.stack.EVIDENCE / "link").mkdir(parents=True)
        marker = self.stage.stack.EVIDENCE / "link/ready"
        for verdict in (
            dict(status="FAILED", unverified=[]),
            dict(status="READY", unverified=["scoped DNS"]),
        ):
            with self.subTest(verdict=verdict):
                self.assertIs(self.stage.mark_ready(verdict), False)
                self.assertFalse(marker.exists())
        self.assertIs(self.stage.mark_ready(dict(status="READY", unverified=[])), True)
        self.assertTrue(marker.exists())

    def sheet(self):
        self.stage.stack.EVIDENCE.mkdir(parents=True, exist_ok=True)
        (self.stage.stack.EVIDENCE / "link").mkdir(exist_ok=True)
        record = dict(
            origin="https://link.localhost:18443",
            pin="pin=",
            fingerprint="AB:CD",
            deadline=3400,
        )
        return self.stage.link_sheet("person-ab12@example.test", record)

    def test_the_sheet_states_its_hard_preconditions_before_any_step(self):
        text = self.sheet()
        first_step = text.index("1. Open a terminal")
        for precondition in (
            "Mail in this run is local only",
            "python3 /work/user_paths_link_code.py person-ab12@example.test",
            "Sign in only with this run's fixture address: person-ab12@example.test",
            "Do not touch the browser until the link step asks for the link code",
        ):
            with self.subTest(precondition):
                self.assertLess(text.index(precondition), first_step)

    def test_the_sheet_gives_the_attendee_every_command_in_order(self):
        sheet = self.sheet()
        text = sheet[sheet.index("1. Open a terminal") :]
        expected = [
            self.stage.attended.attach_command(),
            "python3 /work/user_paths_attended_keyring.py",
            "python3 /work/user_paths_link_steps.py next",
            "https://link.localhost:18443",
            "pin=",
            "AB:CD",
            "person-ab12@example.test",
            "python3 /work/user_paths_link_code.py person-ab12@example.test",
            str(self.stage.attended.RELEASE),
        ]
        positions = [text.index(line) for line in expected]
        self.assertEqual(positions, sorted(positions))
        # The wrapper writes the release after its own ordered cleanup.
        self.assertNotIn("touch", text)
        # The browser's flag excuses certificate errors for the run leaf's
        # key; it is not exclusive pinning.
        self.assertNotIn("trusting only", text)
        self.assertIn("certificate-error exception for this run's leaf only", text)
        self.assertEqual(
            (self.stage.stack.EVIDENCE / "link/sheet.txt").read_text(), sheet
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
        self.assertNotIn("Dashboard", " ".join(self.stage.ATTENDED_EXTERNAL))
        self.assertIn("aweb-cloud main 6a7bdda", " ".join(self.stage.ATTENDED_EXTERNAL))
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

    def test_the_pieces_are_the_single_network_entrys(self):
        self.assertEqual(
            self.stage.READINESS,
            [
                ("private DNS", "behaviour"),
                ("same-registry selection", "behaviour"),
                ("network boundary", "configuration verified"),
                ("one network, nothing published", "configuration verified"),
                ("in-run boundary", "behaviour"),
                ("scoped DNS", "behaviour"),
                ("HTTPS origin on P", "behaviour"),
                ("audience", "configuration verified"),
                ("worker and mail sink", "behaviour"),
                ("store readback", "behaviour"),
                ("link reads", "behaviour"),
            ],
        )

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
