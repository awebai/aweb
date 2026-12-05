#!/usr/bin/env python3
"""Mail between a self-hosted aweb server and the hosted service, from
released artifacts only.

One disposable Compose project, on the native federation probe's isolated
network with its registry, CoreDNS zone and stores. alpha is the released
self-hosted server image, pulled by digest. beta is the hosted service: the
image the gate has loaded, run by its index digest and never pulled. The
client is the released aw, installed from its published tarball checked by
digest. The registry is the one the released client was gated against: AWID
built from the client's release commit, started as its image starts. It is
the test's infrastructure, not a participant.

Each side is provisioned by its customer with aw alone (path b): the
customer's controller registers the namespace and team, admits its member,
registers the team with its service and publishes that service as the team's
server, and sets the namespace's delivery origin. The service holds no key and
makes no registry write.

Then mail in both directions. hosted-to-self-hosted: bob, on the hosted
service, mails alice at her address and follows up in the conversation; both
reach alice's inbox, and both stores hold them. self-hosted-to-hosted: alice
replies, and mails bob fresh, and the hosted store is read whole against its
state after bob's sends. The run names its hosted release in
MIXED_FEDERATION_HOSTED, and the release states the outcome. v0.1.0 serves
aweb only under /api, while senders post to <bare origin>/v1/federation/
messages: both sends are the relay of its untyped 404, and its store is
unchanged. The v0.1.1 candidate serves /v1/federation/ at its root: both are
delivered, reach bob's inbox, and its store gains exactly them.

Evidence goes to MIXED_FEDERATION_EVIDENCE. What each direction actually did
(each send delivered with its ids, or refused with its status, reason and
detail) is kept in observed.jsonl and printed, before any verdict on it. Only test identities, receipts and
store readbacks are kept: never an image, never a key or credential.
"""

from dataclasses import dataclass
import functools
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys

import native_federation as native
from native_federation import DOMAINS, HOMES, MEMBERS, REGISTRY, answer, expect

ALPHA_IMAGE = (
    "ghcr.io/awebai/aweb-server@sha256:"
    "8e80fb151d466e57fda07912b777bf76a879573bc6cba608f67d617010736597"
)


@dataclass(frozen=True)
class Hosted:
    """One hosted release the gate loads: its image, and what a self-hosted
    sender's mail to it must come to. The loaded image carries no dependable
    name; the probe names it from its index, then proves the name by
    inspection."""

    label: str
    index: str
    manifest: str
    revision: str
    inbound: str

    @property
    def name(self):
        return f"aeen-cloud:{self.revision[:8]}"


HOSTED = {
    hosted.label: hosted
    for hosted in (
        # Serves aweb only under /api: federated mail to it is refused.
        Hosted(
            "v0.1.0",
            "sha256:d914f16d55c5bffe7d0fd4840a0c8c5eeedf562d1babe81108742e13ec5df85d",
            "sha256:ffda59e598ccbd1969a559147c6214c5387a840d1fe89da29b9dd973a9206ae7",
            "254c98ce087f5ce95ad57b7485b341309ea711ee",
            "refused",
        ),
        # Serves /v1/federation/ at its root: federated mail to it is accepted.
        Hosted(
            "v0.1.1-candidate",
            "sha256:bf0da2be214d2729926142b6f02c402a73852295d6045f7b09e8c41f7ccf7ac1",
            "sha256:841b5152ed3c4218616354455e28a7212846476b50d13f7f285619ef2f5b183c",
            "c2189d713a139a437e8778c8cc742977e0d68958",
            "accepted",
        ),
    )
}
HOSTED_PLATFORM = "linux/amd64"
# The gate loads the hosted image before any step and records what it loaded.
HOSTED_RECORD = Path("/opt/vm-gate/images/cloud.json")
# Images pulled in the guest are pinned by digest, so a tag that moves
# between review and run cannot change what runs.
PINNED = {
    "dns": "coredns/coredns:1.11.3@sha256:9caabbf6238b189a65d0d6e6ac138de60d6a1c419e5a341fbbb7c78382559c6e",
    "postgres": "postgres:16-alpine@sha256:f2f98726820d0342055351c6e9d36e705f5bfffb3dd53ff556325114b08afb6d",
    "redis": "redis:7-alpine@sha256:7f7d30b7fdd09467bac58198a1f166dd69789d348d4fe859cccb20e0cf287fbe",
}
# The hosted release's own gate qualifies its migrations on this store.
HOSTED_STORE = "postgres:17.12-alpine@sha256:f9cf3e1f0066f0eb0c48707d864f0ac5941e9ff454a072077d97a4d278d07d73"
REDACTED = "<synthetic service token>"
CLIENT_VERSION = "aw 1.36.60"
CLIENT_COMMIT = "81e1f4ef9b1ca1f1e7cdd5611d4f5f80df1dbab5"
# aw-v1.36.60's release commit. The client signs each controller write's
# claims as that commit's registry verifies them; a registry from a later
# source can verify other claims, and refuses the released client's envelope.
REGISTRY_SOURCE = "584ca030e636671ac290673e6e9935353653bebc"
ORIGINS = {
    "alpha": "http://alpha.localhost:8000",
    "beta": "http://hosted.localhost:8000",
}
# The hosted service serves aweb under /api; registration is the service's own
# route, which aw finds under its origin.
SERVICE_URLS = {"alpha": ORIGINS["alpha"], "beta": ORIGINS["beta"] + "/api"}
REGISTRATION_URLS = dict(ORIGINS)
HOSTED_GAP_DETAIL = f"Federated mail delivery to {ORIGINS['beta']} failed: HTTP 404"
RESOLVERS = ("awid", "aweb-alpha", "aweb-beta", "cli")


def registry_source(work):
    """The registry's build context: awid and server as REGISTRY_SOURCE holds
    them, from this checkout's history."""
    context, archive = work / "registry-source", work / "registry-source.tar"
    subprocess.run(
        [
            "git",
            "-C",
            str(native.REPO),
            "archive",
            "--output",
            str(archive),
            REGISTRY_SOURCE,
            "awid",
            "server",
        ],
        check=True,
    )
    context.mkdir()
    subprocess.run(["tar", "-xf", str(archive), "-C", str(context)], check=True)
    archive.unlink()
    return context


def configuration(work, source_sha, dns, hosted):
    """The native probe's project with the released participants: its zone
    and stores unchanged; the registry the released client's; alpha the
    released server; beta the
    loaded hosted image under the agreed settings; the client the released aw,
    whose every call names the test registry."""
    project = native.configuration(work, source_sha, None)
    services = project["services"]
    registry = {
        key: value
        for key, value in services["awid"].items()
        if key not in ("entrypoint", "volumes")
    }
    registry["build"] = dict(
        context=str(work / "registry-source"), dockerfile="awid/Dockerfile"
    )
    services["awid"] = registry
    fixture = services["aweb-alpha"]
    services["aweb-alpha"] = dict(
        image=ALPHA_IMAGE,
        environment=fixture["environment"],
        networks=fixture["networks"],
    )
    services["aweb-beta"] = dict(
        image=hosted.name,
        pull_policy="never",
        platform=HOSTED_PLATFORM,
        environment=dict(
            AWEB_CLOUD_ENVIRONMENT="development",
            APP_ENV="development",
            AWEB_FEDERATION_TEST="1",
            AWEB_CLOUD_DATABASE_URL="postgresql://aweb:disposable@postgres-beta:5432/aweb",
            AWEB_CLOUD_REDIS_URL="redis://redis-beta:6379/0",
            AWEB_CLOUD_AWID_REGISTRY_URL=REGISTRY,
            AWEB_CLOUD_AWID_SERVICE_TOKEN=native.SERVICE_TOKEN,
            AWEB_CLOUD_PUBLIC_ORIGIN=ORIGINS["beta"],
            AWEB_REQUIRE_REGISTERED_CERTIFICATES="true",
            AWEB_ENFORCE_TEAM_KEY_PINS="true",
        ),
        networks={"default": {"aliases": ["hosted.localhost"]}},
    )
    cli = services["cli"]
    services["cli"] = dict(
        build=dict(
            context=str(native.REPO),
            dockerfile="scripts/e2e/mixed-federation.Dockerfile",
        ),
        user=cli["user"],
        environment=dict(
            HOME=f"{HOMES}/user", APP_ENV="development", AWID_REGISTRY_URL=REGISTRY
        ),
        volumes=cli["volumes"],
    )
    for name, service in services.items():
        kind = "dns" if name == "dns" else name.split("-")[0]
        if kind in PINNED:
            service["image"] = PINNED[kind]
    services["postgres-beta"]["image"] = HOSTED_STORE
    if dns:
        for name in RESOLVERS:
            services[name]["dns"] = [dns]
    return project


def hosted_record_findings(record, hosted):
    """What differs between the gate's load record and the selected image."""
    if not isinstance(record, dict):
        return [f"hosted record: {record!r} is not a load record"]
    want = dict(
        id=hosted.index,
        top=hosted.index,
        manifest=hosted.manifest,
        platform_id=hosted.manifest,
        revision=hosted.revision,
    )
    findings = [
        f"hosted record {field}: {record.get(field)!r}, not {value}"
        for field, value in want.items()
        if record.get(field) != value
    ]
    descriptor = record.get("descriptor")
    if not (
        isinstance(descriptor, dict) and descriptor.get("digest") == hosted.manifest
    ):
        findings.append(
            f"hosted record descriptor: {descriptor!r}, not {hosted.manifest}"
        )
    return findings


def hosted_name_findings(hosted, index_id, platform_id):
    """What differs between the local name's image and the loaded one."""
    findings = []
    if index_id != hosted.index:
        findings.append(f"{hosted.name} is {index_id}, not {hosted.index}")
    if platform_id != hosted.manifest:
        findings.append(
            f"{hosted.name} for {HOSTED_PLATFORM} is {platform_id}, not {hosted.manifest}"
        )
    return findings


def selected_hosted(environment):
    """The hosted release a run names in MIXED_FEDERATION_HOSTED; a run that
    names none, or another, is refused before anything starts."""
    label = environment.get("MIXED_FEDERATION_HOSTED", "")
    if label not in HOSTED:
        raise SystemExit(
            f"mixed-federation probe: MIXED_FEDERATION_HOSTED must be one of "
            f"{sorted(HOSTED)}, not {label!r}"
        )
    return HOSTED[label]


def client_version_findings(text):
    lines = text.splitlines()
    if lines[:1] == [CLIENT_VERSION] and f"commit: {CLIENT_COMMIT}" in text:
        return []
    return [f"client: {text!r}, not {CLIENT_VERSION} at {CLIENT_COMMIT}"]


def alpha_image_findings(repo_digests):
    if ALPHA_IMAGE in repo_digests:
        return []
    return [f"alpha image: {repo_digests}, not {ALPHA_IMAGE}"]


def hosted_gap_refusal(result):
    """The self-hosted server's relay of the hosted service's untyped 404:
    a CLI error envelope, HTTP 404 exactly, the relay's detail, no reason."""
    if result.code == 0:
        raise AssertionError(f"the send was not refused: {result.stdout!r}")
    try:
        envelope = json.loads(result.stdout)
    except ValueError:
        envelope = None
    error = envelope.get("error") if isinstance(envelope, dict) else None
    if not isinstance(error, dict):
        raise AssertionError(
            f"the refusal is not a CLI error envelope: {result.stdout!r}"
        )
    status = error.get("http_status")
    # An integer exactly: 404.0 or True would compare equal to a number.
    if (
        error.get("code") != "http_error"
        or type(status) is not int
        or status != 404
        or error.get("detail") != HOSTED_GAP_DETAIL
        or "reason" in error
    ):
        raise AssertionError(f"the send was refused for another reason: {error}")
    return error


def described_send(result):
    """A send as it was observed, judged by nothing: delivered with its ids,
    refused with the status, reason and detail of its CLI error envelope, or,
    failing both, as it came."""
    try:
        answered = json.loads(result.stdout)
    except ValueError:
        answered = None
    if result.code == 0 and isinstance(answered, dict) and "status" in answered:
        return dict(
            outcome=answered["status"],
            message_id=answered.get("message_id"),
            conversation_id=answered.get("conversation_id"),
        )
    error = answered.get("error") if isinstance(answered, dict) else None
    if result.code != 0 and isinstance(error, dict):
        return dict(
            outcome="refused",
            http_status=error.get("http_status"),
            reason=error.get("reason"),
            detail=error.get("detail"),
        )
    return dict(
        outcome="unrecognised",
        code=result.code,
        stdout=result.stdout[-2000:],
        stderr=result.stderr[-2000:],
    )


def hosted_gap_verdict(results, after, *, baseline):
    """Every finding of the refused self-hosted-to-hosted legs: each refusal,
    and the hosted store read whole, independently of them, which must be
    exactly as it was once the hosted member's own sends were stored: no row
    added under any conversation, none changed, no inbound delivery."""
    errors, refused = [], []
    for index, result in enumerate(results):
        try:
            refused.append(hosted_gap_refusal(result))
        except AssertionError as refusal:
            errors.append(f"send {index}: {refusal}")
    for table, label in (
        ("hosted_messages", "hosted store"),
        ("hosted_deliveries", "hosted deliveries"),
    ):
        if after[table] != baseline[table]:
            errors.append(f"{label}: {after[table]}, not as before: {baseline[table]}")
    return errors, dict(refused=refused, baseline=baseline, after=after)


def hosted_inbound_verdict(results, after, *, baseline, exchange, alice, bob):
    """Every finding of the accepted self-hosted-to-hosted legs: each send
    delivered, the reply in bob's conversation, and the hosted store read
    whole, independently of the sends: every row it held before unchanged, and
    exactly one added message and one inbound delivery per send, from alice to
    bob with what she wrote."""
    errors, sent = [], []
    for index, result in enumerate(results):
        try:
            answered = json.loads(result.stdout) if result.code == 0 else None
        except ValueError:
            answered = None
        if not (isinstance(answered, dict) and answered.get("status") == "delivered"):
            errors.append(
                f"send {index}: not delivered: {result.code} {result.stdout!r}"
            )
            continue
        sent.append(dict(answered, body=SENT_BODIES[index]))
    if (
        sent
        and results[0].code == 0
        and sent[0].get("conversation_id") != exchange["conversation_id"]
    ):
        errors.append(
            f"send 0: the reply is in conversation {sent[0].get('conversation_id')}, "
            f"not {exchange['conversation_id']}"
        )
    for table, label, added_row, wanted_row in (
        (
            "hosted_messages",
            "hosted store",
            lambda r: (
                r.get("message_id"),
                r.get("conversation_id"),
                r.get("from_did"),
                r.get("to_did"),
                str(r.get("body")).strip(),
            ),
            lambda s: (
                s["message_id"],
                s["conversation_id"],
                alice["did_aw"],
                bob["did_aw"],
                s["body"],
            ),
        ),
        (
            "hosted_deliveries",
            "hosted deliveries",
            lambda r: (
                r.get("message_type"),
                r.get("message_id"),
                r.get("conversation_id"),
                r.get("sender_did_aw"),
                r.get("target_did_aw"),
            ),
            lambda s: (
                "mail",
                s["message_id"],
                s["conversation_id"],
                alice["did_aw"],
                bob["did_aw"],
            ),
        ),
        (
            "alpha_messages",
            "alpha store",
            lambda r: (
                r.get("message_id"),
                r.get("conversation_id"),
                str(r.get("body")).strip(),
                r.get("content_mode"),
            ),
            lambda s: (
                s["message_id"],
                s["conversation_id"],
                s["body"],
                "legacy_plaintext_v1",
            ),
        ),
    ):
        before = baseline[table]
        known = [row.get("message_id") for row in before]
        kept = [row for row in after[table] if row.get("message_id") in known]
        added = sorted(
            (
                added_row(row)
                for row in after[table]
                if row.get("message_id") not in known
            ),
            key=repr,
        )
        wanted = sorted((wanted_row(s) for s in sent), key=repr)
        if len(sent) != len(results) or kept != before or added != wanted:
            errors.append(
                f"{label}: kept {kept} of {before}, added {added}, not {wanted}"
            )
    return errors, dict(sent=sent, baseline=baseline, after=after)


class Probe(native.Probe):
    def __init__(self, evidence, work, source_sha, runner=None, *, hosted):
        super().__init__(evidence, work, source_sha, runner)
        self.hosted = hosted
        self.project = "aweb-mixed-fed-" + secrets.token_hex(6)

    def write_configuration(self, dns):
        self.compose_file.write_text(
            json.dumps(
                configuration(self.work, self.source_sha, dns, self.hosted), indent=2
            )
        )

    def name_hosted_image(self):
        """Name the loaded image from its index, then read the name back:
        its id is the index and its amd64 image the agreed manifest."""
        hosted = self.hosted
        self.require(
            self.run("docker", "image", "tag", hosted.index, hosted.name), "image tag"
        )
        index_id = self.require(
            self.run("docker", "image", "inspect", "-f", "{{.Id}}", hosted.name),
            "image inspect",
        ).strip()
        platform_id = self.require(
            self.run(
                "docker",
                "image",
                "inspect",
                "--platform",
                HOSTED_PLATFORM,
                "-f",
                "{{.Id}}",
                hosted.name,
            ),
            "image inspect --platform",
        ).strip()
        findings = hosted_name_findings(hosted, index_id, platform_id)
        expect(not findings, "; ".join(findings))
        return dict(name=hosted.name, id=index_id, platform_id=platform_id)

    def teardown(self):
        """The native teardown; the kept compose file then names the
        synthetic service token only as redacted."""
        receipt = super().teardown()
        kept = self.evidence / "compose.json"
        if kept.exists():
            kept.write_text(kept.read_text().replace(native.SERVICE_TOKEN, REDACTED))
        return receipt

    def start(self):
        named = self.name_hosted_image()
        registry_source(self.work)
        started = super().start()
        started["registry_source"] = REGISTRY_SOURCE
        started["hosted_release"] = self.hosted.label
        started["hosted_image"] = named
        health = self.require(
            self.compose(
                "exec",
                "-T",
                "awid",
                "python",
                "-c",
                "import urllib.request\n"
                "print(urllib.request.urlopen('http://aweb-beta:8000/health',timeout=5).read().decode())",
            ),
            "hosted health",
        )
        started["hosted_health"] = json.loads(health)
        expect(
            started["hosted_health"].get("migrations_pending") == 0,
            f"the hosted service is not migrated: {started['hosted_health']}",
        )
        return started

    def registry_rows(self, sql, *values):
        """Rows read from the registry's own Postgres; values bind as :'v1'..."""
        bindings = []
        for index, value in enumerate(values, 1):
            bindings += ["-v", f"v{index}={value}"]
        result = self.compose(
            "exec",
            "-T",
            "postgres-awid",
            "psql",
            "-X",
            "-At",
            "-v",
            "ON_ERROR_STOP=1",
            "-U",
            "awid",
            "-d",
            "awid",
            *bindings,
            "-f",
            "-",
            input=f"SELECT coalesce(json_agg(row_to_json(q)), '[]') FROM ({sql}) q;\n",
        )
        return json.loads(self.require(result, "registry read-back"))

    def aw(self, home, *args):
        """One released aw command, from home's own directory."""
        directory = self.work / "homes" / home
        directory.mkdir(parents=True, exist_ok=True)
        return self.client("aw", "--json", *args, workdir=f"{HOMES}/{home}")

    def observe(self, record):
        """Keep what a direction actually did, before any verdict on it."""
        with (self.evidence / "observed.jsonl").open("a") as kept:
            kept.write(json.dumps(record, sort_keys=True) + "\n")
        print(
            f"mixed-federation observed {json.dumps(record, sort_keys=True)}",
            flush=True,
        )

    def body(self, text):
        path = f"body-{secrets.token_hex(6)}.md"
        (self.work / "homes" / path).write_text(text + "\n")
        return f"{HOMES}/{path}"


# --- the journey ---


def artifacts(probe):
    """The run is of the agreed artifacts: the hosted image the gate loaded,
    the released server by digest, and the released aw."""
    record = json.loads(HOSTED_RECORD.read_text())
    version = probe.require(
        probe.compose("exec", "-T", "cli", "aw", "version"), "aw version"
    )
    digests = json.loads(
        probe.require(
            probe.run(
                "docker", "image", "inspect", "-f", "{{json .RepoDigests}}", ALPHA_IMAGE
            ),
            "alpha image inspect",
        )
    )
    findings = (
        hosted_record_findings(record, probe.hosted)
        + client_version_findings(version)
        + alpha_image_findings(digests)
    )
    expect(not findings, "; ".join(findings))
    return dict(hosted_record=record, client=version, alpha_digests=digests)


def namespace_team(probe, side):
    """The side's customer prepares its namespace controller, publishes the
    _awid record and creates its team: the registry's store holds the team
    under the key aw created."""
    facts = probe.facts[side]
    owner, domain = f"{side}-owner", DOMAINS[side]
    prepared = answer(
        probe.aw(
            owner,
            "id",
            "namespace",
            "prepare-controller",
            "--domain",
            domain,
            "--registry",
            REGISTRY,
        ),
        "aw id namespace prepare-controller",
    )
    expect(
        (prepared["status"], prepared["registry_url"]) == ("prepared", REGISTRY),
        f"prepare-controller answered {prepared}",
    )
    probe.publish(prepared["dns_name"], prepared["dns_value"])
    probe.await_record(prepared["dns_name"], prepared["dns_value"])
    created = answer(
        probe.aw(
            owner,
            "id",
            "team",
            "create",
            "--name",
            side,
            "--namespace",
            domain,
            "--registry",
            REGISTRY,
        ),
        "aw id team create",
    )
    team_id = f"{side}:{domain}"
    # Where the team was created is read from the registry, not from the
    # registry_url aw 1.36.60 prints here.
    expect(
        (created["status"], created["team_id"]) == ("created", team_id)
        and str(created["team_did_key"]).startswith("did:key:"),
        f"id team create answered {created}",
    )
    registered = probe.registry_rows(
        "SELECT domain, name, team_did_key FROM awid.teams "
        "WHERE domain = :'v1' AND deleted_at IS NULL ORDER BY name",
        domain,
    )
    expect(
        registered
        == [dict(domain=domain, name=side, team_did_key=created["team_did_key"])],
        f"the registry holds {domain}'s teams as {registered}",
    )
    facts.update(
        owner=owner,
        domain=domain,
        team_id=team_id,
        team_did_key=created["team_did_key"],
        controller_did=prepared["controller_did"],
    )
    return dict(prepared=prepared, created=created, registry_team=registered)


def addressed_member(probe, side):
    """The side's member creates its addressed identity under the customer's
    controller, which admits it as a global member; it fetches its
    certificate. No invite token is made."""
    facts = probe.facts[side]
    person, domain = MEMBERS[side], facts["domain"]
    home, address = f"{side}-{person}", f"{domain}/{person}"
    created = answer(
        probe.aw(
            home,
            "id",
            "create",
            "--name",
            person,
            "--domain",
            domain,
            "--registry",
            REGISTRY,
        ),
        "aw id create",
    )
    expect(
        (
            created["status"],
            created["address"],
            created["controller_did"],
            created["registry_url"],
        )
        == ("created", address, facts["controller_did"], REGISTRY),
        f"id create answered {created}",
    )
    registered = probe.registry_get(f"/v1/namespaces/{domain}/addresses/{person}")
    expect(
        registered is not None
        and (registered["did_aw"], registered["current_did_key"])
        == (created["did_aw"], created["did_key"]),
        f"the registry holds the address as {registered}",
    )
    added = answer(
        probe.aw(
            facts["owner"],
            "id",
            "team",
            "add-member",
            "--team",
            side,
            "--namespace",
            domain,
            "--did",
            created["did_key"],
            "--did-aw",
            created["did_aw"],
            "--address",
            address,
            "--global",
            "--name",
            person,
        ),
        "aw id team add-member --global",
    )
    expect(
        (added["status"], added["team_id"], added["member_address"])
        == ("added", facts["team_id"], address),
        f"add-member answered {added}",
    )
    fetched = answer(
        probe.aw(
            home,
            "id",
            "team",
            "fetch-cert",
            "--namespace",
            domain,
            "--team",
            side,
            "--cert-id",
            added["certificate_id"],
            "--registry",
            REGISTRY,
        ),
        "aw id team fetch-cert",
    )
    expect(
        (fetched["status"], fetched["team_id"], fetched["certificate_id"])
        == ("installed", facts["team_id"], added["certificate_id"]),
        f"fetch-cert answered {fetched}",
    )
    facts.update(
        member=dict(home=home, alias=person, address=address, did_aw=created["did_aw"])
    )
    return dict(created=created, registered=registered, added=added, fetched=fetched)


def other(side):
    return "beta" if side == "alpha" else "alpha"


def team_service(probe, side):
    """The customer registers its team with its service and publishes that
    service as the team's server: the service stores the team under the
    registry's key, the other server has no such team, and show-server reads
    the record back verified."""
    facts = probe.facts[side]
    owner, team_id = facts["owner"], facts["team_id"]
    registered = answer(
        probe.aw(
            owner,
            "id",
            "team",
            "register",
            "--service",
            REGISTRATION_URLS[side],
            "--team",
            team_id,
            "--registry",
            REGISTRY,
        ),
        "aw id team register",
    )
    expect(
        (registered["status"], registered["awid_team_id"], registered["controller_did"])
        == ("created", team_id, facts["team_did_key"]),
        f"id team register answered {registered}",
    )
    query = "SELECT team_id, team_did_key FROM aweb.teams WHERE team_id = :'v1'"
    stored = probe.rows(side, query, team_id)
    expect(
        stored == [dict(team_id=team_id, team_did_key=facts["team_did_key"])],
        f"{side} stores the team as {stored}",
    )
    expect(
        probe.rows(other(side), query, team_id) == [],
        f"{other(side)} also stores {team_id}",
    )
    server = ["--team", side, "--namespace", facts["domain"], "--registry", REGISTRY]
    published = answer(
        probe.aw(
            owner, "id", "team", "set-server", *server, "--url", SERVICE_URLS[side]
        ),
        "aw id team set-server",
    )
    expect(
        (
            published["status"],
            published["team_id"],
            published["server_url"],
            published["team_did_key"],
            published["registry_url"],
        )
        == ("published", team_id, SERVICE_URLS[side], facts["team_did_key"], REGISTRY),
        f"id team set-server answered {published}",
    )
    shown = answer(
        probe.aw(owner, "id", "team", "show-server", *server), "aw id team show-server"
    )
    expect(
        (shown.get("status"), shown.get("server_url"), shown.get("team_id"))
        == ("verified", SERVICE_URLS[side], team_id),
        f"show-server answered {shown}",
    )
    return dict(registered=registered, stored=stored, published=published, shown=shown)


def workspace_binding(probe, side):
    """The member connects to its own service: the service holds its
    workspace, the other server none."""
    facts = probe.facts[side]
    seat = facts["member"]
    connected = answer(
        probe.aw(
            seat["home"],
            "service",
            "init",
            "--service",
            SERVICE_URLS[side],
            "--team",
            facts["team_id"],
        ),
        "aw service init",
    )
    expect(
        (
            connected["status"],
            connected["team_id"],
            connected["alias"],
            connected["address"],
        )
        == ("connected", facts["team_id"], seat["alias"], seat["address"]),
        f"service init answered {connected}",
    )
    query = (
        "SELECT team_id, alias FROM aweb.workspaces "
        "WHERE workspace_id = :'v1'::uuid AND deleted_at IS NULL"
    )
    stored = probe.rows(side, query, connected["workspace_id"])
    expect(
        stored == [dict(team_id=facts["team_id"], alias=seat["alias"])],
        f"{side} stores {stored} for {seat['alias']}'s workspace",
    )
    elsewhere = probe.rows(other(side), query, connected["workspace_id"])
    expect(elsewhere == [], f"{other(side)} also stores {seat['alias']}'s workspace")
    return dict(connected=connected, stored=stored)


def delivery_origin(probe, side):
    """The customer sets its namespace's delivery origin to its service's
    bare origin; the registry serves it on the namespace and the address."""
    facts = probe.facts[side]
    domain, origin = facts["domain"], ORIGINS[side]
    updated = answer(
        probe.aw(
            facts["owner"],
            "id",
            "namespace",
            "set-delivery-origin",
            "--namespace",
            domain,
            "--origin",
            origin,
        ),
        "aw id namespace set-delivery-origin",
    )
    expect(
        (
            updated["status"],
            updated["domain"],
            updated["origin"],
            updated["registry_url"],
        )
        == ("updated", domain, origin, REGISTRY),
        f"set-delivery-origin answered {updated}",
    )
    namespace = probe.registry_get(f"/v1/namespaces/{domain}")
    expect(
        namespace is not None
        and namespace["controller_did"] == facts["controller_did"]
        and namespace["default_delivery_origin"] == origin,
        f"the registry holds {side}'s namespace as {namespace}",
    )
    address = probe.registry_get(f"/v1/namespaces/{domain}/addresses/{MEMBERS[side]}")
    expect(
        address is not None
        and address["did_aw"] == facts["member"]["did_aw"]
        and address["delivery"] == {"origin": origin, "source": "namespace"},
        f"the registry holds {side}'s member address as {address}",
    )
    return dict(updated=updated, namespace=namespace, address=address)


def inbox_holds(probe, seat, message_id, body):
    listed = answer(
        probe.aw(seat["home"], "mail", "inbox", "--show-all"), "aw mail inbox"
    )
    found = [m for m in listed["messages"] if m["message_id"] == message_id]
    expect(
        len(found) == 1 and found[0]["body"].strip() == body,
        f"{seat['alias']}'s inbox holds {found} for {message_id}",
    )
    return found[0]


MESSAGES = (
    "SELECT message_id, conversation_id, from_did, to_did, from_address, to_alias, "
    "content_mode, body, signature IS NOT NULL AS signed, created_at "
    "FROM aweb.messages WHERE conversation_id = :'v1'::uuid "
    "ORDER BY created_at, message_id"
)
# The whole of the hosted service's message and inbound-delivery tables: the
# project owns that store, so any write, under any conversation, is in them.
WHOLE_MESSAGES = "SELECT * FROM aweb.messages ORDER BY created_at, message_id"
HOSTED_DELIVERIES = (
    "SELECT * FROM aweb.federated_message_deliveries ORDER BY created_at, message_id"
)


def alpha_store(probe):
    """alice's server's whole message table: its own disposable store."""
    return dict(alpha_messages=probe.rows("alpha", WHOLE_MESSAGES))


def hosted_store(probe):
    return dict(
        hosted_messages=probe.rows("beta", WHOLE_MESSAGES),
        hosted_deliveries=probe.rows("beta", HOSTED_DELIVERIES),
    )


DELIVERIES = (
    "SELECT message_type, sender_did_aw, target_did_aw, message_id, conversation_id, "
    "created_at FROM aweb.federated_message_deliveries "
    "WHERE conversation_id = :'v1'::uuid ORDER BY created_at"
)


class Sends:
    """The sends of one direction, from one home, each described as it came
    back; a call that never came back is described as indeterminate, never
    as a refusal."""

    def __init__(self, probe, home):
        self.probe, self.home, self.described = probe, home, []

    def __call__(self, *args):
        try:
            result = self.probe.aw(self.home, "mail", *args)
        except BaseException as error:
            self.described.append(dict(outcome="indeterminate", error=repr(error)))
            raise
        self.described.append(described_send(result))
        return result


def hosted_to_self_hosted(probe):
    """bob, on the hosted service, mails alice at her address and follows up
    in the conversation: both reach alice's inbox; alice's server stores both
    as from bob to alice with an inbound delivery record each; the hosted
    store holds both as sent."""
    alice, bob = probe.facts["alpha"]["member"], probe.facts["beta"]["member"]
    subject = f"hosted to self-hosted {secrets.token_hex(4)}"
    first, second = "from hosted bob", "bob again"
    sends = Sends(probe, bob["home"])
    try:
        sent = answer(
            sends(
                "send",
                "--plaintext",
                "--to-address",
                alice["address"],
                "--subject",
                subject,
                "--body-file",
                probe.body(first),
            ),
            "aw mail send --to-address",
        )
        expect(sent["status"] == "delivered", f"bob's send answered {sent}")
        received = inbox_holds(probe, alice, sent["message_id"], first)
        followed = answer(
            sends(
                "send",
                "--conversation-id",
                sent["conversation_id"],
                "--body-file",
                probe.body(second),
            ),
            "aw mail send --conversation-id",
        )
        expect(
            followed["status"] == "delivered"
            and followed["conversation_id"] == sent["conversation_id"],
            f"bob's follow-up answered {followed}",
        )
    finally:
        probe.observe(
            dict(
                direction="hosted-to-self-hosted",
                release=probe.hosted.label,
                sends=sends.described,
            )
        )
    again = inbox_holds(probe, alice, followed["message_id"], second)
    conversation = sent["conversation_id"]
    ids = [sent["message_id"], followed["message_id"]]
    stored = {
        side: probe.rows(side, MESSAGES, conversation) for side in ("alpha", "beta")
    }
    for side in ("alpha", "beta"):
        expect(
            [
                (row["message_id"], row["body"].strip(), row["content_mode"])
                for row in stored[side]
            ]
            == [
                (ids[0], first, "legacy_plaintext_v1"),
                (ids[1], second, "legacy_plaintext_v1"),
            ],
            f"{side} stores the conversation as {stored[side]}",
        )
    expect(
        [(row["from_did"], row["to_did"]) for row in stored["alpha"]]
        == [(bob["did_aw"], alice["did_aw"])] * 2,
        f"alice's server records the parties as {stored['alpha']}",
    )
    deliveries = probe.rows("alpha", DELIVERIES, conversation)
    expect(
        [
            (
                row["message_type"],
                row["message_id"],
                row["conversation_id"],
                row["sender_did_aw"],
                row["target_did_aw"],
            )
            for row in deliveries
        ]
        == [
            ("mail", message_id, conversation, bob["did_aw"], alice["did_aw"])
            for message_id in ids
        ],
        f"alice's server records the inbound deliveries as {deliveries}",
    )
    baseline = hosted_store(probe)
    expect(
        [row["message_id"] for row in baseline["hosted_messages"]] == ids
        and baseline["hosted_deliveries"] == [],
        f"the hosted store holds more than bob's sends: {baseline}",
    )
    probe.facts["exchange"] = dict(
        conversation_id=conversation,
        message_ids=ids,
        hosted_baseline=baseline,
        alpha_baseline=alpha_store(probe),
    )
    return dict(
        sent=sent,
        received=received,
        followed=followed,
        again=again,
        stored=stored,
        deliveries=deliveries,
    )


REPLY_BODY = "alice answers"
FRESH_BODY = "alice writes"
SENT_BODIES = (REPLY_BODY, FRESH_BODY)


def self_hosted_to_hosted(probe):
    """alice replies to bob and mails him fresh; the hosted store is read
    whole after both, whatever they answered, against its state after bob's
    sends. On a release that refuses federated mail (v0.1.0) both are the
    relay of its untyped 404 and the store is unchanged, and what alice's own
    server kept is recorded, not judged. On one that accepts it, both are
    delivered, reach bob's inbox, the hosted store gains exactly them, and
    alice's server keeps every earlier row and gains exactly her two sends."""
    alice, bob = probe.facts["alpha"]["member"], probe.facts["beta"]["member"]
    exchange = probe.facts["exchange"]
    subject = f"self-hosted to hosted {secrets.token_hex(4)}"
    sends = Sends(probe, alice["home"])
    try:
        replied = sends(
            "reply",
            exchange["message_ids"][0],
            "--body-file",
            probe.body(REPLY_BODY),
        )
        fresh = sends(
            "send",
            "--plaintext",
            "--to-address",
            bob["address"],
            "--subject",
            subject,
            "--body-file",
            probe.body(FRESH_BODY),
        )
    finally:
        probe.observe(
            dict(
                direction="self-hosted-to-hosted",
                release=probe.hosted.label,
                sends=sends.described,
            )
        )
    after = dict(hosted_store(probe), **alpha_store(probe))
    if probe.hosted.inbound == "refused":
        errors, evidence = hosted_gap_verdict(
            [replied, fresh], after, baseline=exchange["hosted_baseline"]
        )
    else:
        errors, evidence = hosted_inbound_verdict(
            [replied, fresh],
            after,
            baseline=dict(exchange["hosted_baseline"], **exchange["alpha_baseline"]),
            exchange=exchange,
            alice=alice,
            bob=bob,
        )
    evidence["alpha_baseline"] = exchange["alpha_baseline"]
    expect(not errors, "; ".join(errors))
    if probe.hosted.inbound == "accepted":
        evidence["received"] = [
            inbox_holds(probe, bob, sent["message_id"], sent["body"])
            for sent in evidence["sent"]
        ]
    return evidence


def cases():
    each = lambda step: [
        (f"{side}/{step.__name__}", lambda p, s=side: step(p, s))
        for side in ("alpha", "beta")
    ]
    return [
        ("artifacts", artifacts),
        *each(namespace_team),
        *each(addressed_member),
        *each(team_service),
        *each(workspace_binding),
        *each(delivery_origin),
        ("hosted-to-self-hosted", hosted_to_self_hosted),
        ("self-hosted-to-hosted", self_hosted_to_hosted),
    ]


if __name__ == "__main__":
    hosted = selected_hosted(os.environ)
    sys.exit(
        native.main(functools.partial(Probe, hosted=hosted), cases, "mixed-federation")
    )
