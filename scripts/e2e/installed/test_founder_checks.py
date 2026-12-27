"""Controls for founder_journey.py's judgements, on answers in the shape aw org prepare/create --json prints at
aweb 9f12d80b (internal/orgcreate Result, finish_command from CommandName: the installed aweb front). Run: python3 -B controls_founder_checks.py"""

import copy
import json
import unittest
from unittest import mock
from pathlib import Path
import types
import tempfile
import subprocess

import founder_journey as fj

DOMAIN = "awebai.org"
REGISTRY = "https://api.awdid.org"
CERT = {
    "version": 1,
    "certificate_id": "cert-1",
    "team_id": "admin:awebai.org",
    "team_did_key": "did:key:zA",
    "member_did_key": "did:key:zF",
    "member_did_aw": "did:aw:F",
    "alias": "founder",
    "identity_scope": "global",
    "issued_at": "2026-12-08T00:00:00Z",
    "signature": "sig",
}
MAIN_CERT = {
    **CERT,
    "certificate_id": "cert-m",
    "team_id": "main:awebai.org",
    "team_did_key": "did:key:zM",
}
PREPARED = {
    "status": "pending",
    "code": "dns_pending",
    "message": "Publish this exact TXT record",
    "domain": DOMAIN,
    "founder_id": "did:aw:F",
    "founder_key": "did:key:zF",
    "admin_team_id": "admin:awebai.org",
    "registry_url": REGISTRY,
    "dns": {
        "name": "_awid.awebai.org",
        "value": f"awid=v1; controller=did:key:zC; registry={REGISTRY};",
    },
    "finish_command": "aweb org create --root-domain awebai.org NAME --home '/w/homes/main'",
    "proof_requested": False,
    "creation_grade": "unproved",
    "admin_certificate": CERT,
    "main_team_id": "main:awebai.org",
    "main_certificate": MAIN_CERT,
    "organisation": {"v": 1, "domain": DOMAIN, "signature": "o"},
}
CREATED = {
    **copy.deepcopy(PREPARED),
    "status": "created",
    "code": "organisation_ready",
    "name": "founders",
    "finish_command": "aweb org create --root-domain awebai.org founders --home '/w/homes/main'",
    "founder_chain": {"leaf": "L"},
    "service_url": fj.SERVICE,
}


class Answer(unittest.TestCase):
    def test_the_expected_status_code_exit_and_proof_pass(self):
        fj.check_answer(PREPARED, 0, fj.Expect(0, "pending", "dns_pending"), REGISTRY)
        fj.check_answer(
            CREATED, 0, fj.Expect(0, "created", "organisation_ready"), REGISTRY
        )
        refused = {
            **PREPARED,
            "status": "pending",
            "code": "proof_unavailable",
            "proof_requested": True,
        }
        fj.check_answer(
            refused,
            2,
            fj.Expect("nonzero", "pending", "proof_unavailable", proof=True),
            REGISTRY,
        )

    def test_each_departure_is_refused(self):
        cases = [
            (PREPARED, 1, fj.Expect(0, "pending", "dns_pending")),
            *(
                (
                    {**CREATED, "service_url": url},
                    0,
                    fj.Expect(0, "created", "organisation_ready"),
                )
                for url in (None, fj.SERVICE + "/api")
            ),
            (PREPARED, 0, fj.Expect("nonzero", "pending", "dns_pending")),
            (
                {**PREPARED, "status": "created"},
                0,
                fj.Expect(0, "pending", "dns_pending"),
            ),
            ({**PREPARED, "code": "x"}, 0, fj.Expect(0, "pending", "dns_pending")),
            (
                {**PREPARED, "proof_requested": True},
                0,
                fj.Expect(0, "pending", "dns_pending"),
            ),
            (
                {**PREPARED, "creation_grade": "proved"},
                0,
                fj.Expect(0, "pending", "dns_pending"),
            ),
            (
                {**PREPARED, "domain": "other.org"},
                0,
                fj.Expect(0, "pending", "dns_pending"),
            ),
            (
                {**PREPARED, "registry_url": "https://registry.founder.test"},
                0,
                fj.Expect(0, "pending", "dns_pending"),
            ),
            (
                {
                    **PREPARED,
                    "dns": {
                        "name": "_awid.awebai.org",
                        "value": "awid=v1; controller=did:key:zC;",
                    },
                },
                0,
                fj.Expect(0, "pending", "dns_pending"),
            ),
            (
                {**PREPARED, "dns": {**PREPARED["dns"], "name": "awebai.org"}},
                0,
                fj.Expect(0, "pending", "dns_pending"),
            ),
            (
                {"error": {"code": "usage"}},
                2,
                fj.Expect("nonzero", "pending", "proof_unavailable", proof=True),
            ),
        ]
        for answer, exit_code, expect in cases:
            with self.subTest(
                answer={k: answer.get(k) for k in ("status", "code", "domain")},
                exit=exit_code,
            ):
                with self.assertRaises(fj.Unexpected):
                    fj.check_answer(answer, exit_code, expect, REGISTRY)


class Adapter(unittest.TestCase):
    def test_a_journey_loads_the_adapter_and_reads_a_terminal(self):
        journey = fj.Journey.__new__(fj.Journey)
        journey.e5 = journey.adapter()
        self.assertEqual(
            journey.terminal_answer(
                "o3-join",
                {
                    "exit": 0,
                    "stdout": 'Signing as did:aw:B\r\n{"status":"joined"}\r\nTo go on:\r\n',
                },
            ),
            {"status": "joined"},
        )


class FirstSend(unittest.TestCase):
    LATER = {
        "error": {
            "code": "http_error",
            "http_status": 503,
            "reason": "recipient_registry_unavailable",
        }
    }

    def send(self, *answers):
        journey = fj.Journey.__new__(fj.Journey)
        journey.calls, journey.step = (
            Path(self.enterContext(tempfile.TemporaryDirectory())),
            0,
        )
        names, clock = [], [0.0]

        def native_raw(name, argv, env=(), cwd=""):
            names.append(name)
            answer = answers[min(len(names), len(answers)) - 1]
            return subprocess.CompletedProcess(
                [], 1 if "error" in answer else 0, json.dumps(answer), ""
            )

        journey.native_raw = native_raw
        with (
            mock.patch.object(fj.time, "monotonic", lambda: clock[0]),
            mock.patch.object(
                fj.time, "sleep", lambda s: clock.__setitem__(0, clock[0] + s)
            ),
        ):
            result = journey.first_send("o4", ["aweb"], (), "/w/bob")
        (kept,) = journey.calls.iterdir()
        return names, json.loads(kept.read_text())["tries"], json.loads(result.stdout)

    def test_only_a_service_that_cannot_check_yet_is_asked_again(self):
        self.assertEqual(
            self.send(self.LATER, self.LATER, {"status": "sent"}),
            (["o4", "o4-2", "o4-3"], 3, {"status": "sent"}),
        )
        for change in (
            {"http_status": 500},
            {"http_status": 404},
            {"reason": "recipient_identity_not_found"},
        ):
            refused = {"error": {**self.LATER["error"], **change}}
            with self.subTest(change=change):
                self.assertEqual(self.send(refused), (["o4"], 1, refused))

    def test_it_is_asked_within_a_bound(self):
        names, tries, answer = self.send(self.LATER)
        self.assertEqual(answer, self.LATER)
        self.assertEqual(tries, fj.STANDING_WAIT // fj.STANDING_EVERY)


class Originals(unittest.TestCase):
    def test_a_completion_keeps_every_original(self):
        fj.check_originals(PREPARED, CREATED, fj.ORIGINAL)

    def test_a_changed_original_is_refused(self):
        for key, value in [
            ("founder_id", "did:aw:G"),
            ("founder_key", "did:key:zG"),
            ("admin_certificate", {**CERT, "certificate_id": "cert-2"}),
            ("organisation", {"v": 1, "domain": DOMAIN, "signature": "p"}),
            (
                "dns",
                {
                    **PREPARED["dns"],
                    "value": "awid=v1; controller=did:key:zX; registry=r;",
                },
            ),
        ]:
            with self.subTest(key=key), self.assertRaises(fj.Unexpected):
                fj.check_originals(PREPARED, {**CREATED, key: value}, fj.ORIGINAL)

    def test_a_failed_answer_s_chain_must_be_the_completion_s(self):
        fj.check_chain({**PREPARED, "status": "failed"}, CREATED, required=False)
        for required in (False, True):
            fj.check_chain(
                {**PREPARED, "status": "failed", "founder_chain": {"leaf": "L"}},
                CREATED,
                required,
            )
            with self.subTest(required=required), self.assertRaises(fj.Unexpected):
                fj.check_chain(
                    {**PREPARED, "status": "failed", "founder_chain": {"leaf": "M"}},
                    CREATED,
                    required,
                )

    def test_once_the_chain_was_issued_a_failed_answer_must_carry_it(self):
        with self.assertRaises(fj.Unexpected):
            fj.check_chain({**PREPARED, "status": "failed"}, CREATED, required=True)


class Finish(unittest.TestCase):
    def test_the_finish_command_becomes_argv_with_the_name(self):
        self.assertEqual(
            fj.finish_argv(PREPARED, "founders"),
            [
                "aweb",
                "org",
                "create",
                "--root-domain",
                "awebai.org",
                "founders",
                "--home",
                "/w/homes/main",
                "--service",
                fj.SERVICE,
            ],
        )
        own = {**PREPARED, "registry_url": fj.SELF_HOSTED_ORIGIN}
        self.assertEqual(fj.finish_argv(own, "founders")[-1], "/w/homes/main")
        proof = {
            **PREPARED,
            "finish_command": PREPARED["finish_command"] + " --prove-human",
        }
        self.assertEqual(fj.finish_argv(proof, "founders")[8], "--prove-human")
        self.assertEqual(fj.finish_argv(CREATED, "founders")[5], "founders")

    def test_a_finish_command_of_any_other_shape_is_refused(self):
        for command in [
            "aweb org create --root-domain other.org NAME --home '/w/homes/main'",
            "aweb org create --root-domain awebai.org NAME",
            "aweb org create --root-domain awebai.org NAME --home '/w/homes/main' --registry x",
            "sh -c 'aweb org create'",
            "aweb org create --root-domain awebai.org NAME --home /w/x NAME",
            "aweb org create --root-domain awebai.org other --home '/w/homes/main'",
            "aw org create --root-domain awebai.org NAME --home '/w/homes/main'",
        ]:
            with self.subTest(command=command), self.assertRaises(fj.Unexpected):
                fj.finish_argv({**PREPARED, "finish_command": command}, "founders")


class Reader(unittest.TestCase):
    def verdict(self, answer, mode):
        return {
            "verified": True,
            "mode": mode,
            "domain": DOMAIN,
            "registry_url": answer["registry_url"],
            "founder_id": answer["founder_id"],
            "founder_key": answer["founder_key"],
            "admin_team_id": "admin:awebai.org",
        }

    def test_a_verdict_for_this_answer_passes(self):
        fj.check_reader(self.verdict(CREATED, "current"), 0, CREATED, "current")
        fj.check_reader(self.verdict(PREPARED, "absent"), 0, PREPARED, "absent")

    def test_any_other_verdict_is_refused(self):
        good = self.verdict(CREATED, "current")
        for verdict, exit_code in [
            (good, 1),
            ({**good, "verified": False}, 0),
            ({**good, "mode": "absent"}, 0),
            ({**good, "founder_id": "did:aw:G"}, 0),
            ({**good, "registry_url": "x"}, 0),
            ({**good, "extra": 1}, 0),
            (None, 0),
        ]:
            with (
                self.subTest(verdict=verdict, exit=exit_code),
                self.assertRaises(fj.Unexpected),
            ):
                fj.check_reader(verdict, exit_code, CREATED, "current")


class Roster(unittest.TestCase):
    ROW = {
        "domain": DOMAIN,
        "name": "admin",
        "team_did_key": "did:key:zA",
        "certificate_id": "cert-1",
        "member_did_key": "did:key:zF",
        "member_did_aw": "did:aw:F",
        "alias": "founder",
        "identity_scope": "global",
    }

    def test_exactly_the_original_first_admin_passes(self):
        fj.check_roster([self.ROW], CREATED)

    def test_the_founder_is_in_main_by_its_own_certificate(self):
        row = {
            **self.ROW,
            "name": "main",
            "team_did_key": "did:key:zM",
            "certificate_id": "cert-m",
        }
        fj.check_roster([row], CREATED, team="main")
        for rows in ([], [self.ROW], [{**row, "certificate_id": "cert-1"}]):
            with self.subTest(rows=rows), self.assertRaises(fj.Unexpected):
                fj.check_roster(rows, CREATED, team="main")

    def test_both_teams_are_read_and_judged(self):
        import json
        import tempfile
        from pathlib import Path

        main = {
            **self.ROW,
            "name": "main",
            "team_did_key": "did:key:zM",
            "certificate_id": "cert-m",
        }
        for admin, rows, passes in (
            ([self.ROW], [main], True),
            ([self.ROW], [], False),
            ([], [main], False),
        ):
            journey = fj.Journey.__new__(fj.Journey)
            journey.work = journey.calls = Path(
                self.enterContext(tempfile.TemporaryDirectory())
            )
            journey.step, asked = 0, []

            def world(name, *args, admin=admin, rows=rows, asked=asked):
                asked.append((name, args[2:4]))
                kept = admin if args[3] == "admin" else rows
                Path(args[-1]).write_text(json.dumps(kept))

            journey.world = world
            with self.subTest(admin=admin, main=rows):
                if passes:
                    journey.roster(CREATED)
                    self.assertEqual(
                        asked,
                        [
                            ("roster-admin", (DOMAIN, "admin")),
                            ("roster-main", (DOMAIN, "main")),
                        ],
                    )
                else:
                    with self.assertRaises(fj.Unexpected):
                        journey.roster(CREATED)

    def test_another_count_or_coordinate_is_refused(self):
        cases = [[], [self.ROW, {**self.ROW, "certificate_id": "cert-2"}]]
        cases += [[{**self.ROW, key: "x"}] for key in self.ROW]
        for rows in cases:
            with self.subTest(rows=rows), self.assertRaises(fj.Unexpected):
                fj.check_roster(rows, CREATED)


class LossRecord(unittest.TestCase):
    LINE = {
        "time": "2026-12-08T00:00:00Z",
        "method": "POST",
        "path": "/v1/did",
        "status": 200,
        "body_sha256": "0" * 64,
        "body_length": 10,
    }

    def test_one_lost_success_of_the_designated_write_passes(self):
        fj.check_loss([self.LINE], ("POST", "/v1/did"))

    def test_none_two_or_another_write_is_refused(self):
        for lines in (
            [],
            [self.LINE, self.LINE],
            [{**self.LINE, "path": "/v1/namespaces"}],
            [{**self.LINE, "status": 409}],
            [{**self.LINE, "method": "PATCH"}],
        ):
            with self.subTest(lines=lines), self.assertRaises(fj.Unexpected):
                fj.check_loss(lines, ("POST", "/v1/did"))


class Cases(unittest.TestCase):
    def test_the_six_lost_writes_are_the_sdk_s_exact_writes(self):
        self.assertEqual(
            [fj.CASES[f"l{i}"]["loss"] for i in range(1, 7)],
            [
                ("POST", "/v1/namespaces"),
                ("POST", "/v1/did"),
                ("POST", "/v1/id-certificates/register"),
                ("POST", "/v1/namespaces/awebai.org/teams"),
                ("POST", "/v1/namespaces/awebai.org/teams/admin/certificates"),
                ("PATCH", "/v1/namespaces/awebai.org"),
            ],
        )

    def test_each_world_has_its_origin(self):
        self.assertEqual(fj.CASES["w4"]["origin"], "https://registry.founder.test")
        for name in ("w1", "w2", "w3", *(f"l{i}" for i in range(1, 7))):
            self.assertEqual(fj.CASES[name]["origin"], "https://api.awdid.org")
        self.assertEqual(
            {name for name, case in fj.CASES.items() if case.get("loss")},
            {f"l{i}" for i in range(1, 8)},
        )

    def test_the_chain_is_issued_after_the_namespace_and_before_every_later_write(self):
        self.assertEqual(
            [fj.CASES[f"l{i}"]["chain"] for i in range(1, 7)],
            [False, True, True, True, True, True],
        )


LATER = {
    "domain": DOMAIN,
    "name": "admin",
    "team_did_key": "did:key:zA",
    "certificate_id": "cert-9",
    "member_did_key": "did:key:zL",
    "member_did_aw": "",
    "alias": "later-admin-agent",
    "identity_scope": "local",
}


class LaterAdmin(unittest.TestCase):
    def test_a_local_create_reports_its_key_and_home(self):
        fj.check_local_create(
            {
                "status": "created",
                "did_key": "did:key:zL",
                "identity_home": "/w/homes/later-agent",
            },
            0,
            "/w/homes/later-agent",
        )
        for answer, exit_code in [
            (
                {"status": "created", "did_key": "did:key:zL", "identity_home": "/w/x"},
                0,
            ),
            (
                {
                    "status": "exists",
                    "did_key": "did:key:zL",
                    "identity_home": "/w/homes/later-agent",
                },
                0,
            ),
            (
                {
                    "status": "created",
                    "did_key": "zL",
                    "identity_home": "/w/homes/later-agent",
                },
                0,
            ),
            (
                {
                    "status": "created",
                    "did_key": "did:key:zL",
                    "identity_home": "/w/homes/later-agent",
                },
                1,
            ),
        ]:
            with (
                self.subTest(answer=answer, exit=exit_code),
                self.assertRaises(fj.Unexpected),
            ):
                fj.check_local_create(answer, exit_code, "/w/homes/later-agent")

    def test_the_admission_names_the_member_the_team_and_a_certificate(self):
        added = {
            "status": "added",
            "member": "did:key:zL",
            "team_id": "admin:awebai.org",
            "certificate_id": "cert-9",
        }
        self.assertEqual(fj.check_added(added, 0, "did:key:zL"), "cert-9")
        for change, exit_code in [
            ({"status": "pending"}, 0),
            ({"member": "did:key:zX"}, 0),
            ({"team_id": "admin:other.org"}, 0),
            ({"certificate_id": ""}, 0),
            ({}, 1),
        ]:
            with (
                self.subTest(change=change, exit=exit_code),
                self.assertRaises(fj.Unexpected),
            ):
                fj.check_added({**added, **change}, exit_code, "did:key:zL")

    def test_the_revocation_names_the_original_certificate(self):
        revoked = {
            "status": "revoked",
            "team_id": "admin:awebai.org",
            "certificate_id": "cert-1",
        }
        fj.check_revoked(revoked, 0, "cert-1")
        for change, exit_code in [
            ({"status": "removed"}, 0),
            ({"certificate_id": "cert-9"}, 0),
            ({"team_id": "admin:other.org"}, 0),
            ({}, 1),
        ]:
            with (
                self.subTest(change=change, exit=exit_code),
                self.assertRaises(fj.Unexpected),
            ):
                fj.check_revoked({**revoked, **change}, exit_code, "cert-1")

    def test_the_roster_with_a_later_member_and_after_the_original_is_revoked(self):
        fj.check_roster([Roster.ROW, LATER], CREATED, others=[LATER])
        fj.check_roster([LATER, Roster.ROW], CREATED, others=[LATER])
        fj.check_roster([LATER], CREATED, others=[LATER], original=False)
        for rows, original in [
            ([Roster.ROW], True),
            ([Roster.ROW, LATER], False),
            ([LATER, LATER], False),
            ([Roster.ROW, {**LATER, "alias": "founder"}], True),
        ]:
            with (
                self.subTest(rows=rows, original=original),
                self.assertRaises(fj.Unexpected),
            ):
                fj.check_roster(rows, CREATED, others=[LATER], original=original)

    REVOKED = (
        "current_certificate_revoked: certificate cert-1 of admin:awebai.org was revoked at "
        "2026-12-08T01:00:00Z; ask the team's owner for a current certificate\n"
    )

    def test_a_reader_that_must_refuse_passes_only_on_the_original_certificate_s_revocation(
        self,
    ):
        fj.check_reader(None, 1, CREATED, "refused", self.REVOKED)

    def test_any_other_refusal_or_failure_is_not_the_revocation(self):
        cases = [
            (None, 125, "docker: Error response from daemon\n"),
            (None, 127, ""),
            (None, 1, ""),
            ({"verified": True}, 1, self.REVOKED),
            ({"verified": True}, 0, ""),
            (None, 2, self.REVOKED),
            (
                None,
                1,
                "read certificate cert-1 of admin:awebai.org at https://api.awdid.org: dial tcp: refused; "
                "retry when the registry is available\n",
            ),
            (None, 1, self.REVOKED.replace("cert-1", "cert-9")),
            (None, 1, self.REVOKED.replace("admin:awebai.org", "admin:other.org")),
        ]
        for verdict, exit_code, stderr in cases:
            with (
                self.subTest(exit=exit_code, stderr=stderr[:40], verdict=verdict),
                self.assertRaises(fj.Unexpected),
            ):
                fj.check_reader(verdict, exit_code, CREATED, "refused", stderr)


class Installed(unittest.TestCase):
    DIGEST = "1b606b34153475fbd8b35e9c002120342499b71dc73394419a17fe2383fdfbac"

    def test_the_installed_binary_on_path_is_the_receipt_s_executable(self):
        fj.check_installed(
            f"{fj.INSTALLED}/aweb\n{self.DIGEST}  {fj.INSTALLED}/aweb\n", 0, self.DIGEST
        )

    def test_the_pair_installs_inside_the_run_s_own_private_mount(self):
        # aweb-release-pair refuses a destination whose controlling directory another user can write (world run
        # w1 at f17f9396: /tmp, mode 1777). /w is the run's own 0700 bind mount.
        self.assertTrue(fj.INSTALLED.startswith("/w/"), fj.INSTALLED)
        self.assertEqual(fj.INSTALLED.count("/"), 2, fj.INSTALLED)

    def test_another_binary_digest_or_failure_is_refused(self):
        for stdout, exit_code in [
            (f"/usr/local/bin/aweb\n{self.DIGEST}  /usr/local/bin/aweb\n", 0),
            (f"{fj.INSTALLED}/aweb\n{'0' * 64}  {fj.INSTALLED}/aweb\n", 0),
            (f"{fj.INSTALLED}/aweb\n{self.DIGEST}  {fj.INSTALLED}/aweb\n", 1),
            ("", 1),
        ]:
            with (
                self.subTest(stdout=stdout[:30], exit=exit_code),
                self.assertRaises(fj.Unexpected),
            ):
                fj.check_installed(stdout, exit_code, self.DIGEST)


class Joined(unittest.TestCase):
    """The joined assembly's judges (Install aafb0879, AW Tests 4e5e720b): J1's canonical-consumer join, J2's
    retained-other selection."""

    def test_the_founder_invitation_is_install_s_dto_encoded_as_specified(self):
        import base64

        line = fj.founder_invitation(CREATED)
        self.assertTrue(
            line.startswith("aweb_team_invitation_v1_") and line.endswith("\n")
        )
        body = line[len("aweb_team_invitation_v1_") : -1]
        self.assertNotIn("=", body)
        decoded = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
        self.assertEqual(
            decoded,
            {
                "v": 1,
                "team_id": "admin:awebai.org",
                "registry_url": REGISTRY,
                "certificate_id": "cert-1",
                "member_did_aw": "did:aw:F",
                "member_domain": "awebai.org",
            },
        )

    def joined(self, **change):
        answer = {
            "status": "already_joined",
            "team_id": "admin:awebai.org",
            "alias": "founder",
            "certificate_id": "cert-1",
            "member_did_aw": "did:aw:F",
            "member_did_key": "did:key:zF",
            "member_domain": "awebai.org",
            "membership": "active",
            "connected": True,
        }
        answer.update(change)
        return answer

    def test_the_selected_founder_is_already_joined_with_her_original_membership(self):
        fj.check_founder_joined(
            self.joined(), 0, "Signing as did:aw:F: register.\n", CREATED
        )

    def test_any_other_join_answer_or_missing_signature_description_is_refused(self):
        signed = "Signing as did:aw:F: x.\n"
        for change, exit_code, stderr in [
            ({}, 2, signed),
            ({"status": "joined"}, 0, signed),
            ({"membership": "pending"}, 0, signed),
            ({"alias": "bob"}, 0, signed),
            ({"certificate_id": "cert-9"}, 0, signed),
            ({"member_did_key": "did:key:zX"}, 0, signed),
            ({"extra": 1}, 0, signed),
            ({}, 0, ""),
            ({}, 0, "Signing as did:aw:G: x.\n"),
        ]:
            with (
                self.subTest(change=change, exit=exit_code, stderr=stderr[:20]),
                self.assertRaises(fj.Unexpected),
            ):
                fj.check_founder_joined(
                    self.joined(**change), exit_code, stderr, CREATED
                )

    def test_the_second_founding_keeps_the_first_selected(self):
        second = {
            **CREATED,
            "domain": "second-org.test",
            "selection": {
                "status": "retained_other",
                "did_aw": "did:aw:F",
                "domain": "awebai.org",
                "message": "Run aweb auth select to change it",
            },
        }
        second["message"] = "Organisation created. Run aweb auth select to change it"
        fj.check_retained_other(second, CREATED)
        for change in (
            {"status": "replaced"},
            {"did_aw": "did:aw:G"},
            {"domain": "second-org.test"},
            {"message": "nothing actionable"},
            {"path": "/w/homes/main"},
        ):
            with self.subTest(change=change), self.assertRaises(fj.Unexpected):
                fj.check_retained_other(
                    {**second, "selection": {**second["selection"], **change}}, CREATED
                )
        with self.assertRaises(fj.Unexpected):
            fj.check_retained_other(
                {k: v for k, v in second.items() if k != "selection"}, CREATED
            )
        with self.assertRaises(fj.Unexpected):
            fj.check_retained_other(
                {**second, "message": "Organisation created."}, CREATED
            )


class Outside(unittest.TestCase):
    """J3: the outside person's enrolment in namespace X and his join to admin:awebai.org (AW Tests f1d3dcb5)."""

    X = "bob-issuer.test"

    def test_the_enrolment_answers_are_judged_in_order(self):
        bob = fj.check_human_prepared(
            {
                "status": "prepared",
                "id": "did:aw:B",
                "did_key": "did:key:zB",
                "domain": self.X,
                "registry_url": "",
                "registered_at": "",
            },
            0,
            self.X,
        )
        self.assertEqual(bob, ("did:aw:B", "did:key:zB"))
        request = {
            "request_id": "r-1",
            "invitation_id": "i-1",
            "id": "did:aw:B",
            "kind": "human",
            "fingerprint": "AB12",
        }
        self.assertEqual(
            fj.check_parent_request(request, 0, "did:aw:B", "i-1"), ("r-1", "AB12")
        )
        fj.check_received(
            {"request_id": "r-1", "fingerprint": "AB12"}, 0, ("r-1", "AB12")
        )
        fj.check_imported(
            {
                "request_id": "r-1",
                "id": "did:aw:B",
                "registration": "registered",
                "registered_at": "2026-12-08T00:00:00Z",
            },
            0,
            "r-1",
            "did:aw:B",
        )

    def test_a_wrong_enrolment_answer_is_refused(self):
        with self.assertRaises(fj.Unexpected):
            fj.check_human_prepared(
                {
                    "status": "existing",
                    "id": "did:aw:B",
                    "did_key": "did:key:zB",
                    "domain": self.X,
                },
                0,
                self.X,
            )
        with self.assertRaises(fj.Unexpected):
            fj.check_human_prepared(
                {
                    "status": "prepared",
                    "id": "did:aw:B",
                    "did_key": "did:key:zB",
                    "domain": "other.test",
                },
                0,
                self.X,
            )
        with self.assertRaises(fj.Unexpected):
            fj.check_parent_request(
                {
                    "request_id": "r-1",
                    "invitation_id": "i-2",
                    "id": "did:aw:B",
                    "kind": "human",
                    "fingerprint": "AB12",
                },
                0,
                "did:aw:B",
                "i-1",
            )
        with self.assertRaises(fj.Unexpected):
            fj.check_received(
                {"request_id": "r-1", "fingerprint": "AB13"}, 0, ("r-1", "AB12")
            )
        with self.assertRaises(fj.Unexpected):
            fj.check_imported(
                {
                    "request_id": "r-1",
                    "id": "did:aw:B",
                    "registration": "pending",
                    "registered_at": "t",
                },
                0,
                "r-1",
                "did:aw:B",
            )
        with self.assertRaises(fj.Unexpected):
            fj.check_imported(
                {
                    "request_id": "r-1",
                    "id": "did:aw:B",
                    "registration": "registered",
                    "registered_at": "t",
                },
                1,
                "r-1",
                "did:aw:B",
            )

    def test_a_selected_person_is_told_once_as_whom_they_sign(self):
        answer = self.bob(team_id="main:second-org.test")
        told = (
            "Signing as did:aw:B: join.\n",
            "Sign as did:aw:B to signature 1: join.\n",
        )
        for line, selected in ((told[0], True), (told[1], False)):
            fj.check_person_joined(
                answer,
                0,
                line,
                "joined",
                "did:aw:B",
                "did:key:zB",
                self.X,
                "cert-B",
                "main:second-org.test",
                selected=selected,
            )
            with self.assertRaises(fj.Unexpected):
                fj.check_person_joined(
                    answer,
                    0,
                    line,
                    "joined",
                    "did:aw:B",
                    "did:key:zB",
                    self.X,
                    "cert-B",
                    "main:second-org.test",
                    selected=not selected,
                )

    def bob(self, **change):
        answer = {
            "status": "joined",
            "team_id": "admin:awebai.org",
            "alias": "bob",
            "certificate_id": "cert-B",
            "member_did_aw": "did:aw:B",
            "member_did_key": "did:key:zB",
            "member_domain": self.X,
            "membership": "active",
            "connected": True,
        }
        answer.update(change)
        return answer

    def test_bob_joins_then_is_already_joined(self):
        signed = "Sign as did:aw:B to signature 1: x\n"
        args = ("did:aw:B", "did:key:zB", self.X, "cert-B")
        fj.check_person_joined(self.bob(), 0, signed, "joined", *args)
        fj.check_person_joined(
            self.bob(status="already_joined"), 0, signed, "already_joined", *args
        )
        at_terminal = "Unlock human did:aw:B for team join.\nSign as did:aw:B to signature 1: certificate\n"
        fj.check_person_joined(self.bob(), 0, at_terminal, "joined", *args)
        with self.assertRaises(fj.Unexpected):
            fj.check_person_joined(
                self.bob(),
                0,
                "Unlock human did:aw:B. Sign as did:aw:B to signature 1: x\n",
                "joined",
                *args,
            )
        for change, exit_code, stderr in [
            ({}, 1, signed),
            ({"status": "already_joined"}, 0, signed),
            ({"alias": "founder"}, 0, signed),
            ({"member_domain": "awebai.org"}, 0, signed),
            ({"certificate_id": "cert-X"}, 0, signed),
            ({"membership": "pending"}, 0, signed),
            ({}, 0, ""),
        ]:
            with (
                self.subTest(change=change, exit=exit_code),
                self.assertRaises(fj.Unexpected),
            ):
                fj.check_person_joined(
                    self.bob(**change), exit_code, stderr, "joined", *args
                )

    def test_the_founder_home_invites_bob_with_his_own_keys(self):
        invited = {
            "status": "invited",
            "team_id": "admin:awebai.org",
            "alias": "bob",
            "member_did_aw": "did:aw:B",
            "member_did_key": "did:key:zB",
            "member_domain": self.X,
            "certificate_id": "cert-B",
            "invitation": "aweb_team_invitation_v1_abc",
        }
        self.assertEqual(
            fj.check_invited(invited, 0, "did:aw:B", "did:key:zB", self.X), "cert-B"
        )
        for change in (
            {"status": "joined"},
            {"alias": "carol"},
            {"member_did_key": "did:key:zC"},
            {"member_domain": "awebai.org"},
            {"certificate_id": ""},
            {"invitation": "other"},
            {"team_id": "crew:awebai.org"},
        ):
            with self.subTest(change=change), self.assertRaises(fj.Unexpected):
                fj.check_invited(
                    {**invited, **change}, 0, "did:aw:B", "did:key:zB", self.X
                )
        with self.assertRaises(fj.Unexpected):
            fj.check_invited(invited, 1, "did:aw:B", "did:key:zB", self.X)

    def test_a_coded_refusal_is_exit_2_one_error_object_and_nothing_else(self):
        line = '{"error":{"code":"member_mismatch","message":"that invitation is for another person"}}\n'
        fj.check_coded_refusal(line, 2, "", "member_mismatch")
        for stdout, exit_code, stderr in [
            (line, 1, ""),
            (line, 0, ""),
            (line, 2, "Sign as did:aw:C to signature 1"),
            (line.replace("member_mismatch", "error"), 2, ""),
            (line + line, 2, ""),
            ("", 2, ""),
            (
                '{"error":{"code":"member_mismatch","message":"m"},"status":"joined"}',
                2,
                "",
            ),
        ]:
            with (
                self.subTest(stdout=stdout[:40], exit=exit_code, stderr=stderr),
                self.assertRaises(fj.Unexpected),
            ):
                fj.check_coded_refusal(stdout, exit_code, stderr, "member_mismatch")

    def test_bob_s_roster_row_is_global_with_his_keys(self):
        self.assertEqual(
            fj.person_row(CREATED, "cert-B", "did:aw:B", "did:key:zB"),
            {
                "domain": DOMAIN,
                "name": "admin",
                "team_did_key": "did:key:zA",
                "certificate_id": "cert-B",
                "member_did_key": "did:key:zB",
                "member_did_aw": "did:aw:B",
                "alias": "bob",
                "identity_scope": "global",
            },
        )


class SecondDomain(unittest.TestCase):
    """J2's second founding is judged against its own domain, given explicitly; awebai.org stays the default."""

    D2 = "second-org.test"

    def answer(self, domain):
        return {
            **copy.deepcopy(PREPARED),
            "domain": domain,
            "dns": {
                "name": f"_awid.{domain}",
                "value": f"awid=v1; controller=did:key:zC; registry={REGISTRY};",
            },
            "finish_command": f"aweb org create --root-domain {domain} NAME --home '/w/homes/second'",
        }

    def test_an_answer_is_judged_for_the_domain_given(self):
        fj.check_answer(
            self.answer(self.D2),
            0,
            fj.Expect(0, "pending", "dns_pending"),
            REGISTRY,
            self.D2,
        )
        with self.assertRaises(fj.Unexpected):
            fj.check_answer(
                self.answer(self.D2),
                0,
                fj.Expect(0, "pending", "dns_pending"),
                REGISTRY,
            )
        with self.assertRaises(fj.Unexpected):
            fj.check_answer(
                self.answer(DOMAIN),
                0,
                fj.Expect(0, "pending", "dns_pending"),
                REGISTRY,
                self.D2,
            )

    def test_the_finish_command_is_for_the_domain_given(self):
        self.assertEqual(
            fj.finish_argv(self.answer(self.D2), "second", self.D2),
            [
                "aweb",
                "org",
                "create",
                "--root-domain",
                self.D2,
                "second",
                "--home",
                "/w/homes/second",
                "--service",
                fj.SERVICE,
            ],
        )
        with self.assertRaises(fj.Unexpected):
            fj.finish_argv(self.answer(self.D2), "second")

    def test_the_reader_verdict_is_for_the_domain_given(self):
        answer = self.answer(self.D2)
        verdict = {
            "verified": True,
            "mode": "current",
            "domain": self.D2,
            "registry_url": REGISTRY,
            "founder_id": answer["founder_id"],
            "founder_key": answer["founder_key"],
            "admin_team_id": answer["admin_team_id"],
        }
        fj.check_reader(verdict, 0, answer, "current", domain=self.D2)
        with self.assertRaises(fj.Unexpected):
            fj.check_reader(verdict, 0, answer, "current")


class SelectedCustody(unittest.TestCase):
    """J1's neighbour: an unprotected selected custody refuses with its own cause and never falls back to the
    keychain (aweb 43f9beac person_custody.go:77-79, localcustody/path.go:29-30, errors.go reportCLIError,
    main.go exit 2)."""

    CAUSE = (
        "custody_not_private: Founder custody must be accessible only to its owner; fix the selected file or "
        "directory permissions."
    )

    def refusal(self, message=None):
        message = (
            message
            or f"--human signs as did:aw:F through the selected custody: open: {self.CAUSE}"
        )
        return json.dumps(
            {"error": {"code": "error", "message": message}}
        ) + "\n", message + "\n"

    def test_the_unprotected_custody_refuses_with_its_cause(self):
        stdout, stderr = self.refusal()
        fj.check_selected_custody_refused(stdout, 2, stderr, "did:aw:F")

    def test_any_other_failure_is_not_that_refusal(self):
        stdout, stderr = self.refusal()
        other_person = self.refusal(
            f"--human signs as did:aw:G through the selected custody: {self.CAUSE}"
        )
        other_cause = self.refusal(
            "--human signs as did:aw:F through the selected custody: other"
        )
        keychain = self.refusal(
            f"--human signs as did:aw:F: no terminal here {self.CAUSE}"
        )
        wrapped = self.refusal(
            f"--human signs as did:aw:F through the selected custody: no terminal here; {self.CAUSE}"
        )
        coded = (
            json.dumps(
                {"error": {"code": "member_mismatch", "message": stderr.strip()}}
            )
            + "\n",
            stderr,
        )
        cases = [
            ("exit 1", stdout, 1, stderr),
            ("exit 0", stdout, 0, stderr),
            ("stderr empty", stdout, 2, ""),
            ("another person", *other_person[:1], 2, other_person[1]),
            ("another cause", *other_cause[:1], 2, other_cause[1]),
            ("a keychain attempt", *keychain[:1], 2, keychain[1]),
            ("a signature", stdout, 2, stderr + "Sign as did:aw:F to signature 1: x\n"),
            ("another code", *coded[:1], 2, coded[1]),
            ("two answers", stdout + stdout, 2, stderr),
            ("no answer", "", 2, stderr),
            ("stderr differs", stdout, 2, "something else\n"),
            ("a terminal requirement inside", *wrapped[:1], 2, wrapped[1]),
        ]
        for label, out, code, err in cases:
            with self.subTest(label), self.assertRaises(fj.Unexpected):
                fj.check_selected_custody_refused(out, code, err, "did:aw:F")


class Trust(unittest.TestCase):
    def test_every_container_trusts_the_run_s_ca_from_go_and_from_node(self):
        journey = fj.Journey.__new__(fj.Journey)
        journey.state = {"network": "n", "dns_ip": "10.0.0.2", "ca_pem": "/ca.pem"}
        journey.user = "1:1"
        argv = journey.network()
        self.assertIn("/ca.pem:/b7/ca.pem:ro", argv)
        for name in ("SSL_CERT_FILE", "NODE_EXTRA_CA_CERTS"):
            self.assertIn(f"{name}=/b7/ca.pem", argv)


class Spawn(unittest.TestCase):
    """Case s: the founder starts a team agent with nothing set by hand."""

    WRITTEN = (
        "# founders\norganization: awebai.org\nrepositories: []\npackages: {}\ndefaults:\n  capabilities: []\n"
        "rules:\n  every-agent-answers-to-a-person: true\nteams:\n  admin: {}\n  main: {souls: [aweb-agent]}\n"
    )

    def test_the_written_definition_gets_a_second_team_that_offers_the_first_soul(self):
        edited = fj.offered_by_crew_too(self.WRITTEN)
        self.assertEqual(edited, self.WRITTEN + "  crew: {souls: [aweb-agent]}\n")
        with self.assertRaises(fj.Unexpected):
            fj.offered_by_crew_too(self.WRITTEN.replace("  main:", "  other:"))

    def test_a_start_is_refused_only_by_its_code(self):
        import json

        def refused(**change):
            return json.dumps(
                {"ok": False, "error": {"code": "E_X", "message": "m"}, **change}
            )

        fj.check_spawn_refused(refused(), 1, "", "E_X")
        for stdout, exit_code in (
            (refused(), 0),
            (refused(error={"code": "E_Y"}), 1),
            (refused(error=None), 1),
            (refused(ok=True), 1),
            ("", 1),
            ("E_X", 1),
        ):
            with (
                self.subTest(stdout=stdout, exit=exit_code),
                self.assertRaises(fj.Unexpected),
            ):
                fj.check_spawn_refused(stdout, exit_code, "", "E_X")

    def test_a_refused_start_that_leaves_an_agent_home_is_not_accepted(self):
        import json
        import subprocess
        import tempfile
        from pathlib import Path

        for leaves in (False, True):
            journey = fj.Journey.__new__(fj.Journey)
            journey.fs = Path(self.enterContext(tempfile.TemporaryDirectory()))

            def spawn(name, home, cwd, team, journey=journey, leaves=leaves):
                if leaves:
                    (journey.fs / cwd / "agents/helper/instances/helper-1").mkdir(
                        parents=True
                    )
                answer = {"ok": False, "error": {"code": "E_X"}}
                return subprocess.CompletedProcess([], 1, json.dumps(answer), "")

            journey.spawn = spawn
            if not leaves:
                journey.spawn_refused("n", "E_X")
            else:
                with self.assertRaises(fj.Unexpected):
                    journey.spawn_refused("n", "E_X")

    def test_the_kernel_s_own_records_are_not_agent_homes(self):
        import tempfile
        from pathlib import Path

        journey = fj.Journey.__new__(fj.Journey)
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        instances = directory / "agents/helper/instances"
        for name in ("helper-1", ".oats-native-record", ".oats-retirement"):
            (instances / name).mkdir(parents=True)
        self.assertEqual(journey.agent_homes(directory), [instances / "helper-1"])
        (instances / ".other").mkdir()
        self.assertEqual(
            journey.agent_homes(directory),
            [instances / ".other", instances / "helper-1"],
        )

    def test_the_agent_answers_to_the_founder(self):
        answer = {"outcome": "nearest_human", "human_id": "did:aw:F"}
        fj.check_answers_to(answer, 0, "did:aw:F")
        for change, exit_code in (
            ({}, 1),
            ({"outcome": "no_human"}, 0),
            ({"human_id": "did:aw:X"}, 0),
            ({"human_id": None}, 0),
        ):
            with self.subTest(change=change), self.assertRaises(fj.Unexpected):
                fj.check_answers_to({**answer, **change}, exit_code, "did:aw:F")

    def test_the_agent_s_row_is_a_local_member_s(self):
        created = {
            "domain": DOMAIN,
            "main_certificate": {"team_did_key": "did:key:T"},
        }
        # The admit's public commitment (aweb id_team_admit_guarded.go admissionCommitment) names no alias.
        admission = {
            "team_id": f"main:{DOMAIN}",
            "registry_url": REGISTRY,
            "member_did_key": "did:key:S",
            "certificate_id": "c-1",
            "certificate_sha256": "0" * 64,
        }
        self.assertEqual(
            fj.seat_row(created, admission, "helper-1"),
            {
                "domain": DOMAIN,
                "name": "main",
                "team_did_key": "did:key:T",
                "certificate_id": "c-1",
                "member_did_key": "did:key:S",
                "member_did_aw": "",
                "alias": "helper-1",
                "identity_scope": "local",
            },
        )

    def test_the_founder_adds_the_computer_she_is_on_with_one_yes(self):
        journey = fj.Journey.__new__(fj.Journey)
        journey.cli = "p-cli"
        calls = []

        def at_terminal(name, argv, prompts=(), succeed=True):
            calls.append((name, argv, [p[0] for p in prompts], succeed))
            self.assertEqual(
                prompts[0][1],
                fj.re.escape(
                    "Add this machine, so the agents on it act for you? aweb will also run in the background so mail "
                    "reaches them, and Claude Code will trust their folders. [y/N] "
                ),
            )
            return {"exit": 0}

        answer = {"status": "added", "did_aw": "did:aw:M", "human_id": "did:aw:F"}
        journey.at_terminal = at_terminal
        journey.terminal_answer = lambda name, result: answer
        journey.add_own_machine("did:aw:F")
        self.assertEqual(
            calls,
            [
                (
                    "machine-add",
                    "docker exec -it -w /w/cwd p-cli aweb machine add --json".split(),
                    ["add"],
                    True,
                )
            ],
        )
        for change in (
            {"status": "already_added"},
            {"human_id": "did:aw:X"},
            {"did_aw": ""},
        ):
            with self.subTest(change=change), self.assertRaises(fj.Unexpected):
                fj.check_machine_added({**answer, **change}, "did:aw:F")

    def test_a_machine_whose_service_cannot_run_is_added_and_exits_1_with_its_code(
        self,
    ):
        journey = fj.Journey.__new__(fj.Journey)
        journey.cli = "p-cli"
        terminals, calls = [], []
        refusal = {
            "error": {
                "code": "wake_service_home",
                "message": "This machine is added, but ...",
            }
        }

        def run(exit_code, answer, held=0, unmanaged="wake_service_home"):
            journey.at_terminal = lambda name, argv, prompts=(), succeed=True: (
                terminals.append(succeed) or {"exit": exit_code}
            )
            journey.terminal_answer = lambda name, result: answer
            journey.call = lambda name, argv, **kw: (
                calls.append(argv) or subprocess.CompletedProcess(argv, held, "", "")
            )
            journey.add_own_machine(
                "did:aw:B", "o6", "/w/bob", "/w/bob/awebai", unmanaged=unmanaged
            )

        run(1, refusal)
        self.assertEqual(terminals, [False])
        self.assertEqual(
            calls,
            [
                [
                    "docker",
                    "exec",
                    "p-cli",
                    "test",
                    "-s",
                    "/w/bob/.config/aw/machine/identity.yaml",
                ]
            ],
        )
        for name, exit_code, answer, held in (
            (
                "a success",
                0,
                {"status": "added", "did_aw": "did:aw:M", "human_id": "did:aw:B"},
                0,
            ),
            ("another code", 1, {"error": {"code": "wake_service_failed"}}, 0),
            ("a usage exit", 2, refusal, 0),
            ("no machine ID", 1, refusal, 1),
        ):
            with self.subTest(name), self.assertRaises(fj.Unexpected):
                run(exit_code, answer, held)

    def test_a_start_sets_nothing_by_hand(self):
        journey = fj.Journey.__new__(fj.Journey)
        journey.cli = "p-cli"
        calls = []
        journey.call = lambda name, argv, timeout=None: calls.append(argv)
        journey.spawn("n", "/w/stranger")
        journey.spawn("n", team="admin")
        self.assertEqual(
            calls,
            [
                f"docker exec -w /w/cwd -e HOME={home} p-cli aweb --json spawn aweb-agent "
                f"{team}--harness claude --no-launch".split()
                for home, team in (("/w/stranger", ""), ("/w/user", "--team admin "))
            ],
        )


class ManualCrossRegistry(unittest.TestCase):
    """The manual case ox: a forwarding world for the founder's half, never a required case."""

    def test_ox_is_manual_and_no_gate_case(self):
        import installed_cases

        self.assertTrue(fj.CASES["ox"]["manual"])
        self.assertTrue(fj.CASES["ox"]["forward_dns"])
        self.assertTrue(fj.CASES["ox"]["member_standing"])
        self.assertEqual(fj.CASES["ox"]["origin"], fj.SELF_HOSTED_ORIGIN)
        self.assertNotIn("ox", installed_cases.REQUIRED_CASES)
        self.assertEqual(
            [
                c
                for c in installed_cases.REQUIRED_CASES
                if fj.CASES[c].get("forward_dns")
            ],
            [],
        )
        with self.assertRaises(installed_cases.SelectionRefused):
            installed_cases.selected_case({installed_cases.SELECTOR: "ox"})

    def journey_against(self, forward_dns):
        work = Path(self.enterContext(tempfile.TemporaryDirectory()))
        state = {
            "origin": fj.SELF_HOSTED_ORIGIN,
            "namespaces": [fj.DOMAIN],
            "second": None,
            "forward_dns": forward_dns,
            "project": "p",
        }
        (work / "state.json").write_text(json.dumps(state))
        receipt = work / "receipt.json"
        receipt.write_text(
            json.dumps(
                {
                    "framework": {"bundle_sha256": "a", "source_revision": "r"},
                    "executable_sha256": "b",
                    "version": "v",
                }
            )
        )
        return lambda case: fj.Journey(work, case, work, work, receipt, work)

    def test_only_a_forwarding_world_s_containers_add_the_public_roots(self):
        for forward in (True, False):
            state = {
                "network": "n",
                "dns_ip": "10.0.0.2",
                "ca_pem": "/ca.pem",
                "forward_dns": forward,
            }
            argv = fj.Journey.network(
                types.SimpleNamespace(state=state, user="1000:1000")
            )
            self.assertIn("SSL_CERT_FILE=/b7/ca.pem", argv)
            self.assertEqual("SSL_CERT_DIR=/etc/ssl/certs" in argv, forward, forward)

    def test_the_journey_refuses_a_world_whose_forwarding_is_not_the_case_s(self):
        with self.assertRaises(fj.Unexpected):
            self.journey_against(False)("ox")
        with self.assertRaises(fj.Unexpected):
            self.journey_against(True)("w4")


class OwnServers(unittest.TestCase):
    """Case o's judges: a creation at the organisation's own registry served by its own server, delivery and the
    inbox of each direction, the colleague's main row, and the founder's key holder."""

    def test_the_case_is_the_organisation_s_registry_with_the_colleague_s_namespace_on_it(
        self,
    ):
        self.assertEqual(fj.CASES["o"]["origin"], fj.SELF_HOSTED_ORIGIN)
        self.assertEqual(fj.CASES["o"]["namespaces"], [fj.DOMAIN, fj.SECOND_DOMAIN])
        # A colleague from another registry is the manual case, never the gate's.
        self.assertNotIn("second", fj.CASES["o"])
        self.assertFalse(hasattr(fj, "COLLEAGUE_ORIGIN"))
        self.assertIsNone(fj.CASES["o"]["loss"])

    def test_a_creation_at_its_own_registry_names_the_server_only_when_expected(self):
        own = copy.deepcopy(CREATED)
        own["registry_url"] = fj.SELF_HOSTED_ORIGIN
        own["dns"]["value"] = own["dns"]["value"].replace(
            REGISTRY, fj.SELF_HOSTED_ORIGIN
        )
        expect = fj.Expect(0, "created", "organisation_ready", served=True)
        fj.check_answer(own, 0, expect, fj.SELF_HOSTED_ORIGIN)
        with self.assertRaises(fj.Unexpected):
            fj.check_answer(
                own,
                0,
                fj.Expect(0, "created", "organisation_ready"),
                fj.SELF_HOSTED_ORIGIN,
            )
        unserved = {k: v for k, v in own.items() if k != "service_url"}
        fj.check_answer(
            unserved,
            0,
            fj.Expect(0, "created", "organisation_ready"),
            fj.SELF_HOSTED_ORIGIN,
        )
        with self.assertRaises(fj.Unexpected):
            fj.check_answer(unserved, 0, expect, fj.SELF_HOSTED_ORIGIN)

    SENT = {
        "conversation_id": "c",
        "delivered_at": "t",
        "message_id": "m-1",
        "recipient_did": "did:key:zF",
        "recipient_stable_id": "did:aw:F",
        "status": "delivered",
    }

    def test_a_send_is_delivered_to_the_named_recipient(self):
        self.assertEqual(
            fj.check_delivered(self.SENT, 0, "did:aw:F", "did:key:zF"), "m-1"
        )
        agent = {**self.SENT, "recipient_did": "did:key:zG"}
        del agent["recipient_stable_id"]
        self.assertEqual(fj.check_delivered(agent, 0, "", "did:key:zG"), "m-1")
        # A person's answer names their did:aw, and an agent's names none.
        with self.assertRaises(fj.Unexpected):
            fj.check_delivered(agent, 0, "did:aw:F", "did:key:zG")
        with self.assertRaises(fj.Unexpected):
            fj.check_delivered(self.SENT, 0, "", "did:key:zF")
        for bad, code in (
            ({**self.SENT, "recipient_stable_id": "did:aw:B"}, 0),
            ({**self.SENT, "recipient_did": "did:key:zB"}, 0),
            ({**self.SENT, "status": "queued"}, 0),
            ({**self.SENT, "extra": 1}, 0),
            (self.SENT, 1),
        ):
            with self.subTest(bad=bad, code=code), self.assertRaises(fj.Unexpected):
                fj.check_delivered(bad, code, "did:aw:F", "did:key:zF")

    MESSAGE = {
        "message_id": "m-1",
        "from_alias": "bob",
        "from_stable_id": "did:aw:B",
        "subject": "Hello",
        "body": "From Bob",
        "verification_status": "verified",
    }
    WANT = {
        "from_alias": "bob",
        "from_stable_id": "did:aw:B",
        "subject": "Hello",
        "body": "From Bob",
    }

    def test_the_inbox_holds_the_message_once_verified_from_its_sender(self):
        fj.check_message({"messages": [self.MESSAGE]}, 0, "m-1", self.WANT)
        for messages, code in (
            ([], 0),
            ([self.MESSAGE, self.MESSAGE], 0),
            ([{**self.MESSAGE, "verification_status": "unverified"}], 0),
            ([{**self.MESSAGE, "from_stable_id": "did:aw:X"}], 0),
            ([{**self.MESSAGE, "message_id": "m-2"}], 0),
            ([self.MESSAGE], 1),
        ):
            with (
                self.subTest(messages=messages, code=code),
                self.assertRaises(fj.Unexpected),
            ):
                fj.check_message({"messages": messages}, code, "m-1", self.WANT)

    def test_the_colleague_s_main_row_is_global_in_the_organisation_s_main_team(self):
        created = {"domain": DOMAIN, "main_certificate": MAIN_CERT}
        row = fj.main_person_row(
            created, "cert-b", "did:aw:B", "did:key:zB", fj.SECOND_DOMAIN
        )
        self.assertEqual(
            row,
            {
                "domain": DOMAIN,
                "name": "main",
                "team_did_key": "did:key:zM",
                "certificate_id": "cert-b",
                "member_did_key": "did:key:zB",
                "member_did_aw": "did:aw:B",
                "alias": "bob",
                "identity_scope": "global",
            },
        )

    def test_the_key_holder_holds_main_at_the_organisation_s_registry_with_no_error(
        self,
    ):
        held = {
            "teams": [{"team_id": "main:awebai.org", "registry": fj.SELF_HOSTED_ORIGIN}]
        }
        fj.check_key_holder(
            fj.key_holder_fields({"key_holder": held}),
            "main:awebai.org",
            fj.SELF_HOSTED_ORIGIN,
        )
        for status in (
            {},
            {"key_holder": {"none": True}},
            {"key_holder": {**held, "last_error": "poll failed"}},
            {
                "key_holder": {
                    "teams": [
                        {"team_id": "main:awebai.org", "registry": fj.DEFAULT_ORIGIN}
                    ]
                }
            },
            {
                "key_holder": {
                    "teams": [
                        {
                            "team_id": "admin:awebai.org",
                            "registry": fj.SELF_HOSTED_ORIGIN,
                        }
                    ]
                }
            },
        ):
            with self.subTest(status=status), self.assertRaises(fj.Unexpected):
                fj.check_key_holder(
                    fj.key_holder_fields(status),
                    "main:awebai.org",
                    fj.SELF_HOSTED_ORIGIN,
                )

    def test_the_key_holder_keeps_only_its_allowed_fields_and_a_screened_error(self):
        token = "C" * 40
        status = {
            "key_holder": {
                "teams": [
                    {"team_id": "main:awebai.org", "registry": "r", "secret": token}
                ],
                "last_error": f"poll failed {token}",
                "other": token,
            },
            "homes": [token],
        }
        self.assertEqual(
            fj.key_holder_fields(status),
            {
                "teams": [{"team_id": "main:awebai.org", "registry": "r"}],
                "none": False,
                "last_error": "poll failed [screened]",
            },
        )
        self.assertEqual(
            fj.key_holder_fields("not an object"),
            {"teams": [], "none": False, "last_error": None},
        )


class OwnServersStanding(unittest.TestCase):
    """Case o with standing: mail sync, a removal from main, a refused send, and the wake log's screen."""

    READY = {"type": "ready", "v": 1, "team": "main:awebai.org"}
    MAIL = {
        "type": "mail",
        "mail": {
            "message_id": "m-1",
            "from_stable_id": "did:aw:F",
            "verification_status": "verified",
        },
    }
    SYNCED = {"type": "synced", "cursor": "c"}

    def lines(self, *lines):
        return "".join(json.dumps(line) + "\n" for line in lines)

    def test_a_sync_shows_ready_the_mail_verified_and_synced(self):
        for code in (0, 143, 137):
            fj.check_synced(
                self.lines(self.READY, self.MAIL, self.SYNCED),
                code,
                "main:awebai.org",
                "m-1",
                "did:aw:F",
            )

    def test_a_sync_refuses_every_neighbour(self):
        unverified = {
            "type": "mail",
            "mail": {**self.MAIL["mail"], "verification_status": "failed"},
        }
        other = {
            "type": "mail",
            "mail": {**self.MAIL["mail"], "from_stable_id": "did:aw:X"},
        }
        for stdout, code in (
            (self.lines(self.READY, self.MAIL, self.SYNCED), 1),
            (self.lines(self.READY, self.MAIL, self.SYNCED), 124),
            (self.lines(self.READY, self.SYNCED, self.MAIL), 0),
            (self.lines(self.MAIL, self.READY, self.SYNCED), 0),
            (
                self.lines(
                    {**self.READY, "team": "admin:awebai.org"}, self.MAIL, self.SYNCED
                ),
                0,
            ),
            (self.lines(self.READY, self.MAIL), 0),
            (self.lines(self.READY, self.SYNCED), 0),
            (self.lines(self.READY, self.MAIL, self.MAIL, self.SYNCED), 0),
            (self.lines(self.READY, unverified, self.SYNCED), 0),
            (self.lines(self.READY, other, self.SYNCED), 0),
            (self.lines(self.READY, self.MAIL, {"type": "withheld"}, self.SYNCED), 0),
            (self.lines(self.READY, self.MAIL, {"type": "error"}, self.SYNCED), 0),
            ("", 143),
            ("not json\n", 0),
        ):
            with (
                self.subTest(stdout=stdout, code=code),
                self.assertRaises(fj.Unexpected),
            ):
                fj.check_synced(stdout, code, "main:awebai.org", "m-1", "did:aw:F")

    def test_a_removal_is_that_certificate_revoked_in_main(self):
        answer = {
            "status": "revoked",
            "team_id": "main:awebai.org",
            "certificate_id": "cert-b",
        }
        fj.check_revoked(answer, 0, "cert-b", "main:awebai.org")
        for bad, code in (
            ({**answer, "team_id": "admin:awebai.org"}, 0),
            ({**answer, "certificate_id": "cert-x"}, 0),
            ({**answer, "status": "active"}, 0),
            (answer, 1),
        ):
            with self.subTest(bad=bad, code=code), self.assertRaises(fj.Unexpected):
                fj.check_revoked(bad, code, "cert-b", "main:awebai.org")
        with self.assertRaises(fj.Unexpected):
            fj.check_revoked(answer, 0, "cert-b")

    # What a removed person's send answers (aweb mail_send.go removedSenderError), as a real one did.
    REMOVED = {
        "code": "http_error",
        "message": "You were removed from the team main:awebai.org, so nothing can be sent as its member. To take "
        "part in it again, ask one of its admins to invite you back.",
        "http_status": 409,
    }

    def test_a_removed_member_s_send_is_refused_by_its_revocation(self):
        denied = (
            "Member standing is not established here (team statement: credential standing was invalidated). "
            "Connect to this service again with the current team certificate, then retry."
        )
        for error, said in (
            (self.REMOVED, "You were"),
            (
                {
                    **self.REMOVED,
                    "message": "This agent was removed from the team main:awebai.org, so nothing can be sent as "
                    "its member. To take part in it again, one of the team's admins must add it back.",
                },
                "This agent was",
            ),
            (
                {
                    "code": "http_error",
                    "message": "This team certificate has been revoked.",
                    "http_status": 401,
                    "reason": "certificate_revoked",
                },
                "certificate_revoked",
            ),
            (
                {
                    "code": "http_error",
                    "message": denied,
                    "http_status": 403,
                    "detail": denied,
                    "reason": "standing_denied",
                },
                "standing_denied",
            ),
        ):
            self.assertEqual(
                fj.check_refused_send(json.dumps({"error": error}), 2, ""), said
            )
        neighbours = (
            # Another team's removal, and an agent whose person alone was removed (answering_person.py).
            {
                **self.REMOVED,
                "message": "You were removed from the team crew:awebai.org, so nothing can be sent as its member.",
            },
            {**self.REMOVED, "http_status": 503},
            {
                "code": "http_error",
                "message": "The person this agent answers to is no longer a member of this team, so the team no "
                "longer accepts this agent.",
                "http_status": 403,
                "reason": "standing_denied",
            },
            # The server's other standing refusals, which no revocation gives (standing_admission.py:367-387).
            {
                "code": "http_error",
                "reason": "standing_denied",
                "message": "Member standing is not established here (no live-connect row binds this credential).",
            },
            {
                "code": "http_error",
                "reason": "standing_denied",
                "message": "Member standing is not established here (ID statement: credential standing was invalidated).",
            },
            {
                "code": "http_error",
                "reason": "standing_invalid",
                "message": "standing must be an array of one team statement",
            },
            {"code": "http_error", "reason": "standing_required"},
        )
        for error in neighbours:
            with self.subTest(error=error), self.assertRaises(fj.Unexpected):
                fj.check_refused_send(json.dumps({"error": error}), 2, "")
        for stdout, code in (
            ('{"message_id": "m-9", "status": "delivered"}', 0),
            ('{"message_id": "m-9", "status": "delivered"}', 1),
            ("", 0),
            ("", 125),
            ("", 1),
            ('{"error": {"reason": "certificate_revoked"}}', 0),
            ('{"error": {"code": "rate_limited"}}', 2),
            ('{"error": {"code": "standing_unavailable"}}', 2),
            ('{"error": {"reason": "certificate_revoked"}, "message_id": "m-9"}', 2),
            ("Error response from daemon: No such container", 125),
        ):
            with (
                self.subTest(stdout=stdout, code=code),
                self.assertRaises(fj.Unexpected),
            ):
                fj.check_refused_send(stdout, code, "")

    def test_the_kept_wake_log_is_its_tail_with_no_token(self):
        token = "A" * 40
        text = "".join(f"line {i}\n" for i in range(50)) + f"invitation {token} kept\n"
        kept = fj.screened(text)
        self.assertEqual(len(kept.splitlines()), fj.WAKE_LOG_LINES)
        self.assertNotIn(token, kept)
        self.assertTrue(kept.endswith("invitation [screened] kept\n"))
        self.assertNotIn("line 10\n", kept)
        self.assertEqual(fj.screened("short words only"), "short words only\n")

    def test_the_case_runs_member_standing(self):
        self.assertTrue(fj.CASES["o"]["member_standing"])
        self.assertFalse(
            any(
                c.get("member_standing")
                for n, c in fj.CASES.items()
                if n not in ("o", "ox")
            )
        )


class OwnServersSteps(unittest.TestCase):
    """Case o's steps against scripted calls: the refusal loop's bound, and the wake log kept only screened."""

    class Result:
        def __init__(self, code, stdout="", stderr=""):
            self.returncode, self.stdout, self.stderr = code, stdout, stderr

    def journey(self, answers):
        journey = types.SimpleNamespace(calls_made=[], timeouts=[])

        def native_raw(name, argv, env=(), stdin=None, cwd="/w/cwd", timeout=None):
            journey.calls_made.append(name)
            journey.timeouts.append(timeout)
            return answers.pop(0)

        journey.native_raw = native_raw
        return journey

    def test_a_refusal_is_awaited_past_an_unrelated_failure_each_try_given_the_time_left(
        self,
    ):
        refused = json.dumps({"error": {"reason": "certificate_revoked"}})
        neighbour = json.dumps({"error": {"reason": "standing_invalid"}})
        journey = self.journey(
            [
                self.Result(125, "", "no such container"),
                self.Result(2, neighbour),
                self.Result(2, refused),
            ]
        )
        with mock.patch.object(fj.time, "sleep"):
            fj.Journey.refused_send(
                journey, "o8", ["aweb", "mail", "send"], (), "/w/cwd"
            )
        self.assertEqual(journey.calls_made, ["o8-1", "o8-2", "o8-3"])
        self.assertTrue(all(0 < t <= fj.REMOVAL_WAIT for t in journey.timeouts))

    def test_no_refusal_within_the_bound_fails_with_the_last_answer(self):
        now = [0.0]
        delivered = json.dumps({"message_id": "m", "status": "delivered"})
        journey = self.journey([self.Result(0, delivered) for _ in range(100)])

        def sleep(seconds):
            now[0] += seconds

        with (
            mock.patch.object(fj.time, "monotonic", lambda: now[0]),
            mock.patch.object(fj.time, "sleep", sleep),
        ):
            with self.assertRaises(fj.Unexpected) as raised:
                fj.Journey.refused_send(journey, "o8", ["aweb"], (), "/w/cwd")
        self.assertIn("not refused within", str(raised.exception))
        self.assertLessEqual(
            len(journey.calls_made), fj.REMOVAL_WAIT // fj.REMOVAL_EVERY + 1
        )

    def test_the_wake_log_is_kept_only_screened(self):
        token = "B" * 48
        calls = Path(self.enterContext(tempfile.TemporaryDirectory()))
        names = []
        journey = types.SimpleNamespace(
            cli="c",
            calls=calls,
            step=0,
            call=lambda name, argv, **k: (names.append(name), self.Result(0))[1],
        )
        # The holder's error is both in its status and in its log (team_key_holder.go).
        status = json.dumps(
            {"key_holder": {"teams": [], "last_error": f"admission failed: {token}"}}
        )
        answers = [
            subprocess.CompletedProcess([], 0, status + "\n", ""),
            subprocess.CompletedProcess(
                [], 0, f"started\nadmission failed: {token}\n", ""
            ),
        ]
        with mock.patch.object(fj.subprocess, "run", side_effect=answers):
            with self.assertRaises(fj.Unexpected) as raised:
                fj.Journey.start_founder_wake(journey)
        self.assertEqual(names, ["o5-founder-wake"])
        self.assertEqual(
            (calls / "02-founder-wake-log.txt").read_text(),
            "started\nadmission failed: [screened]\n",
        )
        self.assertEqual(
            json.loads((calls / "01-key-holder.json").read_text())["last_error"],
            "admission failed: [screened]",
        )
        for kept in calls.iterdir():
            self.assertNotIn(token, kept.read_text())
        self.assertNotIn(token, str(raised.exception))
        self.assertIn("admission failed: [screened]", str(raised.exception))


if __name__ == "__main__":
    unittest.main()


class PersonJoinPrompts(unittest.TestCase):
    """A refused join is refused before any custody or signature, so it is never prompted even for a person who
    has a passphrase; an ordinary join is prompted once to unlock that person's key."""

    def join(self, refusal, **domain):
        import tempfile
        from pathlib import Path

        journey = fj.Journey.__new__(fj.Journey)
        journey.exchange = Path(self.enterContext(tempfile.TemporaryDirectory()))
        journey.passphrases = {"did:aw:B": "pw"}
        journey.homes = {"did:aw:B": "/home/person/bob"}
        journey.person_exec = lambda *argv, home=None: list(argv)
        seen = {}

        def at_terminal(name, argv, prompts, succeed=True):
            seen["prompts"], seen["succeed"] = list(prompts), succeed
            (journey.exchange / f"{name}.out").write_text("{}\n", encoding="utf-8")
            return {"exit": 2 if refusal else 0, "stdout": ""}

        journey.at_terminal = at_terminal
        journey.person_exec = lambda *argv, home=None: seen.setdefault(
            "argv", list(argv)
        )
        journey.person_join("join", "did:aw:B", "INVITATION", refusal=refusal, **domain)
        return seen

    def test_a_refused_join_expects_no_prompt(self):
        seen = self.join("member_mismatch")
        self.assertEqual(seen["prompts"], [])
        self.assertFalse(seen["succeed"])

    def test_an_ordinary_join_expects_the_unlock_prompt(self):
        seen = self.join(None)
        self.assertEqual([p[0] for p in seen["prompts"]], ["unlock"])
        self.assertTrue(seen["succeed"])

    def test_the_join_names_the_person_s_own_domain(self):
        self.assertIn(fj.PERSON_DOMAIN, self.join(None)["argv"])
        seen = self.join(None, domain="alice-org.test")
        self.assertIn("alice-org.test", seen["argv"])
        self.assertNotIn(fj.PERSON_DOMAIN, seen["argv"])

    def test_case_c_joins_bob_under_the_domain_that_issued_his_id(self):
        """Case c's Bob is issued by alice-org.test's key holder, so his --human-domain is that domain."""
        import ast
        import inspect
        import textwrap

        tree = ast.parse(textwrap.dedent(inspect.getsource(fj.Journey.c)))
        joins = [
            node
            for node in ast.walk(tree)
            if isinstance(node, ast.Call)
            and getattr(node.func, "attr", None) == "person_join"
        ]
        self.assertEqual(len(joins), 2)
        for node in joins:
            passed = {k.arg: k.value for k in node.keywords}
            self.assertIn("domain", passed)
            self.assertEqual(ast.unparse(passed["domain"]), "domain")


class Machine(unittest.TestCase):
    """A person adds their machine: the machine's own registered identity, the person's invitation for it, the
    machine's request, the person's receive and approval, and the machine's import."""

    HOME = fj.MACHINE_HOME

    def created(self, **change):
        answer = {
            "status": "created",
            "did_key": "did:key:zM",
            "identity_home": self.HOME,
            "did_aw": "did:aw:M",
            "registry_url": REGISTRY,
        }
        answer.update(change)
        return answer

    def test_the_machine_is_created_registered_at_the_registry_in_its_home(self):
        self.assertEqual(
            fj.check_machine_created(self.created(), 0, self.HOME, REGISTRY),
            "did:aw:M",
        )
        for change, exit_code in [
            ({}, 1),
            ({"status": "resumed"}, 0),
            ({"identity_home": "/elsewhere"}, 0),
            ({"registry_url": "https://other.test"}, 0),
            ({"did_aw": None}, 0),
            ({"did_key": "zM"}, 0),
        ]:
            with (
                self.subTest(change=change, exit=exit_code),
                self.assertRaises(fj.Unexpected),
            ):
                fj.check_machine_created(
                    self.created(**change), exit_code, self.HOME, REGISTRY
                )

    def invited(self, **change):
        answer = {
            "invitation_id": "inv-1",
            "parent": {"kind": "identity", "id": "did:aw:B"},
            "domain": fj.PERSON_DOMAIN,
            "kind": "agent",
            "expires_at": "2026-12-10T00:00:00Z",
        }
        answer.update(change)
        return answer

    def test_the_person_invites_their_machine_as_its_parent_in_their_domain(self):
        self.assertEqual(
            fj.check_machine_invited(self.invited(), 0, "did:aw:B", fj.PERSON_DOMAIN),
            "inv-1",
        )
        for change, exit_code in [
            ({}, 2),
            ({"kind": "human"}, 0),
            ({"domain": DOMAIN}, 0),
            ({"parent": {"kind": "namespace", "id": fj.PERSON_DOMAIN}}, 0),
            ({"parent": {"kind": "identity", "id": "did:aw:X"}}, 0),
            ({"invitation_id": ""}, 0),
        ]:
            with (
                self.subTest(change=change, exit=exit_code),
                self.assertRaises(fj.Unexpected),
            ):
                fj.check_machine_invited(
                    self.invited(**change), exit_code, "did:aw:B", fj.PERSON_DOMAIN
                )

    def test_the_machine_s_request_is_an_agent_request_under_the_invitation(self):
        request = {
            "request_id": "req-1",
            "invitation_id": "inv-1",
            "id": "did:aw:M",
            "kind": "agent",
            "fingerprint": "AB-CD",
        }
        self.assertEqual(
            fj.check_parent_request(request, 0, "did:aw:M", "inv-1", kind="agent"),
            ("req-1", "AB-CD"),
        )
        with self.assertRaises(fj.Unexpected):
            fj.check_parent_request(request, 0, "did:aw:M", "inv-1")

    def journey(self, answers):
        import tempfile
        from pathlib import Path

        journey = fj.Journey.__new__(fj.Journey)
        journey.exchange = Path(self.enterContext(tempfile.TemporaryDirectory()))
        journey.origin = REGISTRY
        journey.passphrases = {"did:aw:B": "pw"}
        journey.homes = {"did:aw:B": None}
        calls = []
        journey.person_exec = lambda *argv, home=None: ["PERSON", *argv]
        journey.machine_exec = lambda *argv: ["MACHINE", *argv]

        def at_terminal(name, argv, prompts=(), succeed=True):
            calls.append(
                {
                    "name": name,
                    "argv": argv,
                    "prompts": list(prompts),
                    "succeed": succeed,
                }
            )
            return {"exit": 0, "stdout": ""}

        journey.at_terminal = at_terminal
        journey.terminal_answer = lambda name, result: answers[name]
        return journey, calls

    def answers(self):
        return {
            "machine-create": self.created(),
            "machine-invite": self.invited(),
            "machine-request": {
                "request_id": "req-1",
                "invitation_id": "inv-1",
                "id": "did:aw:M",
                "kind": "agent",
                "fingerprint": "AB-CD",
            },
            "machine-receive": {"request_id": "req-1", "fingerprint": "AB-CD"},
            "machine-import": {
                "request_id": "req-1",
                "id": "did:aw:M",
                "registration": "registered",
                "registered_at": "2026-12-09T00:00:00Z",
            },
        }

    def test_the_person_adds_their_machine_in_order_with_one_signature(self):
        journey, calls = self.journey(self.answers())
        journey.add_machine("did:aw:B", fj.PERSON_DOMAIN)
        self.assertEqual(
            [c["name"] for c in calls],
            [
                "machine-create",
                "machine-invite",
                "machine-request",
                "machine-receive",
                "machine-approve",
                "machine-import",
            ],
        )
        by = {c["name"]: c for c in calls}
        machine = ["MACHINE", "aweb", "--identity-home", self.HOME]
        person = [
            "PERSON",
            "aweb",
            "id",
            "child",
            "--human",
            "did:aw:B",
            "--human-domain",
            fj.PERSON_DOMAIN,
        ]
        self.assertEqual(
            by["machine-create"]["argv"],
            [
                *machine,
                "id",
                "create",
                "--no-address",
                "--registry",
                REGISTRY,
                "--json",
            ],
        )
        self.assertEqual(
            by["machine-invite"]["argv"],
            [
                *person,
                "invite",
                "--kind",
                "agent",
                "--subject-id",
                "did:aw:M",
                "--recipient",
                "did:aw:M",
                "--json",
            ],
        )
        self.assertEqual(
            by["machine-request"]["argv"],
            [
                *machine,
                "id",
                "parent",
                "request",
                "--invitation-id",
                "inv-1",
                "--parent",
                "did:aw:B",
                "--domain",
                fj.PERSON_DOMAIN,
                "--out",
                "machine-request.json",
                "--json",
            ],
        )
        self.assertEqual(
            by["machine-receive"]["argv"],
            [*person, "receive", "machine-request.json", "--json"],
        )
        self.assertEqual(
            by["machine-approve"]["argv"],
            [*person, "approve", "req-1", "--out", "machine-response.json"],
        )
        self.assertEqual(
            by["machine-import"]["argv"],
            [
                *machine,
                "id",
                "parent",
                "import",
                "machine-response.json",
                "--domain",
                fj.PERSON_DOMAIN,
                "--json",
            ],
        )
        for name, call in by.items():
            with self.subTest(name=name):
                self.assertTrue(call["succeed"])
                if name != "machine-approve":
                    self.assertEqual(call["prompts"], [])
        approve = by["machine-approve"]["prompts"]
        self.assertEqual([p[0] for p in approve], ["fingerprint", "unlock"])
        self.assertRegex(
            "Fingerprint AB-CD. Does it match what did:aw:M told you? [y/N] ",
            approve[0][1],
        )
        self.assertEqual(approve[0][2], "y")
        self.assertRegex("Passphrase for that human key: ", approve[1][1])
        self.assertEqual(approve[1][2], "pw")

    def test_the_machine_is_its_own_computer_and_its_key_is_never_shared(self):
        """The machine's home is on the machine container's own storage: not under the exchange directory the
        person and the issuer share, and not under the person's home."""
        self.assertTrue(self.HOME.startswith(fj.MACHINE_USER_HOME + "/"))
        for shared in ("/exchange", "/w/exchange", "/home/person"):
            self.assertFalse(self.HOME.startswith(shared), shared)

    def test_a_wrong_answer_at_any_step_stops_the_machine_step(self):
        for name, change in [
            ("machine-create", {"status": "resumed"}),
            ("machine-invite", {"kind": "human"}),
            ("machine-request", {"invitation_id": "inv-9"}),
            ("machine-receive", {"fingerprint": "ZZ"}),
            ("machine-import", {"registration": "pending"}),
        ]:
            answers = self.answers()
            answers[name] = {**answers[name], **change}
            journey, calls = self.journey(answers)
            with self.subTest(name=name), self.assertRaises(fj.Unexpected):
                journey.add_machine("did:aw:B", fj.PERSON_DOMAIN)

    def test_the_machine_starts_as_its_own_user_with_the_pair_installed_and_verified(
        self,
    ):
        import hashlib
        import subprocess
        import tempfile
        from pathlib import Path

        journey = fj.Journey.__new__(fj.Journey)
        journey.state = {
            "project": "p",
            "network": "n",
            "dns_ip": "10.0.0.2",
            "ca_pem": "/ca.pem",
        }
        journey.user = "501:20"
        journey.machine = "p-machine"
        journey.machine_image = "sha256:" + "m" * 64
        journey.archive, journey.installer = Path("/a.tar.gz"), Path("/installer")
        journey.exchange = Path(self.enterContext(tempfile.TemporaryDirectory()))
        journey.bundle_sha256 = "b" * 64
        installed = b"\x7fELF aweb"
        journey.executable_sha256 = hashlib.sha256(installed).hexdigest()
        journey.version, journey.revision = "1.0.0", "r" * 40
        calls = []

        def call(name, argv, stdin=None, binary=False, timeout=None):
            calls.append((name, argv))
            out = ""
            if name == "machine-installed":
                out = f"{fj.MACHINE_INSTALLED}/{fj.CLI}\n"
            if name == "machine-installed-sha256":
                out = installed
            if name == "machine-installed-version":
                out = json.dumps(
                    {
                        "version": "1.0.0",
                        "commit": "r" * 40,
                        "commit_repo": fj.COMMIT_REPO,
                        "built": "x",
                    }
                )
            return subprocess.CompletedProcess(argv, 0, out, "")

        journey.call = call
        journey.start_machine()
        by = dict(calls)
        self.assertEqual(
            [n for n, _ in calls],
            [
                "machine-start",
                "machine-install",
                "machine-installed",
                "machine-installed-sha256",
                "machine-installed-version",
                "machine-fresh",
            ],
        )
        start = by["machine-start"]
        self.assertEqual(start[-2:], [journey.machine_image, "infinity"])
        self.assertNotIn("--user", start)
        self.assertIn(f"{journey.exchange}:/exchange", start)
        self.assertIn("aweb.installed.project=p", start)
        self.assertFalse(any(a.endswith(":" + fj.MACHINE_USER_HOME) for a in start))
        self.assertEqual(
            by["machine-install"][-3:],
            ["/pair/archive.tar.gz", fj.MACHINE_INSTALLED, journey.bundle_sha256],
        )
        self.assertEqual(
            journey.machine_exec("aweb", "id"),
            ["docker", "exec", "-it", "-w", "/exchange", "p-machine", "aweb", "id"],
        )

    def test_case_k_ends_with_bob_s_machine(self):
        import ast
        import inspect
        import textwrap

        tree = ast.parse(textwrap.dedent(inspect.getsource(fj.Journey.k)))
        body = tree.body[0].body
        self.assertEqual(
            [ast.unparse(statement) for statement in body[-2:]],
            [
                "self.start_machine()",
                "self.add_machine(bob, PERSON_DOMAIN)",
            ],
        )

    def test_case_k_names_its_machine_and_reads_the_machine_image(self):
        import os
        import tempfile
        from pathlib import Path
        from unittest import mock

        journey = fj.Journey.__new__(fj.Journey)
        journey.case, journey.state = "k", {"project": "p"}
        journey.fs = Path(self.enterContext(tempfile.TemporaryDirectory()))
        journey.adapter = lambda: None
        journey.start = lambda: None
        journey.k = lambda: None
        image = "sha256:" + "a" * 64
        with mock.patch.dict(os.environ, {fj.MACHINE_IMAGE_ENV: image}):
            journey.run()
        self.assertEqual((journey.machine, journey.machine_image), ("p-machine", image))
        for bad in ("", "latest"):
            with (
                self.subTest(image=bad),
                mock.patch.dict(os.environ, {fj.MACHINE_IMAGE_ENV: bad}),
                self.assertRaises(fj.Unexpected),
            ):
                journey.fs = Path(self.enterContext(tempfile.TemporaryDirectory()))
                journey.run()
