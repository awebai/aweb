"""Controls for the invite, join and roster judges with a named team and domain (AW Tests' parameterisation for
the second organisation and the refused-admission cases): the named team is required, and the default is
admin:awebai.org exactly as before."""

import unittest

import founder_journey as fj

BOB, BOB_KEY = "did:aw:bob", "did:key:zBob"
SECOND = "second-org.test"
INVITATION = fj.INVITATION_PREFIX + "x"


def invited(team):
    return {
        "status": "invited",
        "team_id": team,
        "alias": "bob",
        "member_did_aw": BOB,
        "member_did_key": BOB_KEY,
        "member_domain": "bob-issuer.test",
        "certificate_id": "c2",
        "invitation": INVITATION,
    }


def joined(team):
    return {
        "status": "joined",
        "team_id": team,
        "alias": "bob",
        "certificate_id": "c2",
        "member_did_aw": BOB,
        "member_did_key": BOB_KEY,
        "member_domain": "bob-issuer.test",
        "membership": "active",
        "connected": False,
    }


SIGNED = f"Sign as {BOB} to signature 1: join; described.\n"


class NamedTeam(unittest.TestCase):
    def test_the_invite_judge_requires_the_named_team_and_defaults_to_awebai_org(self):
        team = f"admin:{SECOND}"
        self.assertEqual(
            fj.check_invited(invited(team), 0, BOB, BOB_KEY, "bob-issuer.test", team),
            "c2",
        )
        self.assertEqual(
            fj.check_invited(
                invited("admin:awebai.org"), 0, BOB, BOB_KEY, "bob-issuer.test"
            ),
            "c2",
        )
        with self.assertRaises(fj.Unexpected):
            fj.check_invited(
                invited("admin:awebai.org"), 0, BOB, BOB_KEY, "bob-issuer.test", team
            )
        with self.assertRaises(fj.Unexpected):
            fj.check_invited(invited(team), 0, BOB, BOB_KEY, "bob-issuer.test")

    def test_the_join_judge_requires_the_named_team_and_defaults_to_awebai_org(self):
        team = f"admin:{SECOND}"
        fj.check_person_joined(
            joined(team),
            0,
            SIGNED,
            "joined",
            BOB,
            BOB_KEY,
            "bob-issuer.test",
            "c2",
            team,
        )
        fj.check_person_joined(
            joined("admin:awebai.org"),
            0,
            SIGNED,
            "joined",
            BOB,
            BOB_KEY,
            "bob-issuer.test",
            "c2",
        )
        with self.assertRaises(fj.Unexpected):
            fj.check_person_joined(
                joined(team), 0, SIGNED, "joined", BOB, BOB_KEY, "bob-issuer.test", "c2"
            )

    def test_the_roster_judge_and_its_row_name_the_domain(self):
        created = {
            "admin_certificate": {"team_did_key": "did:key:zT", "certificate_id": "c1"},
            "founder_key": "did:key:zF",
            "founder_id": "did:aw:f",
        }
        row = fj.person_row(created, "c2", BOB, BOB_KEY, SECOND)
        self.assertEqual(row["domain"], SECOND)
        self.assertEqual(
            fj.person_row(created, "c2", BOB, BOB_KEY)["domain"], "awebai.org"
        )
        founder = {
            "domain": SECOND,
            "name": "admin",
            "team_did_key": "did:key:zT",
            "certificate_id": "c1",
            "member_did_key": "did:key:zF",
            "member_did_aw": "did:aw:f",
            "alias": "founder",
            "identity_scope": "global",
        }
        fj.check_roster([founder, row], created, [row], domain=SECOND)
        with self.assertRaises(fj.Unexpected):
            fj.check_roster([founder, row], created, [row])


if __name__ == "__main__":
    unittest.main()
