"""Controls for the attendee's sign-in code reader: from the run-local sink's
listing it gives only the newest code sent to the run's fixture address,
and nothing else of any message."""

import unittest

from test_user_paths_gate import load

ADDRESS = "person-1a2b@example.test"


def mail(to, code, subject="Your aweb sign-in code"):
    return dict(
        to=to,
        subject=subject,
        body=f"Your code is\n\n{code}\n\nOr open https://link.localhost:8443/auth/email#k=secret-link\n",
    )


class Code(unittest.TestCase):
    def setUp(self):
        self.reader = load("user_paths_link_code")

    def test_the_newest_code_to_the_address_is_given(self):
        listing = [
            mail(ADDRESS, "11111111"),
            mail("other@example.test", "22222222"),
            mail(ADDRESS, "33333333"),
        ]
        self.assertEqual(self.reader.newest_code(listing, ADDRESS), "33333333")

    def test_mail_to_another_address_is_never_given(self):
        self.assertIsNone(
            self.reader.newest_code([mail("other@example.test", "22222222")], ADDRESS)
        )

    def test_no_mail_gives_nothing(self):
        self.assertIsNone(self.reader.newest_code([], ADDRESS))

    def test_a_body_without_one_code_gives_nothing(self):
        for body in ("no code here", "12345678 and 87654321"):
            with self.subTest(body=body):
                listing = [dict(to=ADDRESS, subject="s", body=body)]
                self.assertIsNone(self.reader.newest_code(listing, ADDRESS))

    def test_a_longer_number_beside_the_code_is_not_a_code(self):
        listing = [
            dict(to=ADDRESS, subject="s", body="Ticket 1234567890\n\n33333333\n")
        ]
        self.assertEqual(self.reader.newest_code(listing, ADDRESS), "33333333")

    def test_the_link_is_never_given(self):
        code = self.reader.newest_code([mail(ADDRESS, "33333333")], ADDRESS)
        self.assertNotIn("secret-link", code)
        self.assertRegex(code, r"^\d{8}$")


if __name__ == "__main__":
    unittest.main()
