"""What a session grant of a verified person may post.

docs/identity.md, "For a person whose key the service holds": under a grant
whose subject is a verified person, the server refuses a mail that does not
carry a signature under that person's current key, and refuses a draft and every
chat send. So a session key can put nothing in the person's name that their own
key did not sign. The rule covers every person's grant, in either custody.
"""

from __future__ import annotations

from collections.abc import Mapping

from aweb.auth_context import MessagingAuth
from aweb.human_kind import IdentityKindObservation, is_verified_human

# The name under which this server announces the rule in its messaging
# capabilities (GET /v1/messaging/capabilities). A host that embeds this
# package reads it here.
PERSON_GRANT_SIGNED_MAIL = "person-grant-signed-mail-v1"


def grant_subject_is_person(
    observed: IdentityKindObservation | None, member: Mapping
) -> bool:
    """Whether a grant's subject is a verified person.

    The request's own evidence says so, or the member row the server verified
    under the same key does: a request that shows no evidence of its subject's
    kind does not escape the rule.
    """
    return (observed is not None and observed.is_human) or is_verified_human(member)


def acts_under_a_persons_grant(auth: MessagingAuth) -> bool:
    return auth.grant is not None and auth.grant.subject_is_person
