"""What a registry address may be named, and the key under which it is held."""

import re

_ADDRESS_NAME = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}")


def require_address_name(name: str) -> str:
    """The one grammar of a new address's name, for people and agents alike.

    Lower case, so two names never differ only by case, and within the alias
    grammar, since the name is also its holder's alias (docs/id-certificates.md,
    "A person's address at issuance"). An address registered before this rule
    keeps its name: it is read, moved and deleted by the name it has.
    """
    if not isinstance(name, str) or not _ADDRESS_NAME.fullmatch(name):
        raise ValueError(
            "an address name is 1 to 64 lower-case letters, digits, '-' or '_', "
            "and starts with a letter or digit"
        )
    return name


def address_name_key(name: str) -> str:
    """name.strip().lower(), computed here and nowhere else.

    The registry stores it with each address it writes, and a caller asking
    which keys a namespace occupies builds its keys with it. A new name is its
    own key; an older one may not be, such as "Maria-Alice", which holds the
    key "maria-alice" and is still resolved exactly as registered.
    """
    return name.strip().lower()


# An occupancy read answers at most this many keys in one request.
OCCUPANCY_BATCH_LIMIT = 100

# Names are at most 256 characters, and lower() expands only U+0130 (to two
# code points), so no stored key is longer than this.
ADDRESS_NAME_KEY_MAX_CHARS = 512
