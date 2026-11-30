"""The comparison key under which a registry address name occupies its namespace."""


def address_name_key(name: str) -> str:
    """name.strip().lower(), computed here and nowhere else.

    The registry stores it with each address it writes, and a caller asking
    which keys a namespace occupies builds its keys with it. Names themselves
    are stored and resolved exactly as registered: "Maria-Alice" and
    "maria-alice" are two addresses holding one key.
    """
    return name.strip().lower()


# An occupancy read answers at most this many keys in one request.
OCCUPANCY_BATCH_LIMIT = 100

# Names are at most 256 characters, and lower() expands only U+0130 (to two
# code points), so no stored key is longer than this.
ADDRESS_NAME_KEY_MAX_CHARS = 512
