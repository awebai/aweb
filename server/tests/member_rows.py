"""Agent and workspace rows that tests write directly in SQL."""

from aweb.alias_allocator import extract_name_prefix


def member_name_prefix(alias: str) -> str:
    """The name_prefix every writer stores with alias.

    A test that inserts an agents or workspaces row in SQL passes this as the
    row's name_prefix, so the key comes from its one owner, extract_name_prefix,
    exactly as connect stores it.
    """
    return extract_name_prefix(alias)
