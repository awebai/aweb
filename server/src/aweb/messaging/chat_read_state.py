"""Which chat messages a participant has not read."""


def chat_unread_sql(message: str, participant: str) -> str:
    """SQL that holds when ``message`` is an incoming message ``participant``
    has not read: above its read watermark, from someone else, with no exact
    read (migration 059). Every reader of chat unread state uses this one rule."""
    return f"""{message}.seq > {participant}.read_through_seq
        AND {message}.from_did <> {participant}.did
        AND {message}.from_did IS DISTINCT FROM NULLIF({participant}.current_did_key, '')
        AND NOT EXISTS (
            SELECT 1 FROM {{{{tables.chat_message_reads}}}} exact
            WHERE exact.session_id = {message}.session_id
              AND exact.did = {participant}.did
              AND exact.message_id = {message}.message_id
        )"""
