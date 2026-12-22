"""Keyed reads of the mail unread state maintained with message writes."""


def mail_unread_total_sql(dids_parameter: str) -> str:
    return f"""(
        SELECT COALESCE(SUM(unread_count), 0)::bigint
        FROM {{{{tables.mail_unread_totals}}}}
        WHERE did = ANY({dids_parameter}::text[])
    )"""
