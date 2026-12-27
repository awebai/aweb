-- pgdbm:no-transaction
-- Use a direct or session-pooled connection. The concurrent build does not
-- block ordinary table writes. An unreceipted build may leave an INVALID index.
-- Where the ends of the last hour begin (standing_feed.py).
DROP INDEX CONCURRENTLY IF EXISTS {{tables.idx_standing_feed_entries_appended_at}};

CREATE INDEX CONCURRENTLY idx_standing_feed_entries_appended_at
    ON {{tables.standing_feed_entries}} (appended_at, position);
