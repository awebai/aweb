-- Retire the native prepared-send outbox (finding 1.14). Only the removed
-- NativeMessagingService wrote or read these tables, and nothing configured it.
-- No CASCADE is used: the mutations table references sends, so it goes first.
DROP TABLE IF EXISTS {{tables.human_channel_mutations}};
DROP TABLE IF EXISTS {{tables.human_channel_ingress}};
DROP TABLE IF EXISTS {{tables.human_channel_sends}};
