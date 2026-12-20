-- Retire the native prepared-send outbox (finding 1.14). Only the removed
-- NativeMessagingService wrote or read these tables, and nothing configured it.
-- The migration looks before it drops: if any table holds a row, it raises
-- and nothing is dropped or recorded, so no data is deleted unseen.
DO $$
DECLARE
    retired text;
    held boolean;
BEGIN
    FOREACH retired IN ARRAY ARRAY[
        '{{tables.human_channel_mutations}}',
        '{{tables.human_channel_ingress}}',
        '{{tables.human_channel_sends}}'
    ] LOOP
        IF to_regclass(retired) IS NOT NULL THEN
            EXECUTE format('SELECT EXISTS (SELECT 1 FROM %s)', retired) INTO held;
            IF held THEN
                RAISE EXCEPTION '% holds rows; finding 1.14 drops only empty native-send tables. Inspect and empty it, then migrate again.', retired;
            END IF;
        END IF;
    END LOOP;
END
$$;
-- No CASCADE is used: the mutations table references sends, so it goes first.
DROP TABLE IF EXISTS {{tables.human_channel_mutations}};
DROP TABLE IF EXISTS {{tables.human_channel_ingress}};
DROP TABLE IF EXISTS {{tables.human_channel_sends}};
