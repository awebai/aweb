ALTER TABLE {{tables.lifecycle_side_effect_outbox}}
    ADD COLUMN claim_expires_at timestamp with time zone;
