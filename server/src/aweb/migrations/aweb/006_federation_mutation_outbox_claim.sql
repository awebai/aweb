ALTER TABLE {{tables.federation_mutation_outbox}}
    ADD COLUMN claim_expires_at timestamp with time zone;

CREATE INDEX idx_federation_mutation_outbox_attempt_order
    ON {{tables.federation_mutation_outbox}} (attempt_count, created_at, outbox_id)
    WHERE delivered_at IS NULL;
