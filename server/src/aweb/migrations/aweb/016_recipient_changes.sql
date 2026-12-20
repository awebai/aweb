CREATE TABLE {{tables.recipient_change_heads}} (
    recipient_key text PRIMARY KEY,
    last_seq bigint NOT NULL CHECK (last_seq > 0)
);

CREATE TABLE {{tables.recipient_changes}} (
    recipient_key text NOT NULL,
    seq bigint NOT NULL CHECK (seq > 0),
    kind text NOT NULL CHECK (kind IN (
        'mail', 'mail_read', 'chat', 'chat_read', 'chat_session',
        'control', 'app_event', 'app_subscription', 'passive_mail'
    )),
    item_id uuid NOT NULL,
    conversation_id uuid,
    team_id text,
    actor_id uuid,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (recipient_key, seq),
    CHECK (kind <> 'passive_mail' OR
           (team_id IS NOT NULL AND actor_id IS NOT NULL AND conversation_id IS NOT NULL))
);

CREATE INDEX recipient_changes_retention
    ON {{tables.recipient_changes}} (created_at, recipient_key, seq);
