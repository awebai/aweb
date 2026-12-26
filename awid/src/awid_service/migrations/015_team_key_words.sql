-- What a team has said of its members' keys, since when it does not trust one
-- (docs/awid-sot.md, "Not trusted since"). A row is never written over: the
-- time that counts is worked out from all of them, in their order
-- (awid/key_times.py). They belong to the team's name, as its list of
-- revocations does, and each takes a position in that list.
CREATE TABLE {{tables.team_key_words}} (
    word_id uuid NOT NULL DEFAULT gen_random_uuid() PRIMARY KEY,
    domain text NOT NULL,
    team_name text NOT NULL,
    position bigint NOT NULL,
    -- The order within one position. The list's lock is held, so it grows with
    -- the position.
    ordinal bigint GENERATED ALWAYS AS IDENTITY,
    kind text NOT NULL,
    did_key text,
    since timestamp with time zone,
    -- The certificate that it was said with, or that named the key.
    certificate_id text,
    -- For the time of a stolen team key: the word of the change.
    change_id uuid,
    said_at timestamp with time zone NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT team_key_words_kind_valid CHECK (
        kind IN ('effective_from', 'trust_again', 'named', 'team_key_changed')
    ),
    CONSTRAINT team_key_words_key_given CHECK (
        (did_key IS NULL) = (kind = 'team_key_changed')
    ),
    CONSTRAINT team_key_words_time_given CHECK (
        kind <> 'effective_from' OR since IS NOT NULL
    )
);

CREATE INDEX idx_team_key_words_list
    ON {{tables.team_key_words}} (domain, team_name, position, ordinal);
CREATE INDEX idx_team_key_words_key
    ON {{tables.team_key_words}} (domain, team_name, did_key, ordinal);
