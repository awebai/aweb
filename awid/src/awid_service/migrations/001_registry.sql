-- The awid registry schema, as one initial migration on a new database.

SET LOCAL check_function_bodies = false;

CREATE FUNCTION {{tables.first_team_certificate_revocation}}(text, text, text) RETURNS timestamp with time zone
    LANGUAGE sql STABLE
    SET search_path TO 'pg_catalog'
    AS $_$
    SELECT revoked_at
    FROM {{tables.team_certificates}}
    WHERE revoked_domain = $1 AND revoked_team_name = $2
      AND certificate_id = $3 AND revoked_at IS NOT NULL
    ORDER BY revoked_at
    LIMIT 1
$_$;
CREATE FUNCTION {{tables.set_team_certificate_revocation_scope}}() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog'
    AS $$
BEGIN
    SELECT domain, name INTO STRICT NEW.revoked_domain, NEW.revoked_team_name
    FROM {{tables.teams}}
    WHERE team_uuid = NEW.team_uuid;
    RETURN NEW;
END;
$$;
CREATE TABLE {{tables.a2a_bridge_delegations}} (
    delegation_id text NOT NULL,
    delegator_did_aw text NOT NULL,
    delegator_current_did_key text NOT NULL,
    delegated_gateway_identity text NOT NULL,
    address text NOT NULL,
    route_id text NOT NULL,
    card_url text NOT NULL,
    rpc_url text NOT NULL,
    allowed_operations jsonb NOT NULL,
    card_digest_alg text NOT NULL,
    card_digest text NOT NULL,
    custody_mode text NOT NULL,
    authority_source text NOT NULL,
    signer_did text NOT NULL,
    signer_kid text NOT NULL,
    issued_at_text text NOT NULL,
    expires_at_text text NOT NULL,
    status text NOT NULL,
    revoked_at_text text,
    revocation_reason text,
    registry_url text NOT NULL,
    assertion_signature text NOT NULL,
    assertion_canonical text NOT NULL,
    assertion_digest text NOT NULL,
    issued_at timestamp with time zone NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    revoked_at timestamp with time zone,
    CONSTRAINT chk_a2a_delegations_assertion_digest CHECK ((assertion_digest ~~ 'sha256:%'::text)),
    CONSTRAINT chk_a2a_delegations_card_digest CHECK ((card_digest ~~ 'sha256:%'::text)),
    CONSTRAINT chk_a2a_delegations_card_digest_alg CHECK ((card_digest_alg = 'sha256'::text)),
    CONSTRAINT chk_a2a_delegations_status CHECK ((status = ANY (ARRAY['active'::text, 'revoked'::text])))
);
CREATE TABLE {{tables.a2a_route_publications}} (
    assertion_id text NOT NULL,
    address text NOT NULL,
    did_aw text NOT NULL,
    current_did_key text NOT NULL,
    signer_did text NOT NULL,
    signer_kid text NOT NULL,
    card_url text NOT NULL,
    rpc_url text NOT NULL,
    route_id text NOT NULL,
    tenant text,
    gateway_identity text NOT NULL,
    delegation_id text,
    delegation_digest text,
    card_digest_alg text NOT NULL,
    card_digest text NOT NULL,
    card_revision text NOT NULL,
    default_for_host boolean DEFAULT false NOT NULL,
    status text NOT NULL,
    published_at_text text NOT NULL,
    expires_at_text text NOT NULL,
    registry_url text NOT NULL,
    identity_custody text NOT NULL,
    authority_source text NOT NULL,
    assertion_signature text NOT NULL,
    assertion_canonical text NOT NULL,
    assertion_digest text NOT NULL,
    published_at timestamp with time zone NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    revoked_at timestamp with time zone,
    CONSTRAINT chk_a2a_publications_assertion_digest CHECK ((assertion_digest ~~ 'sha256:%'::text)),
    CONSTRAINT chk_a2a_publications_card_digest CHECK ((card_digest ~~ 'sha256:%'::text)),
    CONSTRAINT chk_a2a_publications_card_digest_alg CHECK ((card_digest_alg = 'sha256'::text)),
    CONSTRAINT chk_a2a_publications_status CHECK ((status = ANY (ARRAY['active'::text, 'revoked'::text])))
);
CREATE TABLE {{tables.did_aw_log}} (
    did_aw text NOT NULL,
    seq integer NOT NULL,
    operation text NOT NULL,
    previous_did_key text,
    new_did_key text NOT NULL,
    prev_entry_hash text,
    entry_hash text NOT NULL,
    state_hash text NOT NULL,
    authorized_by text NOT NULL,
    signature text NOT NULL,
    "timestamp" text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);
CREATE TABLE {{tables.did_aw_mappings}} (
    did_aw text NOT NULL,
    current_did_key text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);
CREATE TABLE {{tables.dns_namespaces}} (
    namespace_id uuid DEFAULT gen_random_uuid() NOT NULL,
    domain text NOT NULL,
    controller_did text,
    verification_status text DEFAULT 'unverified'::text NOT NULL,
    last_verified_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    deleted_at timestamp with time zone,
    scope_id uuid,
    default_delivery_origin text,
    parent_domain text,
    parent_controller_key text,
    organisation_record jsonb,
    CONSTRAINT chk_dns_namespaces_status CHECK ((verification_status = ANY (ARRAY['verified'::text, 'unverified'::text, 'revoked'::text]))),
    CONSTRAINT namespace_delegation_complete CHECK ((((parent_domain IS NULL) AND (parent_controller_key IS NULL)) OR ((parent_domain IS NOT NULL) AND (parent_controller_key IS NOT NULL) AND (domain <> parent_domain) AND (domain ~~ ('%.'::text || parent_domain)))))
);
CREATE TABLE {{tables.id_certificates}} (
    certificate_id text NOT NULL,
    id text NOT NULL,
    domain text NOT NULL,
    parent_kind text NOT NULL,
    parent_id text NOT NULL,
    kind text NOT NULL,
    issuer_key text NOT NULL,
    signed_json text NOT NULL,
    supporting_chain_json text NOT NULL,
    issuer_key_seq integer NOT NULL,
    invitation_id uuid,
    registered_at timestamp with time zone NOT NULL,
    superseded_at timestamp with time zone,
    standing_handle bytea NOT NULL,
    standing_handle_ended boolean DEFAULT false NOT NULL,
    CONSTRAINT chk_id_certificates_supersession CHECK (((superseded_at IS NULL) OR (superseded_at > registered_at))),
    CONSTRAINT id_certificates_issuer_key_seq_check CHECK ((issuer_key_seq > 0)),
    CONSTRAINT id_certificates_kind_check CHECK ((kind = ANY (ARRAY['human'::text, 'agent'::text]))),
    CONSTRAINT id_certificates_parent_kind_check CHECK ((parent_kind = ANY (ARRAY['namespace'::text, 'identity'::text]))),
    CONSTRAINT id_certificates_standing_handle_check CHECK ((octet_length(standing_handle) = 16))
);
CREATE TABLE {{tables.id_identities}} (
    id text NOT NULL,
    domain text NOT NULL,
    kind text NOT NULL,
    first_registered_at timestamp with time zone NOT NULL,
    revoked_at timestamp with time zone,
    effective_from timestamp with time zone,
    revoked_by text,
    CONSTRAINT chk_id_identities_revocation CHECK ((((revoked_at IS NULL) AND (effective_from IS NULL) AND (revoked_by IS NULL)) OR ((revoked_at IS NOT NULL) AND (effective_from IS NOT NULL) AND (revoked_by IS NOT NULL) AND (effective_from <= revoked_at)))),
    CONSTRAINT id_identities_kind_check CHECK ((kind = ANY (ARRAY['human'::text, 'agent'::text])))
);
CREATE TABLE {{tables.id_namespace_epochs}} (
    domain text NOT NULL,
    seq integer NOT NULL,
    did_key text NOT NULL,
    continuity text NOT NULL,
    registered_at timestamp with time zone NOT NULL,
    retired_at timestamp with time zone,
    CONSTRAINT chk_id_namespace_epochs_retirement CHECK (((retired_at IS NULL) OR (retired_at > registered_at))),
    CONSTRAINT id_namespace_epochs_continuity_check CHECK ((continuity = ANY (ARRAY['rotated'::text, 'replaced'::text]))),
    CONSTRAINT id_namespace_epochs_seq_check CHECK ((seq > 0))
);
CREATE TABLE {{tables.identity_encryption_keys}} (
    did_aw text NOT NULL,
    encryption_key_id text NOT NULL,
    encryption_public_key text NOT NULL,
    algorithm text NOT NULL,
    identity_did text NOT NULL,
    identity_stable_id text NOT NULL,
    assertion_signature text NOT NULL,
    assertion_canonical text NOT NULL,
    created_at_text text NOT NULL,
    not_before_text text NOT NULL,
    expires_at_text text NOT NULL,
    assertion_created_at timestamp with time zone NOT NULL,
    not_before_at timestamp with time zone NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    previous_encryption_key_id text,
    published_at timestamp with time zone DEFAULT now() NOT NULL,
    revoked_at timestamp with time zone,
    assertion_custody text,
    CONSTRAINT chk_identity_encryption_keys_algorithm CHECK ((algorithm = 'x25519'::text)),
    CONSTRAINT chk_identity_encryption_keys_assertion_custody CHECK (((assertion_custody IS NULL) OR (assertion_custody = ANY (ARRAY['self'::text, 'hosted_custodial'::text])))),
    CONSTRAINT chk_identity_encryption_keys_identity_did CHECK ((identity_did ~~ 'did:key:z%'::text)),
    CONSTRAINT chk_identity_encryption_keys_identity_stable_id CHECK ((identity_stable_id ~~ 'did:aw:%'::text)),
    CONSTRAINT chk_identity_encryption_keys_key_id CHECK ((encryption_key_id ~~ 'sha256:%'::text))
);
CREATE TABLE {{tables.member_custody}} (
    team_uuid uuid NOT NULL,
    certificate_id text NOT NULL,
    custodian_id text NOT NULL,
    record_json text NOT NULL,
    signature text NOT NULL,
    team_did_key text NOT NULL,
    issued_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);
CREATE TABLE {{tables.member_person}} (
    team_uuid uuid NOT NULL,
    certificate_id text NOT NULL,
    single_person boolean NOT NULL,
    record_json text NOT NULL,
    signature text NOT NULL,
    team_did_key text NOT NULL,
    issued_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);
CREATE TABLE {{tables.public_addresses}} (
    address_id uuid DEFAULT gen_random_uuid() NOT NULL,
    namespace_id uuid NOT NULL,
    name text NOT NULL,
    did_aw text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    deleted_at timestamp with time zone,
    name_key text COLLATE pg_catalog."C" NOT NULL,
    CONSTRAINT chk_public_addresses_did_aw_prefix CHECK ((did_aw ~~ 'did:aw:%'::text)),
    CONSTRAINT chk_public_addresses_name_no_dot CHECK ((POSITION(('.'::text) IN (name)) = 0)),
    CONSTRAINT chk_public_addresses_name_no_slash CHECK ((POSITION(('/'::text) IN (name)) = 0)),
    CONSTRAINT chk_public_addresses_name_no_tilde CHECK ((POSITION(('~'::text) IN (name)) = 0)),
    CONSTRAINT chk_public_addresses_name_not_empty CHECK ((name <> ''::text))
);
CREATE TABLE {{tables.replacement_announcements}} (
    announcement_id uuid DEFAULT gen_random_uuid() NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    namespace_id uuid NOT NULL,
    address_name text NOT NULL,
    old_did text NOT NULL,
    new_did text NOT NULL,
    controller_did text NOT NULL,
    replacement_timestamp text NOT NULL,
    controller_signature text NOT NULL,
    authorized_by text
);
CREATE TABLE {{tables.standing_feed_entries}} (
    "position" bigint NOT NULL,
    handle bytea NOT NULL,
    CONSTRAINT standing_feed_entries_handle_check CHECK ((octet_length(handle) = 16)),
    CONSTRAINT standing_feed_entries_position_check CHECK (("position" > 0))
);
CREATE TABLE {{tables.standing_feed_head}} (
    singleton boolean NOT NULL,
    "position" bigint NOT NULL,
    CONSTRAINT standing_feed_head_position_check CHECK (("position" >= 0)),
    CONSTRAINT standing_feed_head_singleton_check CHECK (singleton)
);
CREATE TABLE {{tables.team_certificates}} (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    team_uuid uuid NOT NULL,
    certificate_id text NOT NULL,
    member_did_key text NOT NULL,
    member_did_aw text,
    member_address text,
    alias text NOT NULL,
    certificate text,
    issued_at timestamp with time zone DEFAULT now() NOT NULL,
    revoked_at timestamp with time zone,
    identity_scope text DEFAULT 'global'::text NOT NULL,
    standing_handle bytea,
    standing_handle_ended boolean DEFAULT false NOT NULL,
    revoked_domain text,
    revoked_team_name text,
    CONSTRAINT chk_team_certificate_revocation_scope CHECK (((revoked_at IS NULL) OR ((revoked_domain IS NOT NULL) AND (revoked_team_name IS NOT NULL)))),
    CONSTRAINT team_certificates_identity_scope_valid CHECK ((identity_scope = ANY (ARRAY['global'::text, 'local'::text]))),
    CONSTRAINT team_certificates_standing_handle_check CHECK ((octet_length(standing_handle) = 16))
);
CREATE TABLE {{tables.team_custodians}} (
    team_uuid uuid NOT NULL,
    custodian_id text NOT NULL,
    record_json text NOT NULL,
    signature text NOT NULL,
    team_did_key text NOT NULL,
    issued_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);
CREATE TABLE {{tables.team_key_acts}} (
    act_id bigint NOT NULL,
    team_uuid uuid NOT NULL,
    team_did_key text NOT NULL,
    signer_did_key text NOT NULL,
    signed_payload text NOT NULL,
    signature text NOT NULL,
    recorded_at timestamp with time zone DEFAULT now() NOT NULL
);
CREATE SEQUENCE {{tables.team_key_acts_act_id_seq}}
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;
ALTER SEQUENCE {{tables.team_key_acts_act_id_seq}} OWNED BY {{tables.team_key_acts}}.act_id;
CREATE TABLE {{tables.team_server_records}} (
    team_uuid uuid NOT NULL,
    record_json text NOT NULL,
    signature text NOT NULL,
    team_did_key text NOT NULL,
    server_url text NOT NULL,
    issued_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);
CREATE TABLE {{tables.teams}} (
    team_uuid uuid DEFAULT gen_random_uuid() NOT NULL,
    domain text NOT NULL,
    name text NOT NULL,
    display_name text DEFAULT ''::text NOT NULL,
    team_did_key text NOT NULL,
    visibility text DEFAULT 'private'::text NOT NULL,
    created_by text,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    deleted_at timestamp with time zone,
    key_tenure bigint DEFAULT 0 NOT NULL,
    CONSTRAINT chk_teams_name CHECK ((name ~ '^[a-z0-9]([a-z0-9-]*[a-z0-9])?$'::text)),
    CONSTRAINT teams_key_tenure_check CHECK ((key_tenure >= 0)),
    CONSTRAINT teams_visibility_check CHECK ((visibility = ANY (ARRAY['public'::text, 'private'::text])))
);
ALTER TABLE ONLY {{tables.team_key_acts}} ALTER COLUMN act_id SET DEFAULT nextval('{{tables.team_key_acts_act_id_seq}}'::regclass);
ALTER TABLE ONLY {{tables.a2a_bridge_delegations}}
    ADD CONSTRAINT a2a_bridge_delegations_pkey PRIMARY KEY (delegation_id);
ALTER TABLE ONLY {{tables.a2a_route_publications}}
    ADD CONSTRAINT a2a_route_publications_pkey PRIMARY KEY (assertion_id);
ALTER TABLE ONLY {{tables.did_aw_log}}
    ADD CONSTRAINT did_aw_log_pkey PRIMARY KEY (did_aw, seq);
ALTER TABLE ONLY {{tables.did_aw_mappings}}
    ADD CONSTRAINT did_aw_mappings_pkey PRIMARY KEY (did_aw);
ALTER TABLE ONLY {{tables.dns_namespaces}}
    ADD CONSTRAINT dns_namespaces_pkey PRIMARY KEY (namespace_id);
ALTER TABLE ONLY {{tables.id_certificates}}
    ADD CONSTRAINT id_certificates_pkey PRIMARY KEY (certificate_id);
ALTER TABLE ONLY {{tables.id_identities}}
    ADD CONSTRAINT id_identities_pkey PRIMARY KEY (id);
ALTER TABLE ONLY {{tables.id_namespace_epochs}}
    ADD CONSTRAINT id_namespace_epochs_pkey PRIMARY KEY (domain, seq);
ALTER TABLE ONLY {{tables.identity_encryption_keys}}
    ADD CONSTRAINT identity_encryption_keys_pkey PRIMARY KEY (did_aw, encryption_key_id);
ALTER TABLE ONLY {{tables.member_custody}}
    ADD CONSTRAINT member_custody_pkey PRIMARY KEY (team_uuid, certificate_id);
ALTER TABLE ONLY {{tables.member_person}}
    ADD CONSTRAINT member_person_pkey PRIMARY KEY (team_uuid, certificate_id);
ALTER TABLE ONLY {{tables.public_addresses}}
    ADD CONSTRAINT public_addresses_pkey PRIMARY KEY (address_id);
ALTER TABLE ONLY {{tables.replacement_announcements}}
    ADD CONSTRAINT replacement_announcements_pkey PRIMARY KEY (announcement_id);
ALTER TABLE ONLY {{tables.standing_feed_entries}}
    ADD CONSTRAINT standing_feed_entries_pkey PRIMARY KEY ("position");
ALTER TABLE ONLY {{tables.standing_feed_head}}
    ADD CONSTRAINT standing_feed_head_pkey PRIMARY KEY (singleton);
ALTER TABLE ONLY {{tables.team_certificates}}
    ADD CONSTRAINT team_certificates_pkey PRIMARY KEY (id);
ALTER TABLE ONLY {{tables.id_certificates}}
    ADD CONSTRAINT id_certificates_standing_handle_key UNIQUE (standing_handle);
ALTER TABLE ONLY {{tables.team_certificates}}
    ADD CONSTRAINT team_certificates_standing_handle_key UNIQUE (standing_handle);
ALTER TABLE ONLY {{tables.team_certificates}}
    ADD CONSTRAINT team_certificates_team_uuid_certificate_id_key UNIQUE (team_uuid, certificate_id);
ALTER TABLE ONLY {{tables.team_custodians}}
    ADD CONSTRAINT team_custodians_pkey PRIMARY KEY (team_uuid, custodian_id);
ALTER TABLE ONLY {{tables.team_key_acts}}
    ADD CONSTRAINT team_key_acts_pkey PRIMARY KEY (act_id);
ALTER TABLE ONLY {{tables.team_server_records}}
    ADD CONSTRAINT team_server_records_pkey PRIMARY KEY (team_uuid);
ALTER TABLE ONLY {{tables.teams}}
    ADD CONSTRAINT teams_pkey PRIMARY KEY (team_uuid);
ALTER TABLE ONLY {{tables.id_identities}}
    ADD CONSTRAINT uq_id_identities_id_domain_kind UNIQUE (id, domain, kind);
CREATE INDEX dns_namespaces_parent_domain_idx ON {{tables.dns_namespaces}} USING btree (parent_domain) WHERE (deleted_at IS NULL);
CREATE INDEX idx_a2a_delegations_address_route_active ON {{tables.a2a_bridge_delegations}} USING btree (address, route_id) WHERE ((status = 'active'::text) AND (revoked_at IS NULL));
CREATE INDEX idx_a2a_delegations_gateway_active ON {{tables.a2a_bridge_delegations}} USING btree (delegated_gateway_identity) WHERE ((status = 'active'::text) AND (revoked_at IS NULL));
CREATE INDEX idx_a2a_publications_address_active ON {{tables.a2a_route_publications}} USING btree (address, route_id, published_at DESC) WHERE ((status = 'active'::text) AND (revoked_at IS NULL));
CREATE UNIQUE INDEX idx_a2a_publications_address_route_unique_active ON {{tables.a2a_route_publications}} USING btree (address, route_id) WHERE ((status = 'active'::text) AND (revoked_at IS NULL));
CREATE UNIQUE INDEX idx_a2a_publications_default_host_active ON {{tables.a2a_route_publications}} USING btree (split_part(address, '/'::text, 1)) WHERE ((default_for_host IS TRUE) AND (status = 'active'::text) AND (revoked_at IS NULL));
CREATE UNIQUE INDEX idx_a2a_publications_natural_active ON {{tables.a2a_route_publications}} USING btree (address, route_id, card_url, rpc_url, gateway_identity, card_revision) WHERE ((status = 'active'::text) AND (revoked_at IS NULL));
CREATE UNIQUE INDEX idx_did_aw_log_entry_hash ON {{tables.did_aw_log}} USING btree (entry_hash);
CREATE INDEX idx_did_aw_log_head ON {{tables.did_aw_log}} USING btree (did_aw, seq DESC);
CREATE INDEX idx_dns_namespaces_controller_did ON {{tables.dns_namespaces}} USING btree (controller_did) WHERE (deleted_at IS NULL);
CREATE UNIQUE INDEX idx_dns_namespaces_domain_unique_active ON {{tables.dns_namespaces}} USING btree (domain) WHERE (deleted_at IS NULL);
CREATE UNIQUE INDEX idx_id_certificates_current_head ON {{tables.id_certificates}} USING btree (id) WHERE (superseded_at IS NULL);
CREATE INDEX idx_id_certificates_history ON {{tables.id_certificates}} USING btree (id, registered_at);
CREATE UNIQUE INDEX idx_id_certificates_invitation ON {{tables.id_certificates}} USING btree (invitation_id) WHERE (invitation_id IS NOT NULL);
CREATE INDEX idx_id_certificates_parent ON {{tables.id_certificates}} USING btree (parent_id) WHERE (superseded_at IS NULL);
CREATE UNIQUE INDEX idx_id_namespace_epochs_open ON {{tables.id_namespace_epochs}} USING btree (domain) WHERE (retired_at IS NULL);
CREATE INDEX idx_identity_encryption_keys_active ON {{tables.identity_encryption_keys}} USING btree (did_aw, published_at DESC) WHERE (revoked_at IS NULL);
CREATE INDEX idx_public_addresses_did_aw ON {{tables.public_addresses}} USING btree (did_aw);
CREATE UNIQUE INDEX idx_public_addresses_namespace_name_active ON {{tables.public_addresses}} USING btree (namespace_id, name) WHERE (deleted_at IS NULL);
CREATE INDEX idx_public_addresses_namespace_name_key_active ON {{tables.public_addresses}} USING btree (namespace_id, name_key) WHERE (deleted_at IS NULL);
CREATE UNIQUE INDEX idx_replacement_announcements_address_new_did ON {{tables.replacement_announcements}} USING btree (namespace_id, address_name, new_did);
CREATE INDEX idx_team_certificates_active ON {{tables.team_certificates}} USING btree (team_uuid, member_did_key) WHERE (revoked_at IS NULL);
CREATE UNIQUE INDEX idx_team_certificates_alias_active ON {{tables.team_certificates}} USING btree (team_uuid, alias) WHERE (revoked_at IS NULL);
CREATE INDEX idx_team_certificates_first_revocation ON {{tables.team_certificates}} USING btree (revoked_domain, revoked_team_name, certificate_id, revoked_at) WHERE (revoked_at IS NOT NULL);
CREATE INDEX idx_team_certificates_revocation_page ON {{tables.team_certificates}} USING btree (revoked_domain, revoked_team_name, revoked_at, id) WHERE (revoked_at IS NOT NULL);
CREATE INDEX idx_team_certificates_revoked ON {{tables.team_certificates}} USING btree (team_uuid, revoked_at) WHERE (revoked_at IS NOT NULL);
CREATE UNIQUE INDEX idx_teams_domain_name_active ON {{tables.teams}} USING btree (domain, name) WHERE (deleted_at IS NULL);
CREATE INDEX team_key_acts_team_latest ON {{tables.team_key_acts}} USING btree (team_uuid, act_id DESC);
CREATE TRIGGER set_team_certificate_revocation_scope BEFORE INSERT OR UPDATE OF revoked_at, team_uuid ON {{tables.team_certificates}} FOR EACH ROW WHEN ((new.revoked_at IS NOT NULL)) EXECUTE FUNCTION {{tables.set_team_certificate_revocation_scope}}();
ALTER TABLE ONLY {{tables.a2a_bridge_delegations}}
    ADD CONSTRAINT a2a_bridge_delegations_delegator_did_aw_fkey FOREIGN KEY (delegator_did_aw) REFERENCES {{tables.did_aw_mappings}}(did_aw) ON DELETE CASCADE;
ALTER TABLE ONLY {{tables.a2a_route_publications}}
    ADD CONSTRAINT a2a_route_publications_delegation_id_fkey FOREIGN KEY (delegation_id) REFERENCES {{tables.a2a_bridge_delegations}}(delegation_id);
ALTER TABLE ONLY {{tables.a2a_route_publications}}
    ADD CONSTRAINT a2a_route_publications_did_aw_fkey FOREIGN KEY (did_aw) REFERENCES {{tables.did_aw_mappings}}(did_aw) ON DELETE CASCADE;
ALTER TABLE ONLY {{tables.did_aw_log}}
    ADD CONSTRAINT did_aw_log_did_aw_fkey FOREIGN KEY (did_aw) REFERENCES {{tables.did_aw_mappings}}(did_aw) ON DELETE CASCADE;
ALTER TABLE ONLY {{tables.id_certificates}}
    ADD CONSTRAINT fk_id_certificates_identity FOREIGN KEY (id, domain, kind) REFERENCES {{tables.id_identities}}(id, domain, kind);
ALTER TABLE ONLY {{tables.identity_encryption_keys}}
    ADD CONSTRAINT identity_encryption_keys_did_aw_fkey FOREIGN KEY (did_aw) REFERENCES {{tables.did_aw_mappings}}(did_aw) ON DELETE CASCADE;
ALTER TABLE ONLY {{tables.member_custody}}
    ADD CONSTRAINT member_custody_team_uuid_certificate_id_fkey FOREIGN KEY (team_uuid, certificate_id) REFERENCES {{tables.team_certificates}}(team_uuid, certificate_id) ON DELETE CASCADE;
ALTER TABLE ONLY {{tables.member_person}}
    ADD CONSTRAINT member_person_team_uuid_certificate_id_fkey FOREIGN KEY (team_uuid, certificate_id) REFERENCES {{tables.team_certificates}}(team_uuid, certificate_id) ON DELETE CASCADE;
ALTER TABLE ONLY {{tables.public_addresses}}
    ADD CONSTRAINT public_addresses_did_aw_fkey FOREIGN KEY (did_aw) REFERENCES {{tables.did_aw_mappings}}(did_aw);
ALTER TABLE ONLY {{tables.public_addresses}}
    ADD CONSTRAINT public_addresses_namespace_id_fkey FOREIGN KEY (namespace_id) REFERENCES {{tables.dns_namespaces}}(namespace_id);
ALTER TABLE ONLY {{tables.replacement_announcements}}
    ADD CONSTRAINT replacement_announcements_namespace_id_fkey FOREIGN KEY (namespace_id) REFERENCES {{tables.dns_namespaces}}(namespace_id);
ALTER TABLE ONLY {{tables.team_certificates}}
    ADD CONSTRAINT team_certificates_team_uuid_fkey FOREIGN KEY (team_uuid) REFERENCES {{tables.teams}}(team_uuid);
ALTER TABLE ONLY {{tables.team_custodians}}
    ADD CONSTRAINT team_custodians_team_uuid_fkey FOREIGN KEY (team_uuid) REFERENCES {{tables.teams}}(team_uuid) ON DELETE CASCADE;
ALTER TABLE ONLY {{tables.team_key_acts}}
    ADD CONSTRAINT team_key_acts_team_uuid_fkey FOREIGN KEY (team_uuid) REFERENCES {{tables.teams}}(team_uuid) ON DELETE CASCADE;
ALTER TABLE ONLY {{tables.team_server_records}}
    ADD CONSTRAINT team_server_records_team_uuid_fkey FOREIGN KEY (team_uuid) REFERENCES {{tables.teams}}(team_uuid) ON DELETE CASCADE;

INSERT INTO {{tables.standing_feed_head}} (singleton, "position") VALUES (true, 0);
