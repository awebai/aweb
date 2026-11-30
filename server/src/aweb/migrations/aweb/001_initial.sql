-- The aweb server schema, as one initial migration on a new database.

-- As the chained first migration did. Hosts pre-create it in public, where
-- this is a no-op.
CREATE EXTENSION IF NOT EXISTS pgcrypto;

SET LOCAL check_function_bodies = false;

CREATE FUNCTION {{tables.assign_chat_session_seq}}() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    UPDATE {{tables.chat_sessions}}
    SET last_seq = last_seq + 1
    WHERE session_id = NEW.session_id
    RETURNING last_seq INTO NEW.seq;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'chat session % does not exist', NEW.session_id
            USING ERRCODE = '23503';
    END IF;
    RETURN NEW;
END
$$;
CREATE FUNCTION {{tables.cleanup_removed_member_room_notices}}() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    IF NEW.status <> 'active' OR NEW.deleted_at IS NOT NULL OR NEW.team_id <> OLD.team_id THEN
        DELETE FROM {{tables.room_post_notices}} WHERE recipient_agent_id = NEW.agent_id;
    END IF;
    RETURN NEW;
END;
$$;
CREATE FUNCTION {{tables.member_accepted_team_key_default}}() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    IF NEW.accepted_team_did_key IS NULL AND NEW.certificate_id IS NULL THEN
        SELECT team_did_key INTO NEW.accepted_team_did_key
        FROM {{tables.teams}}
        WHERE team_id = NEW.team_id;
    END IF;
    RETURN NEW;
END;
$$;
CREATE FUNCTION {{tables.require_message_ingress_receipt}}() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
DECLARE
    expected_kind TEXT := TG_ARGV[0];
    existing_kind TEXT;
    existing_legacy BOOLEAN;
    existing_result JSONB;
BEGIN
    SELECT storage_kind, legacy_unreplayable, established_result
    INTO existing_kind, existing_legacy, existing_result
    FROM aweb.message_ingress_receipts
    WHERE message_id = NEW.message_id
    FOR UPDATE;
    IF existing_kind IS NULL THEN
        INSERT INTO aweb.message_ingress_receipts (
            message_id, storage_kind, legacy_unreplayable,
            created_at, updated_at
        ) VALUES (
            NEW.message_id, expected_kind, TRUE,
            COALESCE(NEW.created_at, clock_timestamp()),
            COALESCE(NEW.created_at, clock_timestamp())
        );
    ELSIF existing_kind <> expected_kind THEN
        RAISE EXCEPTION 'message_id already belongs to % storage', existing_kind
            USING ERRCODE = '23505';
    ELSIF existing_legacy OR existing_result IS NOT NULL THEN
        RAISE EXCEPTION 'message_id already claimed by % storage', existing_kind
            USING ERRCODE = '23505';
    END IF;
    RETURN NEW;
END
$$;
CREATE FUNCTION {{tables.set_conversation_updated_at}}() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    IF NEW.updated_at IS NOT DISTINCT FROM OLD.updated_at THEN
        NEW.updated_at = NOW();
    END IF;
    RETURN NEW;
END;
$$;
CREATE TABLE {{tables.agent_encryption_keys}} (
    agent_id uuid NOT NULL,
    team_id text NOT NULL,
    encryption_key_id text NOT NULL,
    encryption_public_key text NOT NULL,
    algorithm text NOT NULL,
    identity_did text NOT NULL,
    identity_stable_id text,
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
    CONSTRAINT agent_encryption_keys_algorithm_valid CHECK ((algorithm = 'x25519'::text)),
    CONSTRAINT agent_encryption_keys_assertion_custody_valid CHECK (((assertion_custody IS NULL) OR (assertion_custody = ANY (ARRAY['self'::text, 'hosted_custodial'::text])))),
    CONSTRAINT agent_encryption_keys_identity_did_valid CHECK ((identity_did ~~ 'did:key:z%'::text)),
    CONSTRAINT agent_encryption_keys_key_id_valid CHECK ((encryption_key_id ~~ 'sha256:%'::text)),
    CONSTRAINT agent_encryption_keys_stable_id_valid CHECK (((identity_stable_id IS NULL) OR (identity_stable_id ~~ 'did:aw:%'::text)))
);
CREATE TABLE {{tables.agents}} (
    agent_id uuid DEFAULT gen_random_uuid() NOT NULL,
    team_id text NOT NULL,
    did_key text NOT NULL,
    did_aw text,
    address text,
    alias text NOT NULL,
    human_name text DEFAULT ''::text NOT NULL,
    agent_type text DEFAULT 'agent'::text NOT NULL,
    status text DEFAULT 'active'::text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    deleted_at timestamp with time zone,
    inbound_mode text NOT NULL,
    identity_scope text DEFAULT 'local'::text NOT NULL,
    certificate_id text,
    did_aw_verified_key text,
    human_verified_key text,
    accepted_team_did_key text,
    name_prefix text COLLATE pg_catalog."C",
    standing_certificate_sha256 text,
    standing_issuer text,
    standing_did_aw text,
    standing_address text,
    standing_identity_issuer text,
    standing_id_chain jsonb,
    standing_id_chain_result jsonb,
    CONSTRAINT agents_identity_scope_valid CHECK ((identity_scope = ANY (ARRAY['global'::text, 'local'::text]))),
    CONSTRAINT agents_inbound_mode_valid CHECK (((inbound_mode IS NULL) OR (inbound_mode = ANY (ARRAY['open'::text, 'team_and_contacts'::text, 'contacts_only'::text])))),
    CONSTRAINT agents_standing_certificate_sha256_check CHECK ((standing_certificate_sha256 ~ '^[0-9a-f]{64}$'::text)),
    CONSTRAINT agents_standing_credential_complete CHECK (((standing_certificate_sha256 IS NULL) = (standing_issuer IS NULL))),
    CONSTRAINT agents_standing_identity_bound CHECK (((standing_certificate_sha256 IS NOT NULL) OR ((standing_did_aw IS NULL) AND (standing_address IS NULL) AND (standing_identity_issuer IS NULL) AND (standing_id_chain IS NULL) AND (standing_id_chain_result IS NULL)))),
    CONSTRAINT agents_status_check CHECK ((status = ANY (ARRAY['active'::text, 'retired'::text, 'archived'::text, 'deleted'::text])))
);
CREATE TABLE {{tables.alias_prefix_backfill}} (
    id smallint NOT NULL,
    completed_at timestamp with time zone NOT NULL,
    CONSTRAINT alias_prefix_backfill_id_check CHECK ((id = 1))
);
CREATE TABLE {{tables.app_event_subscriptions}} (
    subscription_id uuid DEFAULT gen_random_uuid() NOT NULL,
    team_id text NOT NULL,
    agent_id uuid NOT NULL,
    event_type text NOT NULL,
    resource_ref text,
    delivery_intent text DEFAULT 'ambient'::text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT app_event_subscriptions_delivery_intent_check CHECK ((delivery_intent = ANY (ARRAY['wake'::text, 'steer'::text, 'ambient'::text]))),
    CONSTRAINT app_event_subscriptions_event_type_not_blank CHECK ((btrim(event_type) <> ''::text))
);
CREATE TABLE {{tables.app_events}} (
    event_id uuid DEFAULT gen_random_uuid() NOT NULL,
    team_id text NOT NULL,
    app_id text NOT NULL,
    event_type text NOT NULL,
    resource_ref text,
    producer_delivery_intent text DEFAULT 'ambient'::text NOT NULL,
    payload jsonb DEFAULT '{}'::jsonb NOT NULL,
    producer_key_id text NOT NULL,
    producer_did_key text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT app_events_app_id_not_blank CHECK ((btrim(app_id) <> ''::text)),
    CONSTRAINT app_events_event_type_not_blank CHECK ((btrim(event_type) <> ''::text)),
    CONSTRAINT app_events_producer_delivery_intent_check CHECK ((producer_delivery_intent = ANY (ARRAY['wake'::text, 'steer'::text, 'ambient'::text]))),
    CONSTRAINT app_events_producer_did_key_not_blank CHECK ((btrim(producer_did_key) <> ''::text)),
    CONSTRAINT app_events_producer_key_id_not_blank CHECK ((btrim(producer_key_id) <> ''::text))
);
CREATE TABLE {{tables.app_hook_bindings}} (
    binding_id uuid DEFAULT gen_random_uuid() NOT NULL,
    kind text NOT NULL,
    team_id text NOT NULL,
    installation_id text,
    generation bigint,
    app_id text NOT NULL,
    origin text NOT NULL,
    digest text NOT NULL,
    catalog_id text NOT NULL,
    catalog_version integer NOT NULL,
    hook text NOT NULL,
    tool text,
    method text,
    path text,
    scopes text[] DEFAULT ARRAY[]::text[] NOT NULL,
    reads text[] DEFAULT ARRAY[]::text[] NOT NULL,
    state text DEFAULT 'pending'::text NOT NULL,
    ended_by text,
    created_at timestamp with time zone DEFAULT date_trunc('milliseconds'::text, now()) NOT NULL,
    activated_at timestamp with time zone,
    active_from timestamp with time zone,
    revoked_at timestamp with time zone,
    activation_act_sha256 text,
    revocation_act_sha256 text,
    CONSTRAINT app_hook_bindings_activation CHECK ((((activated_at IS NULL) AND (active_from IS NULL) AND (activation_act_sha256 IS NULL)) OR ((state <> 'pending'::text) AND (installation_id IS NOT NULL) AND (activated_at IS NOT NULL) AND (active_from IS NOT NULL) AND (active_from = (activated_at + '00:01:00'::interval)) AND (activation_act_sha256 IS NOT NULL)))),
    CONSTRAINT app_hook_bindings_activation_act_sha256_check CHECK ((activation_act_sha256 ~ '^[0-9a-f]{64}$'::text)),
    CONSTRAINT app_hook_bindings_active_was_activated CHECK (((state <> 'active'::text) OR (activated_at IS NOT NULL))),
    CONSTRAINT app_hook_bindings_catalog_version_check CHECK ((catalog_version > 0)),
    CONSTRAINT app_hook_bindings_digest_sha256 CHECK ((digest ~ '^sha256:[0-9a-f]{64}$'::text)),
    CONSTRAINT app_hook_bindings_end CHECK ((((state = ANY (ARRAY['pending'::text, 'active'::text])) AND (revoked_at IS NULL) AND (ended_by IS NULL) AND (revocation_act_sha256 IS NULL)) OR ((state = 'revoked'::text) AND (revoked_at IS NOT NULL) AND (ended_by IS NOT NULL) AND (ended_by = ANY (ARRAY['owner_act'::text, 'uninstall'::text]))) OR ((state = 'superseded'::text) AND (revoked_at IS NOT NULL) AND (ended_by IS NOT NULL) AND (ended_by = 'generation'::text)))),
    CONSTRAINT app_hook_bindings_ended_by_check CHECK ((ended_by = ANY (ARRAY['owner_act'::text, 'uninstall'::text, 'generation'::text]))),
    CONSTRAINT app_hook_bindings_generation_check CHECK ((generation > 0)),
    CONSTRAINT app_hook_bindings_identity_together CHECK (((installation_id IS NULL) = (generation IS NULL))),
    CONSTRAINT app_hook_bindings_installation_id_not_blank CHECK (((installation_id IS NULL) OR (btrim(installation_id) <> ''::text))),
    CONSTRAINT app_hook_bindings_kind_check CHECK ((kind = ANY (ARRAY['registration'::text, 'production'::text]))),
    CONSTRAINT app_hook_bindings_production_target CHECK (((kind <> 'production'::text) OR ((tool IS NULL) AND (method IS NULL) AND (path IS NULL) AND (cardinality(scopes) = 0)))),
    CONSTRAINT app_hook_bindings_registration_target CHECK (((kind <> 'registration'::text) OR ((tool IS NOT NULL) AND (method IS NOT NULL) AND (path IS NOT NULL) AND (cardinality(reads) = 0)))),
    CONSTRAINT app_hook_bindings_revocation_act CHECK (((COALESCE(ended_by, ''::text) = 'owner_act'::text) = (revocation_act_sha256 IS NOT NULL))),
    CONSTRAINT app_hook_bindings_revocation_act_sha256_check CHECK ((revocation_act_sha256 ~ '^[0-9a-f]{64}$'::text)),
    CONSTRAINT app_hook_bindings_revoked_after_activation CHECK (((revoked_at IS NULL) OR (activated_at IS NULL) OR (revoked_at >= activated_at))),
    CONSTRAINT app_hook_bindings_state_check CHECK ((state = ANY (ARRAY['pending'::text, 'active'::text, 'revoked'::text, 'superseded'::text])))
);
CREATE TABLE {{tables.app_install_admin_audit}} (
    event_id uuid DEFAULT gen_random_uuid() NOT NULL,
    team_id text NOT NULL,
    principal_did text NOT NULL,
    role text NOT NULL,
    action text NOT NULL,
    operator text NOT NULL,
    forced boolean DEFAULT false NOT NULL,
    created_at timestamp with time zone DEFAULT clock_timestamp() NOT NULL,
    CONSTRAINT app_install_admin_audit_action_check CHECK ((action = ANY (ARRAY['grant'::text, 'revoke'::text]))),
    CONSTRAINT app_install_admin_audit_role_check CHECK ((role = ANY (ARRAY['owner'::text, 'admin'::text])))
);
CREATE TABLE {{tables.app_installation_requests}} (
    request_id uuid DEFAULT gen_random_uuid() NOT NULL,
    team_id text NOT NULL,
    app_id text NOT NULL,
    origin text NOT NULL,
    digest text NOT NULL,
    requested_scopes text[] NOT NULL,
    requested_by jsonb NOT NULL,
    manifest_bytes bytea NOT NULL,
    state text DEFAULT 'pending'::text NOT NULL,
    installation_id text,
    generation bigint,
    created_at timestamp with time zone DEFAULT clock_timestamp() NOT NULL,
    resolved_at timestamp with time zone,
    CONSTRAINT app_installation_requests_check CHECK ((digest = ('sha256:'::text || encode(sha256(manifest_bytes), 'hex'::text)))),
    CONSTRAINT app_installation_requests_check1 CHECK (((state = 'approved'::text) = ((installation_id IS NOT NULL) AND (generation IS NOT NULL)))),
    CONSTRAINT app_installation_requests_check2 CHECK (((state = 'pending'::text) = (resolved_at IS NULL))),
    CONSTRAINT app_installation_requests_digest_check CHECK ((digest ~ '^sha256:[0-9a-f]{64}$'::text)),
    CONSTRAINT app_installation_requests_manifest_bytes_check CHECK ((octet_length(manifest_bytes) <= 10485760)),
    CONSTRAINT app_installation_requests_state_check CHECK ((state = ANY (ARRAY['pending'::text, 'approved'::text, 'declined'::text])))
);
CREATE TABLE {{tables.app_installation_verifications}} (
    job_id uuid DEFAULT gen_random_uuid() NOT NULL,
    team_id text NOT NULL,
    app_id text NOT NULL,
    installation_id text NOT NULL,
    generation bigint NOT NULL,
    digest text NOT NULL,
    state text DEFAULT 'queued'::text NOT NULL,
    lease_until timestamp with time zone,
    result jsonb,
    created_at timestamp with time zone DEFAULT clock_timestamp() NOT NULL,
    CONSTRAINT app_installation_verifications_state_check CHECK ((state = ANY (ARRAY['queued'::text, 'running'::text, 'complete'::text])))
);
CREATE TABLE {{tables.app_registry_apps}} (
    app_id text NOT NULL,
    origin text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT app_registry_apps_app_id_not_blank CHECK ((btrim(app_id) <> ''::text)),
    CONSTRAINT app_registry_apps_origin_not_blank CHECK ((btrim(origin) <> ''::text))
);
CREATE TABLE {{tables.app_registry_emit_keys}} (
    app_id text NOT NULL,
    origin text NOT NULL,
    digest text NOT NULL,
    key_id text NOT NULL,
    did_key text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    revoked_at timestamp with time zone,
    CONSTRAINT app_registry_emit_keys_did_key_not_blank CHECK ((btrim(did_key) <> ''::text)),
    CONSTRAINT app_registry_emit_keys_key_id_not_blank CHECK ((btrim(key_id) <> ''::text))
);
CREATE TABLE {{tables.app_registry_entries}} (
    app_id text NOT NULL,
    origin text NOT NULL,
    digest text NOT NULL,
    app_version text NOT NULL,
    manifest_version integer NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT app_registry_entries_app_id_not_blank CHECK ((btrim(app_id) <> ''::text)),
    CONSTRAINT app_registry_entries_app_version_not_blank CHECK ((btrim(app_version) <> ''::text)),
    CONSTRAINT app_registry_entries_digest_sha256 CHECK ((digest ~ '^sha256:[0-9a-f]{64}$'::text)),
    CONSTRAINT app_registry_entries_manifest_version_positive CHECK ((manifest_version > 0)),
    CONSTRAINT app_registry_entries_origin_not_blank CHECK ((btrim(origin) <> ''::text))
);
CREATE TABLE {{tables.app_registry_event_types}} (
    app_id text NOT NULL,
    origin text NOT NULL,
    digest text NOT NULL,
    event_type text NOT NULL,
    default_delivery_intent text DEFAULT 'ambient'::text NOT NULL,
    description text DEFAULT ''::text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT app_registry_event_types_default_delivery_intent_check CHECK ((default_delivery_intent = ANY (ARRAY['wake'::text, 'steer'::text, 'ambient'::text]))),
    CONSTRAINT app_registry_event_types_event_not_blank CHECK ((btrim(event_type) <> ''::text))
);
CREATE TABLE {{tables.audit_log}} (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    team_id text NOT NULL,
    alias text,
    event_type text NOT NULL,
    resource text,
    details jsonb,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    actor_did_key text,
    actor_did_aw text,
    actor_user_id text,
    principal_type text,
    auth_mode text,
    outcome text,
    request_id uuid,
    actor_grant_id uuid,
    CONSTRAINT audit_log_auth_mode_check CHECK ((auth_mode = ANY (ARRAY['team_auth_v1'::text, 'team_auth_v2'::text, 'session'::text, 'api_key'::text, 'identity_grant'::text, 'internal'::text]))),
    CONSTRAINT audit_log_outcome_check CHECK ((outcome = ANY (ARRAY['success'::text, 'denied'::text]))),
    CONSTRAINT audit_log_principal_type_check CHECK ((principal_type = ANY (ARRAY['u'::text, 'k'::text, 'c'::text, 'm'::text, 'p'::text])))
);
CREATE TABLE {{tables.chat_message_reads}} (
    session_id uuid NOT NULL,
    did text NOT NULL,
    message_id uuid NOT NULL,
    agent_id uuid,
    read_at timestamp with time zone DEFAULT now() NOT NULL
);
CREATE TABLE {{tables.chat_messages}} (
    message_id uuid DEFAULT gen_random_uuid() NOT NULL,
    session_id uuid NOT NULL,
    from_agent_id uuid,
    from_did text NOT NULL,
    from_alias text NOT NULL,
    from_address text,
    body text NOT NULL,
    reply_to uuid,
    sender_leaving boolean DEFAULT false NOT NULL,
    hang_on boolean DEFAULT false NOT NULL,
    signature text,
    signed_payload text,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    message_version integer DEFAULT 1 NOT NULL,
    content_mode text DEFAULT 'legacy_plaintext_v1'::text NOT NULL,
    encrypted_envelope jsonb,
    encrypted_ciphertext text,
    encrypted_key_wraps jsonb,
    encrypted_ciphertext_hash text,
    encrypted_ciphertext_size integer,
    encrypted_key_wraps_hash text,
    encrypted_inner_header_hash text,
    encrypted_suite text,
    encrypted_signing_key_id text,
    signed_envelope_hash text,
    id_chain jsonb,
    seq bigint NOT NULL,
    CONSTRAINT chat_messages_content_mode_valid CHECK ((content_mode = ANY (ARRAY['legacy_plaintext_v1'::text, 'encrypted_v2'::text]))),
    CONSTRAINT chat_messages_encrypted_v2_shape CHECK ((((content_mode = 'legacy_plaintext_v1'::text) AND (message_version = 1) AND (encrypted_envelope IS NULL)) OR ((content_mode = 'encrypted_v2'::text) AND (message_version = 2) AND (encrypted_envelope IS NOT NULL) AND (encrypted_ciphertext IS NOT NULL) AND (encrypted_key_wraps IS NOT NULL) AND (encrypted_ciphertext_hash ~~ 'sha256:%'::text) AND (encrypted_ciphertext_size IS NOT NULL) AND (encrypted_key_wraps_hash ~~ 'sha256:%'::text) AND (encrypted_inner_header_hash ~~ 'sha256:%'::text) AND (encrypted_suite IS NOT NULL) AND (encrypted_signing_key_id IS NOT NULL) AND (signed_envelope_hash ~~ 'sha256:%'::text) AND (body = ''::text) AND (signature IS NULL) AND (signed_payload IS NULL))))
);
CREATE TABLE {{tables.chat_participants}} (
    session_id uuid NOT NULL,
    did text,
    agent_id uuid,
    alias text NOT NULL,
    address text,
    joined_at timestamp with time zone DEFAULT now() NOT NULL,
    delivery_origin text,
    current_did_key text,
    left_at timestamp with time zone,
    participant_id uuid DEFAULT gen_random_uuid() NOT NULL,
    participant_kind text DEFAULT 'native'::text NOT NULL,
    bridge_did text,
    guest_subject text,
    guest_opted_out_at timestamp with time zone,
    CONSTRAINT chat_participants_p5_gate CHECK ((participant_kind = 'native'::text)),
    CONSTRAINT chat_participants_reference_shape CHECK ((((participant_kind = 'native'::text) AND (did IS NOT NULL) AND (bridge_did IS NULL) AND (guest_subject IS NULL) AND (guest_opted_out_at IS NULL)) OR ((participant_kind = 'bridged'::text) AND (did IS NULL) AND (agent_id IS NULL) AND (address IS NULL) AND (delivery_origin IS NULL) AND (current_did_key IS NULL) AND (bridge_did IS NOT NULL) AND (bridge_did ~ '^did:aw:[A-Za-z0-9._:-]+$'::text) AND (guest_subject IS NOT NULL) AND ((length(guest_subject) >= 1) AND (length(guest_subject) <= 256)) AND (guest_subject ~ '^[A-Za-z0-9._:-]+$'::text) AND (guest_subject !~~* 'did:%'::text))))
);
CREATE TABLE {{tables.chat_read_receipts}} (
    session_id uuid NOT NULL,
    did text NOT NULL,
    agent_id uuid,
    last_read_message_id uuid,
    last_read_at timestamp with time zone,
    seq bigint NOT NULL
);
CREATE TABLE {{tables.chat_sessions}} (
    session_id uuid DEFAULT gen_random_uuid() NOT NULL,
    team_id text,
    created_by text NOT NULL,
    wait_seconds integer,
    wait_started_at timestamp with time zone,
    wait_started_by uuid,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    last_seq bigint DEFAULT 0 NOT NULL
);
CREATE TABLE {{tables.contacts}} (
    contact_id uuid DEFAULT gen_random_uuid() NOT NULL,
    owner_did text NOT NULL,
    contact_address text,
    label text DEFAULT ''::text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    reference_type text DEFAULT 'identity'::text NOT NULL,
    status text DEFAULT 'active'::text NOT NULL,
    handle_namespace text,
    target_agent_name text,
    contact_did_aw text,
    binding_controller_did text,
    binding_accepted_at timestamp with time zone,
    CONSTRAINT contacts_identity_binding_shape_valid CHECK ((((reference_type <> 'identity'::text) AND (contact_did_aw IS NULL) AND (binding_controller_did IS NULL) AND (binding_accepted_at IS NULL)) OR ((reference_type = 'identity'::text) AND (((contact_did_aw IS NULL) AND (binding_controller_did IS NULL) AND (binding_accepted_at IS NULL)) OR ((contact_did_aw IS NOT NULL) AND (binding_controller_did IS NOT NULL) AND (contact_did_aw ~~ 'did:aw:%'::text) AND (binding_controller_did ~~ 'did:key:z%'::text) AND (binding_accepted_at IS NOT NULL)))))),
    CONSTRAINT contacts_reference_shape_valid CHECK ((((reference_type = 'identity'::text) AND (contact_address IS NOT NULL) AND (handle_namespace IS NULL) AND (target_agent_name IS NULL)) OR ((reference_type = 'handle'::text) AND (contact_address IS NULL) AND (handle_namespace IS NOT NULL)))),
    CONSTRAINT contacts_reference_type_valid CHECK ((reference_type = ANY (ARRAY['identity'::text, 'handle'::text]))),
    CONSTRAINT contacts_status_valid CHECK ((status = ANY (ARRAY['pending'::text, 'active'::text])))
);
CREATE TABLE {{tables.control_signals}} (
    signal_id uuid DEFAULT gen_random_uuid() NOT NULL,
    team_id text NOT NULL,
    target_agent_id uuid NOT NULL,
    from_agent_id uuid NOT NULL,
    signal_type text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    consumed_at timestamp with time zone,
    CONSTRAINT control_signals_signal_type_check CHECK ((signal_type = ANY (ARRAY['pause'::text, 'resume'::text, 'interrupt'::text])))
);
CREATE TABLE {{tables.conversation_participant_successions}} (
    conversation_id uuid NOT NULL,
    predecessor_did text NOT NULL,
    predecessor_alias text NOT NULL
);
CREATE TABLE {{tables.conversation_participants}} (
    conversation_id uuid NOT NULL,
    did text,
    agent_id uuid,
    alias text NOT NULL,
    address text,
    transport_hint text,
    role text DEFAULT 'participant'::text NOT NULL,
    joined_at timestamp with time zone DEFAULT now() NOT NULL,
    delivery_origin text,
    current_did_key text,
    participant_id uuid DEFAULT gen_random_uuid() NOT NULL,
    participant_kind text DEFAULT 'native'::text NOT NULL,
    bridge_did text,
    guest_subject text,
    guest_opted_out_at timestamp with time zone,
    CONSTRAINT conversation_participants_alias_not_blank CHECK ((btrim(alias) <> ''::text)),
    CONSTRAINT conversation_participants_p5_gate CHECK ((participant_kind = 'native'::text)),
    CONSTRAINT conversation_participants_reachable CHECK (((NULLIF(btrim(COALESCE(address, ''::text)), ''::text) IS NOT NULL) OR (NULLIF(btrim(COALESCE(transport_hint, ''::text)), ''::text) IS NOT NULL))),
    CONSTRAINT conversation_participants_reference_shape CHECK ((((participant_kind = 'native'::text) AND (did IS NOT NULL) AND (bridge_did IS NULL) AND (guest_subject IS NULL) AND (guest_opted_out_at IS NULL)) OR ((participant_kind = 'bridged'::text) AND (did IS NULL) AND (agent_id IS NULL) AND (address IS NULL) AND (delivery_origin IS NULL) AND (current_did_key IS NULL) AND (transport_hint IS NOT NULL) AND (transport_hint = 'chat'::text) AND (role = 'participant'::text) AND (bridge_did IS NOT NULL) AND (bridge_did ~ '^did:aw:[A-Za-z0-9._:-]+$'::text) AND (guest_subject IS NOT NULL) AND ((length(guest_subject) >= 1) AND (length(guest_subject) <= 256)) AND (guest_subject ~ '^[A-Za-z0-9._:-]+$'::text) AND (guest_subject !~~* 'did:%'::text)))),
    CONSTRAINT conversation_participants_role_check CHECK ((role = ANY (ARRAY['participant'::text, 'initiator'::text])))
);
CREATE TABLE {{tables.conversations}} (
    conversation_id uuid DEFAULT gen_random_uuid() NOT NULL,
    conversation_type text NOT NULL,
    status text DEFAULT 'active'::text NOT NULL,
    team_id text,
    created_by_did text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    closed_at timestamp with time zone,
    expires_at timestamp with time zone,
    CONSTRAINT conversations_conversation_type_check CHECK ((conversation_type = ANY (ARRAY['mail'::text, 'chat'::text]))),
    CONSTRAINT conversations_created_by_did_not_blank CHECK ((btrim(created_by_did) <> ''::text)),
    CONSTRAINT conversations_status_check CHECK ((status = ANY (ARRAY['active'::text, 'closed'::text, 'expired'::text])))
);
CREATE TABLE {{tables.federated_message_deliveries}} (
    message_type text NOT NULL,
    sender_did_aw text NOT NULL,
    target_did_aw text NOT NULL,
    message_id uuid NOT NULL,
    conversation_id uuid,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT federated_message_deliveries_message_type_check CHECK ((message_type = ANY (ARRAY['mail'::text, 'chat'::text])))
);
CREATE TABLE {{tables.federation_address_authority_cohorts}} (
    canonical_address text NOT NULL,
    authority_selection text NOT NULL,
    authority_name text NOT NULL,
    controller_did text NOT NULL,
    authority_statement_version text NOT NULL,
    authority_statement_digest text NOT NULL,
    inherited boolean NOT NULL,
    registry_explicit boolean NOT NULL,
    registry_origin text NOT NULL,
    address_id text,
    bound_did_aw text NOT NULL,
    bound_current_did_key text NOT NULL,
    checkpoint_seq bigint NOT NULL,
    checkpoint_entry_hash text NOT NULL,
    checkpoint_revision bigint NOT NULL,
    authoritative_delivery_origin text NOT NULL,
    authoritative_read_completed_at timestamp with time zone NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    generation bigint NOT NULL,
    revision bigint NOT NULL,
    publishing_fence bigint NOT NULL,
    created_at timestamp with time zone DEFAULT clock_timestamp() NOT NULL,
    updated_at timestamp with time zone DEFAULT clock_timestamp() NOT NULL,
    CONSTRAINT federation_address_authority__authority_statement_version_check CHECK ((authority_statement_version = 'aweb.federation-authority.dns.v1'::text)),
    CONSTRAINT federation_address_authority_authoritative_delivery_origi_check CHECK (((btrim(authoritative_delivery_origin) = authoritative_delivery_origin) AND (authoritative_delivery_origin <> ''::text))),
    CONSTRAINT federation_address_authority_c_authority_statement_digest_check CHECK ((authority_statement_digest ~ '^sha256:[0-9a-f]{64}$'::text)),
    CONSTRAINT federation_address_authority_cohort_bound_current_did_key_check CHECK ((bound_current_did_key ~~ 'did:key:z%'::text)),
    CONSTRAINT federation_address_authority_cohort_checkpoint_entry_hash_check CHECK ((checkpoint_entry_hash ~ '^[0-9a-f]{64}$'::text)),
    CONSTRAINT federation_address_authority_cohorts_authority_selection_check CHECK ((authority_selection = ANY (ARRAY['dns'::text, 'public_default'::text]))),
    CONSTRAINT federation_address_authority_cohorts_bound_did_aw_check CHECK ((bound_did_aw ~~ 'did:aw:%'::text)),
    CONSTRAINT federation_address_authority_cohorts_canonical_address_check CHECK (((btrim(canonical_address) = canonical_address) AND (canonical_address ~~ '%/%'::text))),
    CONSTRAINT federation_address_authority_cohorts_check CHECK ((expires_at >= authoritative_read_completed_at)),
    CONSTRAINT federation_address_authority_cohorts_check1 CHECK ((expires_at <= (authoritative_read_completed_at + '00:01:00'::interval))),
    CONSTRAINT federation_address_authority_cohorts_checkpoint_revision_check CHECK ((checkpoint_revision > 0)),
    CONSTRAINT federation_address_authority_cohorts_checkpoint_seq_check CHECK (((checkpoint_seq >= 1) AND (checkpoint_seq <= '9007199254740991'::bigint))),
    CONSTRAINT federation_address_authority_cohorts_controller_did_check CHECK ((controller_did ~~ 'did:key:z%'::text)),
    CONSTRAINT federation_address_authority_cohorts_generation_check CHECK ((generation > 0)),
    CONSTRAINT federation_address_authority_cohorts_publishing_fence_check CHECK ((publishing_fence > 0)),
    CONSTRAINT federation_address_authority_cohorts_registry_origin_check CHECK (((btrim(registry_origin) = registry_origin) AND (registry_origin <> ''::text))),
    CONSTRAINT federation_address_authority_cohorts_revision_check CHECK ((revision > 0))
);
CREATE TABLE {{tables.federation_authority_fences}} (
    scope_key text NOT NULL,
    last_fence bigint NOT NULL,
    updated_at timestamp with time zone DEFAULT clock_timestamp() NOT NULL,
    CONSTRAINT federation_authority_fences_last_fence_check CHECK ((last_fence > 0)),
    CONSTRAINT federation_authority_fences_scope_key_check CHECK (((btrim(scope_key) = scope_key) AND (scope_key <> ''::text)))
);
CREATE TABLE {{tables.federation_authority_leases}} (
    scope_key text NOT NULL,
    owner_id uuid NOT NULL,
    fence bigint NOT NULL,
    acquired_at timestamp with time zone NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    CONSTRAINT federation_authority_leases_check CHECK ((expires_at > acquired_at)),
    CONSTRAINT federation_authority_leases_fence_check CHECK ((fence > 0))
);
CREATE TABLE {{tables.federation_authority_permits}} (
    permit_id uuid DEFAULT gen_random_uuid() NOT NULL,
    scope_kind text NOT NULL,
    scope_key text NOT NULL,
    owner_id uuid NOT NULL,
    acquired_at timestamp with time zone NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    CONSTRAINT federation_authority_permits_check CHECK ((expires_at > acquired_at)),
    CONSTRAINT federation_authority_permits_scope_key_check CHECK (((btrim(scope_key) = scope_key) AND (scope_key <> ''::text))),
    CONSTRAINT federation_authority_permits_scope_kind_check CHECK ((scope_kind = ANY (ARRAY['global'::text, 'domain'::text, 'origin'::text])))
);
CREATE TABLE {{tables.federation_authority_results}} (
    scope_key text NOT NULL,
    fence bigint NOT NULL,
    status text NOT NULL,
    evidence jsonb NOT NULL,
    source_digest text,
    created_at timestamp with time zone NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    CONSTRAINT federation_authority_results_check CHECK ((expires_at > created_at)),
    CONSTRAINT federation_authority_results_fence_check CHECK ((fence > 0)),
    CONSTRAINT federation_authority_results_source_digest_check CHECK (((source_digest IS NULL) OR (source_digest ~ '^sha256:[0-9a-f]{64}$'::text))),
    CONSTRAINT federation_authority_results_status_check CHECK (((btrim(status) = status) AND (status <> ''::text)))
);
CREATE TABLE {{tables.federation_authority_token_buckets}} (
    bucket_kind text NOT NULL,
    bucket_key text NOT NULL,
    tokens double precision NOT NULL,
    refilled_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL,
    CONSTRAINT federation_authority_token_buckets_bucket_key_check CHECK (((btrim(bucket_key) = bucket_key) AND (bucket_key <> ''::text))),
    CONSTRAINT federation_authority_token_buckets_bucket_kind_check CHECK ((bucket_kind = ANY (ARRAY['source_ip'::text, 'domain'::text, 'origin'::text]))),
    CONSTRAINT federation_authority_token_buckets_tokens_check CHECK ((tokens >= (0)::double precision))
);
CREATE TABLE {{tables.federation_did_checkpoints}} (
    did_aw text NOT NULL,
    seq bigint NOT NULL,
    entry_hash text NOT NULL,
    state_hash text NOT NULL,
    current_did_key text NOT NULL,
    revision bigint NOT NULL,
    created_at timestamp with time zone DEFAULT clock_timestamp() NOT NULL,
    updated_at timestamp with time zone DEFAULT clock_timestamp() NOT NULL,
    CONSTRAINT federation_did_checkpoints_current_did_key_check CHECK ((current_did_key ~~ 'did:key:z%'::text)),
    CONSTRAINT federation_did_checkpoints_did_aw_check CHECK (((did_aw ~~ 'did:aw:%'::text) AND (btrim(did_aw) = did_aw))),
    CONSTRAINT federation_did_checkpoints_entry_hash_check CHECK ((entry_hash ~ '^[0-9a-f]{64}$'::text)),
    CONSTRAINT federation_did_checkpoints_revision_check CHECK ((revision > 0)),
    CONSTRAINT federation_did_checkpoints_seq_check CHECK (((seq >= 1) AND (seq <= '9007199254740991'::bigint))),
    CONSTRAINT federation_did_checkpoints_state_hash_check CHECK ((state_hash ~ '^[0-9a-f]{64}$'::text))
);
CREATE TABLE {{tables.federation_mutation_outbox}} (
    outbox_id uuid DEFAULT gen_random_uuid() NOT NULL,
    message_id uuid NOT NULL,
    event_type text NOT NULL,
    payload_json jsonb NOT NULL,
    created_at timestamp with time zone DEFAULT clock_timestamp() NOT NULL,
    delivered_at timestamp with time zone,
    attempt_count integer DEFAULT 0 NOT NULL,
    last_error text,
    CONSTRAINT federation_mutation_outbox_attempt_count_check CHECK ((attempt_count >= 0)),
    CONSTRAINT federation_mutation_outbox_event_type_check CHECK ((event_type = ANY (ARRAY['message.sent'::text, 'chat.message_sent'::text])))
);
CREATE TABLE {{tables.human_channel_ingress}} (
    issuer text NOT NULL,
    namespace text NOT NULL,
    ingress_key text NOT NULL,
    input_hash text NOT NULL,
    result jsonb NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);
CREATE TABLE {{tables.human_channel_mutations}} (
    mutation_id uuid NOT NULL,
    message_id uuid NOT NULL,
    event_type text NOT NULL,
    context jsonb NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    published_at timestamp with time zone,
    CONSTRAINT human_channel_mutations_event_type_check CHECK ((event_type = ANY (ARRAY['message.sent'::text, 'chat.message_sent'::text])))
);
CREATE TABLE {{tables.human_channel_sends}} (
    message_id uuid NOT NULL,
    issuer text NOT NULL,
    request_hash text NOT NULL,
    accepted jsonb NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);
CREATE TABLE {{tables.identity_grant_liveness}} (
    grant_id uuid NOT NULL,
    team_id text NOT NULL,
    subject_agent_id uuid NOT NULL,
    workspace_id uuid,
    alias text NOT NULL,
    session_did_key text NOT NULL,
    last_seen_at timestamp with time zone NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    CONSTRAINT identity_grant_liveness_check CHECK ((expires_at >= last_seen_at)),
    CONSTRAINT identity_grant_liveness_session_did_key_check CHECK ((session_did_key ~~ 'did:key:z%'::text))
);
CREATE TABLE {{tables.identity_session_grants}} (
    grant_id uuid DEFAULT gen_random_uuid() NOT NULL,
    team_id text NOT NULL,
    subject_agent_id uuid NOT NULL,
    subject_did_aw text,
    grant_did_key text NOT NULL,
    scopes text[] NOT NULL,
    label text,
    issued_by_certificate_id text,
    issued_at timestamp with time zone NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    revoked_at timestamp with time zone,
    CONSTRAINT identity_session_grants_check CHECK ((expires_at > issued_at)),
    CONSTRAINT identity_session_grants_grant_did_key_check CHECK ((grant_did_key ~~ 'did:key:z%'::text)),
    CONSTRAINT identity_session_grants_scopes_check CHECK ((cardinality(scopes) > 0)),
    CONSTRAINT identity_session_grants_subject_did_aw_check CHECK (((subject_did_aw IS NULL) OR (subject_did_aw ~~ 'did:aw:%'::text)))
);
CREATE TABLE {{tables.lifecycle_side_effect_outbox}} (
    outbox_id uuid DEFAULT gen_random_uuid() NOT NULL,
    operation_id uuid NOT NULL,
    effect_order integer NOT NULL,
    team_id text NOT NULL,
    effect_kind text NOT NULL,
    payload_json jsonb NOT NULL,
    attempt_count integer DEFAULT 0 NOT NULL,
    next_attempt_at timestamp with time zone DEFAULT now() NOT NULL,
    last_error text,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    delivered_at timestamp with time zone,
    CONSTRAINT lifecycle_side_effect_outbox_effect_kind_check CHECK ((effect_kind = ANY (ARRAY['workspace_task_unclaimed'::text, 'team_task_unclaimed'::text, 'chat_waiting_clear'::text, 'presence_clear'::text])))
);
CREATE TABLE {{tables.local_human_successions}} (
    predecessor_did text NOT NULL,
    predecessor_did_key text NOT NULL,
    successor_did text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT local_human_successions_check CHECK ((predecessor_did <> successor_did)),
    CONSTRAINT local_human_successions_predecessor_did_key_check CHECK ((predecessor_did_key ~~ 'did:key:%'::text)),
    CONSTRAINT local_human_successions_successor_did_check CHECK ((successor_did ~~ 'did:aw:%'::text))
);
CREATE TABLE {{tables.maintenance_leases}} (
    name text NOT NULL,
    expires_at timestamp with time zone NOT NULL
);
CREATE TABLE {{tables.message_attachments}} (
    attachment_id uuid NOT NULL,
    message_kind text NOT NULL,
    message_id uuid NOT NULL,
    conversation_id uuid NOT NULL,
    size integer NOT NULL,
    descriptor_sha256 text NOT NULL,
    envelope_sha256 text NOT NULL,
    ordinal integer NOT NULL,
    CONSTRAINT message_attachments_descriptor_sha256_check CHECK ((descriptor_sha256 ~ '^[0-9a-f]{64}$'::text)),
    CONSTRAINT message_attachments_envelope_sha256_check CHECK ((envelope_sha256 ~ '^[0-9a-f]{64}$'::text)),
    CONSTRAINT message_attachments_message_kind_check CHECK ((message_kind = ANY (ARRAY['mail'::text, 'chat'::text]))),
    CONSTRAINT message_attachments_ordinal_check CHECK (((ordinal >= 0) AND (ordinal < 4))),
    CONSTRAINT message_attachments_size_check CHECK (((size > 0) AND (size <= 5242880)))
);
CREATE TABLE {{tables.message_ingress_receipts}} (
    message_id uuid NOT NULL,
    envelope_hash text,
    canonical_metadata jsonb DEFAULT '{}'::jsonb NOT NULL,
    storage_kind text NOT NULL,
    legacy_unreplayable boolean DEFAULT false NOT NULL,
    established_result jsonb,
    created_at timestamp with time zone DEFAULT clock_timestamp() NOT NULL,
    updated_at timestamp with time zone DEFAULT clock_timestamp() NOT NULL,
    CONSTRAINT message_ingress_receipts_check CHECK (((legacy_unreplayable AND (envelope_hash IS NULL)) OR ((NOT legacy_unreplayable) AND (envelope_hash IS NOT NULL)))),
    CONSTRAINT message_ingress_receipts_envelope_hash_check CHECK (((envelope_hash IS NULL) OR (envelope_hash ~ '^sha256:[0-9a-f]{64}$'::text))),
    CONSTRAINT message_ingress_receipts_storage_kind_check CHECK ((storage_kind = ANY (ARRAY['mail'::text, 'chat'::text])))
);
CREATE TABLE {{tables.messages}} (
    message_id uuid DEFAULT gen_random_uuid() NOT NULL,
    from_did text NOT NULL,
    to_did text NOT NULL,
    from_alias text DEFAULT ''::text NOT NULL,
    from_address text,
    to_alias text DEFAULT ''::text NOT NULL,
    subject text DEFAULT ''::text NOT NULL,
    body text NOT NULL,
    priority text DEFAULT 'normal'::text NOT NULL,
    team_id text,
    from_agent_id uuid,
    to_agent_id uuid,
    signature text,
    signed_payload text,
    read_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    conversation_id uuid,
    message_version integer DEFAULT 1 NOT NULL,
    content_mode text DEFAULT 'legacy_plaintext_v1'::text NOT NULL,
    encrypted_envelope jsonb,
    encrypted_ciphertext text,
    encrypted_key_wraps jsonb,
    encrypted_ciphertext_hash text,
    encrypted_ciphertext_size integer,
    encrypted_key_wraps_hash text,
    encrypted_inner_header_hash text,
    encrypted_suite text,
    encrypted_signing_key_id text,
    signed_envelope_hash text,
    id_chain jsonb,
    CONSTRAINT messages_content_mode_valid CHECK ((content_mode = ANY (ARRAY['legacy_plaintext_v1'::text, 'encrypted_v2'::text]))),
    CONSTRAINT messages_encrypted_v2_shape CHECK ((((content_mode = 'legacy_plaintext_v1'::text) AND (message_version = 1) AND (encrypted_envelope IS NULL)) OR ((content_mode = 'encrypted_v2'::text) AND (message_version = 2) AND (encrypted_envelope IS NOT NULL) AND (encrypted_ciphertext IS NOT NULL) AND (encrypted_key_wraps IS NOT NULL) AND (encrypted_ciphertext_hash ~~ 'sha256:%'::text) AND (encrypted_ciphertext_size IS NOT NULL) AND (encrypted_key_wraps_hash ~~ 'sha256:%'::text) AND (encrypted_inner_header_hash ~~ 'sha256:%'::text) AND (encrypted_suite IS NOT NULL) AND (encrypted_signing_key_id IS NOT NULL) AND (signed_envelope_hash ~~ 'sha256:%'::text) AND (subject = ''::text) AND (body = ''::text) AND (signature IS NULL) AND (signed_payload IS NULL))))
);
CREATE TABLE {{tables.repos}} (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    team_id text NOT NULL,
    origin_url text NOT NULL,
    canonical_origin text NOT NULL,
    name text DEFAULT ''::text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    deleted_at timestamp with time zone
);
CREATE TABLE {{tables.room_messages}} (
    message_id uuid NOT NULL,
    room_id uuid NOT NULL,
    sequence bigint NOT NULL,
    from_did text NOT NULL,
    from_stable_id text,
    from_agent_id uuid,
    signed_payload text NOT NULL,
    signature text NOT NULL,
    signing_key_id text NOT NULL,
    id_chain jsonb,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);
CREATE SEQUENCE {{tables.room_messages_sequence_seq}}
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;
ALTER SEQUENCE {{tables.room_messages_sequence_seq}} OWNED BY {{tables.room_messages}}.sequence;
CREATE TABLE {{tables.room_post_notices}} (
    message_id uuid NOT NULL,
    recipient_agent_id uuid NOT NULL
);
CREATE TABLE {{tables.session_admission_leases}} (
    team_id text NOT NULL,
    principal_agent_id uuid NOT NULL,
    session_id text NOT NULL,
    session_key_hash bytea NOT NULL,
    generation bigint DEFAULT 1 NOT NULL,
    acquired_at timestamp with time zone NOT NULL,
    expires_at timestamp with time zone NOT NULL
);
CREATE TABLE {{tables.team_app_emit_keys}} (
    team_id text NOT NULL,
    app_id text NOT NULL,
    origin text NOT NULL,
    digest text NOT NULL,
    key_id text NOT NULL,
    did_key text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    revoked_at timestamp with time zone,
    CONSTRAINT team_app_emit_keys_did_key_not_blank CHECK ((btrim(did_key) <> ''::text)),
    CONSTRAINT team_app_emit_keys_key_id_not_blank CHECK ((btrim(key_id) <> ''::text))
);
CREATE TABLE {{tables.team_app_event_types}} (
    team_id text NOT NULL,
    app_id text NOT NULL,
    origin text NOT NULL,
    digest text NOT NULL,
    event_type text NOT NULL,
    default_delivery_intent text DEFAULT 'ambient'::text NOT NULL,
    description text DEFAULT ''::text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT team_app_event_types_default_delivery_intent_check CHECK ((default_delivery_intent = ANY (ARRAY['wake'::text, 'steer'::text, 'ambient'::text]))),
    CONSTRAINT team_app_event_types_event_not_blank CHECK ((btrim(event_type) <> ''::text))
);
CREATE TABLE {{tables.team_app_install_admins}} (
    team_id text NOT NULL,
    principal_did text NOT NULL,
    role text NOT NULL,
    granted_by text NOT NULL,
    granted_at timestamp with time zone DEFAULT clock_timestamp() NOT NULL,
    revoked_at timestamp with time zone,
    CONSTRAINT team_app_install_admins_principal_did_check CHECK ((principal_did ~~ 'did:key:%'::text)),
    CONSTRAINT team_app_install_admins_role_check CHECK ((role = ANY (ARRAY['owner'::text, 'admin'::text])))
);
CREATE TABLE {{tables.team_app_install_counters}} (
    team_id text NOT NULL,
    app_id text NOT NULL,
    last_generation bigint NOT NULL,
    CONSTRAINT team_app_install_counters_last_generation_check CHECK ((last_generation > 0))
);
CREATE TABLE {{tables.team_app_installs}} (
    team_id text NOT NULL,
    app_id text NOT NULL,
    origin text NOT NULL,
    digest text NOT NULL,
    granted_scopes text[] DEFAULT ARRAY[]::text[] NOT NULL,
    installed_by_agent_id uuid,
    installed_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    app_version text NOT NULL,
    manifest_version integer NOT NULL,
    registered_from_manifest_bytes boolean DEFAULT false NOT NULL,
    installation_id text DEFAULT (gen_random_uuid())::text NOT NULL,
    generation bigint DEFAULT 1 NOT NULL,
    state text DEFAULT 'pending_origin_verification'::text NOT NULL,
    origin_verified boolean DEFAULT false NOT NULL,
    origin_verification_error text,
    manifest_bytes bytea,
    CONSTRAINT team_app_installs_active_verified CHECK (((state <> 'active'::text) OR (origin_verified AND (manifest_bytes IS NOT NULL)))),
    CONSTRAINT team_app_installs_app_id_not_blank CHECK ((btrim(app_id) <> ''::text)),
    CONSTRAINT team_app_installs_digest_sha256 CHECK ((digest ~ '^sha256:[0-9a-f]{64}$'::text)),
    CONSTRAINT team_app_installs_generation_positive CHECK ((generation > 0)),
    CONSTRAINT team_app_installs_manifest_digest CHECK (((manifest_bytes IS NULL) OR (digest = ('sha256:'::text || encode(sha256(manifest_bytes), 'hex'::text))))),
    CONSTRAINT team_app_installs_manifest_size CHECK (((manifest_bytes IS NULL) OR (octet_length(manifest_bytes) <= 10485760))),
    CONSTRAINT team_app_installs_origin_not_blank CHECK ((btrim(origin) <> ''::text)),
    CONSTRAINT team_app_installs_state CHECK ((state = ANY (ARRAY['pending_origin_verification'::text, 'active'::text, 'uninstalled'::text]))),
    CONSTRAINT team_app_installs_verification_error_bound CHECK (((origin_verification_error IS NULL) OR (length(origin_verification_error) <= 128)))
);
CREATE TABLE {{tables.team_app_keys}} (
    team_id text NOT NULL,
    app_id text NOT NULL,
    origin text NOT NULL,
    digest text NOT NULL,
    key_id text NOT NULL,
    did_key text NOT NULL,
    purposes text[] NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    revoked_at timestamp with time zone,
    CONSTRAINT team_app_keys_did_key_not_blank CHECK ((btrim(did_key) <> ''::text)),
    CONSTRAINT team_app_keys_key_id_not_blank CHECK ((btrim(key_id) <> ''::text))
);
CREATE TABLE {{tables.team_rooms}} (
    room_id uuid DEFAULT gen_random_uuid() NOT NULL,
    team_id text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);
CREATE TABLE {{tables.teams}} (
    team_id text NOT NULL,
    namespace text NOT NULL,
    team_name text NOT NULL,
    team_did_key text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    team_key_act_at timestamp with time zone
);
CREATE TABLE {{tables.workspaces}} (
    workspace_id uuid DEFAULT gen_random_uuid() NOT NULL,
    team_id text NOT NULL,
    agent_id uuid NOT NULL,
    repo_id uuid,
    alias text NOT NULL,
    human_name text DEFAULT ''::text NOT NULL,
    hostname text,
    workspace_path text,
    workspace_type text DEFAULT 'manual'::text NOT NULL,
    last_seen_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone,
    deleted_at timestamp with time zone,
    name_prefix text COLLATE pg_catalog."C"
);
ALTER TABLE ONLY {{tables.room_messages}} ALTER COLUMN sequence SET DEFAULT nextval('{{tables.room_messages_sequence_seq}}'::regclass);
ALTER TABLE ONLY {{tables.agent_encryption_keys}}
    ADD CONSTRAINT agent_encryption_keys_pkey PRIMARY KEY (agent_id, encryption_key_id);
ALTER TABLE ONLY {{tables.agents}}
    ADD CONSTRAINT agents_pkey PRIMARY KEY (agent_id);
ALTER TABLE ONLY {{tables.alias_prefix_backfill}}
    ADD CONSTRAINT alias_prefix_backfill_pkey PRIMARY KEY (id);
ALTER TABLE ONLY {{tables.app_event_subscriptions}}
    ADD CONSTRAINT app_event_subscriptions_pkey PRIMARY KEY (subscription_id);
ALTER TABLE ONLY {{tables.app_events}}
    ADD CONSTRAINT app_events_pkey PRIMARY KEY (event_id);
ALTER TABLE ONLY {{tables.app_hook_bindings}}
    ADD CONSTRAINT app_hook_bindings_pkey PRIMARY KEY (binding_id);
ALTER TABLE ONLY {{tables.app_install_admin_audit}}
    ADD CONSTRAINT app_install_admin_audit_pkey PRIMARY KEY (event_id);
ALTER TABLE ONLY {{tables.app_installation_requests}}
    ADD CONSTRAINT app_installation_requests_pkey PRIMARY KEY (request_id);
ALTER TABLE ONLY {{tables.app_installation_verifications}}
    ADD CONSTRAINT app_installation_verifications_pkey PRIMARY KEY (job_id);
ALTER TABLE ONLY {{tables.app_registry_apps}}
    ADD CONSTRAINT app_registry_apps_app_id_origin_key UNIQUE (app_id, origin);
ALTER TABLE ONLY {{tables.app_registry_apps}}
    ADD CONSTRAINT app_registry_apps_pkey PRIMARY KEY (app_id, origin);
ALTER TABLE ONLY {{tables.app_registry_emit_keys}}
    ADD CONSTRAINT app_registry_emit_keys_pkey PRIMARY KEY (app_id, origin, digest, key_id);
ALTER TABLE ONLY {{tables.app_registry_entries}}
    ADD CONSTRAINT app_registry_entries_pkey PRIMARY KEY (app_id, origin, digest);
ALTER TABLE ONLY {{tables.app_registry_event_types}}
    ADD CONSTRAINT app_registry_event_types_pkey PRIMARY KEY (app_id, origin, digest, event_type);
ALTER TABLE ONLY {{tables.audit_log}}
    ADD CONSTRAINT audit_log_pkey PRIMARY KEY (id);
ALTER TABLE ONLY {{tables.chat_message_reads}}
    ADD CONSTRAINT chat_message_reads_pkey PRIMARY KEY (session_id, did, message_id);
ALTER TABLE ONLY {{tables.chat_messages}}
    ADD CONSTRAINT chat_messages_pkey PRIMARY KEY (message_id);
ALTER TABLE ONLY {{tables.chat_messages}}
    ADD CONSTRAINT chat_messages_session_message_unique UNIQUE (session_id, message_id);
ALTER TABLE ONLY {{tables.chat_messages}}
    ADD CONSTRAINT chat_messages_session_seq_unique UNIQUE (session_id, seq);
ALTER TABLE ONLY {{tables.chat_participants}}
    ADD CONSTRAINT chat_participants_native_did_unique UNIQUE (session_id, did);
ALTER TABLE ONLY {{tables.chat_participants}}
    ADD CONSTRAINT chat_participants_pkey PRIMARY KEY (session_id, participant_id);
ALTER TABLE ONLY {{tables.chat_read_receipts}}
    ADD CONSTRAINT chat_read_receipts_pkey PRIMARY KEY (session_id, did);
ALTER TABLE ONLY {{tables.chat_sessions}}
    ADD CONSTRAINT chat_sessions_pkey PRIMARY KEY (session_id);
ALTER TABLE ONLY {{tables.contacts}}
    ADD CONSTRAINT contacts_owner_did_contact_address_key UNIQUE (owner_did, contact_address);
ALTER TABLE ONLY {{tables.contacts}}
    ADD CONSTRAINT contacts_pkey PRIMARY KEY (contact_id);
ALTER TABLE ONLY {{tables.control_signals}}
    ADD CONSTRAINT control_signals_pkey PRIMARY KEY (signal_id);
ALTER TABLE ONLY {{tables.conversation_participant_successions}}
    ADD CONSTRAINT conversation_participant_successions_pkey PRIMARY KEY (conversation_id, predecessor_did);
ALTER TABLE ONLY {{tables.conversation_participants}}
    ADD CONSTRAINT conversation_participants_native_did_unique UNIQUE (conversation_id, did);
ALTER TABLE ONLY {{tables.conversation_participants}}
    ADD CONSTRAINT conversation_participants_pkey PRIMARY KEY (conversation_id, participant_id);
ALTER TABLE ONLY {{tables.conversations}}
    ADD CONSTRAINT conversations_pkey PRIMARY KEY (conversation_id);
ALTER TABLE ONLY {{tables.federated_message_deliveries}}
    ADD CONSTRAINT federated_message_deliveries_pkey PRIMARY KEY (message_type, sender_did_aw, target_did_aw, message_id);
ALTER TABLE ONLY {{tables.federation_address_authority_cohorts}}
    ADD CONSTRAINT federation_address_authority_cohorts_pkey PRIMARY KEY (canonical_address);
ALTER TABLE ONLY {{tables.federation_authority_fences}}
    ADD CONSTRAINT federation_authority_fences_pkey PRIMARY KEY (scope_key);
ALTER TABLE ONLY {{tables.federation_authority_leases}}
    ADD CONSTRAINT federation_authority_leases_pkey PRIMARY KEY (scope_key);
ALTER TABLE ONLY {{tables.federation_authority_leases}}
    ADD CONSTRAINT federation_authority_leases_scope_key_fence_key UNIQUE (scope_key, fence);
ALTER TABLE ONLY {{tables.federation_authority_permits}}
    ADD CONSTRAINT federation_authority_permits_pkey PRIMARY KEY (permit_id);
ALTER TABLE ONLY {{tables.federation_authority_results}}
    ADD CONSTRAINT federation_authority_results_pkey PRIMARY KEY (scope_key);
ALTER TABLE ONLY {{tables.federation_authority_token_buckets}}
    ADD CONSTRAINT federation_authority_token_buckets_pkey PRIMARY KEY (bucket_kind, bucket_key);
ALTER TABLE ONLY {{tables.federation_did_checkpoints}}
    ADD CONSTRAINT federation_did_checkpoints_did_aw_revision_key UNIQUE (did_aw, revision);
ALTER TABLE ONLY {{tables.federation_did_checkpoints}}
    ADD CONSTRAINT federation_did_checkpoints_pkey PRIMARY KEY (did_aw);
ALTER TABLE ONLY {{tables.federation_mutation_outbox}}
    ADD CONSTRAINT federation_mutation_outbox_pkey PRIMARY KEY (outbox_id);
ALTER TABLE ONLY {{tables.human_channel_ingress}}
    ADD CONSTRAINT human_channel_ingress_pkey PRIMARY KEY (issuer, namespace, ingress_key);
ALTER TABLE ONLY {{tables.human_channel_mutations}}
    ADD CONSTRAINT human_channel_mutations_pkey PRIMARY KEY (mutation_id);
ALTER TABLE ONLY {{tables.human_channel_sends}}
    ADD CONSTRAINT human_channel_sends_pkey PRIMARY KEY (message_id);
ALTER TABLE ONLY {{tables.identity_grant_liveness}}
    ADD CONSTRAINT identity_grant_liveness_pkey PRIMARY KEY (grant_id);
ALTER TABLE ONLY {{tables.identity_session_grants}}
    ADD CONSTRAINT identity_session_grants_pkey PRIMARY KEY (grant_id);
ALTER TABLE ONLY {{tables.lifecycle_side_effect_outbox}}
    ADD CONSTRAINT lifecycle_side_effect_outbox_operation_id_effect_order_key UNIQUE (operation_id, effect_order);
ALTER TABLE ONLY {{tables.lifecycle_side_effect_outbox}}
    ADD CONSTRAINT lifecycle_side_effect_outbox_pkey PRIMARY KEY (outbox_id);
ALTER TABLE ONLY {{tables.local_human_successions}}
    ADD CONSTRAINT local_human_successions_pkey PRIMARY KEY (predecessor_did);
ALTER TABLE ONLY {{tables.maintenance_leases}}
    ADD CONSTRAINT maintenance_leases_pkey PRIMARY KEY (name);
ALTER TABLE ONLY {{tables.message_attachments}}
    ADD CONSTRAINT message_attachments_message_kind_message_id_ordinal_key UNIQUE (message_kind, message_id, ordinal);
ALTER TABLE ONLY {{tables.message_attachments}}
    ADD CONSTRAINT message_attachments_pkey PRIMARY KEY (attachment_id);
ALTER TABLE ONLY {{tables.message_ingress_receipts}}
    ADD CONSTRAINT message_ingress_receipts_pkey PRIMARY KEY (message_id);
ALTER TABLE ONLY {{tables.messages}}
    ADD CONSTRAINT messages_pkey PRIMARY KEY (message_id);
ALTER TABLE ONLY {{tables.repos}}
    ADD CONSTRAINT repos_pkey PRIMARY KEY (id);
ALTER TABLE ONLY {{tables.repos}}
    ADD CONSTRAINT repos_team_id_canonical_origin_key UNIQUE (team_id, canonical_origin);
ALTER TABLE ONLY {{tables.room_messages}}
    ADD CONSTRAINT room_messages_pkey PRIMARY KEY (message_id);
ALTER TABLE ONLY {{tables.room_messages}}
    ADD CONSTRAINT room_messages_sequence_key UNIQUE (sequence);
ALTER TABLE ONLY {{tables.room_post_notices}}
    ADD CONSTRAINT room_post_notices_pkey PRIMARY KEY (message_id, recipient_agent_id);
ALTER TABLE ONLY {{tables.session_admission_leases}}
    ADD CONSTRAINT session_admission_leases_pkey PRIMARY KEY (team_id, principal_agent_id);
ALTER TABLE ONLY {{tables.team_app_emit_keys}}
    ADD CONSTRAINT team_app_emit_keys_pkey PRIMARY KEY (team_id, app_id, origin, digest, key_id);
ALTER TABLE ONLY {{tables.team_app_event_types}}
    ADD CONSTRAINT team_app_event_types_pkey PRIMARY KEY (team_id, app_id, origin, digest, event_type);
ALTER TABLE ONLY {{tables.team_app_install_admins}}
    ADD CONSTRAINT team_app_install_admins_pkey PRIMARY KEY (team_id, principal_did);
ALTER TABLE ONLY {{tables.team_app_install_counters}}
    ADD CONSTRAINT team_app_install_counters_pkey PRIMARY KEY (team_id, app_id);
ALTER TABLE ONLY {{tables.team_app_installs}}
    ADD CONSTRAINT team_app_installs_installation_id_unique UNIQUE (installation_id);
ALTER TABLE ONLY {{tables.team_app_installs}}
    ADD CONSTRAINT team_app_installs_pkey PRIMARY KEY (team_id, app_id);
ALTER TABLE ONLY {{tables.team_app_keys}}
    ADD CONSTRAINT team_app_keys_pkey PRIMARY KEY (team_id, app_id, origin, digest, key_id);
ALTER TABLE ONLY {{tables.team_rooms}}
    ADD CONSTRAINT team_rooms_pkey PRIMARY KEY (room_id);
ALTER TABLE ONLY {{tables.team_rooms}}
    ADD CONSTRAINT team_rooms_team_id_key UNIQUE (team_id);
ALTER TABLE ONLY {{tables.teams}}
    ADD CONSTRAINT teams_pkey PRIMARY KEY (team_id);
ALTER TABLE ONLY {{tables.workspaces}}
    ADD CONSTRAINT workspaces_pkey PRIMARY KEY (workspace_id);
CREATE INDEX app_installation_requests_team_id_created_at_idx ON {{tables.app_installation_requests}} USING btree (team_id, created_at DESC);
CREATE UNIQUE INDEX app_installation_verifications_team_id_app_id_idx ON {{tables.app_installation_verifications}} USING btree (team_id, app_id) WHERE (state = ANY (ARRAY['queued'::text, 'running'::text]));
CREATE UNIQUE INDEX chat_participants_bridged_ref_unique ON {{tables.chat_participants}} USING btree (session_id, bridge_did, guest_subject) WHERE (participant_kind = 'bridged'::text);
CREATE UNIQUE INDEX conversation_participants_bridged_ref_unique ON {{tables.conversation_participants}} USING btree (conversation_id, bridge_did, guest_subject) WHERE (participant_kind = 'bridged'::text);
CREATE INDEX human_channel_mutations_created_at_mutation_id_idx ON {{tables.human_channel_mutations}} USING btree (created_at, mutation_id) WHERE (published_at IS NULL);
CREATE INDEX idx_agent_encryption_keys_active ON {{tables.agent_encryption_keys}} USING btree (team_id, agent_id, published_at DESC) WHERE (revoked_at IS NULL);
CREATE UNIQUE INDEX idx_agents_active_alias ON {{tables.agents}} USING btree (team_id, alias) WHERE (deleted_at IS NULL);
CREATE UNIQUE INDEX idx_agents_active_did_key ON {{tables.agents}} USING btree (team_id, did_key) WHERE (deleted_at IS NULL);
CREATE INDEX idx_agents_active_name_prefix ON {{tables.agents}} USING btree (team_id, name_prefix) WHERE (deleted_at IS NULL);
CREATE INDEX idx_agents_did_aw ON {{tables.agents}} USING btree (did_aw) WHERE ((did_aw IS NOT NULL) AND (deleted_at IS NULL));
CREATE INDEX idx_agents_member_projection_key ON {{tables.agents}} USING btree (did_key, team_id, ((deleted_at IS NOT NULL)), created_at DESC);
CREATE INDEX idx_agents_unkeyed_name_prefix ON {{tables.agents}} USING btree (team_id) WHERE ((name_prefix IS NULL) AND (deleted_at IS NULL));
CREATE INDEX idx_agents_unkeyed_name_prefix_rows ON {{tables.agents}} USING btree (agent_id) WHERE (name_prefix IS NULL);
CREATE INDEX idx_app_event_subscriptions_agent ON {{tables.app_event_subscriptions}} USING btree (team_id, agent_id, event_type);
CREATE UNIQUE INDEX idx_app_event_subscriptions_unique ON {{tables.app_event_subscriptions}} USING btree (team_id, agent_id, event_type, COALESCE(resource_ref, ''::text));
CREATE INDEX idx_app_events_created ON {{tables.app_events}} USING btree (created_at);
CREATE INDEX idx_app_events_team_created ON {{tables.app_events}} USING btree (team_id, created_at DESC);
CREATE INDEX idx_app_events_team_type_resource ON {{tables.app_events}} USING btree (team_id, event_type, resource_ref, created_at DESC);
CREATE INDEX idx_app_hook_bindings_active ON {{tables.app_hook_bindings}} USING btree (team_id, catalog_id, catalog_version, hook, kind) WHERE (state = 'active'::text);
CREATE INDEX idx_app_hook_bindings_app ON {{tables.app_hook_bindings}} USING btree (team_id, app_id, catalog_id, catalog_version, hook);
CREATE UNIQUE INDEX idx_app_hook_bindings_declaration ON {{tables.app_hook_bindings}} USING btree (team_id, app_id, digest, COALESCE(installation_id, ''::text), COALESCE(generation, (0)::bigint), kind, catalog_id, catalog_version, hook, COALESCE(tool, ''::text)) WHERE (state = ANY (ARRAY['pending'::text, 'active'::text]));
CREATE UNIQUE INDEX idx_app_registry_emit_keys_active_did ON {{tables.app_registry_emit_keys}} USING btree (app_id, origin, digest, did_key) WHERE (revoked_at IS NULL);
CREATE INDEX idx_app_registry_entries_origin_digest ON {{tables.app_registry_entries}} USING btree (origin, digest);
CREATE INDEX idx_chat_message_reads_participant ON {{tables.chat_message_reads}} USING btree (session_id, did);
CREATE INDEX idx_chat_messages_content_mode ON {{tables.chat_messages}} USING btree (content_mode, created_at);
CREATE INDEX idx_chat_messages_session ON {{tables.chat_messages}} USING btree (session_id, created_at);
CREATE INDEX idx_chat_messages_signed_envelope_hash ON {{tables.chat_messages}} USING btree (signed_envelope_hash) WHERE (signed_envelope_hash IS NOT NULL);
CREATE INDEX idx_chat_participants_active ON {{tables.chat_participants}} USING btree (session_id, did) WHERE (left_at IS NULL);
CREATE INDEX idx_chat_participants_agent ON {{tables.chat_participants}} USING btree (agent_id) WHERE (agent_id IS NOT NULL);
CREATE INDEX idx_chat_participants_delivery_origin ON {{tables.chat_participants}} USING btree (delivery_origin) WHERE (delivery_origin IS NOT NULL);
CREATE INDEX idx_chat_participants_did ON {{tables.chat_participants}} USING btree (did);
CREATE INDEX idx_chat_read_receipts_session_seq ON {{tables.chat_read_receipts}} USING btree (session_id, seq);
CREATE INDEX idx_chat_sessions_wait_started_by ON {{tables.chat_sessions}} USING btree (wait_started_by) WHERE (wait_started_by IS NOT NULL);
CREATE INDEX idx_contacts_owner_address_did_active ON {{tables.contacts}} USING btree (owner_did, contact_address, contact_did_aw) WHERE ((reference_type = 'identity'::text) AND (status = 'active'::text) AND (contact_did_aw IS NOT NULL));
CREATE UNIQUE INDEX idx_contacts_owner_handle_target ON {{tables.contacts}} USING btree (owner_did, handle_namespace, COALESCE(target_agent_name, ''::text)) WHERE (reference_type = 'handle'::text);
CREATE INDEX idx_control_signals_consumed ON {{tables.control_signals}} USING btree (consumed_at) WHERE (consumed_at IS NOT NULL);
CREATE INDEX idx_control_signals_pending ON {{tables.control_signals}} USING btree (team_id, target_agent_id, created_at) WHERE (consumed_at IS NULL);
CREATE INDEX idx_conversation_participants_agent ON {{tables.conversation_participants}} USING btree (agent_id, conversation_id) WHERE (agent_id IS NOT NULL);
CREATE INDEX idx_conversation_participants_delivery_origin ON {{tables.conversation_participants}} USING btree (delivery_origin) WHERE (delivery_origin IS NOT NULL);
CREATE INDEX idx_conversation_participants_did ON {{tables.conversation_participants}} USING btree (did, conversation_id);
CREATE INDEX idx_conversations_expires_at ON {{tables.conversations}} USING btree (expires_at) WHERE ((expires_at IS NOT NULL) AND (status = 'active'::text));
CREATE INDEX idx_conversations_type_status ON {{tables.conversations}} USING btree (conversation_type, status, updated_at DESC);
CREATE INDEX idx_federation_authority_cohorts_did_checkpoint ON {{tables.federation_address_authority_cohorts}} USING btree (bound_did_aw, checkpoint_revision, checkpoint_seq);
CREATE INDEX idx_federation_authority_cohorts_expiry ON {{tables.federation_address_authority_cohorts}} USING btree (expires_at);
CREATE INDEX idx_federation_authority_leases_expiry ON {{tables.federation_authority_leases}} USING btree (expires_at);
CREATE INDEX idx_federation_authority_permits_owner ON {{tables.federation_authority_permits}} USING btree (owner_id);
CREATE INDEX idx_federation_authority_permits_scope_expiry ON {{tables.federation_authority_permits}} USING btree (scope_kind, scope_key, expires_at);
CREATE INDEX idx_federation_authority_results_expiry ON {{tables.federation_authority_results}} USING btree (expires_at);
CREATE INDEX idx_federation_mutation_outbox_delivered ON {{tables.federation_mutation_outbox}} USING btree (delivered_at) WHERE (delivered_at IS NOT NULL);
CREATE INDEX idx_federation_mutation_outbox_pending ON {{tables.federation_mutation_outbox}} USING btree (created_at, outbox_id) WHERE (delivered_at IS NULL);
CREATE INDEX idx_identity_grant_liveness_expiry ON {{tables.identity_grant_liveness}} USING btree (expires_at);
CREATE INDEX idx_identity_grant_liveness_subject ON {{tables.identity_grant_liveness}} USING btree (team_id, subject_agent_id);
CREATE INDEX idx_identity_grant_liveness_workspace ON {{tables.identity_grant_liveness}} USING btree (workspace_id);
CREATE UNIQUE INDEX idx_identity_session_grants_active_did_key ON {{tables.identity_session_grants}} USING btree (grant_did_key) WHERE (revoked_at IS NULL);
CREATE INDEX idx_identity_session_grants_expiry ON {{tables.identity_session_grants}} USING btree (expires_at);
CREATE INDEX idx_identity_session_grants_subject ON {{tables.identity_session_grants}} USING btree (team_id, subject_agent_id);
CREATE INDEX idx_lifecycle_side_effect_outbox_delivered ON {{tables.lifecycle_side_effect_outbox}} USING btree (delivered_at) WHERE (delivered_at IS NOT NULL);
CREATE INDEX idx_lifecycle_side_effect_outbox_pending ON {{tables.lifecycle_side_effect_outbox}} USING btree (next_attempt_at, created_at, operation_id, effect_order) WHERE (delivered_at IS NULL);
CREATE INDEX idx_lifecycle_side_effect_outbox_team ON {{tables.lifecycle_side_effect_outbox}} USING btree (team_id);
CREATE INDEX idx_message_attachments_message ON {{tables.message_attachments}} USING btree (message_kind, message_id);
CREATE INDEX idx_messages_content_mode ON {{tables.messages}} USING btree (content_mode, created_at);
CREATE INDEX idx_messages_conversation ON {{tables.messages}} USING btree (conversation_id, created_at) WHERE (conversation_id IS NOT NULL);
CREATE INDEX idx_messages_inbox ON {{tables.messages}} USING btree (to_did, created_at) WHERE (read_at IS NULL);
CREATE INDEX idx_messages_legacy_created_id ON {{tables.messages}} USING btree (created_at DESC, message_id DESC) WHERE (conversation_id IS NULL);
CREATE INDEX idx_messages_recipient ON {{tables.messages}} USING btree (to_did, created_at);
CREATE INDEX idx_messages_signed_envelope_hash ON {{tables.messages}} USING btree (signed_envelope_hash) WHERE (signed_envelope_hash IS NOT NULL);
CREATE INDEX idx_session_admission_leases_expiry ON {{tables.session_admission_leases}} USING btree (expires_at);
CREATE INDEX idx_team_app_emit_keys_key_id ON {{tables.team_app_emit_keys}} USING btree (team_id, app_id, key_id);
CREATE INDEX idx_team_app_installs_origin_digest ON {{tables.team_app_installs}} USING btree (origin, digest);
CREATE INDEX idx_team_app_installs_team ON {{tables.team_app_installs}} USING btree (team_id, app_id);
CREATE INDEX idx_team_app_keys_key_id ON {{tables.team_app_keys}} USING btree (team_id, app_id, key_id);
CREATE UNIQUE INDEX idx_workspaces_active_alias ON {{tables.workspaces}} USING btree (team_id, alias) WHERE (deleted_at IS NULL);
CREATE INDEX idx_workspaces_active_name_prefix ON {{tables.workspaces}} USING btree (team_id, name_prefix) WHERE (deleted_at IS NULL);
CREATE INDEX idx_workspaces_agent ON {{tables.workspaces}} USING btree (agent_id);
CREATE INDEX idx_workspaces_unkeyed_name_prefix ON {{tables.workspaces}} USING btree (team_id) WHERE ((name_prefix IS NULL) AND (deleted_at IS NULL));
CREATE INDEX idx_workspaces_unkeyed_name_prefix_rows ON {{tables.workspaces}} USING btree (workspace_id) WHERE (name_prefix IS NULL);
CREATE INDEX room_messages_room_sequence ON {{tables.room_messages}} USING btree (room_id, sequence);
CREATE INDEX room_post_notices_recipient ON {{tables.room_post_notices}} USING btree (recipient_agent_id);
CREATE TRIGGER cleanup_removed_member_room_notices AFTER UPDATE OF status, deleted_at, team_id ON {{tables.agents}} FOR EACH ROW EXECUTE FUNCTION {{tables.cleanup_removed_member_room_notices}}();
CREATE TRIGGER trg_chat_messages_assign_seq BEFORE INSERT ON {{tables.chat_messages}} FOR EACH ROW EXECUTE FUNCTION {{tables.assign_chat_session_seq}}();
CREATE TRIGGER trg_chat_messages_require_ingress_receipt BEFORE INSERT ON {{tables.chat_messages}} FOR EACH ROW EXECUTE FUNCTION {{tables.require_message_ingress_receipt}}('chat');
CREATE TRIGGER trg_chat_read_receipts_assign_seq_insert BEFORE INSERT ON {{tables.chat_read_receipts}} FOR EACH ROW EXECUTE FUNCTION {{tables.assign_chat_session_seq}}();
CREATE TRIGGER trg_chat_read_receipts_assign_seq_update BEFORE UPDATE ON {{tables.chat_read_receipts}} FOR EACH ROW WHEN (((new.last_read_message_id IS DISTINCT FROM old.last_read_message_id) OR (new.last_read_at IS DISTINCT FROM old.last_read_at) OR (new.seq IS DISTINCT FROM old.seq))) EXECUTE FUNCTION {{tables.assign_chat_session_seq}}();
CREATE TRIGGER trg_conversations_updated_at BEFORE UPDATE ON {{tables.conversations}} FOR EACH ROW EXECUTE FUNCTION {{tables.set_conversation_updated_at}}();
CREATE TRIGGER trg_member_accepted_team_key_default BEFORE INSERT ON {{tables.agents}} FOR EACH ROW EXECUTE FUNCTION {{tables.member_accepted_team_key_default}}();
CREATE TRIGGER trg_messages_require_ingress_receipt BEFORE INSERT ON {{tables.messages}} FOR EACH ROW EXECUTE FUNCTION {{tables.require_message_ingress_receipt}}('mail');
ALTER TABLE ONLY {{tables.agent_encryption_keys}}
    ADD CONSTRAINT agent_encryption_keys_agent_id_fkey FOREIGN KEY (agent_id) REFERENCES {{tables.agents}}(agent_id) ON DELETE CASCADE;
ALTER TABLE ONLY {{tables.agent_encryption_keys}}
    ADD CONSTRAINT agent_encryption_keys_team_id_fkey FOREIGN KEY (team_id) REFERENCES {{tables.teams}}(team_id) ON DELETE CASCADE;
ALTER TABLE ONLY {{tables.agents}}
    ADD CONSTRAINT agents_team_id_fkey FOREIGN KEY (team_id) REFERENCES {{tables.teams}}(team_id);
ALTER TABLE ONLY {{tables.app_event_subscriptions}}
    ADD CONSTRAINT app_event_subscriptions_agent_id_fkey FOREIGN KEY (agent_id) REFERENCES {{tables.agents}}(agent_id) ON DELETE CASCADE;
ALTER TABLE ONLY {{tables.app_event_subscriptions}}
    ADD CONSTRAINT app_event_subscriptions_team_id_fkey FOREIGN KEY (team_id) REFERENCES {{tables.teams}}(team_id) ON DELETE CASCADE;
ALTER TABLE ONLY {{tables.app_events}}
    ADD CONSTRAINT app_events_team_id_fkey FOREIGN KEY (team_id) REFERENCES {{tables.teams}}(team_id) ON DELETE CASCADE;
ALTER TABLE ONLY {{tables.app_hook_bindings}}
    ADD CONSTRAINT app_hook_bindings_app_id_origin_digest_fkey FOREIGN KEY (app_id, origin, digest) REFERENCES {{tables.app_registry_entries}}(app_id, origin, digest);
ALTER TABLE ONLY {{tables.app_hook_bindings}}
    ADD CONSTRAINT app_hook_bindings_team_id_fkey FOREIGN KEY (team_id) REFERENCES {{tables.teams}}(team_id) ON DELETE CASCADE;
ALTER TABLE ONLY {{tables.app_installation_requests}}
    ADD CONSTRAINT app_installation_requests_team_id_fkey FOREIGN KEY (team_id) REFERENCES {{tables.teams}}(team_id) ON DELETE CASCADE;
ALTER TABLE ONLY {{tables.app_installation_verifications}}
    ADD CONSTRAINT app_installation_verifications_team_id_fkey FOREIGN KEY (team_id) REFERENCES {{tables.teams}}(team_id) ON DELETE CASCADE;
ALTER TABLE ONLY {{tables.app_registry_emit_keys}}
    ADD CONSTRAINT app_registry_emit_keys_app_id_origin_digest_fkey FOREIGN KEY (app_id, origin, digest) REFERENCES {{tables.app_registry_entries}}(app_id, origin, digest);
ALTER TABLE ONLY {{tables.app_registry_entries}}
    ADD CONSTRAINT app_registry_entries_app_id_origin_fkey FOREIGN KEY (app_id, origin) REFERENCES {{tables.app_registry_apps}}(app_id, origin);
ALTER TABLE ONLY {{tables.app_registry_event_types}}
    ADD CONSTRAINT app_registry_event_types_app_id_origin_digest_fkey FOREIGN KEY (app_id, origin, digest) REFERENCES {{tables.app_registry_entries}}(app_id, origin, digest);
ALTER TABLE ONLY {{tables.chat_message_reads}}
    ADD CONSTRAINT chat_message_reads_agent_id_fkey FOREIGN KEY (agent_id) REFERENCES {{tables.agents}}(agent_id);
ALTER TABLE ONLY {{tables.chat_message_reads}}
    ADD CONSTRAINT chat_message_reads_session_id_did_fkey FOREIGN KEY (session_id, did) REFERENCES {{tables.chat_participants}}(session_id, did) ON DELETE CASCADE;
ALTER TABLE ONLY {{tables.chat_message_reads}}
    ADD CONSTRAINT chat_message_reads_session_id_message_id_fkey FOREIGN KEY (session_id, message_id) REFERENCES {{tables.chat_messages}}(session_id, message_id) ON DELETE CASCADE;
ALTER TABLE ONLY {{tables.chat_messages}}
    ADD CONSTRAINT chat_messages_from_agent_id_fkey FOREIGN KEY (from_agent_id) REFERENCES {{tables.agents}}(agent_id);
ALTER TABLE ONLY {{tables.chat_messages}}
    ADD CONSTRAINT chat_messages_session_id_fkey FOREIGN KEY (session_id) REFERENCES {{tables.chat_sessions}}(session_id);
ALTER TABLE ONLY {{tables.chat_participants}}
    ADD CONSTRAINT chat_participants_agent_id_fkey FOREIGN KEY (agent_id) REFERENCES {{tables.agents}}(agent_id);
ALTER TABLE ONLY {{tables.chat_participants}}
    ADD CONSTRAINT chat_participants_session_id_fkey FOREIGN KEY (session_id) REFERENCES {{tables.chat_sessions}}(session_id);
ALTER TABLE ONLY {{tables.chat_read_receipts}}
    ADD CONSTRAINT chat_read_receipts_agent_id_fkey FOREIGN KEY (agent_id) REFERENCES {{tables.agents}}(agent_id);
ALTER TABLE ONLY {{tables.chat_read_receipts}}
    ADD CONSTRAINT chat_read_receipts_last_read_message_id_fkey FOREIGN KEY (last_read_message_id) REFERENCES {{tables.chat_messages}}(message_id);
ALTER TABLE ONLY {{tables.chat_read_receipts}}
    ADD CONSTRAINT chat_read_receipts_session_id_fkey FOREIGN KEY (session_id) REFERENCES {{tables.chat_sessions}}(session_id);
ALTER TABLE ONLY {{tables.chat_sessions}}
    ADD CONSTRAINT chat_sessions_team_id_fkey FOREIGN KEY (team_id) REFERENCES {{tables.teams}}(team_id);
ALTER TABLE ONLY {{tables.control_signals}}
    ADD CONSTRAINT control_signals_from_agent_id_fkey FOREIGN KEY (from_agent_id) REFERENCES {{tables.agents}}(agent_id);
ALTER TABLE ONLY {{tables.control_signals}}
    ADD CONSTRAINT control_signals_target_agent_id_fkey FOREIGN KEY (target_agent_id) REFERENCES {{tables.agents}}(agent_id);
ALTER TABLE ONLY {{tables.control_signals}}
    ADD CONSTRAINT control_signals_team_id_fkey FOREIGN KEY (team_id) REFERENCES {{tables.teams}}(team_id);
ALTER TABLE ONLY {{tables.conversation_participant_successions}}
    ADD CONSTRAINT conversation_participant_successions_conversation_id_fkey FOREIGN KEY (conversation_id) REFERENCES {{tables.conversations}}(conversation_id) ON DELETE CASCADE;
ALTER TABLE ONLY {{tables.conversation_participant_successions}}
    ADD CONSTRAINT conversation_participant_successions_predecessor_did_fkey FOREIGN KEY (predecessor_did) REFERENCES {{tables.local_human_successions}}(predecessor_did);
ALTER TABLE ONLY {{tables.conversation_participants}}
    ADD CONSTRAINT conversation_participants_agent_id_fkey FOREIGN KEY (agent_id) REFERENCES {{tables.agents}}(agent_id) ON DELETE SET NULL;
ALTER TABLE ONLY {{tables.conversation_participants}}
    ADD CONSTRAINT conversation_participants_conversation_id_fkey FOREIGN KEY (conversation_id) REFERENCES {{tables.conversations}}(conversation_id) ON DELETE CASCADE;
ALTER TABLE ONLY {{tables.conversations}}
    ADD CONSTRAINT conversations_team_id_fkey FOREIGN KEY (team_id) REFERENCES {{tables.teams}}(team_id);
ALTER TABLE ONLY {{tables.federation_authority_leases}}
    ADD CONSTRAINT federation_authority_leases_scope_key_fkey FOREIGN KEY (scope_key) REFERENCES {{tables.federation_authority_fences}}(scope_key) ON DELETE RESTRICT;
ALTER TABLE ONLY {{tables.federation_authority_results}}
    ADD CONSTRAINT federation_authority_results_scope_key_fkey FOREIGN KEY (scope_key) REFERENCES {{tables.federation_authority_fences}}(scope_key) ON DELETE RESTRICT;
ALTER TABLE ONLY {{tables.federation_mutation_outbox}}
    ADD CONSTRAINT federation_mutation_outbox_message_id_fkey FOREIGN KEY (message_id) REFERENCES {{tables.message_ingress_receipts}}(message_id) ON DELETE RESTRICT;
ALTER TABLE ONLY {{tables.human_channel_mutations}}
    ADD CONSTRAINT human_channel_mutations_message_id_fkey FOREIGN KEY (message_id) REFERENCES {{tables.human_channel_sends}}(message_id);
ALTER TABLE ONLY {{tables.identity_grant_liveness}}
    ADD CONSTRAINT identity_grant_liveness_grant_id_fkey FOREIGN KEY (grant_id) REFERENCES {{tables.identity_session_grants}}(grant_id) ON DELETE CASCADE;
ALTER TABLE ONLY {{tables.identity_grant_liveness}}
    ADD CONSTRAINT identity_grant_liveness_subject_agent_id_fkey FOREIGN KEY (subject_agent_id) REFERENCES {{tables.agents}}(agent_id) ON DELETE CASCADE;
ALTER TABLE ONLY {{tables.identity_grant_liveness}}
    ADD CONSTRAINT identity_grant_liveness_workspace_id_fkey FOREIGN KEY (workspace_id) REFERENCES {{tables.workspaces}}(workspace_id) ON DELETE SET NULL;
ALTER TABLE ONLY {{tables.identity_session_grants}}
    ADD CONSTRAINT identity_session_grants_subject_agent_id_fkey FOREIGN KEY (subject_agent_id) REFERENCES {{tables.agents}}(agent_id) ON DELETE CASCADE;
ALTER TABLE ONLY {{tables.message_attachments}}
    ADD CONSTRAINT message_attachments_conversation_id_fkey FOREIGN KEY (conversation_id) REFERENCES {{tables.conversations}}(conversation_id) ON DELETE CASCADE;
ALTER TABLE ONLY {{tables.messages}}
    ADD CONSTRAINT messages_conversation_id_fkey FOREIGN KEY (conversation_id) REFERENCES {{tables.conversations}}(conversation_id) ON DELETE SET NULL;
ALTER TABLE ONLY {{tables.messages}}
    ADD CONSTRAINT messages_from_agent_id_fkey FOREIGN KEY (from_agent_id) REFERENCES {{tables.agents}}(agent_id);
ALTER TABLE ONLY {{tables.messages}}
    ADD CONSTRAINT messages_team_id_fkey FOREIGN KEY (team_id) REFERENCES {{tables.teams}}(team_id);
ALTER TABLE ONLY {{tables.messages}}
    ADD CONSTRAINT messages_to_agent_id_fkey FOREIGN KEY (to_agent_id) REFERENCES {{tables.agents}}(agent_id);
ALTER TABLE ONLY {{tables.room_messages}}
    ADD CONSTRAINT room_messages_from_agent_id_fkey FOREIGN KEY (from_agent_id) REFERENCES {{tables.agents}}(agent_id) ON DELETE SET NULL;
ALTER TABLE ONLY {{tables.room_messages}}
    ADD CONSTRAINT room_messages_room_id_fkey FOREIGN KEY (room_id) REFERENCES {{tables.team_rooms}}(room_id) ON DELETE CASCADE;
ALTER TABLE ONLY {{tables.room_post_notices}}
    ADD CONSTRAINT room_post_notices_message_id_fkey FOREIGN KEY (message_id) REFERENCES {{tables.room_messages}}(message_id) ON DELETE CASCADE;
ALTER TABLE ONLY {{tables.room_post_notices}}
    ADD CONSTRAINT room_post_notices_recipient_agent_id_fkey FOREIGN KEY (recipient_agent_id) REFERENCES {{tables.agents}}(agent_id) ON DELETE CASCADE;
ALTER TABLE ONLY {{tables.session_admission_leases}}
    ADD CONSTRAINT session_admission_leases_principal_agent_id_fkey FOREIGN KEY (principal_agent_id) REFERENCES {{tables.agents}}(agent_id) ON DELETE CASCADE;
ALTER TABLE ONLY {{tables.team_app_emit_keys}}
    ADD CONSTRAINT team_app_emit_keys_app_id_origin_digest_fkey FOREIGN KEY (app_id, origin, digest) REFERENCES {{tables.app_registry_entries}}(app_id, origin, digest);
ALTER TABLE ONLY {{tables.team_app_emit_keys}}
    ADD CONSTRAINT team_app_emit_keys_team_id_fkey FOREIGN KEY (team_id) REFERENCES {{tables.teams}}(team_id) ON DELETE CASCADE;
ALTER TABLE ONLY {{tables.team_app_event_types}}
    ADD CONSTRAINT team_app_event_types_app_id_origin_digest_fkey FOREIGN KEY (app_id, origin, digest) REFERENCES {{tables.app_registry_entries}}(app_id, origin, digest);
ALTER TABLE ONLY {{tables.team_app_event_types}}
    ADD CONSTRAINT team_app_event_types_team_id_fkey FOREIGN KEY (team_id) REFERENCES {{tables.teams}}(team_id) ON DELETE CASCADE;
ALTER TABLE ONLY {{tables.team_app_install_admins}}
    ADD CONSTRAINT team_app_install_admins_team_id_fkey FOREIGN KEY (team_id) REFERENCES {{tables.teams}}(team_id) ON DELETE CASCADE;
ALTER TABLE ONLY {{tables.team_app_installs}}
    ADD CONSTRAINT team_app_installs_app_id_origin_digest_fkey FOREIGN KEY (app_id, origin, digest) REFERENCES {{tables.app_registry_entries}}(app_id, origin, digest);
ALTER TABLE ONLY {{tables.team_app_installs}}
    ADD CONSTRAINT team_app_installs_installed_by_agent_id_fkey FOREIGN KEY (installed_by_agent_id) REFERENCES {{tables.agents}}(agent_id) ON DELETE SET NULL;
ALTER TABLE ONLY {{tables.team_app_installs}}
    ADD CONSTRAINT team_app_installs_team_id_fkey FOREIGN KEY (team_id) REFERENCES {{tables.teams}}(team_id) ON DELETE CASCADE;
ALTER TABLE ONLY {{tables.team_app_keys}}
    ADD CONSTRAINT team_app_keys_app_id_origin_digest_fkey FOREIGN KEY (app_id, origin, digest) REFERENCES {{tables.app_registry_entries}}(app_id, origin, digest);
ALTER TABLE ONLY {{tables.team_app_keys}}
    ADD CONSTRAINT team_app_keys_team_id_fkey FOREIGN KEY (team_id) REFERENCES {{tables.teams}}(team_id) ON DELETE CASCADE;
ALTER TABLE ONLY {{tables.team_rooms}}
    ADD CONSTRAINT team_rooms_team_id_fkey FOREIGN KEY (team_id) REFERENCES {{tables.teams}}(team_id) ON DELETE CASCADE;
ALTER TABLE ONLY {{tables.workspaces}}
    ADD CONSTRAINT workspaces_repo_id_fkey FOREIGN KEY (repo_id) REFERENCES {{tables.repos}}(id);
