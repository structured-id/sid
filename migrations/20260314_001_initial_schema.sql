-- SPDX-License-Identifier: AGPL-3.0-only
-- The PostgreSQL schema of the engine. Before the first release a change edits
-- this file and the database is recreated. Tables are not schema-qualified: the
-- migrator's search_path places them.

CREATE TYPE enrollment_mode AS ENUM (
    'open',
    'invite_only',
    'admin_only',
    'domain_restricted'
);

CREATE TYPE invite_status AS ENUM (
    'active',
    'consumed',
    'revoked',
    'expired'
);

CREATE TYPE registration_source_type AS ENUM (
    'self_signup',
    'invite',
    'admin_created',
    'scim_provisioned',
    'federation',
    'identity_brokered'
);

CREATE FUNCTION audit_records_immutable() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    RAISE EXCEPTION 'audit_records is append-only: % operations are forbidden', TG_OP;
    RETURN NULL;
END;
$$;

CREATE FUNCTION cleanup_expired_sessions() RETURNS integer
    LANGUAGE plpgsql
    AS $$
DECLARE
    deleted_count INTEGER;
BEGIN
    DELETE FROM sessions WHERE expires_at < NOW();
    GET DIAGNOSTICS deleted_count = ROW_COUNT;
    RETURN deleted_count;
END;
$$;

-- The partition of a month (UTC) in the current schema, created when missing.
-- Records of the month written before it existed are in the default partition,
-- and PostgreSQL refuses a partition whose rows the default one holds: they
-- are moved. A detached partition has no append-only triggers, attaching it
-- again restores them, and no other transaction sees the steps between.
CREATE FUNCTION create_audit_partition(year integer, month integer) RETURNS text
    LANGUAGE plpgsql
    AS $$
DECLARE
    partition_name TEXT;
    start_date TIMESTAMPTZ;
    end_date TIMESTAMPTZ;
    create_partition TEXT;
BEGIN
    partition_name := format('audit_records_%s_%s',
        year, lpad(month::TEXT, 2, '0'));
    start_date := make_date(year, month, 1)::TIMESTAMP AT TIME ZONE 'UTC';
    end_date := (make_date(year, month, 1) + INTERVAL '1 month') AT TIME ZONE 'UTC';

    PERFORM pg_advisory_xact_lock(
        hashtextextended(current_schema() || '.' || partition_name, 0));

    IF to_regclass(format('%I.%I', current_schema(), partition_name)) IS NOT NULL THEN
        RETURN partition_name || ' (already exists)';
    END IF;

    create_partition := format(
        'CREATE TABLE %I.%I PARTITION OF %I.audit_records
         FOR VALUES FROM (%L) TO (%L)',
        current_schema(), partition_name, current_schema(), start_date, end_date
    );
    BEGIN
        EXECUTE create_partition;
    EXCEPTION WHEN check_violation THEN
        EXECUTE format(
            'ALTER TABLE %I.audit_records DETACH PARTITION %I.audit_records_default',
            current_schema(), current_schema());
        EXECUTE create_partition;
        EXECUTE format(
            'WITH moved AS (
                 DELETE FROM %I.audit_records_default
                 WHERE "timestamp" >= %L AND "timestamp" < %L RETURNING *)
             INSERT INTO %I.%I SELECT * FROM moved',
            current_schema(), start_date, end_date, current_schema(), partition_name);
        EXECUTE format(
            'ALTER TABLE %I.audit_records ATTACH PARTITION %I.audit_records_default DEFAULT',
            current_schema(), current_schema());
    END;

    RETURN partition_name || ' (created)';
END;
$$;

CREATE FUNCTION principals_email_policy_fence() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    IF (NEW.principal_type = 'email') <> (NEW.email_policy_revision IS NOT NULL)
       OR (NEW.principal_type = 'email'
           AND (TG_OP = 'INSERT'
                OR NEW.value IS DISTINCT FROM OLD.value
                OR NEW.email_policy_revision IS DISTINCT FROM OLD.email_policy_revision)
           AND NEW.email_policy_revision IS DISTINCT FROM
               (SELECT revision FROM email_policy_activations WHERE scope = 'installation')
           -- A key the policy transition quarantined is restored at the
           -- revision it was written under, with its quarantine record.
           AND NOT (TG_OP = 'INSERT' AND EXISTS (
               SELECT 1 FROM email_policy_dispositions d
               WHERE d.principal_id = NEW.id AND d.disposition = 'quarantined'
                 AND d.from_revision = NEW.email_policy_revision
                 AND d.to_revision =
                     (SELECT revision FROM email_policy_activations WHERE scope = 'installation'))))
    THEN
        RAISE EXCEPTION 'email key written under policy revision %, not the active one',
            NEW.email_policy_revision
            USING ERRCODE = 'SIDEP';
    END IF;
    RETURN NEW;
END;
$$;

CREATE FUNCTION refuse_admin_claim_when_centrally_managed() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    IF NEW.name = 'admin_claim' AND EXISTS (SELECT 1 FROM bootstrap_policy) THEN
        RAISE EXCEPTION 'centrally managed installation: no administrator claim';
    END IF;
    RETURN NEW;
END;
$$;

-- The key of one holder's assignments in one exact scope: the holder's kind,
-- its id (a client id with its 4-byte length), then 0 for no scope or 1 and
-- the scope. The database encoding is UTF-8, so the conversion is fixed.
CREATE FUNCTION record_session_interval() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    -- The ended session's activity, for the day's peak of concurrent
    -- sessions; one that ended more than two days ago counts for none.
    IF LEAST(OLD.expires_at, now()) > now() - INTERVAL '2 days' THEN
        INSERT INTO session_intervals (started_at, ended_at)
        VALUES (OLD.created_at, LEAST(OLD.expires_at, now()));
    END IF;
    RETURN OLD;
END;
$$;

CREATE FUNCTION role_assignment_set_key(profile_id uuid, group_id uuid, machine_user_id uuid, oauth_client_id text, provisioning_connector_id uuid, scope text) RETURNS bytea
    LANGUAGE sql IMMUTABLE PARALLEL SAFE
    RETURN CASE
        WHEN profile_id IS NOT NULL THEN '\x01'::bytea || uuid_send(profile_id)
        WHEN group_id IS NOT NULL THEN '\x02'::bytea || uuid_send(group_id)
        WHEN machine_user_id IS NOT NULL THEN '\x03'::bytea || uuid_send(machine_user_id)
        WHEN oauth_client_id IS NOT NULL THEN '\x04'::bytea
            || int4send(octet_length(oauth_client_id)) || convert_to(oauth_client_id, 'UTF8')
        ELSE '\x05'::bytea || uuid_send(provisioning_connector_id)
    END || CASE WHEN scope IS NULL THEN '\x00'::bytea ELSE '\x01'::bytea || convert_to(scope, 'UTF8') END;

-- Every stored or removed assignment moves its set's revision, cascades
-- included. A removal only moves an existing set: a set whose holder is
-- being deleted goes with it.
CREATE FUNCTION role_assignment_set_changed() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        INSERT INTO role_assignment_sets (profile_id, group_id, machine_user_id, oauth_client_id,
            provisioning_connector_id, scope, revision)
        VALUES (NEW.profile_id, NEW.group_id, NEW.machine_user_id, NEW.oauth_client_id,
            NEW.provisioning_connector_id, NEW.scope, 1)
        ON CONFLICT (set_key) DO UPDATE SET revision = role_assignment_sets.revision + 1;
    ELSE
        UPDATE role_assignment_sets SET revision = revision + 1
        WHERE set_key = role_assignment_set_key(OLD.profile_id, OLD.group_id, OLD.machine_user_id,
            OLD.oauth_client_id, OLD.provisioning_connector_id, OLD.scope);
    END IF;
    RETURN NULL;
END;
$$;

CREATE FUNCTION update_updated_at_column() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    NEW.updated_at = NOW();
    RETURN NEW;
END;
$$;

CREATE TABLE anomaly_events (
    id uuid NOT NULL,
    rule_id text NOT NULL,
    profile_id uuid NOT NULL,
    ip_address inet,
    description text DEFAULT ''::text NOT NULL,
    risk_score integer DEFAULT 0 NOT NULL,
    reaction text DEFAULT ''::text NOT NULL,
    "timestamp" timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT anomaly_events_host_address CHECK ((masklen(ip_address) = CASE family(ip_address) WHEN 4 THEN 32 ELSE 128 END)),
    CONSTRAINT anomaly_events_pkey PRIMARY KEY (id)
);

CREATE TABLE audit_chain_checkpoints (
    chain_id text NOT NULL,
    sequence bigint NOT NULL,
    hash bytea NOT NULL,
    cut_before timestamp with time zone NOT NULL,
    CONSTRAINT audit_chain_checkpoints_sequence_check CHECK ((sequence > 0)),
    CONSTRAINT audit_chain_checkpoints_hash_check CHECK ((length(hash) = 32)),
    CONSTRAINT audit_chain_checkpoints_pkey PRIMARY KEY (chain_id)
);

CREATE TABLE audit_chain_heads (
    chain_id text NOT NULL,
    last_record_id text NOT NULL,
    last_hash bytea NOT NULL,
    sequence bigint NOT NULL,
    CONSTRAINT audit_chain_heads_last_hash_check CHECK ((length(last_hash) = 32)),
    CONSTRAINT audit_chain_heads_pkey PRIMARY KEY (chain_id)
);

CREATE TABLE audit_records (
    id text CONSTRAINT audit_records_id_not_null1 NOT NULL,
    "timestamp" timestamp with time zone DEFAULT now() CONSTRAINT audit_records_timestamp_not_null1 NOT NULL,
    chain_id text CONSTRAINT audit_records_chain_id_not_null1 NOT NULL,
    sequence bigint CONSTRAINT audit_records_sequence_not_null1 NOT NULL,
    actor_id text CONSTRAINT audit_records_actor_id_not_null1 NOT NULL,
    actor_type text CONSTRAINT audit_records_actor_type_not_null1 NOT NULL,
    action text CONSTRAINT audit_records_action_not_null1 NOT NULL,
    resource text CONSTRAINT audit_records_resource_not_null1 NOT NULL,
    outcome text CONSTRAINT audit_records_outcome_not_null1 NOT NULL,
    metadata jsonb DEFAULT '{}'::jsonb CONSTRAINT audit_records_metadata_not_null1 NOT NULL,
    ip_address inet,
    device_id text,
    prev_hash bytea CONSTRAINT audit_records_prev_hash_not_null1 NOT NULL,
    hash bytea CONSTRAINT audit_records_hash_not_null1 NOT NULL,
    CONSTRAINT audit_records_digest_lengths CHECK (((length(prev_hash) = 32) AND (length(hash) = 32))),
    CONSTRAINT audit_records_host_address CHECK ((masklen(ip_address) = CASE family(ip_address) WHEN 4 THEN 32 ELSE 128 END)),
    CONSTRAINT uq_audit_chain_seq UNIQUE (chain_id, sequence, "timestamp"),
    CONSTRAINT audit_records_pkey1 PRIMARY KEY (id, "timestamp")
)
PARTITION BY RANGE ("timestamp");

CREATE TABLE audit_records_default PARTITION OF audit_records DEFAULT;

-- This and the next month, for the records written before the installation's
-- maintenance first prepares them.
DO $$
DECLARE
    this_month TIMESTAMP := date_trunc('month', now() AT TIME ZONE 'UTC');
    next_month TIMESTAMP := this_month + INTERVAL '1 month';
BEGIN
    PERFORM create_audit_partition(
        extract(year FROM this_month)::integer, extract(month FROM this_month)::integer);
    PERFORM create_audit_partition(
        extract(year FROM next_month)::integer, extract(month FROM next_month)::integer);
END;
$$;

CREATE TABLE bootstrap_policy (
    scope text NOT NULL,
    policy text NOT NULL,
    adopted_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT bootstrap_policy_policy_check CHECK ((policy = 'centrally_managed'::text)),
    CONSTRAINT bootstrap_policy_scope_check CHECK ((scope = 'installation'::text)),
    CONSTRAINT bootstrap_policy_pkey PRIMARY KEY (scope)
);

-- A key is kept as what it is: an identifier, bytes or text, in the column of
-- its kind. Each kind is unique within its namespace.
CREATE TABLE ceremony_counts (
    namespace text NOT NULL,
    key_uuid uuid,
    key_bytes bytea,
    key_text text,
    count bigint NOT NULL,
    window_ends timestamp with time zone NOT NULL,
    CONSTRAINT ceremony_counts_one_key CHECK ((num_nonnulls(key_uuid, key_bytes, key_text) = 1))
);

CREATE UNIQUE INDEX ceremony_counts_uuid ON ceremony_counts USING btree (namespace, key_uuid) WHERE (key_uuid IS NOT NULL);

CREATE UNIQUE INDEX ceremony_counts_bytes ON ceremony_counts USING btree (namespace, key_bytes) WHERE (key_bytes IS NOT NULL);

CREATE UNIQUE INDEX ceremony_counts_text ON ceremony_counts USING btree (namespace, key_text) WHERE (key_text IS NOT NULL);

CREATE TABLE ceremony_states (
    namespace text NOT NULL,
    key_uuid uuid,
    key_bytes bytea,
    key_text text,
    value bytea NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    CONSTRAINT ceremony_states_one_key CHECK ((num_nonnulls(key_uuid, key_bytes, key_text) = 1))
);

CREATE UNIQUE INDEX ceremony_states_uuid ON ceremony_states USING btree (namespace, key_uuid) WHERE (key_uuid IS NOT NULL);

CREATE UNIQUE INDEX ceremony_states_bytes ON ceremony_states USING btree (namespace, key_bytes) WHERE (key_bytes IS NOT NULL);

CREATE UNIQUE INDEX ceremony_states_text ON ceremony_states USING btree (namespace, key_text) WHERE (key_text IS NOT NULL);

CREATE TABLE device_attestations (
    id uuid NOT NULL,
    device_id uuid NOT NULL,
    profile_id uuid NOT NULL,
    format text DEFAULT 'none'::text NOT NULL,
    key_storage text DEFAULT 'software'::text NOT NULL,
    status text DEFAULT 'unverified'::text NOT NULL,
    public_jwk text NOT NULL,
    key_thumbprint text NOT NULL,
    attestation_object bytea,
    attestation_certificate bytea,
    aaguid text,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    revoked_at timestamp with time zone,
    CONSTRAINT device_attestations_device_id_key UNIQUE (device_id),
    CONSTRAINT device_attestations_pkey PRIMARY KEY (id)
);

CREATE TABLE devices (
    id uuid NOT NULL,
    profile_id uuid NOT NULL,
    display_name text,
    device_type text DEFAULT 'desktop'::text NOT NULL,
    os_info text,
    assurance text DEFAULT 'unknown'::text NOT NULL,
    trusted boolean DEFAULT false NOT NULL,
    hardware_attested boolean DEFAULT false NOT NULL,
    fingerprint_hash text,
    last_ip_geo text,
    first_seen_at timestamp with time zone DEFAULT now() NOT NULL,
    last_seen_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT devices_pkey PRIMARY KEY (id)
);

CREATE TABLE durable_work (
    id uuid NOT NULL,
    kind text NOT NULL,
    payload bytea NOT NULL,
    state text DEFAULT 'pending'::text NOT NULL,
    attempts integer DEFAULT 0 NOT NULL,
    max_attempts integer NOT NULL,
    generation bigint DEFAULT 0 NOT NULL,
    lease_owner text,
    lease_until timestamp with time zone,
    last_error text,
    ambiguous boolean DEFAULT false NOT NULL,
    result text,
    not_before timestamp with time zone NOT NULL,
    expires_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT durable_work_max_attempts_check CHECK ((max_attempts > 0)),
    CONSTRAINT durable_work_pkey PRIMARY KEY (id)
);

CREATE TABLE email_policy_activations (
    scope text NOT NULL,
    revision bigint NOT NULL,
    activated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT email_policy_activations_revision_check CHECK ((revision > 0)),
    CONSTRAINT email_policy_activations_pkey PRIMARY KEY (scope)
);

CREATE TABLE email_provider_config (
    id uuid NOT NULL,
    provider text NOT NULL,
    smtp_host text,
    smtp_port integer,
    encryption text,
    from_address text DEFAULT ''::text NOT NULL,
    from_display_name text DEFAULT ''::text NOT NULL,
    reply_to text DEFAULT ''::text NOT NULL,
    auth_type text DEFAULT 'none'::text NOT NULL,
    username text DEFAULT ''::text NOT NULL,
    password_enc text DEFAULT ''::text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    oauth2_provider text,
    oauth2_tenant_id text,
    oauth2_client_id text,
    oauth2_client_secret text,
    oauth2_service_account_key text,
    oauth2_token_endpoint text,
    CONSTRAINT email_provider_config_pkey PRIMARY KEY (id),
    CONSTRAINT email_provider_config_server_check CHECK ((num_nonnulls(smtp_host, smtp_port, encryption) = CASE provider WHEN 'custom'::text THEN 3 ELSE 0 END))
);

CREATE TABLE enrollment_policy (
    scope text NOT NULL,
    mode text NOT NULL,
    allowed_domains text[] DEFAULT '{}'::text[] NOT NULL,
    track_source boolean NOT NULL,
    invite_default_max_uses bigint NOT NULL,
    invite_default_expiry_hours bigint NOT NULL,
    revision bigint NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT enrollment_policy_revision_check CHECK ((revision >= 1)),
    CONSTRAINT enrollment_policy_domains_for_restricted_mode CHECK (((mode <> 'domain_restricted'::text) OR (cardinality(allowed_domains) > 0))),
    CONSTRAINT enrollment_policy_invite_default_expiry_hours_check CHECK (((invite_default_expiry_hours >= 0) AND (invite_default_expiry_hours <= '4294967295'::bigint))),
    CONSTRAINT enrollment_policy_invite_default_max_uses_check CHECK (((invite_default_max_uses >= 0) AND (invite_default_max_uses <= '4294967295'::bigint))),
    CONSTRAINT enrollment_policy_mode_check CHECK ((mode = ANY (ARRAY['open'::text, 'invite_only'::text, 'admin_only'::text, 'domain_restricted'::text]))),
    CONSTRAINT enrollment_policy_scope_check CHECK ((scope = 'installation'::text)),
    CONSTRAINT enrollment_policy_pkey PRIMARY KEY (scope)
);

CREATE TABLE entity_attributes (
    entity_id text NOT NULL,
    attr_key text NOT NULL,
    attr_value jsonb NOT NULL,
    CONSTRAINT entity_attributes_pkey PRIMARY KEY (entity_id, attr_key)
);

CREATE TABLE flow_actions (
    id uuid NOT NULL,
    project_id uuid NOT NULL,
    flow_type text NOT NULL,
    action_point text NOT NULL,
    data jsonb NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    action_order integer DEFAULT 0 NOT NULL,
    revision bigint DEFAULT 0 NOT NULL,
    CONSTRAINT flow_actions_revision_check CHECK ((revision >= 0)),
    CONSTRAINT flow_actions_pkey PRIMARY KEY (id)
);

CREATE TABLE flow_configs (
    project_id uuid NOT NULL,
    flow_type text NOT NULL,
    data jsonb NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT flow_configs_pkey PRIMARY KEY (project_id, flow_type)
);

CREATE TABLE installation_claim (
    scope text NOT NULL,
    administrative_work uuid NOT NULL,
    claimed_at timestamp with time zone,
    holder uuid,
    CONSTRAINT installation_claim_scope_check CHECK ((scope = 'installation'::text)),
    CONSTRAINT installation_claim_pkey PRIMARY KEY (scope)
);

CREATE TABLE instance_secrets (
    name text NOT NULL,
    sealed bytea NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT instance_secrets_pkey PRIMARY KEY (name)
);

CREATE TABLE ip_allowlist_entries (
    cidr text NOT NULL,
    description text DEFAULT ''::text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT ip_allowlist_entries_pkey PRIMARY KEY (cidr)
);

CREATE TABLE ip_reputation (
    ip text NOT NULL,
    failed_count integer DEFAULT 0 NOT NULL,
    success_count integer DEFAULT 0 NOT NULL,
    score real DEFAULT 0.0 NOT NULL,
    first_seen_at timestamp with time zone DEFAULT now() NOT NULL,
    last_failed_at timestamp with time zone,
    last_success_at timestamp with time zone,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT ip_reputation_pkey PRIMARY KEY (ip)
);

CREATE TABLE job_locks (
    job bigint NOT NULL,
    holder uuid NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    CONSTRAINT job_locks_pkey PRIMARY KEY (job)
);

CREATE TABLE key_versions (
    version integer NOT NULL,
    salt bytea NOT NULL,
    algorithm text NOT NULL,
    context text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT key_versions_version_check CHECK ((version > 0)),
    CONSTRAINT key_versions_pkey PRIMARY KEY (version)
);

CREATE TABLE login_policy_epoch (
    id smallint NOT NULL,
    epoch bigint NOT NULL,
    CONSTRAINT login_policy_epoch_id_check CHECK ((id = 1)),
    CONSTRAINT login_policy_epoch_pkey PRIMARY KEY (id)
);

CREATE TABLE login_settings (
    scope text NOT NULL,
    allow_personal_profiles boolean NOT NULL,
    allow_foreign_corporate_profiles boolean NOT NULL,
    admitted_sources uuid[] NOT NULL,
    status_policy bytea NOT NULL,
    revision bigint NOT NULL,
    -- Local names of the admitted organizations, as SourceNames::to_bytes
    -- writes them: presentation only, outside admission and its revision.
    source_names bytea NOT NULL,
    -- Why the settings wait for comparison with what the platform last
    -- accepted (ComparisonReason::code); NULL when they are agreed.
    pending_comparison smallint,
    -- What the platform last accepted at each entry of the site, as
    -- PlatformAdmissions::to_bytes writes it; only while the settings wait.
    platform_admissions bytea,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT login_settings_pending_comparison_check CHECK ((pending_comparison = ANY (ARRAY[1, 2]))),
    CONSTRAINT login_settings_platform_admissions_check CHECK (((platform_admissions IS NULL) OR (pending_comparison IS NOT NULL))),
    CONSTRAINT login_settings_status_policy_check CHECK ((octet_length(status_policy) = 20)),
    CONSTRAINT login_settings_revision_check CHECK ((revision >= 0)),
    CONSTRAINT login_settings_scope_check CHECK ((scope = 'installation'::text)),
    CONSTRAINT login_settings_pkey PRIMARY KEY (scope)
);

-- The installation's browser-facing settings: public URL override, console
-- address and session cookie scope, as one document.
CREATE TABLE web_settings (
    scope text NOT NULL,
    settings jsonb NOT NULL,
    revision bigint NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT web_settings_revision_check CHECK ((revision >= 0)),
    CONSTRAINT web_settings_scope_check CHECK ((scope = 'installation'::text)),
    CONSTRAINT web_settings_pkey PRIMARY KEY (scope)
);

-- The certificate the platform issued for this installation's site, and the
-- certificates above it: each behind its four-byte length, in order.
CREATE TABLE site_enrollment (
    scope text NOT NULL,
    certificate bytea NOT NULL,
    chain bytea NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT site_enrollment_certificate_check CHECK ((octet_length(certificate) > 0)),
    CONSTRAINT site_enrollment_scope_check CHECK ((scope = 'installation'::text)),
    CONSTRAINT site_enrollment_pkey PRIMARY KEY (scope)
);

CREATE TABLE entry_connections (
    handle uuid NOT NULL,
    owner text NOT NULL,
    name text NOT NULL,
    issuer text NOT NULL,
    source uuid,
    recipient_issuer uuid NOT NULL,
    callback text NOT NULL,
    use_return text,
    client_id text NOT NULL,
    client_registration text NOT NULL,
    credential_method text NOT NULL,
    credential bytea NOT NULL,
    enabled boolean NOT NULL,
    revision bigint NOT NULL,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL,
    CONSTRAINT entry_connections_owner_check CHECK ((owner = ANY (ARRAY['provisioning'::text, 'administration'::text]))),
    CONSTRAINT entry_connections_client_registration_check CHECK ((client_registration = ANY (ARRAY['ordinary'::text, 'federation_site'::text]))),
    CONSTRAINT entry_connections_credential_method_check CHECK ((credential_method = 'client_secret_basic'::text)),
    CONSTRAINT entry_connections_revision_check CHECK ((revision >= 0)),
    CONSTRAINT entry_connections_pkey PRIMARY KEY (handle),
    CONSTRAINT entry_connections_issuer_key UNIQUE (issuer)
);

CREATE TABLE ca_issuer_revoked (
    issuer bytea NOT NULL,
    serial bytea NOT NULL,
    CONSTRAINT ca_issuer_revoked_issuer_check CHECK ((octet_length(issuer) = 32)),
    CONSTRAINT ca_issuer_revoked_pkey PRIMARY KEY (issuer, serial)
);

CREATE TABLE ca_issuer_status (
    issuer bytea NOT NULL,
    number bigint NOT NULL,
    next_update bigint NOT NULL,
    CONSTRAINT ca_issuer_status_issuer_check CHECK ((octet_length(issuer) = 32)),
    CONSTRAINT ca_issuer_status_number_check CHECK ((number >= 0)),
    CONSTRAINT ca_issuer_status_pkey PRIMARY KEY (issuer)
);

CREATE TABLE platform_ca_generations (
    generation bigint NOT NULL,
    certificate bytea NOT NULL,
    state smallint NOT NULL,
    overlap_end bigint,
    listed_in bigint NOT NULL,
    CONSTRAINT platform_ca_generations_generation_check CHECK ((generation >= 0)),
    CONSTRAINT platform_ca_generations_state_check CHECK ((state = ANY (ARRAY[0, 1, 2]))),
    CONSTRAINT platform_ca_generations_pkey PRIMARY KEY (generation)
);

CREATE TABLE platform_ca_revoked (
    generation bigint NOT NULL,
    serial bytea NOT NULL,
    CONSTRAINT platform_ca_revoked_generation_check CHECK ((generation >= 0)),
    CONSTRAINT platform_ca_revoked_pkey PRIMARY KEY (generation, serial)
);

CREATE TABLE platform_ca_set (
    id smallint NOT NULL,
    revision bigint NOT NULL,
    issued_at bigint NOT NULL,
    next_update bigint NOT NULL,
    CONSTRAINT platform_ca_set_id_check CHECK ((id = 1)),
    CONSTRAINT platform_ca_set_revision_check CHECK ((revision >= 0)),
    CONSTRAINT platform_ca_set_pkey PRIMARY KEY (id)
);

CREATE TABLE platform_ca_status (
    generation bigint NOT NULL,
    certificate bytea NOT NULL,
    number bigint NOT NULL,
    next_update bigint NOT NULL,
    CONSTRAINT platform_ca_status_generation_check CHECK ((generation >= 0)),
    CONSTRAINT platform_ca_status_number_check CHECK ((number >= 0)),
    CONSTRAINT platform_ca_status_pkey PRIMARY KEY (generation)
);

-- The installation's maintenance setting: one level (0 OFF, 1 BACKUP,
-- 2 FULL) and one revision, present from the start so every commit reads it.
-- held_by names the holder the current revision was set for, if any.
CREATE TABLE maintenance_state (
    id boolean DEFAULT true NOT NULL,
    level smallint DEFAULT 0 NOT NULL,
    revision bigint DEFAULT 0 NOT NULL,
    held_by text,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT maintenance_state_pkey PRIMARY KEY (id),
    CONSTRAINT maintenance_state_id_check CHECK (id),
    CONSTRAINT maintenance_state_level_check CHECK (level BETWEEN 0 AND 2),
    CONSTRAINT maintenance_state_revision_check CHECK (revision >= 0)
);

INSERT INTO maintenance_state (id) VALUES (true);

CREATE TABLE magic_link_sessions (
    id uuid NOT NULL,
    email text NOT NULL,
    destination text NOT NULL,
    -- The page the link opens, and the application whose page it is. No
    -- foreign key: a link of an application since removed is not sent.
    page_url text NOT NULL,
    application_id uuid,
    page_registration uuid,
    token_hash text NOT NULL,
    sealed_token bytea NOT NULL,
    consumed boolean DEFAULT false NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    CONSTRAINT magic_link_sessions_pkey PRIMARY KEY (id)
);

CREATE TABLE operation_period_state (
    id boolean DEFAULT true NOT NULL,
    issued_through bigint DEFAULT 0 NOT NULL,
    acceptance_seconds bigint DEFAULT 3600 NOT NULL,
    retention_seconds bigint DEFAULT 86400 NOT NULL,
    -- The largest result one completion keeps.
    result_bytes bigint DEFAULT 1048576 NOT NULL,
    CONSTRAINT operation_period_state_pkey PRIMARY KEY (id),
    CONSTRAINT operation_period_state_id_check CHECK (id),
    CONSTRAINT operation_period_state_issued_through_check CHECK (issued_through >= 0),
    CONSTRAINT operation_period_state_acceptance_check CHECK (acceptance_seconds > 0),
    CONSTRAINT operation_period_state_retention_check CHECK (retention_seconds >= 0),
    CONSTRAINT operation_period_state_result_bytes_check CHECK (result_bytes > 0)
);

INSERT INTO operation_period_state (id) VALUES (true);

CREATE TABLE operation_periods (
    period bigint NOT NULL,
    issued_at timestamp with time zone DEFAULT now() NOT NULL,
    accepted_until timestamp with time zone NOT NULL,
    CONSTRAINT operation_periods_pkey PRIMARY KEY (period),
    CONSTRAINT operation_periods_period_check CHECK (period > 0)
);

CREATE TABLE operation_results (
    namespace text NOT NULL,
    op_key text NOT NULL,
    method text NOT NULL,
    fingerprint bytea NOT NULL,
    result bytea NOT NULL,
    completed_at timestamp with time zone DEFAULT now() NOT NULL,
    period bigint,
    retain_until timestamp with time zone,
    CONSTRAINT operation_results_pkey PRIMARY KEY (namespace, op_key),
    CONSTRAINT operation_results_period_fkey FOREIGN KEY (period) REFERENCES operation_periods(period)
);

CREATE TABLE operation_resources (
    namespace text NOT NULL,
    op_key text NOT NULL,
    method text NOT NULL,
    fingerprint bytea NOT NULL,
    period bigint,
    resource uuid NOT NULL,
    bound_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT operation_resources_pkey PRIMARY KEY (namespace, op_key)
);

CREATE INDEX operation_resources_period ON operation_resources USING btree (period) WHERE (period IS NOT NULL);

CREATE TABLE organizations (
    id uuid NOT NULL,
    org_type text,
    status text,
    canonical_domain text,
    is_instance boolean DEFAULT false NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT organizations_lifecycle_check CHECK (((is_instance AND (status IS NOT NULL)) OR ((NOT is_instance) AND (org_type IS NULL) AND (status IS NULL) AND (canonical_domain IS NULL)))),
    CONSTRAINT organizations_org_type_check CHECK ((org_type = ANY (ARRAY['family'::text, 'community'::text, 'commercial'::text, 'government'::text]))),
    CONSTRAINT organizations_status_check CHECK ((status = ANY (ARRAY['pending_dns'::text, 'pending_claim'::text, 'active_trial'::text, 'active'::text, 'suspended'::text, 'deprovisioning'::text, 'deleted'::text]))),
    CONSTRAINT organizations_pkey PRIMARY KEY (id)
);

CREATE TABLE password_history_write_cutoff (
    singleton boolean DEFAULT true NOT NULL,
    not_before timestamp with time zone,
    CONSTRAINT password_history_write_cutoff_singleton_check CHECK (singleton),
    CONSTRAINT password_history_write_cutoff_pkey PRIMARY KEY (singleton)
);

CREATE TABLE principal_quarantine (
    principal_hash character varying(128) CONSTRAINT identifier_quarantine_identifier_hash_not_null NOT NULL,
    principal_type character varying(20) CONSTRAINT identifier_quarantine_identifier_type_not_null NOT NULL,
    quarantine_until timestamp with time zone CONSTRAINT identifier_quarantine_quarantine_until_not_null NOT NULL,
    created_at timestamp with time zone DEFAULT now() CONSTRAINT identifier_quarantine_created_at_not_null NOT NULL,
    CONSTRAINT identifier_quarantine_pkey PRIMARY KEY (principal_hash)
);

CREATE TABLE principals (
    id uuid CONSTRAINT identifiers_id_not_null NOT NULL,
    principal_type character varying(30) CONSTRAINT identifiers_identifier_type_not_null NOT NULL,
    value text CONSTRAINT identifiers_value_not_null NOT NULL,
    verified boolean DEFAULT false CONSTRAINT identifiers_verified_not_null NOT NULL,
    created_at timestamp with time zone DEFAULT now() CONSTRAINT identifiers_created_at_not_null NOT NULL,
    updated_at timestamp with time zone DEFAULT now() CONSTRAINT identifiers_updated_at_not_null NOT NULL,
    verified_at timestamp with time zone,
    verification_expires timestamp with time zone,
    assigned_profile_id uuid,
    assignment_revision bigint DEFAULT 0 NOT NULL,
    email_policy_revision bigint,
    -- The organization that issued an admitted outside identity, for its
    -- trusted issuer's subject; NULL for a Personal one or any other kind.
    issuing_organization uuid,
    CONSTRAINT principals_email_policy_revision CHECK ((((principal_type)::text = 'email'::text) = (email_policy_revision IS NOT NULL))),
    CONSTRAINT principals_issuing_organization CHECK ((issuing_organization IS NULL) OR ((principal_type)::text = 'federated_subject'::text)),
    CONSTRAINT identifiers_pkey PRIMARY KEY (id)
);

-- The reference accounts admitted from one source, found when the login
-- settings stop admitting it.
CREATE INDEX principals_admitted_source ON principals (issuing_organization, assigned_profile_id)
    WHERE principal_type = 'federated_subject';

CREATE TABLE profiles (
    id uuid NOT NULL,
    username character varying(255),
    given_name character varying(255),
    profile_type character varying(20) DEFAULT 'personal'::character varying NOT NULL,
    status character varying(20) DEFAULT 'active'::character varying NOT NULL,
    visibility character varying(20) DEFAULT 'public'::character varying NOT NULL,
    roles text DEFAULT ''::text NOT NULL,
    max_assurance character varying(20) DEFAULT 'anonymous'::character varying NOT NULL,
    manager_id uuid,
    migration_pending boolean DEFAULT false NOT NULL,
    migration_started_at timestamp with time zone,
    migration_completed_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    family_name character varying(255),
    middle_name character varying(255),
    honorific_prefix character varying(100),
    honorific_suffix character varying(100),
    revision bigint DEFAULT 0 NOT NULL,
    CONSTRAINT profiles_revision_check CHECK ((revision >= 0)),
    CONSTRAINT profiles_pkey PRIMARY KEY (id),
    CONSTRAINT profiles_username_key UNIQUE (username),
    CONSTRAINT profiles_manager_id_fkey FOREIGN KEY (manager_id) REFERENCES profiles(id) ON DELETE SET NULL
);

CREATE TABLE provisioning_connectors (
    id uuid NOT NULL,
    org_id uuid NOT NULL,
    direction text NOT NULL,
    display_name text NOT NULL,
    state text NOT NULL,
    revision bigint NOT NULL,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL,
    client_id text NOT NULL,
    -- What the connector may change of every user of the directory, a set
    -- of rights as bits; 0 when it manages only users assigned one by one.
    directory_rights integer DEFAULT 0 NOT NULL,
    CONSTRAINT provisioning_connectors_direction_check CHECK ((direction = ANY (ARRAY['inbound'::text, 'outbound'::text]))),
    CONSTRAINT provisioning_connectors_revision_check CHECK ((revision >= 1)),
    CONSTRAINT provisioning_connectors_state_check CHECK ((state = ANY (ARRAY['active'::text, 'disabled'::text, 'retired'::text]))),
    CONSTRAINT provisioning_connectors_pkey PRIMARY KEY (id)
);

CREATE TABLE security_policies (
    id uuid NOT NULL,
    name text DEFAULT 'Default'::text NOT NULL,
    policy_json jsonb DEFAULT '{}'::jsonb NOT NULL,
    enrollment_mode enrollment_mode DEFAULT 'open'::enrollment_mode NOT NULL,
    enrollment_invite_default_max_uses integer DEFAULT 1 NOT NULL,
    enrollment_invite_default_expiry_hours integer DEFAULT 72 CONSTRAINT security_policies_enrollment_invite_default_expiry_hou_not_null NOT NULL,
    enrollment_allowed_domains text[] DEFAULT '{}'::text[] NOT NULL,
    enrollment_track_source boolean DEFAULT true NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT security_policies_pkey PRIMARY KEY (id)
);

CREATE TABLE upstream_providers (
    id uuid NOT NULL,
    name character varying(255) NOT NULL,
    protocol character varying(20) NOT NULL,
    trust_category character varying(20) DEFAULT 'social'::character varying NOT NULL,
    enabled boolean DEFAULT true NOT NULL,
    client_id character varying(255) NOT NULL,
    client_secret bytea NOT NULL,
    discovery_url text,
    authorization_endpoint text,
    token_endpoint text,
    userinfo_endpoint text,
    scopes jsonb DEFAULT '["openid", "profile", "email"]'::jsonb NOT NULL,
    show_on_login boolean DEFAULT true NOT NULL,
    display_order integer DEFAULT 0 NOT NULL,
    logo_url text,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    revision bigint DEFAULT 0 NOT NULL,
    CONSTRAINT upstream_providers_protocol_check CHECK (((protocol)::text = ANY ((ARRAY['oidc'::character varying, 'oauth2'::character varying])::text[]))),
    CONSTRAINT upstream_providers_revision_check CHECK ((revision >= 0)),
    CONSTRAINT upstream_providers_trust_category_check CHECK (((trust_category)::text = ANY ((ARRAY['social'::character varying, 'corporate'::character varying, 'government'::character varying, 'financial'::character varying])::text[]))),
    CONSTRAINT upstream_providers_name_key UNIQUE (name),
    CONSTRAINT upstream_providers_pkey PRIMARY KEY (id)
);

CREATE TABLE closure_requests (
    profile_id uuid NOT NULL,
    mode character varying(30) NOT NULL,
    closure_reason text,
    requested_by uuid NOT NULL,
    requested_at timestamp with time zone DEFAULT now() NOT NULL,
    grace_period_end timestamp with time zone,
    export_status character varying(20) DEFAULT 'not_started'::character varying NOT NULL,
    cancel_count integer DEFAULT 0 NOT NULL,
    legal_hold jsonb,
    CONSTRAINT closure_requests_export_status_check CHECK (((export_status)::text = ANY ((ARRAY['not_started'::character varying, 'preparing'::character varying, 'ready'::character varying, 'downloaded'::character varying, 'expired'::character varying])::text[]))),
    CONSTRAINT closure_requests_mode_check CHECK (((mode)::text = ANY ((ARRAY['voluntary'::character varying, 'gdpr_erasure'::character varying, 'admin_termination'::character varying, 'regulatory_order'::character varying])::text[]))),
    CONSTRAINT closure_requests_pkey PRIMARY KEY (profile_id),
    CONSTRAINT closure_requests_profile_id_fkey FOREIGN KEY (profile_id) REFERENCES profiles(id)
);

CREATE TABLE consents (
    id uuid NOT NULL,
    profile_id uuid NOT NULL,
    client_id text NOT NULL,
    status text DEFAULT 'requested'::text NOT NULL,
    consented_at timestamp with time zone DEFAULT now() NOT NULL,
    revoked_at timestamp with time zone,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT consents_status_check CHECK ((status = ANY (ARRAY['requested'::text, 'active'::text, 'revoked'::text, 'expired'::text]))),
    CONSTRAINT consents_pkey PRIMARY KEY (id),
    CONSTRAINT consents_profile_id_client_id_key UNIQUE (profile_id, client_id),
    CONSTRAINT consents_profile_id_fkey FOREIGN KEY (profile_id) REFERENCES profiles(id) ON DELETE CASCADE
);

CREATE TABLE credentials (
    id uuid NOT NULL,
    profile_id uuid NOT NULL,
    credential_type character varying(50) NOT NULL,
    data bytea NOT NULL,
    label character varying(255),
    policy_version integer,
    zkpp_verified boolean DEFAULT false NOT NULL,
    opaque_curve smallint,
    legacy_algorithm character varying(50),
    status character varying(20) DEFAULT 'active'::character varying NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    last_used_at timestamp with time zone,
    opaque_credential_identifier bytea,
    zkpp_artifact bytea,
    CONSTRAINT credentials_opaque_credential_identifier_check CHECK ((octet_length(opaque_credential_identifier) = 16)),
    CONSTRAINT credentials_policy_evidence CHECK (((zkpp_verified AND (policy_version IS NOT NULL) AND (zkpp_artifact IS NOT NULL)) OR ((NOT zkpp_verified) AND (policy_version IS NULL) AND (zkpp_artifact IS NULL)))),
    CONSTRAINT credentials_status_check CHECK (((status)::text = ANY ((ARRAY['active'::character varying, 'revoked'::character varying])::text[]))),
    CONSTRAINT credentials_status_known CHECK (((status)::text = ANY ((ARRAY['active'::character varying, 'revoked'::character varying])::text[]))),
    CONSTRAINT credentials_type_known CHECK (((credential_type)::text = ANY ((ARRAY['opaque'::character varying, 'webauthn'::character varying, 'totp'::character varying, 'recovery'::character varying, 'legacy_hash'::character varying])::text[]))),
    CONSTRAINT credentials_zkpp_artifact_check CHECK ((octet_length(zkpp_artifact) = 32)),
    CONSTRAINT credentials_pkey PRIMARY KEY (id),
    CONSTRAINT credentials_profile_id_fkey FOREIGN KEY (profile_id) REFERENCES profiles(id) ON DELETE CASCADE
);

CREATE TABLE email_policy_dispositions (
    principal_id uuid NOT NULL,
    from_revision bigint NOT NULL,
    to_revision bigint NOT NULL,
    disposition text NOT NULL,
    reason text NOT NULL,
    recorded_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT email_policy_dispositions_disposition_check CHECK ((disposition = ANY (ARRAY['migrated'::text, 'quarantined'::text]))),
    CONSTRAINT email_policy_dispositions_pkey PRIMARY KEY (principal_id),
    CONSTRAINT email_policy_dispositions_principal_id_fkey FOREIGN KEY (principal_id) REFERENCES principals(id) ON DELETE CASCADE DEFERRABLE INITIALLY DEFERRED
);

CREATE TABLE export_jobs (
    id uuid NOT NULL,
    profile_id uuid NOT NULL,
    format text NOT NULL,
    status text NOT NULL,
    archive bytea,
    size_bytes bigint,
    checksum_sha256 text,
    created_at timestamp with time zone NOT NULL,
    ready_at timestamp with time zone,
    expires_at timestamp with time zone,
    CONSTRAINT export_jobs_archive_while_ready CHECK (((archive IS NULL) OR (status = 'ready'::text))),
    CONSTRAINT export_jobs_format_check CHECK ((format = 'json'::text)),
    CONSTRAINT export_jobs_size_bytes_check CHECK (((size_bytes IS NULL) OR (size_bytes >= 0))),
    CONSTRAINT export_jobs_status_check CHECK ((status = ANY (ARRAY['not_started'::text, 'preparing'::text, 'ready'::text, 'downloaded'::text, 'expired'::text]))),
    CONSTRAINT export_jobs_pkey PRIMARY KEY (id),
    CONSTRAINT export_jobs_profile_id_fkey FOREIGN KEY (profile_id) REFERENCES profiles(id) ON DELETE CASCADE
);

CREATE TABLE notification_preferences (
    profile_id uuid NOT NULL,
    preferences jsonb NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT notification_preferences_pkey PRIMARY KEY (profile_id),
    CONSTRAINT notification_preferences_profile_id_fkey FOREIGN KEY (profile_id) REFERENCES profiles(id) ON DELETE CASCADE
);

-- session_id names no foreign key: a subscription outlives the session's
-- expiry and is dropped by its sign-out or revocation.
CREATE TABLE push_subscriptions (
    endpoint bytea NOT NULL,
    profile_id uuid NOT NULL,
    session_id uuid,
    sealed bytea NOT NULL,
    set_at timestamp with time zone NOT NULL,
    CONSTRAINT push_subscriptions_pkey PRIMARY KEY (endpoint),
    CONSTRAINT push_subscriptions_endpoint_check CHECK (octet_length(endpoint) = 32),
    CONSTRAINT push_subscriptions_profile_id_fkey FOREIGN KEY (profile_id) REFERENCES profiles(id) ON DELETE CASCADE
);

CREATE TABLE oidc_issuers (
    id uuid NOT NULL,
    handle text NOT NULL,
    canonical_url text NOT NULL,
    authority text NOT NULL,
    recipient_org uuid NOT NULL,
    created_at timestamp with time zone NOT NULL,
    CONSTRAINT oidc_issuers_authority_check CHECK ((authority = 'local'::text)),
    CONSTRAINT oidc_issuers_authority_recipient_org_key UNIQUE (authority, recipient_org),
    CONSTRAINT oidc_issuers_canonical_url_key UNIQUE (canonical_url),
    CONSTRAINT oidc_issuers_handle_key UNIQUE (handle),
    CONSTRAINT oidc_issuers_pkey PRIMARY KEY (id),
    CONSTRAINT oidc_issuers_recipient_org_fkey FOREIGN KEY (recipient_org) REFERENCES organizations(id)
);

CREATE TABLE password_histories (
    owner_id uuid NOT NULL,
    revision bigint NOT NULL,
    CONSTRAINT password_histories_revision_check CHECK ((revision > 0)),
    CONSTRAINT password_histories_pkey PRIMARY KEY (owner_id),
    CONSTRAINT password_histories_owner_id_fkey FOREIGN KEY (owner_id) REFERENCES profiles(id) ON DELETE CASCADE
);

CREATE TABLE password_reset_sessions (
    id uuid NOT NULL,
    profile_id uuid NOT NULL,
    email character varying(255) NOT NULL,
    destination text NOT NULL,
    -- As in magic_link_sessions.
    page_url text NOT NULL,
    application_id uuid,
    page_registration uuid,
    token_hash bytea NOT NULL,
    sealed_token bytea NOT NULL,
    status character varying(20) DEFAULT 'pending'::character varying NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    verified_at timestamp with time zone,
    completed_at timestamp with time zone,
    CONSTRAINT password_reset_sessions_pkey PRIMARY KEY (id),
    CONSTRAINT password_reset_sessions_token_hash_check CHECK ((octet_length(token_hash) = 32)),
    CONSTRAINT password_reset_sessions_profile_id_fkey FOREIGN KEY (profile_id) REFERENCES profiles(id) ON DELETE CASCADE
);

CREATE TABLE personal_access_tokens (
    id uuid NOT NULL,
    profile_id uuid NOT NULL,
    name character varying(255) NOT NULL,
    description text,
    token_hash character varying(64) NOT NULL,
    token_prefix character varying(20) NOT NULL,
    scopes text DEFAULT ''::text NOT NULL,
    ip_allowlist text DEFAULT ''::text NOT NULL,
    status character varying(20) DEFAULT 'active'::character varying NOT NULL,
    expires_at timestamp with time zone,
    last_used_at timestamp with time zone,
    last_used_ip character varying(45),
    use_count bigint DEFAULT 0 NOT NULL,
    revoked_at timestamp with time zone,
    revoked_by character varying(255),
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT personal_access_tokens_status_check CHECK (((status)::text = ANY ((ARRAY['active'::character varying, 'revoked'::character varying, 'expired'::character varying])::text[]))),
    CONSTRAINT personal_access_tokens_pkey PRIMARY KEY (id),
    CONSTRAINT personal_access_tokens_profile_id_fkey FOREIGN KEY (profile_id) REFERENCES profiles(id) ON DELETE CASCADE
);

CREATE TABLE principal_bindings (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    principal_id uuid NOT NULL,
    profile_id uuid CONSTRAINT principal_bindings_subject_id_not_null NOT NULL,
    is_primary boolean DEFAULT false NOT NULL,
    source_field text,
    source_email_id uuid,
    source_phone_id uuid,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT principal_bindings_pkey PRIMARY KEY (id),
    CONSTRAINT uq_principal_binding UNIQUE (principal_id, profile_id),
    CONSTRAINT principal_bindings_principal_id_fkey FOREIGN KEY (principal_id) REFERENCES principals(id) ON DELETE CASCADE
);

CREATE TABLE profile_blobs (
    profile_id uuid NOT NULL,
    ciphertext bytea NOT NULL,
    nonce bytea NOT NULL,
    version bigint DEFAULT 1 NOT NULL,
    storage_status text DEFAULT 'local'::text NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT profile_blobs_pkey PRIMARY KEY (profile_id),
    CONSTRAINT profile_blobs_profile_id_fkey FOREIGN KEY (profile_id) REFERENCES profiles(id) ON DELETE CASCADE
);

CREATE TABLE profile_emails (
    id uuid NOT NULL,
    profile_id uuid NOT NULL,
    email character varying(255) NOT NULL,
    label character varying(50) DEFAULT 'personal'::character varying NOT NULL,
    custom_label character varying(100),
    is_primary boolean DEFAULT false NOT NULL,
    verified boolean DEFAULT false NOT NULL,
    verified_at timestamp with time zone,
    code_confirmed_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT profile_emails_pkey PRIMARY KEY (id),
    CONSTRAINT profile_emails_profile_id_fkey FOREIGN KEY (profile_id) REFERENCES profiles(id) ON DELETE CASCADE
);

CREATE TABLE profile_locations (
    profile_id uuid NOT NULL,
    country character varying(2) NOT NULL,
    login_count integer DEFAULT 1 NOT NULL,
    first_seen timestamp with time zone DEFAULT now() NOT NULL,
    last_seen timestamp with time zone DEFAULT now() NOT NULL,
    designated boolean DEFAULT false NOT NULL,
    CONSTRAINT profile_locations_pkey PRIMARY KEY (profile_id, country),
    CONSTRAINT profile_locations_profile_id_fkey FOREIGN KEY (profile_id) REFERENCES profiles(id) ON DELETE CASCADE
);

CREATE TABLE profile_metadata (
    profile_id uuid NOT NULL,
    key text NOT NULL,
    value jsonb NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT profile_metadata_pkey PRIMARY KEY (profile_id, key),
    CONSTRAINT profile_metadata_profile_id_fkey FOREIGN KEY (profile_id) REFERENCES profiles(id) ON DELETE CASCADE
);

-- A user resource of the directory (SCIM): the identifier a client knows the
-- user by, apart from the account it stands for. A deleted resource stays, so
-- its identifier is never given out again; an account has one live resource.
CREATE TABLE directory_users (
    id uuid NOT NULL,
    profile_id uuid NOT NULL,
    revision bigint DEFAULT 0 NOT NULL,
    deleted_at timestamp with time zone,
    -- Whether the directory relationship itself is active: set false for a
    -- relationship with an identity that signs in elsewhere. An account the
    -- directory manages whole is deactivated through its own status.
    active boolean DEFAULT true NOT NULL,
    CONSTRAINT directory_users_revision_check CHECK ((revision >= 0)),
    CONSTRAINT directory_users_pkey PRIMARY KEY (id),
    CONSTRAINT directory_users_profile_id_fkey FOREIGN KEY (profile_id) REFERENCES profiles(id) ON DELETE CASCADE
);

-- A provisioning source's correlation with a user resource: which connector
-- knows the resource, and by what identifier of its own (SCIM externalId,
-- scoped to that connector). It records provenance; it is neither a
-- condition of reading the resource nor authority to change it.
CREATE TABLE directory_user_sources (
    resource_id uuid NOT NULL,
    connector_id uuid NOT NULL,
    external_id text,
    -- Set with the resource's deletion: the provenance stays, the source's
    -- identifier is free for a new resource.
    retired boolean DEFAULT false NOT NULL,
    -- Whether this source created the resource: provenance, no authority.
    created boolean DEFAULT false NOT NULL,
    -- What the connector was assigned of this user, a set of rights as
    -- bits; 0 once withdrawn or when it was never assigned.
    managed integer DEFAULT 0 NOT NULL,
    CONSTRAINT directory_user_sources_pkey PRIMARY KEY (resource_id, connector_id),
    CONSTRAINT directory_user_sources_external_id_check CHECK ((external_id <> ''::text)),
    CONSTRAINT directory_user_sources_resource_id_fkey FOREIGN KEY (resource_id) REFERENCES directory_users(id) ON DELETE CASCADE,
    CONSTRAINT directory_user_sources_connector_id_fkey FOREIGN KEY (connector_id) REFERENCES provisioning_connectors(id) ON DELETE CASCADE
);

CREATE TABLE profile_phones (
    id uuid NOT NULL,
    profile_id uuid NOT NULL,
    e164 bigint NOT NULL,
    extension integer,
    label character varying(50) DEFAULT 'mobile'::character varying NOT NULL,
    custom_label character varying(100),
    is_primary boolean DEFAULT false NOT NULL,
    can_receive_sms boolean DEFAULT true NOT NULL,
    can_receive_fax boolean DEFAULT false NOT NULL,
    can_receive_voice boolean DEFAULT true NOT NULL,
    verified boolean DEFAULT false NOT NULL,
    verified_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT profile_phones_pkey PRIMARY KEY (id),
    CONSTRAINT profile_phones_profile_id_fkey FOREIGN KEY (profile_id) REFERENCES profiles(id) ON DELETE CASCADE
);

CREATE TABLE projects (
    id uuid NOT NULL,
    name character varying(255) NOT NULL,
    description text DEFAULT ''::text NOT NULL,
    owner_id uuid,
    is_system boolean DEFAULT false NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT projects_pkey PRIMARY KEY (id),
    CONSTRAINT projects_owner_id_fkey FOREIGN KEY (owner_id) REFERENCES profiles(id) ON DELETE SET NULL
);

CREATE TABLE provisioning_credentials (
    id uuid NOT NULL,
    connector_id uuid NOT NULL,
    status text NOT NULL,
    verifier text NOT NULL,
    expires_at timestamp with time zone,
    created_at timestamp with time zone NOT NULL,
    kind text NOT NULL,
    CONSTRAINT provisioning_credentials_kind_check CHECK ((kind = ANY (ARRAY['scim_bearer'::text, 'client_secret'::text]))),
    CONSTRAINT provisioning_credentials_status_check CHECK ((status = ANY (ARRAY['active'::text, 'grace_period'::text, 'expired'::text, 'revoked'::text]))),
    CONSTRAINT provisioning_credentials_pkey PRIMARY KEY (id),
    CONSTRAINT provisioning_credentials_verifier_key UNIQUE (verifier),
    CONSTRAINT provisioning_credentials_connector_id_fkey FOREIGN KEY (connector_id) REFERENCES provisioning_connectors(id)
);

CREATE TABLE recovery_backups (
    profile_id uuid NOT NULL,
    encrypted_data_key bytea NOT NULL,
    seed_hash bytea NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT recovery_backups_pkey PRIMARY KEY (profile_id),
    CONSTRAINT recovery_backups_profile_id_fkey FOREIGN KEY (profile_id) REFERENCES profiles(id) ON DELETE CASCADE
);

CREATE TABLE recovery_shards (
    id uuid NOT NULL,
    profile_id uuid NOT NULL,
    shard_type character varying(20) NOT NULL,
    shamir_preset character varying(30) DEFAULT 'owner_cloud_sid'::character varying NOT NULL,
    shard_index smallint NOT NULL,
    encrypted_data bytea,
    server_pepper bytea NOT NULL,
    cloud_hint character varying(255),
    trusted_person_id uuid,
    consumed boolean DEFAULT false NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT recovery_shards_pkey PRIMARY KEY (id),
    CONSTRAINT recovery_shards_profile_id_fkey FOREIGN KEY (profile_id) REFERENCES profiles(id) ON DELETE CASCADE,
    CONSTRAINT recovery_shards_trusted_person_id_fkey FOREIGN KEY (trusted_person_id) REFERENCES profiles(id) ON DELETE SET NULL
);

CREATE TABLE registration_sources (
    profile_id uuid NOT NULL,
    source_type registration_source_type NOT NULL,
    source_id text NOT NULL,
    referrer_id uuid,
    utm_source text DEFAULT ''::text NOT NULL,
    utm_medium text DEFAULT ''::text NOT NULL,
    utm_campaign text DEFAULT ''::text NOT NULL,
    utm_term text DEFAULT ''::text NOT NULL,
    utm_content text DEFAULT ''::text NOT NULL,
    client_id text,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT registration_sources_pkey PRIMARY KEY (profile_id),
    CONSTRAINT registration_sources_profile_id_fkey FOREIGN KEY (profile_id) REFERENCES profiles(id) ON DELETE CASCADE,
    CONSTRAINT registration_sources_referrer_id_fkey FOREIGN KEY (referrer_id) REFERENCES profiles(id)
);

-- The approved disclosure each of the installation's Profiles holds for one
-- recipient, committed with the holder's consent decision: the snapshot
-- sealed by the owner of the Profile's evidence, opaque here, and the claims
-- its review showed without a value, with their request conditions.
CREATE TABLE binding_disclosures (
    profile_id uuid NOT NULL,
    recipient text NOT NULL,
    revision bigint NOT NULL,
    source bytea,
    sealed bytea,
    absent jsonb,
    decided_by uuid,
    updated_at timestamp with time zone NOT NULL,
    CONSTRAINT binding_disclosures_revision_check CHECK ((revision > 0)),
    -- An ended approval keeps its revision and nothing it approved.
    CONSTRAINT binding_disclosures_approval_check CHECK ((num_nulls(source, sealed, absent, decided_by) IN (0, 4))),
    CONSTRAINT binding_disclosures_pkey PRIMARY KEY (profile_id, recipient),
    CONSTRAINT binding_disclosures_profile_id_fkey FOREIGN KEY (profile_id) REFERENCES profiles(id) ON DELETE CASCADE
);

-- What the installation keeps of the disclosure an admitted outside
-- identity presented, under its reference account: the values, each as
-- schema version, name and value behind their four-byte lengths, of one
-- revision of the holder's approved snapshot, proven at `root`.
CREATE TABLE admitted_disclosures (
    profile_id uuid NOT NULL,
    revision bigint NOT NULL,
    complete boolean NOT NULL,
    root bytea NOT NULL,
    assurance smallint NOT NULL,
    "values" bytea NOT NULL,
    decisions bytea NOT NULL,
    source uuid,
    source_authority bytea,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT admitted_disclosures_source_check CHECK (((source IS NULL) = (source_authority IS NULL))),
    CONSTRAINT admitted_disclosures_source_authority_check CHECK ((octet_length(source_authority) = 32)),
    CONSTRAINT admitted_disclosures_revision_check CHECK ((revision > 0)),
    CONSTRAINT admitted_disclosures_root_check CHECK ((octet_length(root) = 32)),
    CONSTRAINT admitted_disclosures_assurance_check CHECK ((assurance >= 0 AND assurance <= 255)),
    CONSTRAINT admitted_disclosures_pkey PRIMARY KEY (profile_id),
    CONSTRAINT admitted_disclosures_profile_id_fkey FOREIGN KEY (profile_id) REFERENCES profiles(id) ON DELETE CASCADE
);

CREATE TABLE service_bindings (
    binding_id uuid NOT NULL,
    profile_id uuid NOT NULL,
    scope text NOT NULL,
    binding_index integer NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    last_used_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT service_bindings_binding_index_check CHECK ((binding_index >= 0)),
    CONSTRAINT service_bindings_scope_check CHECK ((btrim(scope) <> ''::text)),
    CONSTRAINT service_bindings_pkey PRIMARY KEY (binding_id),
    CONSTRAINT service_bindings_profile_id_binding_index_key UNIQUE (profile_id, binding_index),
    CONSTRAINT service_bindings_profile_id_scope_key UNIQUE (profile_id, scope),
    CONSTRAINT service_bindings_profile_id_fkey FOREIGN KEY (profile_id) REFERENCES profiles(id) ON DELETE CASCADE
);

CREATE TABLE sessions (
    id uuid NOT NULL,
    profile_id uuid NOT NULL,
    client_id character varying(255),
    user_agent_fingerprint uuid,
    device_id uuid,
    ip_address inet,
    user_agent text,
    scopes text DEFAULT ''::text NOT NULL,
    assurance_level character varying(20) DEFAULT 'basic'::character varying NOT NULL,
    is_provisional boolean DEFAULT false NOT NULL,
    passkey_prompt boolean DEFAULT false NOT NULL,
    authenticated_at timestamp with time zone DEFAULT now() NOT NULL,
    amr text DEFAULT ''::text NOT NULL,
    policy_grace boolean DEFAULT false NOT NULL,
    grace_deadline timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    last_activity_at timestamp with time zone,
    elevation_level text,
    elevation_until timestamp with time zone,
    browser_secret_hash bytea,
    authenticated_by uuid,
    browser_csrf bytea,
    issuer_id uuid,
    issued_sub uuid,
    external_sign_in text,
    own_use integer,
    -- The invite this sign-in is about; only accepted_invitations says
    -- whether an application's user accepted it.
    invitation uuid,
    CONSTRAINT sessions_own_use CHECK (((own_use IS NULL) OR ((own_use >= 0) AND (client_id IS NOT NULL)))),
    CONSTRAINT sessions_external_sign_in CHECK ((external_sign_in = ANY (ARRAY['upstream'::text, 'federated'::text]))),
    CONSTRAINT sessions_issued_subject CHECK ((((issuer_id IS NULL) AND (issued_sub IS NULL)) OR ((issuer_id IS NOT NULL) AND (issued_sub IS NOT NULL) AND (client_id IS NOT NULL)))),
    CONSTRAINT sessions_base_assurance CHECK (((assurance_level)::text = ANY ((ARRAY['basic'::character varying, 'standard'::character varying])::text[]))),
    CONSTRAINT sessions_elevation_complete CHECK ((((elevation_level IS NULL) AND (elevation_until IS NULL)) OR ((elevation_level = ANY (ARRAY['elevated'::text, 'critical'::text])) AND (elevation_until IS NOT NULL)))),
    CONSTRAINT sessions_host_address CHECK ((masklen(ip_address) = CASE family(ip_address) WHEN 4 THEN 32 ELSE 128 END)),
    CONSTRAINT sessions_pkey PRIMARY KEY (id),
    CONSTRAINT sessions_authenticated_by_fkey FOREIGN KEY (authenticated_by) REFERENCES sessions(id) ON DELETE SET NULL,
    CONSTRAINT sessions_device_id_fkey FOREIGN KEY (device_id) REFERENCES devices(id),
    CONSTRAINT sessions_issuer_id_fkey FOREIGN KEY (issuer_id) REFERENCES oidc_issuers(id),
    CONSTRAINT sessions_profile_id_fkey FOREIGN KEY (profile_id) REFERENCES profiles(id) ON DELETE CASCADE
);

-- When an ended session was active: what the day's peak of concurrent
-- sessions is counted from once its row is gone. No identity, secret or
-- address; written by a trigger on every session deletion, kept two days.
CREATE TABLE session_intervals (
    started_at timestamp with time zone NOT NULL,
    ended_at timestamp with time zone NOT NULL
);

CREATE INDEX session_intervals_ended_at ON session_intervals USING btree (ended_at);

-- A site's reports of its local application sessions under a session the
-- issuer gave it. No foreign key to sessions: a report outlives its
-- session's end so the termination stays readable, until
-- session_expires_at plus the logout delivery window. state: 1 signed in,
-- 2 signed out (final).
CREATE TABLE reported_application_sessions (
    session_id uuid NOT NULL,
    client_id character varying(255) NOT NULL,
    application_session text NOT NULL,
    profile_id uuid NOT NULL,
    state smallint NOT NULL,
    observed_at timestamp with time zone NOT NULL,
    received_at timestamp with time zone NOT NULL,
    session_expires_at timestamp with time zone NOT NULL,
    CONSTRAINT reported_application_sessions_state CHECK ((state = ANY (ARRAY[1, 2]))),
    CONSTRAINT reported_application_sessions_pkey PRIMARY KEY (session_id, client_id, application_session),
    CONSTRAINT reported_application_sessions_profile_id_fkey FOREIGN KEY (profile_id) REFERENCES profiles(id) ON DELETE CASCADE
);

CREATE INDEX reported_application_sessions_profile ON reported_application_sessions USING btree (profile_id, received_at DESC);

CREATE TABLE upstream_identities (
    id uuid NOT NULL,
    profile_id uuid NOT NULL,
    provider_id uuid NOT NULL,
    upstream_subject character varying(255) NOT NULL,
    upstream_issuer character varying(255),
    upstream_email character varying(255),
    upstream_name character varying(255),
    upstream_picture text,
    linked_at timestamp with time zone DEFAULT now() NOT NULL,
    last_login_at timestamp with time zone,
    login_count bigint DEFAULT 0 NOT NULL,
    CONSTRAINT upstream_identities_pkey PRIMARY KEY (id),
    CONSTRAINT upstream_identities_profile_id_provider_id_key UNIQUE (profile_id, provider_id),
    CONSTRAINT upstream_identities_provider_id_upstream_subject_key UNIQUE (provider_id, upstream_subject),
    CONSTRAINT upstream_identities_profile_id_fkey FOREIGN KEY (profile_id) REFERENCES profiles(id) ON DELETE CASCADE,
    CONSTRAINT upstream_identities_provider_id_fkey FOREIGN KEY (provider_id) REFERENCES upstream_providers(id) ON DELETE CASCADE
);

CREATE TABLE webauthn_user_handles (
    profile_id uuid NOT NULL,
    rp_id text NOT NULL,
    user_handle bytea NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT webauthn_user_handles_user_handle_check CHECK ((octet_length(user_handle) = 16)),
    CONSTRAINT webauthn_user_handles_pkey PRIMARY KEY (profile_id, rp_id),
    CONSTRAINT webauthn_user_handles_rp_id_user_handle_key UNIQUE (rp_id, user_handle),
    CONSTRAINT webauthn_user_handles_profile_id_fkey FOREIGN KEY (profile_id) REFERENCES profiles(id) ON DELETE CASCADE
);

CREATE TABLE access_requests (
    id uuid NOT NULL,
    requester_id uuid NOT NULL,
    project_id uuid NOT NULL,
    role_key text NOT NULL,
    justification text,
    requested_duration_hours integer,
    status text DEFAULT 'pending'::text NOT NULL,
    reviewed_by uuid,
    review_comment text,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    reviewed_at timestamp with time zone,
    expires_at timestamp with time zone,
    CONSTRAINT access_requests_pkey PRIMARY KEY (id),
    CONSTRAINT access_requests_project_id_fkey FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE,
    CONSTRAINT access_requests_requester_id_fkey FOREIGN KEY (requester_id) REFERENCES profiles(id) ON DELETE CASCADE,
    CONSTRAINT access_requests_reviewed_by_fkey FOREIGN KEY (reviewed_by) REFERENCES profiles(id)
);

CREATE TABLE applications (
    id uuid NOT NULL,
    project_id uuid NOT NULL,
    name text NOT NULL,
    revision bigint DEFAULT 0 NOT NULL,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL,
    system_integration text,
    operated_by_organization boolean NOT NULL,
    -- The pages the application's frontend serves, read and written whole.
    pages jsonb,
    CONSTRAINT applications_revision_check CHECK ((revision >= 0)),
    CONSTRAINT applications_id_project_id_key UNIQUE (id, project_id),
    CONSTRAINT applications_pkey PRIMARY KEY (id),
    CONSTRAINT applications_project_id_fkey FOREIGN KEY (project_id) REFERENCES projects(id)
);

CREATE TABLE branding_configs (
    id uuid NOT NULL,
    project_id uuid NOT NULL,
    status text DEFAULT 'draft'::text NOT NULL,
    data jsonb NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    revision bigint DEFAULT 0 NOT NULL,
    CONSTRAINT branding_configs_revision_check CHECK ((revision >= 0)),
    CONSTRAINT branding_configs_status_check CHECK ((status = ANY (ARRAY['draft'::text, 'published'::text, 'archived'::text]))),
    CONSTRAINT branding_configs_pkey PRIMARY KEY (id),
    CONSTRAINT branding_configs_project_id_fkey FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
);

CREATE TABLE claim_grants (
    id uuid NOT NULL,
    consent_id uuid NOT NULL,
    claim_name text NOT NULL,
    claim_type text DEFAULT 'data'::text NOT NULL,
    mode text DEFAULT 'static'::text NOT NULL,
    granted_at timestamp with time zone DEFAULT now() NOT NULL,
    revoked_at timestamp with time zone,
    disclosed_value text,
    disclosed_verified boolean,
    -- The decided form of a data claim: its value with its verification.
    requires_verification boolean DEFAULT false NOT NULL,
    CONSTRAINT claim_grants_claim_type_check CHECK ((claim_type = ANY (ARRAY['data'::text, 'attestation'::text]))),
    CONSTRAINT claim_grants_mode_check CHECK ((mode = ANY (ARRAY['static'::text, 'subscribed'::text]))),
    CONSTRAINT claim_grants_consent_id_claim_name_key UNIQUE (consent_id, claim_name),
    CONSTRAINT claim_grants_pkey PRIMARY KEY (id),
    CONSTRAINT claim_grants_consent_id_fkey FOREIGN KEY (consent_id) REFERENCES consents(id) ON DELETE CASCADE
);

CREATE TABLE groups (
    id uuid NOT NULL,
    project_id uuid NOT NULL,
    name text NOT NULL,
    description text,
    parent_group_id uuid,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT groups_pkey PRIMARY KEY (id),
    CONSTRAINT groups_project_id_name_key UNIQUE (project_id, name),
    CONSTRAINT groups_parent_group_id_fkey FOREIGN KEY (parent_group_id) REFERENCES groups(id) ON DELETE SET NULL,
    CONSTRAINT groups_project_id_fkey FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
);

CREATE TABLE initial_access_tokens (
    id uuid NOT NULL,
    project_id uuid NOT NULL,
    token_hash bytea NOT NULL,
    max_clients integer NOT NULL,
    clients_registered integer DEFAULT 0 NOT NULL,
    allowed_scopes text DEFAULT ''::text NOT NULL,
    allowed_grant_types text DEFAULT ''::text NOT NULL,
    allowed_redirect_patterns text DEFAULT ''::text NOT NULL,
    created_by uuid NOT NULL,
    revoked boolean DEFAULT false NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    created_at timestamp with time zone NOT NULL,
    CONSTRAINT initial_access_tokens_clients_registered_check CHECK ((clients_registered >= 0)),
    CONSTRAINT initial_access_tokens_max_clients_check CHECK ((max_clients >= 0)),
    CONSTRAINT initial_access_tokens_pkey PRIMARY KEY (id),
    CONSTRAINT initial_access_tokens_token_hash_key UNIQUE (token_hash),
    CONSTRAINT initial_access_tokens_project_id_fkey FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
);

CREATE TABLE machine_users (
    id uuid NOT NULL,
    project_id uuid NOT NULL,
    machine_type character varying(20) DEFAULT 'service'::character varying NOT NULL,
    owner_type character varying(20) NOT NULL,
    owner_id uuid,
    client_id character varying(255) NOT NULL,
    display_name character varying(255) NOT NULL,
    description text,
    status character varying(20) DEFAULT 'active'::character varying NOT NULL,
    scopes text DEFAULT ''::text NOT NULL,
    ip_allowlist text DEFAULT ''::text NOT NULL,
    rate_limit_rpm integer DEFAULT 0 NOT NULL,
    max_token_lifetime integer,
    last_used_at timestamp with time zone,
    expires_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT machine_users_machine_type_check CHECK (((machine_type)::text = ANY ((ARRAY['service'::character varying, 'bot'::character varying, 'agent'::character varying])::text[]))),
    CONSTRAINT machine_users_owner_type_check CHECK (((owner_type)::text = ANY ((ARRAY['profile'::character varying, 'organization'::character varying, 'system'::character varying])::text[]))),
    CONSTRAINT machine_users_owner_id_check CHECK ((((owner_type)::text = 'system'::text) = (owner_id IS NULL))),
    CONSTRAINT machine_users_status_check CHECK (((status)::text = ANY ((ARRAY['active'::character varying, 'suspended'::character varying, 'expired'::character varying, 'deleted'::character varying])::text[]))),
    CONSTRAINT machine_users_client_id_key UNIQUE (client_id),
    CONSTRAINT machine_users_pkey PRIMARY KEY (id),
    CONSTRAINT machine_users_project_id_fkey FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
);

CREATE TABLE oidc_issuer_signing_keys (
    issuer_id uuid NOT NULL,
    generation integer NOT NULL,
    key_id text NOT NULL,
    algorithm text NOT NULL,
    public_key bytea NOT NULL,
    public_exponent bytea,
    sealed_private_key bytea NOT NULL,
    created_at timestamp with time zone NOT NULL,
    published_at timestamp with time zone,
    activated_at timestamp with time zone,
    CONSTRAINT oidc_issuer_signing_keys_generation_check CHECK ((generation >= 1)),
    CONSTRAINT oidc_issuer_signing_keys_first_active_check CHECK (((generation > 1) OR (activated_at IS NOT NULL))),
    CONSTRAINT oidc_issuer_signing_keys_public_key_check CHECK ((((algorithm = 'EdDSA'::text) AND (octet_length(public_key) = 32) AND (public_exponent IS NULL)) OR ((algorithm = 'RS256'::text) AND (octet_length(public_key) >= 256) AND (octet_length(public_exponent) BETWEEN 1 AND 8)))),
    CONSTRAINT oidc_issuer_signing_keys_pkey PRIMARY KEY (issuer_id, generation),
    CONSTRAINT oidc_issuer_signing_keys_issuer_id_fkey FOREIGN KEY (issuer_id) REFERENCES oidc_issuers(id)
);

CREATE TABLE password_history_epochs (
    id uuid NOT NULL,
    owner_id uuid NOT NULL,
    suite text NOT NULL,
    public_key bytea NOT NULL,
    ksf_memory_kib integer NOT NULL,
    ksf_passes integer NOT NULL,
    ksf_lanes integer NOT NULL,
    ksf_salt bytea NOT NULL,
    status text NOT NULL,
    created_at timestamp with time zone NOT NULL,
    CONSTRAINT password_history_epochs_ksf_lanes_check CHECK ((ksf_lanes > 0)),
    CONSTRAINT password_history_epochs_ksf_memory_kib_check CHECK ((ksf_memory_kib > 0)),
    CONSTRAINT password_history_epochs_ksf_passes_check CHECK ((ksf_passes > 0)),
    CONSTRAINT password_history_epochs_ksf_salt_check CHECK ((octet_length(ksf_salt) = 32)),
    CONSTRAINT password_history_epochs_public_key_check CHECK ((octet_length(public_key) = 32)),
    CONSTRAINT password_history_epochs_status_check CHECK ((status = ANY (ARRAY['active'::text, 'compare_only'::text, 'retired'::text]))),
    CONSTRAINT password_history_epochs_suite_check CHECK ((suite = 'pallas-poseidon-v1'::text)),
    CONSTRAINT password_history_epochs_pkey PRIMARY KEY (id),
    CONSTRAINT password_history_epochs_owner_id_fkey FOREIGN KEY (owner_id) REFERENCES password_histories(owner_id) ON DELETE CASCADE
);

CREATE TABLE profile_grants (
    id uuid NOT NULL,
    project_id uuid NOT NULL,
    profile_id uuid NOT NULL,
    role_keys text DEFAULT ''::text NOT NULL,
    granted_by text,
    expires_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT profile_grants_pkey PRIMARY KEY (id),
    CONSTRAINT profile_grants_project_id_profile_id_key UNIQUE (project_id, profile_id),
    CONSTRAINT profile_grants_profile_id_fkey FOREIGN KEY (profile_id) REFERENCES profiles(id) ON DELETE CASCADE,
    CONSTRAINT profile_grants_project_id_fkey FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
);

CREATE TABLE roles (
    id uuid NOT NULL,
    project_id uuid NOT NULL,
    name text NOT NULL,
    description text,
    permissions text DEFAULT ''::text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    key text DEFAULT ''::text NOT NULL,
    group_label text,
    revision bigint DEFAULT 0 NOT NULL,
    CONSTRAINT roles_revision_check CHECK ((revision >= 0)),
    CONSTRAINT roles_pkey PRIMARY KEY (id),
    CONSTRAINT roles_project_id_key_key UNIQUE (project_id, key),
    CONSTRAINT roles_project_id_name_key UNIQUE (project_id, name),
    CONSTRAINT roles_project_id_fkey FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
);

CREATE TABLE scim_outbound_targets (
    id uuid NOT NULL,
    client_id text NOT NULL,
    project_id uuid NOT NULL,
    display_name text NOT NULL,
    endpoint_url text NOT NULL,
    auth_config jsonb NOT NULL,
    attribute_mapping jsonb DEFAULT '{"mappings": []}'::jsonb NOT NULL,
    group_push jsonb DEFAULT '{"enabled": false, "mapping": []}'::jsonb NOT NULL,
    sync_config jsonb DEFAULT '{"max_retry_attempts": 5, "retry_backoff_base_secs": 1}'::jsonb NOT NULL,
    enabled boolean DEFAULT true NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT scim_outbound_targets_pkey PRIMARY KEY (id),
    CONSTRAINT scim_outbound_targets_project_id_fkey FOREIGN KEY (project_id) REFERENCES projects(id)
);

CREATE TABLE group_members (
    group_id uuid NOT NULL,
    profile_id uuid NOT NULL,
    added_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT group_members_pkey PRIMARY KEY (group_id, profile_id),
    CONSTRAINT group_members_group_id_fkey FOREIGN KEY (group_id) REFERENCES groups(id) ON DELETE CASCADE,
    CONSTRAINT group_members_profile_id_fkey FOREIGN KEY (profile_id) REFERENCES profiles(id) ON DELETE CASCADE
);

-- Why a member belongs to a group: one row per assignment. group_members
-- holds the members that have at least one assignment standing and is what
-- access decisions read; it is settled in the transaction that changes an
-- assignment or the relationship one rests on.
CREATE TABLE group_member_origins (
    group_id uuid NOT NULL,
    profile_id uuid NOT NULL,
    -- The inbound provisioning connector that made the assignment; the nil
    -- UUID for one made locally.
    connector_id uuid NOT NULL,
    -- The directory user resource a connector's assignment rests on: it
    -- stands while that resource is live and active. NULL for a local one.
    resource_id uuid,
    added_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT group_member_origins_pkey PRIMARY KEY (group_id, profile_id, connector_id),
    CONSTRAINT group_member_origins_group_id_fkey FOREIGN KEY (group_id) REFERENCES groups(id) ON DELETE CASCADE,
    CONSTRAINT group_member_origins_profile_id_fkey FOREIGN KEY (profile_id) REFERENCES profiles(id) ON DELETE CASCADE
);

CREATE INDEX idx_group_member_origins_resource ON group_member_origins USING btree (resource_id) WHERE resource_id IS NOT NULL;

-- The assignments of one account, read with every user of the directory, in
-- the order they are answered.
CREATE INDEX idx_group_member_origins_profile ON group_member_origins USING btree (profile_id, group_id, connector_id);

CREATE TABLE impersonation_grants (
    id uuid NOT NULL,
    machine_user_id uuid NOT NULL,
    target_type character varying(20) NOT NULL,
    target character varying(255) NOT NULL,
    allowed_scopes text DEFAULT ''::text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT impersonation_grants_target_type_check CHECK (((target_type)::text = ANY ((ARRAY['role'::character varying, 'user'::character varying])::text[]))),
    CONSTRAINT impersonation_grants_machine_user_id_target_type_target_key UNIQUE (machine_user_id, target_type, target),
    CONSTRAINT impersonation_grants_pkey PRIMARY KEY (id),
    CONSTRAINT impersonation_grants_machine_user_id_fkey FOREIGN KEY (machine_user_id) REFERENCES machine_users(id) ON DELETE CASCADE
);

CREATE TABLE invites (
    id uuid NOT NULL,
    code character varying(8) NOT NULL,
    created_by uuid,
    created_by_name text DEFAULT ''::text NOT NULL,
    metadata jsonb DEFAULT '{}'::jsonb NOT NULL,
    max_uses integer DEFAULT 1 NOT NULL,
    use_count integer DEFAULT 0 NOT NULL,
    expires_at timestamp with time zone,
    active boolean DEFAULT true NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    created_by_machine uuid,
    -- The page the invite's link opens; null for a code without a link.
    page_url text,
    application_id uuid,
    page_registration uuid,
    -- The other installation told of the invite, kept once; the nil pair is
    -- the federation's platform.
    receiver_organization uuid,
    receiver_site uuid,
    -- Whom the invite is addressed to, null for one shared by hand; a mailbox
    -- with its address, sealed for the invite.
    addressee text,
    addressee_mailbox bytea,
    -- Who invites and to what, as the inviting application words it.
    display_inviter text,
    display_destination text,
    -- What the application attached for itself, returned only with an
    -- acceptance; dropped when no acceptance can return it any more.
    application_payload bytea,
    CONSTRAINT invites_application_payload CHECK ((octet_length(application_payload) <= 4096)),
    CONSTRAINT invites_addressee CHECK ((addressee IN ('mailbox', 'local_holder', 'federated_holder'))),
    CONSTRAINT invites_addressed_mailbox CHECK (((addressee IS NOT DISTINCT FROM 'federated_holder') OR ((addressee IS NOT DISTINCT FROM 'mailbox') = (addressee_mailbox IS NOT NULL)))),
    CONSTRAINT invites_whole_display CHECK (((display_inviter IS NULL) = (display_destination IS NULL))),
    CONSTRAINT invites_whole_receiver CHECK (((receiver_organization IS NULL) = (receiver_site IS NULL))),
    CONSTRAINT invites_one_creator CHECK (((created_by IS NULL) <> (created_by_machine IS NULL))),
    CONSTRAINT invites_pkey PRIMARY KEY (id),
    CONSTRAINT invites_created_by_fkey FOREIGN KEY (created_by) REFERENCES profiles(id),
    CONSTRAINT invites_created_by_machine_fkey FOREIGN KEY (created_by_machine) REFERENCES machine_users(id)
);

CREATE TABLE machine_user_credentials (
    kid character varying(255) NOT NULL,
    machine_user_id uuid NOT NULL,
    credential_type character varying(30) NOT NULL,
    credential_data text NOT NULL,
    algorithm character varying(20),
    status character varying(20) DEFAULT 'active'::character varying NOT NULL,
    expires_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT machine_user_credentials_credential_type_check CHECK (((credential_type)::text = ANY ((ARRAY['client_secret'::character varying, 'private_key_jwt'::character varying, 'mtls'::character varying, 'workload_identity'::character varying])::text[]))),
    CONSTRAINT machine_user_credentials_status_check CHECK (((status)::text = ANY ((ARRAY['active'::character varying, 'grace_period'::character varying, 'expired'::character varying, 'revoked'::character varying])::text[]))),
    CONSTRAINT machine_user_credentials_pkey PRIMARY KEY (kid),
    CONSTRAINT machine_user_credentials_machine_user_id_fkey FOREIGN KEY (machine_user_id) REFERENCES machine_users(id) ON DELETE CASCADE
);

CREATE TABLE password_history_entries (
    epoch_id uuid NOT NULL,
    owner_id uuid NOT NULL,
    seq bigint NOT NULL,
    entry bytea NOT NULL,
    operation_id uuid NOT NULL,
    policy_version integer NOT NULL,
    created_at timestamp with time zone NOT NULL,
    CONSTRAINT password_history_entries_entry_check CHECK ((octet_length(entry) = 32)),
    CONSTRAINT password_history_entries_pkey PRIMARY KEY (epoch_id, seq),
    CONSTRAINT password_history_entries_epoch_id_fkey FOREIGN KEY (epoch_id) REFERENCES password_history_epochs(id) ON DELETE CASCADE,
    CONSTRAINT password_history_entries_owner_id_fkey FOREIGN KEY (owner_id) REFERENCES password_histories(owner_id) ON DELETE CASCADE
);

CREATE TABLE protected_resources (
    id uuid NOT NULL,
    application_id uuid,
    issuer_id uuid NOT NULL,
    indicator text NOT NULL,
    scopes text DEFAULT ''::text NOT NULL,
    state text NOT NULL,
    revision bigint DEFAULT 0 NOT NULL,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL,
    CONSTRAINT protected_resources_check CHECK (((state = 'retired'::text) = (application_id IS NULL))),
    CONSTRAINT protected_resources_revision_check CHECK ((revision >= 0)),
    CONSTRAINT protected_resources_state_check CHECK ((state = ANY (ARRAY['active'::text, 'inactive'::text, 'retired'::text]))),
    CONSTRAINT protected_resources_application_id_key UNIQUE (application_id),
    CONSTRAINT protected_resources_issuer_id_indicator_key UNIQUE (issuer_id, indicator),
    CONSTRAINT protected_resources_pkey PRIMARY KEY (id),
    CONSTRAINT protected_resources_application_id_fkey FOREIGN KEY (application_id) REFERENCES applications(id),
    CONSTRAINT protected_resources_issuer_id_fkey FOREIGN KEY (issuer_id) REFERENCES oidc_issuers(id)
);

CREATE TABLE scim_outbound_dlq (
    id uuid NOT NULL,
    target_id uuid NOT NULL,
    event_type text NOT NULL,
    payload jsonb NOT NULL,
    sid_entity_id uuid NOT NULL,
    entity_type text NOT NULL,
    error text NOT NULL,
    attempts integer DEFAULT 1 NOT NULL,
    first_attempt timestamp with time zone DEFAULT now() NOT NULL,
    last_attempt timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT scim_outbound_dlq_entity_type_check CHECK ((entity_type = ANY (ARRAY['user'::text, 'group'::text]))),
    CONSTRAINT scim_outbound_dlq_pkey PRIMARY KEY (id),
    CONSTRAINT scim_outbound_dlq_target_id_fkey FOREIGN KEY (target_id) REFERENCES scim_outbound_targets(id) ON DELETE CASCADE
);

CREATE TABLE scim_outbound_records (
    target_id uuid NOT NULL,
    sid_entity_id uuid NOT NULL,
    entity_type text NOT NULL,
    downstream_id text NOT NULL,
    last_synced_at timestamp with time zone DEFAULT now() NOT NULL,
    last_error text,
    failure_count integer DEFAULT 0 NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT scim_outbound_records_entity_type_check CHECK ((entity_type = ANY (ARRAY['user'::text, 'group'::text]))),
    CONSTRAINT scim_outbound_records_pkey PRIMARY KEY (target_id, sid_entity_id, entity_type),
    CONSTRAINT scim_outbound_records_target_id_fkey FOREIGN KEY (target_id) REFERENCES scim_outbound_targets(id) ON DELETE CASCADE
);

CREATE TABLE authorization_codes (
    code_hash bytea NOT NULL,
    profile_id uuid NOT NULL,
    client_id character varying(255) NOT NULL,
    redirect_uri text NOT NULL,
    scopes text DEFAULT ''::text NOT NULL,
    code_challenge character varying(128),
    expires_at timestamp with time zone NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    used boolean DEFAULT false NOT NULL,
    session_id uuid,
    nonce text,
    resource_id uuid NOT NULL,
    authorizing_session_id uuid NOT NULL,
    authenticated_at timestamp with time zone NOT NULL,
    amr text NOT NULL,
    assurance_level text NOT NULL,
    elevation_level text,
    elevation_until timestamp with time zone,
    presentation bytea,
    issuer_site_certificate bytea,
    issuer_site_chain bytea,
    invitation_confirmation bytea,
    external_sign_in text,
    own_use integer,
    -- The invite redeeming the code accepts, if it is for one.
    invitation uuid,
    CONSTRAINT authorization_codes_own_use CHECK ((own_use >= 0)),
    CONSTRAINT authorization_codes_issuer_site CHECK (((issuer_site_certificate IS NULL) = (issuer_site_chain IS NULL))),
    CONSTRAINT authorization_codes_external_sign_in CHECK ((external_sign_in = ANY (ARRAY['upstream'::text, 'federated'::text]))),
    CONSTRAINT authorization_codes_pkey PRIMARY KEY (code_hash),
    CONSTRAINT authorization_codes_authorizing_session_id_fkey FOREIGN KEY (authorizing_session_id) REFERENCES sessions(id) ON DELETE CASCADE,
    CONSTRAINT authorization_codes_profile_id_fkey FOREIGN KEY (profile_id) REFERENCES profiles(id) ON DELETE CASCADE,
    CONSTRAINT authorization_codes_resource_id_fkey FOREIGN KEY (resource_id) REFERENCES protected_resources(id)
);

-- A browser authorization awaiting or carrying the user's consent decision,
-- from the review to the issuer's one code issuance. It ends with the IdP
-- session that authenticated it.
CREATE TABLE authorization_operations (
    id uuid NOT NULL,
    issuer_id uuid NOT NULL,
    client_id text NOT NULL,
    redirect_uri text NOT NULL,
    response_type text NOT NULL,
    state text,
    code_challenge text,
    code_challenge_method text,
    nonce text,
    resource_id uuid NOT NULL,
    scopes text NOT NULL,
    acr_values text,
    claim_requests jsonb NOT NULL,
    site_request jsonb,
    held_disclosure bytea,
    requested_invitation bytea,
    -- The invite of this installation the request named, when it is for the
    -- Profile signing in.
    invitation uuid,
    session_id uuid NOT NULL,
    profile_id uuid NOT NULL,
    status text NOT NULL,
    revision bigint NOT NULL,
    decision jsonb,
    created_at timestamp with time zone NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    decided_at timestamp with time zone,
    CONSTRAINT authorization_operations_pkey PRIMARY KEY (id),
    CONSTRAINT authorization_operations_status_check CHECK ((status = ANY (ARRAY['awaiting_consent'::text, 'awaiting_presentation'::text, 'approved'::text, 'presented'::text, 'denied'::text, 'completed'::text, 'expired'::text]))),
    CONSTRAINT authorization_operations_revision_check CHECK ((revision >= 0)),
    CONSTRAINT authorization_operations_held_disclosure_check CHECK (((held_disclosure IS NULL) OR ((octet_length(held_disclosure) = 32) AND (site_request IS NOT NULL)))),
    CONSTRAINT authorization_operations_requested_invitation_check CHECK (((requested_invitation IS NULL) OR ((octet_length(requested_invitation) = 48) AND (site_request IS NOT NULL)))),
    CONSTRAINT authorization_operations_issuer_id_fkey FOREIGN KEY (issuer_id) REFERENCES oidc_issuers(id),
    CONSTRAINT authorization_operations_resource_id_fkey FOREIGN KEY (resource_id) REFERENCES protected_resources(id),
    CONSTRAINT authorization_operations_session_id_fkey FOREIGN KEY (session_id) REFERENCES sessions(id) ON DELETE CASCADE,
    CONSTRAINT authorization_operations_profile_id_fkey FOREIGN KEY (profile_id) REFERENCES profiles(id) ON DELETE CASCADE
);

CREATE INDEX authorization_operations_expires_at_idx ON authorization_operations (expires_at);

CREATE INDEX authorization_operations_session_id_idx ON authorization_operations (session_id);

CREATE INDEX authorization_operations_profile_id_idx ON authorization_operations (profile_id);

CREATE TABLE cedar_policies (
    id uuid NOT NULL,
    project_id uuid,
    resource_id uuid,
    name text NOT NULL,
    description text,
    policy_text text NOT NULL,
    effect text NOT NULL,
    enabled boolean DEFAULT true NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    revision bigint DEFAULT 0 NOT NULL,
    CONSTRAINT cedar_policies_check CHECK (((project_id IS NULL) OR (resource_id IS NULL))),
    CONSTRAINT cedar_policies_revision_check CHECK ((revision >= 0)),
    CONSTRAINT cedar_policies_pkey PRIMARY KEY (id),
    CONSTRAINT cedar_policies_project_id_resource_id_name_key UNIQUE NULLS NOT DISTINCT (project_id, resource_id, name),
    CONSTRAINT cedar_policies_project_id_fkey FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE,
    CONSTRAINT cedar_policies_resource_fk FOREIGN KEY (resource_id) REFERENCES protected_resources(id)
);

CREATE TABLE device_authorization_codes (
    id uuid NOT NULL,
    client_id character varying(255) NOT NULL,
    device_code_hash bytea NOT NULL,
    user_code character varying(16) NOT NULL,
    scope text,
    status character varying(32) DEFAULT 'pending'::character varying NOT NULL,
    authorized_by uuid,
    project_id uuid NOT NULL,
    interval_secs integer DEFAULT 5 NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    authorized_at timestamp with time zone,
    last_polled_at timestamp with time zone,
    redeemed_session_id uuid,
    resource_id uuid NOT NULL,
    authorizing_session_id uuid,
    authenticated_at timestamp with time zone,
    amr text,
    assurance_level text,
    elevation_level text,
    elevation_until timestamp with time zone,
    external_sign_in text,
    own_use integer,
    CONSTRAINT device_authorization_codes_own_use CHECK (((own_use IS NULL) OR ((own_use >= 0) AND (authorizing_session_id IS NOT NULL)))),
    CONSTRAINT device_authorization_codes_external_sign_in CHECK ((external_sign_in = ANY (ARRAY['upstream'::text, 'federated'::text]))),
    CONSTRAINT device_authorization_codes_approval_whole CHECK ((((authorizing_session_id IS NULL) AND (authenticated_at IS NULL) AND (amr IS NULL) AND (assurance_level IS NULL) AND (elevation_level IS NULL) AND (external_sign_in IS NULL)) OR ((authorizing_session_id IS NOT NULL) AND (authenticated_at IS NOT NULL) AND (amr IS NOT NULL) AND (assurance_level IS NOT NULL)))),
    CONSTRAINT device_authorization_codes_status_known CHECK (((status)::text = ANY ((ARRAY['pending'::character varying, 'authorized'::character varying, 'denied'::character varying, 'expired'::character varying, 'redeemed'::character varying])::text[]))),
    CONSTRAINT device_authorization_codes_pkey PRIMARY KEY (id),
    CONSTRAINT device_authorization_codes_authorized_by_fkey FOREIGN KEY (authorized_by) REFERENCES profiles(id) ON DELETE SET NULL,
    CONSTRAINT device_authorization_codes_project_id_fkey FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE,
    CONSTRAINT device_authorization_codes_redeemed_session_id_fkey FOREIGN KEY (redeemed_session_id) REFERENCES sessions(id) ON DELETE SET NULL,
    CONSTRAINT device_authorization_codes_resource_id_fkey FOREIGN KEY (resource_id) REFERENCES protected_resources(id)
);

CREATE TABLE invite_redemptions (
    invite_id uuid NOT NULL,
    profile_id uuid NOT NULL,
    redeemed_at timestamp with time zone DEFAULT now() NOT NULL,
    credential_id uuid,
    CONSTRAINT invite_redemptions_pkey PRIMARY KEY (invite_id, profile_id),
    CONSTRAINT invite_redemptions_credential_id_fkey FOREIGN KEY (credential_id) REFERENCES credentials(id) ON DELETE SET NULL,
    CONSTRAINT invite_redemptions_invite_id_fkey FOREIGN KEY (invite_id) REFERENCES invites(id) ON DELETE CASCADE,
    CONSTRAINT invite_redemptions_profile_id_fkey FOREIGN KEY (profile_id) REFERENCES profiles(id) ON DELETE CASCADE
);

-- The invites delivered to Profiles by their usernames, and which of them
-- the Profile took off its list.
CREATE TABLE received_invitations (
    profile_id uuid NOT NULL,
    invite_id uuid NOT NULL,
    received_at timestamp with time zone NOT NULL,
    dismissed boolean NOT NULL,
    CONSTRAINT received_invitations_pkey PRIMARY KEY (profile_id, invite_id),
    CONSTRAINT received_invitations_invite_id_fkey FOREIGN KEY (invite_id) REFERENCES invites(id) ON DELETE CASCADE,
    CONSTRAINT received_invitations_profile_id_fkey FOREIGN KEY (profile_id) REFERENCES profiles(id) ON DELETE CASCADE
);

-- The invites Profiles accepted in a completed sign-in to the application
-- each invite is for.
CREATE TABLE accepted_invitations (
    invite_id uuid NOT NULL,
    profile_id uuid NOT NULL,
    accepted_at timestamp with time zone NOT NULL,
    CONSTRAINT accepted_invitations_pkey PRIMARY KEY (invite_id, profile_id),
    CONSTRAINT accepted_invitations_invite_id_fkey FOREIGN KEY (invite_id) REFERENCES invites(id) ON DELETE CASCADE,
    CONSTRAINT accepted_invitations_profile_id_fkey FOREIGN KEY (profile_id) REFERENCES profiles(id) ON DELETE CASCADE
);

CREATE TABLE oauth2_clients (
    client_id character varying(255) NOT NULL,
    client_secret_hash bytea,
    redirect_uris text[] DEFAULT '{}'::text[] NOT NULL,
    allowed_scopes text DEFAULT 'openid profile email'::text NOT NULL,
    grant_types text DEFAULT 'authorization_code'::text NOT NULL,
    client_name character varying(255) NOT NULL,
    active boolean DEFAULT true NOT NULL,
    project_id uuid DEFAULT '00000000-0000-0000-0000-000000000000'::uuid NOT NULL,
    application_type character varying(32) DEFAULT 'web'::character varying NOT NULL,
    required_acr character varying(20),
    required_amr text DEFAULT ''::text NOT NULL,
    enforcement_mode character varying(20) DEFAULT 'audit'::character varying NOT NULL,
    min_device_assurance character varying(20),
    require_verified_email boolean,
    require_verified_phone boolean,
    backchannel_logout_uri text,
    backchannel_logout_session_required boolean DEFAULT false NOT NULL,
    claim_mappings text,
    claim_requests text,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    logo_uri text,
    login_strategy text DEFAULT 'local_first'::text NOT NULL,
    show_federation_button boolean DEFAULT true NOT NULL,
    federation_timeout_ms integer DEFAULT 500 NOT NULL,
    unified_input boolean DEFAULT false NOT NULL,
    subject_type character varying(20) DEFAULT 'public'::character varying NOT NULL,
    id_token_signed_response_alg text NOT NULL CHECK (id_token_signed_response_alg IN ('EdDSA', 'RS256')),
    sector_identifier_uri text,
    token_endpoint_auth_method character varying(32) DEFAULT 'client_secret_post'::character varying NOT NULL,
    response_types text DEFAULT 'code'::text NOT NULL,
    contacts text[] DEFAULT '{}'::text[] NOT NULL,
    registration_access_token_hash bytea,
    org_id uuid,
    client_id_issued_at timestamp with time zone DEFAULT now() NOT NULL,
    client_secret_expires_at timestamp with time zone,
    registration_iat uuid,
    revision bigint DEFAULT 0 NOT NULL,
    application_id uuid NOT NULL,
    default_resource uuid,
    jwks text,
    post_logout_redirect_uris text[] DEFAULT '{}'::text[] NOT NULL,
    participant_admission bytea,
    dpop_mode character varying(16) DEFAULT 'accepted'::character varying NOT NULL,
    dpop_proof_max_age smallint,
    dpop_bound_access_tokens boolean DEFAULT false NOT NULL,
    backchannel_logout_retries integer DEFAULT 5 NOT NULL,
    CONSTRAINT oauth2_clients_logout_retries CHECK (((backchannel_logout_retries >= 0) AND (backchannel_logout_retries <= 2147483646))),
    CONSTRAINT oauth2_clients_dpop_mode_known CHECK (((dpop_mode)::text = ANY (ARRAY['off'::text, 'accepted'::text, 'required'::text]))),
    CONSTRAINT oauth2_clients_dpop_proof_max_age_in_window CHECK (((dpop_proof_max_age IS NULL) OR ((dpop_proof_max_age >= 1) AND (dpop_proof_max_age <= 60)))),
    CONSTRAINT oauth2_clients_dpop_bound_only_while_not_off CHECK ((NOT (dpop_bound_access_tokens AND ((dpop_mode)::text = 'off'::text)))),
    CONSTRAINT oauth2_clients_revision_non_negative CHECK ((revision >= 0)),
    CONSTRAINT oauth2_clients_application_unique UNIQUE (application_id),
    CONSTRAINT oauth2_clients_pkey PRIMARY KEY (client_id),
    CONSTRAINT oauth2_clients_application_fk FOREIGN KEY (application_id, project_id) REFERENCES applications(id, project_id),
    CONSTRAINT oauth2_clients_default_resource_fkey FOREIGN KEY (default_resource) REFERENCES protected_resources(id),
    CONSTRAINT oauth2_clients_org_id_fkey FOREIGN KEY (org_id) REFERENCES organizations(id),
    CONSTRAINT oauth2_clients_project_id_fkey FOREIGN KEY (project_id) REFERENCES projects(id)
);

CREATE TABLE refresh_tokens (
    id uuid NOT NULL,
    token_hash bytea NOT NULL,
    session_id uuid NOT NULL,
    profile_id uuid NOT NULL,
    client_id character varying(255) NOT NULL,
    scopes text DEFAULT ''::text NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    revoked boolean DEFAULT false NOT NULL,
    replaced_by uuid,
    family_id uuid NOT NULL,
    grace_expires_at timestamp with time zone,
    dpop_jkt text,
    resource_id uuid NOT NULL,
    CONSTRAINT refresh_tokens_pkey PRIMARY KEY (id),
    CONSTRAINT refresh_tokens_token_hash_key UNIQUE (token_hash),
    CONSTRAINT refresh_tokens_profile_id_fkey FOREIGN KEY (profile_id) REFERENCES profiles(id) ON DELETE CASCADE,
    CONSTRAINT refresh_tokens_resource_id_fkey FOREIGN KEY (resource_id) REFERENCES protected_resources(id),
    CONSTRAINT refresh_tokens_session_id_fkey FOREIGN KEY (session_id) REFERENCES sessions(id) ON DELETE CASCADE
);

-- The refresh credentials of a native session, one generation at a time,
-- bound to its application key. A rotated generation keeps the exchange that
-- rotated it, its successor and, until the successor is used, the sealed
-- result a retry of that exchange receives until redeliver_until.
CREATE TABLE native_generations (
    id uuid NOT NULL,
    session_id uuid NOT NULL,
    key_jkt text NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    created_at timestamp with time zone NOT NULL,
    exchange bytea,
    successor_id uuid,
    redeliver_until timestamp with time zone,
    sealed bytea,
    CONSTRAINT native_generations_pkey PRIMARY KEY (id),
    CONSTRAINT native_generations_session_id_fkey FOREIGN KEY (session_id) REFERENCES sessions(id) ON DELETE CASCADE,
    CONSTRAINT native_generations_exchange_check CHECK (exchange IS NULL OR length(exchange) = 16),
    CONSTRAINT native_generations_rotated_check CHECK (num_nulls(exchange, successor_id, redeliver_until) IN (0, 3)),
    CONSTRAINT native_generations_sealed_check CHECK (sealed IS NULL OR exchange IS NOT NULL)
);

-- One row per credential of a generation: its SHA-256, never the credential.
CREATE TABLE native_credentials (
    credential_hash bytea NOT NULL,
    generation_id uuid NOT NULL,
    CONSTRAINT native_credentials_pkey PRIMARY KEY (credential_hash),
    CONSTRAINT native_credentials_generation_id_fkey FOREIGN KEY (generation_id) REFERENCES native_generations(id) ON DELETE CASCADE
);

CREATE TABLE resource_access (
    oauth_client_id text,
    machine_client_id character varying(255),
    client_id text GENERATED ALWAYS AS (COALESCE(oauth_client_id, (machine_client_id)::text)) STORED NOT NULL,
    resource_id uuid NOT NULL,
    scopes text DEFAULT ''::text NOT NULL,
    created_at timestamp with time zone NOT NULL,
    CONSTRAINT resource_access_check CHECK ((num_nonnulls(oauth_client_id, machine_client_id) = 1)),
    CONSTRAINT resource_access_pkey PRIMARY KEY (client_id, resource_id),
    CONSTRAINT resource_access_machine_client_id_fkey FOREIGN KEY (machine_client_id) REFERENCES machine_users(client_id) ON DELETE CASCADE,
    CONSTRAINT resource_access_oauth_client_id_fkey FOREIGN KEY (oauth_client_id) REFERENCES oauth2_clients(client_id) ON DELETE CASCADE,
    CONSTRAINT resource_access_resource_id_fkey FOREIGN KEY (resource_id) REFERENCES protected_resources(id)
);

-- The scopes a consent grants its client for one protected resource, as a
-- space-separated scope list (RFC 6749 §3.3).
CREATE TABLE consent_scope_grants (
    consent_id uuid NOT NULL,
    resource_id uuid NOT NULL,
    scopes text NOT NULL,
    granted_at timestamp with time zone NOT NULL,
    CONSTRAINT consent_scope_grants_pkey PRIMARY KEY (consent_id, resource_id),
    CONSTRAINT consent_scope_grants_consent_id_fkey FOREIGN KEY (consent_id) REFERENCES consents(id) ON DELETE CASCADE,
    CONSTRAINT consent_scope_grants_resource_id_fkey FOREIGN KEY (resource_id) REFERENCES protected_resources(id)
);

CREATE TABLE role_assignments (
    id uuid NOT NULL,
    profile_id uuid,
    group_id uuid,
    machine_user_id uuid,
    role_id uuid NOT NULL,
    scope text,
    expires_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    oauth_client_id text,
    provisioning_connector_id uuid,
    granted_by text,
    basis_assignment_id uuid,
    depends_on_assignment_id uuid,
    withheld_from uuid,
    revision bigint DEFAULT 0 NOT NULL,
    CONSTRAINT chk_principal CHECK ((num_nonnulls(profile_id, group_id, machine_user_id, oauth_client_id, provisioning_connector_id) = 1)),
    CONSTRAINT chk_role_assignment_provenance CHECK (((granted_by IS NOT NULL) OR ((basis_assignment_id IS NULL) AND (depends_on_assignment_id IS NULL)))),
    CONSTRAINT chk_role_assignment_withheld CHECK (((withheld_from IS NULL) OR (group_id IS NOT NULL))),
    CONSTRAINT role_assignments_pkey PRIMARY KEY (id),
    CONSTRAINT role_assignments_depends_on_assignment_id_fkey FOREIGN KEY (depends_on_assignment_id) REFERENCES role_assignments(id) ON DELETE CASCADE,
    CONSTRAINT role_assignments_group_id_fkey FOREIGN KEY (group_id) REFERENCES groups(id) ON DELETE CASCADE,
    CONSTRAINT role_assignments_oauth_client_id_fkey FOREIGN KEY (oauth_client_id) REFERENCES oauth2_clients(client_id) ON DELETE CASCADE,
    CONSTRAINT role_assignments_profile_id_fkey FOREIGN KEY (profile_id) REFERENCES profiles(id) ON DELETE CASCADE,
    CONSTRAINT role_assignments_provisioning_connector_id_fkey FOREIGN KEY (provisioning_connector_id) REFERENCES provisioning_connectors(id) ON DELETE CASCADE,
    CONSTRAINT role_assignments_role_id_fkey FOREIGN KEY (role_id) REFERENCES roles(id) ON DELETE CASCADE
);

CREATE TABLE role_assignment_admin (
    assignment_id uuid NOT NULL,
    recipient_group_id uuid,
    max_validity_secs bigint,
    CONSTRAINT role_assignment_admin_max_validity_secs_check CHECK ((max_validity_secs > 0)),
    CONSTRAINT role_assignment_admin_pkey PRIMARY KEY (assignment_id),
    CONSTRAINT role_assignment_admin_assignment_id_fkey FOREIGN KEY (assignment_id) REFERENCES role_assignments(id) ON DELETE CASCADE,
    CONSTRAINT role_assignment_admin_recipient_group_id_fkey FOREIGN KEY (recipient_group_id) REFERENCES groups(id) ON DELETE RESTRICT
);

CREATE TABLE role_assignment_ceilings (
    assignment_id uuid NOT NULL,
    permission text NOT NULL,
    CONSTRAINT role_assignment_ceilings_pkey PRIMARY KEY (assignment_id, permission),
    CONSTRAINT role_assignment_ceilings_assignment_id_fkey FOREIGN KEY (assignment_id) REFERENCES role_assignments(id) ON DELETE CASCADE
);

CREATE TABLE role_assignment_admin_entries (
    assignment_id uuid NOT NULL,
    kind text NOT NULL,
    value text NOT NULL,
    CONSTRAINT role_assignment_admin_entries_check CHECK (((kind <> 'operation'::text) OR (value = ANY (ARRAY['assign'::text, 'revoke'::text, 'edit_role'::text, 'redelegate'::text])))),
    CONSTRAINT role_assignment_admin_entries_check1 CHECK (((kind <> 'recipient_kind'::text) OR (value = ANY (ARRAY['profile'::text, 'group'::text, 'machine_user'::text, 'oauth_client'::text])))),
    CONSTRAINT role_assignment_admin_entries_kind_check CHECK ((kind = ANY (ARRAY['operation'::text, 'recipient_kind'::text, 'permission'::text]))),
    CONSTRAINT role_assignment_admin_entries_pkey PRIMARY KEY (assignment_id, kind, value),
    CONSTRAINT role_assignment_admin_entries_assignment_id_fkey FOREIGN KEY (assignment_id) REFERENCES role_assignment_admin(assignment_id) ON DELETE CASCADE
);

CREATE TABLE role_assignment_admin_roles (
    assignment_id uuid NOT NULL,
    role_id uuid NOT NULL,
    CONSTRAINT role_assignment_admin_roles_pkey PRIMARY KEY (assignment_id, role_id),
    CONSTRAINT role_assignment_admin_roles_assignment_id_fkey FOREIGN KEY (assignment_id) REFERENCES role_assignment_admin(assignment_id) ON DELETE CASCADE,
    CONSTRAINT role_assignment_admin_roles_role_id_fkey FOREIGN KEY (role_id) REFERENCES roles(id) ON DELETE CASCADE
);

-- The revision of one holder's assignments in one exact scope: a conditional
-- replacement of the set commits only at the revision it was decided on.
CREATE TABLE role_assignment_sets (
    set_key bytea GENERATED ALWAYS AS (role_assignment_set_key(profile_id, group_id, machine_user_id, oauth_client_id, provisioning_connector_id, scope)) STORED NOT NULL,
    profile_id uuid,
    group_id uuid,
    machine_user_id uuid,
    oauth_client_id text,
    provisioning_connector_id uuid,
    scope text,
    revision bigint NOT NULL,
    CONSTRAINT chk_role_assignment_set_holder CHECK ((num_nonnulls(profile_id, group_id, machine_user_id, oauth_client_id, provisioning_connector_id) = 1)),
    CONSTRAINT role_assignment_sets_revision_check CHECK ((revision >= 0)),
    CONSTRAINT role_assignment_sets_pkey PRIMARY KEY (set_key),
    CONSTRAINT role_assignment_sets_group_id_fkey FOREIGN KEY (group_id) REFERENCES groups(id) ON DELETE CASCADE,
    CONSTRAINT role_assignment_sets_oauth_client_id_fkey FOREIGN KEY (oauth_client_id) REFERENCES oauth2_clients(client_id) ON DELETE CASCADE,
    CONSTRAINT role_assignment_sets_profile_id_fkey FOREIGN KEY (profile_id) REFERENCES profiles(id) ON DELETE CASCADE,
    CONSTRAINT role_assignment_sets_provisioning_connector_id_fkey FOREIGN KEY (provisioning_connector_id) REFERENCES provisioning_connectors(id) ON DELETE CASCADE
);

CREATE TABLE role_assignment_policy_admin (
    assignment_id uuid NOT NULL,
    operation text NOT NULL,
    CONSTRAINT role_assignment_policy_admin_operation_check CHECK ((operation = ANY (ARRAY['read'::text, 'edit'::text, 'redelegate'::text]))),
    CONSTRAINT role_assignment_policy_admin_pkey PRIMARY KEY (assignment_id, operation),
    CONSTRAINT role_assignment_policy_admin_assignment_id_fkey FOREIGN KEY (assignment_id) REFERENCES role_assignments(id) ON DELETE CASCADE
);

CREATE VIEW profiles_view AS
 SELECT p.id,
    NULLIF(concat_ws(' '::text, p.given_name, p.middle_name, p.family_name), ''::text) AS display_name,
    e.email,
    p.status AS profile_status,
    p.created_at,
    p.updated_at
   FROM (profiles p
     LEFT JOIN profile_emails e ON (((e.profile_id = p.id) AND e.is_primary)));

CREATE UNIQUE INDEX applications_system_integration ON applications USING btree (system_integration) WHERE (system_integration IS NOT NULL);

CREATE INDEX idx_audit_action ON audit_records USING btree (action);

CREATE INDEX idx_authorization_codes_session ON authorization_codes USING btree (authorizing_session_id);

CREATE INDEX idx_authorization_codes_profile ON authorization_codes USING btree (profile_id);

CREATE INDEX idx_device_authorization_codes_session ON device_authorization_codes USING btree (redeemed_session_id) WHERE (redeemed_session_id IS NOT NULL);

CREATE INDEX idx_ceremony_counts_window_ends ON ceremony_counts USING btree (window_ends);

CREATE INDEX idx_ceremony_states_expires_at ON ceremony_states USING btree (expires_at);

CREATE INDEX idx_audit_actor ON audit_records USING btree (actor_id);

CREATE INDEX idx_audit_chain_id ON audit_records USING btree (chain_id, sequence);

CREATE INDEX idx_audit_timestamp ON audit_records USING btree ("timestamp");

CREATE INDEX idx_access_requests_requester ON access_requests USING btree (requester_id);

CREATE INDEX idx_access_requests_status ON access_requests USING btree (status);

CREATE INDEX idx_anomaly_events_rule_id ON anomaly_events USING btree (rule_id);

CREATE INDEX idx_anomaly_events_timestamp ON anomaly_events USING btree ("timestamp" DESC);

CREATE INDEX idx_applications_project ON applications USING btree (project_id);

CREATE INDEX idx_applications_pages ON applications USING btree (id) WHERE (pages IS NOT NULL);

CREATE INDEX idx_auth_codes_expires ON authorization_codes USING btree (expires_at);

CREATE INDEX idx_branding_configs_project_id ON branding_configs USING btree (project_id);

CREATE UNIQUE INDEX idx_branding_configs_published ON branding_configs USING btree (project_id) WHERE (status = 'published'::text);

CREATE INDEX idx_cedar_policies_project_id ON cedar_policies USING btree (project_id);

CREATE INDEX idx_cedar_policies_resource_id ON cedar_policies USING btree (resource_id);

CREATE INDEX idx_claim_grants_consent ON claim_grants USING btree (consent_id);

CREATE INDEX idx_consents_client ON consents USING btree (client_id);

CREATE INDEX idx_consents_profile ON consents USING btree (profile_id);

CREATE INDEX idx_credentials_opaque_curve ON credentials USING btree (opaque_curve) WHERE (opaque_curve IS NOT NULL);

CREATE INDEX idx_credentials_profile_id ON credentials USING btree (profile_id);

CREATE INDEX idx_credentials_profile_type ON credentials USING btree (profile_id, credential_type);

CREATE INDEX idx_credentials_type ON credentials USING btree (credential_type);

CREATE INDEX idx_device_attestations_profile_id ON device_attestations USING btree (profile_id);

-- The owner's live binding of an application key, which binds that key's sessions.
CREATE INDEX idx_device_attestations_live_key ON device_attestations USING btree (profile_id, key_thumbprint) WHERE (status <> 'revoked'::text);

CREATE INDEX idx_device_attestations_status ON device_attestations USING btree (status);

CREATE UNIQUE INDEX idx_device_auth_device_code_hash ON device_authorization_codes USING btree (device_code_hash);

CREATE INDEX idx_device_auth_expires_at ON device_authorization_codes USING btree (expires_at) WHERE ((status)::text = 'pending'::text);

CREATE UNIQUE INDEX idx_device_auth_user_code ON device_authorization_codes USING btree (user_code);

CREATE INDEX idx_devices_fingerprint ON devices USING btree (profile_id, fingerprint_hash) WHERE (fingerprint_hash IS NOT NULL);

CREATE INDEX idx_devices_profile_id ON devices USING btree (profile_id);

CREATE INDEX idx_durable_work_due ON durable_work USING btree (kind, not_before) WHERE (state = 'pending'::text);

CREATE INDEX idx_durable_work_expiry ON durable_work USING btree (kind, expires_at) WHERE ((state = ANY (ARRAY['pending'::text, 'claimed'::text])) AND (expires_at IS NOT NULL));

CREATE INDEX idx_durable_work_failed ON durable_work USING btree (kind, updated_at DESC, id DESC) WHERE (state = 'failed'::text);

CREATE INDEX idx_durable_work_lease ON durable_work USING btree (kind, lease_until) WHERE (state = 'claimed'::text);

CREATE INDEX idx_durable_work_settled ON durable_work USING btree (kind, updated_at) WHERE (state = ANY (ARRAY['completed'::text, 'expired'::text, 'cancelled'::text]));

CREATE INDEX idx_entity_attributes_entity_id ON entity_attributes USING btree (entity_id);

CREATE INDEX idx_export_jobs_profile_created ON export_jobs USING btree (profile_id, created_at DESC);

CREATE INDEX idx_flow_actions_project_flow ON flow_actions USING btree (project_id, flow_type, action_point);

CREATE INDEX idx_group_members_profile_id ON group_members USING btree (profile_id);

CREATE INDEX idx_groups_parent ON groups USING btree (parent_group_id) WHERE (parent_group_id IS NOT NULL);

CREATE INDEX idx_groups_project_id ON groups USING btree (project_id);

CREATE INDEX idx_impersonation_machine ON impersonation_grants USING btree (machine_user_id);

CREATE INDEX idx_initial_access_tokens_project ON initial_access_tokens USING btree (project_id);

CREATE INDEX idx_invite_redemptions_order ON invite_redemptions USING btree (invite_id, redeemed_at, profile_id);

CREATE INDEX idx_invite_redemptions_profile ON invite_redemptions USING btree (profile_id);

CREATE INDEX idx_received_invitations_invite ON received_invitations USING btree (invite_id);

CREATE INDEX idx_accepted_invitations_profile ON accepted_invitations USING btree (profile_id);

CREATE INDEX idx_invites_active ON invites USING btree (active, created_at DESC);

CREATE UNIQUE INDEX idx_invites_code ON invites USING btree (upper((code)::text));

CREATE INDEX idx_invites_created_by ON invites USING btree (created_by);

CREATE INDEX idx_invites_created_id ON invites USING btree (created_at DESC, id DESC);

CREATE INDEX idx_ip_reputation_score ON ip_reputation USING btree (score DESC) WHERE (score > (0.3)::double precision);

CREATE INDEX idx_ip_reputation_updated ON ip_reputation USING btree (updated_at);

CREATE INDEX idx_machine_creds_user ON machine_user_credentials USING btree (machine_user_id);

CREATE INDEX idx_machine_users_owner ON machine_users USING btree (owner_type, owner_id);

CREATE INDEX idx_machine_users_project ON machine_users USING btree (project_id);

CREATE INDEX idx_magic_link_sessions_email ON magic_link_sessions USING btree (email);

CREATE INDEX idx_magic_link_sessions_expires ON magic_link_sessions USING btree (expires_at);

CREATE INDEX idx_oauth2_clients_project ON oauth2_clients USING btree (project_id);
CREATE INDEX idx_oauth2_clients_org ON oauth2_clients USING btree (org_id);

CREATE INDEX idx_password_reset_sessions_expired ON password_reset_sessions USING btree (expires_at) WHERE ((status)::text = 'pending'::text);

CREATE INDEX idx_password_reset_sessions_profile ON password_reset_sessions USING btree (profile_id, created_at DESC);

CREATE INDEX idx_pat_profile_status ON personal_access_tokens USING btree (profile_id, status);

CREATE UNIQUE INDEX idx_pat_token_hash ON personal_access_tokens USING btree (token_hash);

CREATE INDEX idx_principal_bindings_principal_id ON principal_bindings USING btree (principal_id);

CREATE INDEX idx_principal_bindings_profile ON principal_bindings USING btree (profile_id);

CREATE INDEX idx_principal_quarantine_until ON principal_quarantine USING btree (quarantine_until);

CREATE INDEX idx_principals_assigned_profile_id ON principals USING btree (assigned_profile_id) WHERE (assigned_profile_id IS NOT NULL);

CREATE INDEX idx_principals_type_folded_value ON principals USING btree (principal_type, lower((value COLLATE pg_c_utf8)));

CREATE UNIQUE INDEX idx_principals_type_value ON principals USING btree (principal_type, value);

CREATE INDEX idx_principals_value ON principals USING btree (value);

CREATE INDEX idx_profile_emails_email ON profile_emails USING btree (email);

CREATE UNIQUE INDEX idx_profile_emails_primary ON profile_emails USING btree (profile_id) WHERE (is_primary = true);

CREATE UNIQUE INDEX idx_profile_emails_profile_email ON profile_emails USING btree (profile_id, email);

CREATE INDEX idx_profile_emails_profile_id ON profile_emails USING btree (profile_id);

CREATE INDEX idx_profile_grants_profile_id ON profile_grants USING btree (profile_id);

CREATE INDEX idx_profile_grants_project_id ON profile_grants USING btree (project_id);

CREATE INDEX idx_profile_locations_designated ON profile_locations USING btree (profile_id) WHERE (designated = true);

CREATE INDEX idx_profile_metadata_profile_id ON profile_metadata USING btree (profile_id);

CREATE UNIQUE INDEX idx_profile_phones_primary ON profile_phones USING btree (profile_id) WHERE (is_primary = true);

CREATE UNIQUE INDEX idx_profile_phones_profile_e164 ON profile_phones USING btree (profile_id, e164);

CREATE INDEX idx_profile_phones_profile_id ON profile_phones USING btree (profile_id);

CREATE UNIQUE INDEX idx_directory_users_live_profile ON directory_users USING btree (profile_id) WHERE (deleted_at IS NULL);

-- A source names one live resource by an identifier of its own.
CREATE UNIQUE INDEX idx_directory_user_sources_external_id ON directory_user_sources USING btree (connector_id, external_id) WHERE ((NOT retired) AND (external_id IS NOT NULL));

-- A connector's deletion cascades through every correlation it has.
CREATE INDEX idx_directory_user_sources_connector ON directory_user_sources USING btree (connector_id);

-- Every resource of an account, deleted ones included: the account's
-- deletion cascades through it, and an import replaces the account's set.
CREATE INDEX idx_directory_users_profile ON directory_users USING btree (profile_id);

CREATE INDEX idx_profiles_created_id ON profiles USING btree (created_at, id);

CREATE INDEX idx_profiles_migration_pending ON profiles USING btree (migration_pending) WHERE (migration_pending = true);

CREATE INDEX idx_profiles_status ON profiles USING btree (status);

CREATE INDEX idx_projects_owner ON projects USING btree (owner_id) WHERE (owner_id IS NOT NULL);

CREATE UNIQUE INDEX idx_provisioning_connectors_client_id ON provisioning_connectors USING btree (client_id);

CREATE INDEX idx_provisioning_connectors_org ON provisioning_connectors USING btree (org_id, created_at DESC);

CREATE INDEX idx_provisioning_credentials_connector ON provisioning_credentials USING btree (connector_id, created_at DESC);

CREATE UNIQUE INDEX idx_recovery_shards_profile_type ON recovery_shards USING btree (profile_id, shard_type);

CREATE INDEX idx_recovery_shards_sid_unconsumed ON recovery_shards USING btree (profile_id) WHERE (((shard_type)::text = 'sid'::text) AND (consumed = false));

CREATE INDEX idx_native_generations_session ON native_generations USING btree (session_id);

CREATE UNIQUE INDEX idx_native_generations_successor ON native_generations USING btree (successor_id) WHERE (successor_id IS NOT NULL);

CREATE INDEX idx_native_credentials_generation ON native_credentials USING btree (generation_id);

CREATE INDEX idx_push_subscriptions_profile ON push_subscriptions USING btree (profile_id);

CREATE INDEX idx_push_subscriptions_session ON push_subscriptions USING btree (session_id);

CREATE INDEX idx_refresh_tokens_family ON refresh_tokens USING btree (family_id);

CREATE INDEX idx_refresh_tokens_profile ON refresh_tokens USING btree (profile_id);

CREATE INDEX idx_refresh_tokens_session ON refresh_tokens USING btree (session_id);

CREATE INDEX idx_registration_sources_referrer ON registration_sources USING btree (referrer_id) WHERE (referrer_id IS NOT NULL);

CREATE INDEX idx_registration_sources_type_date ON registration_sources USING btree (source_type, created_at DESC);

CREATE INDEX idx_resource_access_resource ON resource_access USING btree (resource_id);

CREATE INDEX idx_role_assignment_admin_roles_role ON role_assignment_admin_roles USING btree (role_id);

CREATE INDEX idx_role_assignments_depends_on ON role_assignments USING btree (depends_on_assignment_id) WHERE (depends_on_assignment_id IS NOT NULL);

CREATE INDEX idx_role_assignments_group_id ON role_assignments USING btree (group_id);

CREATE INDEX idx_role_assignments_machine_user_id ON role_assignments USING btree (machine_user_id);

CREATE INDEX idx_role_assignments_oauth_client_id ON role_assignments USING btree (oauth_client_id);

CREATE INDEX idx_role_assignments_profile_id ON role_assignments USING btree (profile_id);

CREATE INDEX idx_role_assignments_provisioning_connector_id ON role_assignments USING btree (provisioning_connector_id);

CREATE INDEX idx_role_assignments_role_id ON role_assignments USING btree (role_id);

CREATE INDEX idx_roles_project_id ON roles USING btree (project_id);

CREATE INDEX idx_scim_outbound_dlq_target ON scim_outbound_dlq USING btree (target_id);

CREATE INDEX idx_scim_outbound_records_downstream ON scim_outbound_records USING btree (target_id, downstream_id);

CREATE INDEX idx_scim_outbound_targets_project ON scim_outbound_targets USING btree (project_id);

CREATE INDEX idx_security_policies_enrollment_mode ON security_policies USING btree (enrollment_mode);

CREATE INDEX idx_sessions_client_id ON sessions USING btree (client_id) WHERE (client_id IS NOT NULL);

CREATE INDEX idx_sessions_device_id ON sessions USING btree (device_id) WHERE (device_id IS NOT NULL);

CREATE INDEX idx_sessions_fingerprint_lookup ON sessions USING btree (profile_id, user_agent_fingerprint, created_at DESC) WHERE (user_agent_fingerprint IS NOT NULL);

CREATE INDEX idx_sessions_expires_at ON sessions USING btree (expires_at);

CREATE INDEX idx_sessions_profile_id ON sessions USING btree (profile_id);

CREATE INDEX idx_upstream_identities_email ON upstream_identities USING btree (upstream_email) WHERE (upstream_email IS NOT NULL);

CREATE INDEX idx_upstream_identities_profile ON upstream_identities USING btree (profile_id);

CREATE INDEX idx_upstream_providers_display ON upstream_providers USING btree (display_order) WHERE (show_on_login = true);

CREATE INDEX idx_upstream_providers_enabled ON upstream_providers USING btree (enabled) WHERE (enabled = true);

CREATE INDEX operation_results_retain_until ON operation_results USING btree (retain_until) WHERE (retain_until IS NOT NULL);

CREATE INDEX operation_results_period ON operation_results USING btree (period) WHERE (period IS NOT NULL);

CREATE UNIQUE INDEX organizations_one_instance ON organizations USING btree (is_instance) WHERE is_instance;

CREATE INDEX password_history_entries_owner ON password_history_entries USING btree (owner_id, seq);

CREATE UNIQUE INDEX password_history_one_active_epoch ON password_history_epochs USING btree (owner_id) WHERE (status = 'active'::text);

CREATE INDEX sessions_authenticated_by ON sessions USING btree (authenticated_by) WHERE (authenticated_by IS NOT NULL);

CREATE UNIQUE INDEX sessions_browser_secret_hash ON sessions USING btree (browser_secret_hash) WHERE (browser_secret_hash IS NOT NULL);

CREATE UNIQUE INDEX uq_credentials_active_opaque ON credentials USING btree (profile_id) WHERE (((credential_type)::text = 'opaque'::text) AND ((status)::text = 'active'::text));

-- The account each subject the installation's own issuer gives its own
-- applications names: a local Profile under its ProfileId, a received
-- identity's reference record under the subject its trusted issuer named.
-- One owner per subject, written with the Profile or the record's assignment.
CREATE TABLE issued_subjects (
    subject uuid PRIMARY KEY,
    profile_id uuid NOT NULL REFERENCES profiles(id) ON DELETE CASCADE
);

CREATE INDEX issued_subjects_profile ON issued_subjects USING btree (profile_id);

CREATE RULE profiles_view_no_delete AS
    ON DELETE TO profiles_view DO INSTEAD NOTHING;

CREATE RULE profiles_view_no_insert AS
    ON INSERT TO profiles_view DO INSTEAD NOTHING;

CREATE RULE profiles_view_no_update AS
    ON UPDATE TO profiles_view DO INSTEAD NOTHING;

CREATE TRIGGER instance_secrets_no_claim_when_centrally_managed BEFORE INSERT OR UPDATE ON instance_secrets FOR EACH ROW EXECUTE FUNCTION refuse_admin_claim_when_centrally_managed();

CREATE TRIGGER principals_email_policy_fence BEFORE INSERT OR UPDATE OF value, email_policy_revision, principal_type ON principals FOR EACH ROW EXECUTE FUNCTION principals_email_policy_fence();

CREATE TRIGGER role_assignment_set_changed AFTER INSERT OR DELETE ON role_assignments FOR EACH ROW EXECUTE FUNCTION role_assignment_set_changed();

CREATE TRIGGER sessions_record_interval AFTER DELETE ON sessions FOR EACH ROW EXECUTE FUNCTION record_session_interval();

CREATE TRIGGER trg_audit_records_no_delete BEFORE DELETE ON audit_records FOR EACH ROW EXECUTE FUNCTION audit_records_immutable();

CREATE TRIGGER trg_audit_records_no_update BEFORE UPDATE ON audit_records FOR EACH ROW EXECUTE FUNCTION audit_records_immutable();

CREATE TRIGGER update_profile_emails_updated_at BEFORE UPDATE ON profile_emails FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();

CREATE TRIGGER update_profile_phones_updated_at BEFORE UPDATE ON profile_phones FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();

CREATE TRIGGER update_profiles_updated_at BEFORE UPDATE ON profiles FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();

CREATE TRIGGER update_projects_updated_at BEFORE UPDATE ON projects FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();

INSERT INTO projects VALUES ('00000000-0000-0000-0000-000000000000', 'SID', 'Default system project', NULL, true, NOW(), NOW());

INSERT INTO email_policy_activations VALUES ('installation', 1, NOW());

INSERT INTO password_history_write_cutoff VALUES (true, NULL);
