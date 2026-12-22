-- Secrets and their Versions, Syncs and Signing Keys. Times come from
-- nidhogg-server's clock, not now(), so Rotation can be tested.

CREATE TABLE secrets (
    id               bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    -- The Identity whose Secret it is. Names are unique within an Owner.
    owner            text NOT NULL,
    name             text NOT NULL,
    description      text NOT NULL DEFAULT '',
    -- The Identities that may read the value beside the Owner.
    readers          text[] NOT NULL DEFAULT '{}',
    -- The Rotation Policy as JSON, or NULL when there is none.
    rotation         jsonb,
    -- Zero until the Secret has a value.
    current_version  bigint NOT NULL DEFAULT 0,
    rotated_at       timestamptz,
    next_rotation_at timestamptz,
    rotation_error   text NOT NULL DEFAULT '',
    -- A Rotation that the Owner carries out (ADR 0005): the value generated
    -- for the next Version, sealed like a Version, and until when the Owner
    -- that claimed the Rotation has to finish it.
    pending_ciphertext  bytea,
    pending_wrapped_key bytea,
    pending_root_key_id text,
    claimed_until       timestamptz,
    created_at       timestamptz NOT NULL,
    updated_at       timestamptz NOT NULL,
    UNIQUE (owner, name)
);

CREATE INDEX secrets_next_rotation_at ON secrets (next_rotation_at) WHERE next_rotation_at IS NOT NULL;

-- A Version's value is encrypted under its own Data Key, which is wrapped by
-- the Root Key named (ADR 0002).
CREATE TABLE secret_versions (
    secret_id   bigint NOT NULL REFERENCES secrets (id) ON DELETE CASCADE,
    version     bigint NOT NULL,
    ciphertext  bytea NOT NULL,
    wrapped_key bytea NOT NULL,
    root_key_id text NOT NULL,
    created_at  timestamptz NOT NULL,
    PRIMARY KEY (secret_id, version)
);

CREATE TABLE syncs (
    namespace  text NOT NULL,
    name       text NOT NULL,
    type       text NOT NULL,
    -- Kubernetes Secret key to Secret, written owner/name.
    data       jsonb NOT NULL,
    synced_at  timestamptz,
    error      text NOT NULL DEFAULT '',
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    PRIMARY KEY (namespace, name)
);

-- The newest Signing Key signs. An older one stays published from when it is
-- superseded until the Service Tokens it signed have expired.
CREATE TABLE signing_keys (
    id            text PRIMARY KEY,
    -- The Signing Algorithm the key is for, by its JWS name (ADR 0007).
    algorithm     text NOT NULL,
    public_key    bytea NOT NULL,
    ciphertext    bytea NOT NULL,
    wrapped_key   bytea NOT NULL,
    root_key_id   text NOT NULL,
    created_at    timestamptz NOT NULL,
    superseded_at timestamptz
);
