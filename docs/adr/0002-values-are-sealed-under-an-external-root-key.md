# Values are sealed under an external Root Key

Every stored value (each Version, and each Signing Key's private half) is encrypted with its own Data Key, and the Data Key is wrapped by a Root Key that nidhogg is given in `NIDHOGG_ROOT_KEYS` and never stores. Both use AES-256-GCM, bound to the row the value belongs to, so a value can't be moved to another Secret. A Postgres backup is therefore useless without the Root Key, and the Root Key in 1Password is the one bootstrap and disaster-recovery secret.

Several Root Keys can be configured, and the first is active. At startup nidhogg rewraps every Data Key under the active one, which replaces a Root Key in two restarts without re-encrypting any value. It refuses to start if a value is sealed under a key it wasn't given.

## Considered Options

- **Encrypt values directly with the Root Key**: replacing the Root Key would mean re-encrypting every value, and one key would encrypt an unbounded amount of data.
- **Unseal through an API, as Vault does**: keeps the key out of the pod's environment, but someone must unseal after every restart, or an auto-unseal service must exist first.
- **Rely on Postgres or Ceph encryption at rest**: doesn't protect backups or anyone with database access.
