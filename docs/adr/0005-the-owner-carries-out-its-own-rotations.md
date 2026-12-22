# The Owner carries out its own Rotations

Some credentials can't be rotated by nidhogg alone: a database role's password has to be changed in the database, and a registry token has to be minted by the registry. For these, the Owner's Declaration names a Rotator, a function in its own code, and the Owner's client carries out each Rotation: it claims a Rotation that is due, runs the function, and reports how it went. Nidhogg never calls into a service.

Nidhogg generates the next value and stores it before handing it out. If the client dies after its function succeeded, the claim lapses after two minutes and the Rotation is handed out again with the same value, so a value that was put into effect is never lost. One replica holds a claim at a time. A failure keeps the Secret's value, is recorded on the Secret, and is tried again a minute later.

## Considered Options

- **Webhooks: nidhogg calls an HTTP endpoint the service exposes**: built first, then removed. The developer had to know and register a URL and an Audience, nidhogg had to be able to reach the service, and the endpoint had to tell nidhogg from other callers. A value the endpoint applied was lost if nidhogg then failed to store it.
- **Rotation plugins inside nidhogg**: every new kind of credential would mean changing and redeploying nidhogg.

## Consequences

- A Rotator must be safe to call again with a value it was given before.
- A Secret with a Rotator is only rotated while its Owner is running. Nothing reads it when the Owner isn't, except through a Sync.
- A value the Owner mints, rather than nidhogg generating, can still be lost if the client dies between minting and reporting it. The next attempt mints another.
