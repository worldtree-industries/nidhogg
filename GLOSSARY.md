# Nidhogg

Nidhogg holds the cluster's secrets: it stores them encrypted, rotates them on a schedule, writes them into Kubernetes Secrets, and issues the tokens services use to prove who they are to each other.

## Language

### Secrets

**Secret**:
A named value nidhogg holds for its Owner, with how it is rotated. Unqualified, it never means a Kubernetes Secret.
_Avoid_: Key, credential, entry, password

**Declaration**:
A Deployable's code saying that it has a Secret and how it is rotated. The Declaration is what creates the Secret.
_Avoid_: Registration (Mimir's word), definition, config

**Owner**:
The Identity that declared a Secret. A Secret's name is unique within its Owner, and only the Owner and Admins may manage it.
_Avoid_: Creator, tenant, namespace

**Version**:
One value a Secret has had, numbered from 1. The newest is the current Version; older ones are kept for a while.
_Avoid_: Revision, generation

**Reader**:
An Identity, other than the Owner, that the Owner lets read a Secret's value.
_Avoid_: Consumer, subscriber, owner

**Kubernetes Secret**:
A Secret object in the Kubernetes API. Always written in full.
_Avoid_: Secret (for this meaning), k8s secret

**Sync**:
A Kubernetes Secret that nidhogg keeps equal to the current Versions of the Secrets it names.
_Avoid_: Binding, mirror, export, ExternalSecret

### Rotation

**Rotation**:
Replacing a Secret's current Version with a new one.
_Avoid_: Renewal, refresh, roll

**Rotation Policy**:
When a Secret is rotated, and where its next value comes from: a Generator, a Rotator, or both.
_Avoid_: Schedule, rule

**Generator**:
The description of the random values nidhogg generates for a Secret: their length and alphabet.
_Avoid_: Template, password policy

**Rotator**:
A function in the Owner's code that carries out a Rotation, by supplying the next value or by putting the one nidhogg generated into effect.
_Avoid_: Webhook, plugin, callback, hook

### Who is calling

**Identity**:
Who a caller is: a Kubernetes service account, written `namespace/name`, proven by its token.
_Avoid_: User, principal, client, account

**Admin**:
An Identity that may manage every Owner's Secrets, and Syncs. Being an Admin doesn't make it a Reader.
_Avoid_: Root, operator, superuser

**Audience**:
The Deployable a Service Token is for, by name. A Deployable accepts only tokens whose Audience it is.
_Avoid_: Service, target, resource, scope

**Service Token**:
A short-lived signed token that proves its caller's Identity to one Audience.
_Avoid_: JWT, access token, API key, credential

**Signing Key**:
A key pair nidhogg signs Service Tokens with. The public half is published; the newest one signs.
_Avoid_: Certificate, JWK

### Encryption

**Root Key**:
The key that protects everything nidhogg stores. It is kept outside nidhogg, in 1Password, and given to it at startup.
_Avoid_: Master key, unseal key, KEK

**Data Key**:
The key one stored value is encrypted with. Each value has its own, stored beside it and wrapped by a Root Key.
_Avoid_: DEK, session key
