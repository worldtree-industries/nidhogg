# Secrets are declared in code and scoped to their Owner

A Deployable gets a Secret by declaring it in its own code, and the client registers that Declaration with nidhogg when the program starts. There is no step outside the code: no Admin, no Manifest entry, no file to generate from. This follows Mimir, where a Config is defined beside the code that reads it.

Letting any workload create Secrets is safe because a Secret belongs to the Identity that declared it. Its name is unique only within that Owner, and nobody else can read or change it unless the Owner shares it, so a Declaration can never reach another service's Secrets. Admins can manage any Owner's Secrets, which is how a value only a person has gets written, but still can't read them.

## Considered Options

- **Admins create Secrets and list their Readers**: built first, then removed. Every new Secret needed a second person and a second place.
- **Declared in a file, with generated accessors, as Mimir does**: the same trust model with more machinery. A Secret has one value and no type, so there is little to generate.
- **Declared in `.forge.yaml`, registered by Brokkr at Deploy**: reviewed in git before it takes effect, but it moves the Declaration away from the code and waits on Brokkr.

## Consequences

- A Declaration takes effect when the code runs, not when it is reviewed. What it can affect is limited to its Owner's own Secrets.
- The newest Declaration wins. During a rollout in which two versions declare a Secret differently, its Rotation Policy follows whichever started last.
- A Secret nobody declares any more stays until it is deleted. Nothing expires yet.
- A Secret is tied to its Owner's namespace and service account, so renaming either leaves the Secrets behind.
