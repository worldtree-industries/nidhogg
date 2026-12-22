# The Brokkr contract

What nidhogg's design expects of Brokkr, so that a developer never does any of it by hand. Terms are defined in [`GLOSSARY.md`](../GLOSSARY.md); Deployable, Org Default and Desired State are Brokkr's.

None of this is built in Brokkr yet. Until it is, the first item has to be added to a pod by hand.

## What Brokkr must do

- **Mount an Identity token into every Deployable.** As an Org Default, each Deployable's pod gets a projected service account token for the audience `nidhogg` at `/var/run/secrets/nidhogg/token`:

  ```yaml
  volumes:
    - name: nidhogg-token
      projected:
        sources:
          - serviceAccountToken:
              audience: nidhogg
              path: token
  containers:
    - volumeMounts:
        - name: nidhogg-token
          mountPath: /var/run/secrets/nidhogg
          readOnly: true
  ```

  This uses only stock Kubernetes resources, as Brokkr's Desired State requires. It isn't a secret anyone manages: Kubernetes issues and renews it.

- **Give each Deployable its own service account.** A Secret belongs to the `namespace/serviceaccount` that declared it (ADR 0006). Two Deployables that share a service account share every Secret. The namespace and the account's name must stay the same across Deploys, or the Deployable loses its Secrets.

- **Keep Deployable names unique on one nidhogg.** A Service Token's Audience is the bare Deployable name (ADR 0004), which the client takes from the binary. `NIDHOGG_DEPLOYABLE` replaces it for a binary that isn't built from `cmd/<name>`.

- **Leave `NIDHOGG_URL` unset** where nidhogg-server runs as the Service `nidhogg-server` in the namespace `nidhogg`, which is where the client looks.

## Open questions

- **The service registry.** The step after ADR 0004: Brokkr curates the registry of services and has nidhogg create a rotating secret for each, which the called service checks callers against. What nidhogg's API for that looks like is undecided.
- **Environments.** Whether one nidhogg serves several Environments, and if so how an Audience tells `staging`'s `billing-server` from `prod`'s.
- **Secrets for things that aren't Deployables.** Helm charts and other third-party workloads get their values through Syncs, which an Admin creates. Whether Brokkr should render those from somewhere in git is undecided.
