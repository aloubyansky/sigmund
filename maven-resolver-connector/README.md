# Sigmund Maven Resolver Connector

Verifies every artifact Maven resolves against the Sigmund trust policy in `sigmund.yaml`:
downloads before they reach the local repository, and artifacts served from the local repository
before a build uses them. An artifact whose outcome blocks fails resolution with a
`SigmundVerificationException`.

**Maven 3.10 or later only** (Maven 4 included), on Java 17. The extension is built on Maven
Resolver 2 pipeline connectors (Resolver 2.0.8+), which Maven 3.9 and older do not have: it does
not work with Maven 3.9 or older, and will not. See
[ADR-011](../adr/011-resolution-time-verification-in-a-pipeline-connector.md).

## Setup

Add the extension to the project's `.mvn/extensions.xml`:

```xml
<extensions>
  <extension>
    <groupId>dev.cyberstamp.sigmund</groupId>
    <artifactId>sigmund-maven-resolver-connector</artifactId>
    <version>${sigmund.version}</version>
  </extension>
</extensions>
```

Loaded, the extension verifies every build. Without a `sigmund.yaml` it observes: every artifact
is verified and reported, and only a signature that does not match its artifact (`FAILED`)
blocks. With one, its `rules` are enforced.

Put a `sigmund.yaml` in the project root — `mvn sigmund:dependency-signers
-Dsigmund.generateTrustConfig=true` writes one for the project's dependencies. It has no rules
for the build's plugins and extensions, which the extension verifies too: the goal never sees
them. Before enforcing, observe a build to see what the policy leaves uncovered — the policy's
outcomes are reported rather than enforced, and a signature that does not match its artifact
still blocks:

```bash
mvn -Dsigmund.resolver.verify=observe verify
```

Then add rules for the build tooling it lists, such as one per plugin group requiring its
publisher's key, or one tolerating what is unsigned (`on-no-claim: ignore`). Until those rules
exist, `on-not-configured: warn` in `defaults` lets the build run:

```yaml
defaults:
  on-not-configured: warn
```

but it applies to every artifact no rule matches, the project's own dependencies included: a
dependency added later then only warns, instead of failing until a rule covers it. Treat it as a
step towards rules, not a setting to keep.

To update the policy while the extension enforces it, observe as well, so the artifacts the
policy does not cover yet resolve and are reported rather than blocked:

```bash
mvn -Dsigmund.resolver.verify=observe sigmund:dependency-signers -Dsigmund.updateTrustConfig=true
```

## Configuration

Set as user properties (`-D…` or `.mvn/maven.config`):

| Key | Type | Default | Meaning |
|-----|------|---------|---------|
| `sigmund.resolver.verify` | String | `enforce` | `enforce`: an artifact whose outcome the policy blocks fails resolution. `observe`: every artifact is verified and reported, and only a `FAILED` one fails resolution, as without a policy; any other outcome the policy would block is logged as an error. `off`: nothing is verified. |
| `sigmund.resolver.config` | String | unset | Path of the `sigmund.yaml` to use. Unset, it is `sigmund.yaml` in the build's root directory (the one holding `.mvn`), then the user config (`~/.config/sigmund/sigmund.yaml`). |

A `sigmund.yaml` that cannot be loaded fails the build; it never disables verification. The
file in use is logged at INFO. When none is found, or the file has no `rules`, a warning says
that no policy is in force, and verification observes (see below).

## How it decides

Two components share one check:

- **The repository connector** verifies downloads. For each artifact it also fetches the
  signature sidecars (`.asc`, …) to their place next to the artifact in the local repository.
- **The artifact resolver post-processor** verifies what resolution returns from the local
  repository, against the signatures stored next to it. A file the connector verified in the
  same build is not checked again; neither are the build's own modules.

Either way the artifact and its signatures go to Sigmund. The policy's enforcement for the outcome decides: `fail` blocks the artifact, `warn`
lets it through with a warning, `ignore` lets it through (logged at debug). See
[the configuration reference](../docs/configuration.md#how-enforcement-is-resolved).

When the build ends, a summary counts the outcomes of every artifact verified and lists each one
the policy blocks or warns about; when observing, an artifact the policy would block is listed as
`[would block]`. Ignored artifacts are counted, and listed at debug:

```
Sigmund verified 85 artifacts (observe): SATISFIED 1, NO_CLAIM 1, NOT_CONFIGURED 83
NO_CLAIM (1)
  org.example:lib:1.0 [would block]
```

A blocked artifact's error names the outcome, its reason, the rule that decided and the
evidence read, for example `org.example:lib:1.0 FAILED, action FAIL, rules[0]
'org.example:*'; evidence lib-1.0.jar.asc sha256:…`.

- **Every download is judged, including plugins, their dependencies and POMs.** With `rules`, an
  artifact no rule matches is `NOT_CONFIGURED`, which fails by default. Add rules for the build
  tooling an observing run reports (see [Setup](#setup)).
- **A missing signature is no claim**, which `on-no-claim` judges (`fail` by default with a
  policy). Any other failure to fetch a signature — a timeout, a server error — leaves the
  artifact `INDETERMINATE` (`DISCOVERY_UNAVAILABLE`), which `on-indeterminate` judges (`fail` by
  default with a policy), so a network fault cannot turn a required signature into "unsigned".
  The error names the signature and what the repository said.
- **Without `rules`** there is no policy: verification observes, and only a signature that does
  not match its bytes (`FAILED`) blocks.
- Existence checks and explicit requests for a signature file pass through unverified.
- An artifact that passes keeps its signatures next to it in the local repository, registered
  like any downloaded artifact, so later requests for them are served locally.
- A blocked download, or one that could not be verified, is deleted together with its
  signatures, so no unverified file stays in the local repository.
- A blocked artifact from the local repository fails resolution but stays where it is: it was
  there before, and the policy may be what changed.
- Artifacts installed locally (`mvn install`) are judged like any other: unsigned, they are no
  claim.

## Limits

- **Signatures are not fetched for cached artifacts.** An artifact cached before verification
  was enabled has no signature next to it and is no claim, which fails by default under a
  policy. Delete such artifacts from the local repository (or start from an empty one) so they
  are downloaded again with their signatures. Fetching them from the post-processor would
  re-enter resolution while it holds the artifacts' locks.
- **A blocked download leaves Resolver's own files behind**: its checksums and, under the
  repository's update policy, a marker that keeps Maven from retrying it until the interval has
  passed. After changing the policy, rerun with `-U`, or remove the artifact's directory from the
  local repository.
- **OpenPGP signatures only.** The extension carries Sigmund's core, not its Sigstore backend,
  so it fetches and verifies `.asc` signatures and never a Sigstore bundle (`.sigstore.json`):
  an artifact signed only with Sigstore is no claim. A bundle the build itself asks for is
  judged as an ordinary artifact, and is no claim under a policy that covers its coordinates.
- **The extension's own dependencies are not verified**: Maven resolves them before the
  extension is active.
- Verification of parallel downloads is serialized.
