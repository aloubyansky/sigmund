# ADR-012: Evidence Not Delivered

## Status

Proposed. Amends [ADR-010](010-evidence-without-claims.md): a third reason for evidence without
claims.

## Context

ADR-010 records a file that yields no claim on the artifact's result, as unreadable or as holding
no signature, and rejects `DISCOVERY_UNAVAILABLE` for an unread file, since that reason is defined
as network discovery and the file had been found.

The resolver extension ([ADR-011](011-resolution-time-verification-in-a-pipeline-connector.md))
fetches an artifact's signature sidecars itself, in the same transfer batch as the artifact. A
sidecar the repository reports absent is no evidence. A sidecar whose transfer fails otherwise —
a timeout, a server error — may exist and may hold the claim a rule requires: it is the network
case `DISCOVERY_UNAVAILABLE` names, which ADR-010 did not have.

The extension first refused such an artifact outright, before any outcome was derived. That kept
a network fault from turning a required signature into "unsigned", but decided enforcement
outside the roll-up: the failure blocked without a policy, where verification only observes and
only `FAILED` blocks, and no policy setting could relax it.

## Decision

Evidence that its source could not deliver is evidence without claims, with the reason
`DISCOVERY_UNAVAILABLE` and no digest, recorded under the path the file would have had. An
integration that fetches evidence itself passes such records to the verifier beside the files it
did receive, and only `DISCOVERY_UNAVAILABLE` records:

```java
public ArtifactResult assess(ArtifactCoords coords, Path artifactFile,
        List<Path> evidenceFiles, List<EvidenceWithoutClaims> undelivered) { }
```

A file the source reports absent is not recorded. The roll-up reads an undelivered file as it
reads an unreadable one, as an unresolved claim with its reason.

## Alternatives

- **Refuse the artifact in the integration, before the roll-up.** What the extension did first.
  Enforcement would differ by insertion point and could not be configured, and a build without a
  policy would block on a network fault. Rejected.
- **Refuse it only when a policy is declared.** Restores observing, but the integration would
  still decide enforcement for one case, outside the roll-up and the policy. Rejected.
- **`EVIDENCE_UNREADABLE` for a file not delivered.** Defined as a file found and not read, which
  the operator fixes locally; a failed transfer is the repository's, and a later run may fetch
  the file. Rejected.
- **No claim.** The file may exist, so a network fault would turn a required signature into
  "unsigned". Rejected.

## Consequences

- An artifact whose sidecar could not be fetched is `INDETERMINATE (DISCOVERY_UNAVAILABLE)`. With
  a policy it blocks unless `on-indeterminate` relaxes it; without one it is reported and passes.
- Beside claims that meet the rule it leaves the artifact `INDETERMINATE` under
  `extra-claims: reject` and `SATISFIED` when any claim will do, as an unreadable file does.
- An artifact passed despite an undelivered sidecar keeps no sidecar in the local repository, so
  a later build serving it locally finds no evidence and judges it no claim.
- `DISCOVERY_UNAVAILABLE` gains a first producer; reports and docs name it.
