# Alfons Evidence Engine

A standalone, offline extraction of the evidence-verification mechanisms developed for the Alfons orchestration layer around [Hermes Agent](https://github.com/NousResearch/hermes-agent). It demonstrates how model-reported claims can be checked against authenticated tool-result metadata and deterministic, goal-authored artifact criteria.

## Run

Python 3.11+; standard library only. From this directory:

```sh
python -B demo.py
python -B -m unittest discover -s tests -v
python -B audit.py
```

The example is intentionally synthetic: two separately scoped fixture observations report the same JSON artifact. Tampering with receipt metadata, changing readback text, replaying an observer, or observing conflicting content all fail. Unsupported prose is unverifiable.

## Design

```text
trusted expected scope + fixture observation
    -> HMAC-bound result metadata
    -> source-derived EvidenceReceipt verification
    -> exact synthetic readback + path binding
    -> two distinct expected observations
    -> deterministic artifact criterion
    -> PASS / FAIL / UNVERIFIABLE
```

- `evidence_receipt.py`: exact extraction of the installed receipt verifier, with a standalone import header. A model claim by itself is not a verified observation.
- `criterion_oracles.py`: byte-identical source for bounded file/hash/text/JSON predicates and a terminal criterion parser. The parser never executes a command.
- `offline_engine.py`: new narrow synthetic adapter, not production host integration. It requires exact payload bytes and explicitly checks both errors and unresolved claims.
- `PROVENANCE.json`: source and export SHA-256 digests, extraction boundaries, and pinned upstream baseline.
- `audit.py`: checks the export allowlist, source-derived digests, and offline import boundary.

## Trust boundary and limitations

HMAC authenticates against a trusted shared secret, not an asymmetric signature or public attestation. The public fixture keys are deterministic test vectors, never production keys. This demo does not authenticate a real host, independently prove observer identity, establish actual artifact provenance, provide a durable replay ledger, or prove functional correctness. Distinct scopes and keys model separate observations only; a trusted caller supplies them. The original verifier may return a completed receipt with unresolved claims; the adapter rejects that state.

There is no provider, agent launcher, terminal execution, memory integration, real session data, or private configuration. No live production qualification is claimed. The exact upstream comparison is the pinned baseline listed in provenance; upstream also contains a coding verification ledger. This extraction illustrates a different composition of authenticated tool-result checks and goal-owned predicates.

## Attribution and rights

Hermes Agent is developed by Nous Research. Its upstream MIT notice is preserved in [third_party/HERMES-LICENSE.txt](third_party/HERMES-LICENSE.txt). The custom Alfons source and the new demo scaffolding are published for portfolio inspection; this repository makes no additional license grant for them. The retained upstream notice does not relicense the custom code.
