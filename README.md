> Archived 2026-09-02. Offline audit walker from the hermes-decision-receipts thread; kept as a record, not maintained.

# hermes-audit-walker

Standalone offline verifier for the reference integration committed in
[NousResearch/hermes-agent#11692](https://github.com/NousResearch/hermes-agent/issues/11692).
Given two signed artifacts plus a charter plus two public keys, it walks the
combined authority-plus-decision trace end-to-end. No network, no server.

## The seven checks

1. **APS signature** verifies under the APS signer's public key.
2. **APS statement canonical-integrity**: re-canonicalizing the parsed statement
   reproduces the signed payload bytes.
3. **APS delegationChainRoot** matches the digest recomputed from the charter.
4. **Receipt signature** verifies under the receipt signer's public key.
5. **Shared predicateType**: the receipt's `predicateType` is the in-toto
   Decision Receipt URI shared with the APS side.
6. **Cross-side link**: the receipt's `delegation_chain_root` is the
   `sha256:`-prefixed form of the APS envelope's `delegationChainRoot.sha256`.
7. **Charter narrowing**: the APS decision's `domain` is in
   `charter.scopes.skill_creation.domains` and `skill_creation.allowed` is `true`.

## Install

```
pip install -e ".[dev]"
```

The install resolves `hermes-aps-delegation` directly from
`github.com/aeoess/hermes-aps-delegation`.

## CLI

```
hermes-audit-walk APS_ENVELOPE.json DECISION_RECEIPT.json CHARTER.yaml \
    --aps-key HEX --receipt-key HEX
```

Prints a per-check report. Exit code 0 on full pass, 1 on any failure.

## Library

```python
from hermes_audit_walker import walk, WalkError, WalkResult

try:
    result: WalkResult = walk(
        aps_envelope=...,
        decision_receipt=...,
        charter=...,
        aps_signer_public_key_hex=...,
        receipt_signer_public_key_hex=...,
    )
except WalkError as e:
    print(f"Audit failed: {e}")
else:
    assert result.all_passed()
```

## Worked examples

Both scripts are run as smoke tests in CI.

- `examples/01_positive_walk.py`: generate a valid APS envelope and a valid
  decision receipt cross-linking it, then run `walk()`. Prints a full PASS
  report.
- `examples/02_broken_link.py`: generate a valid APS envelope and a
  well-formed decision receipt whose `delegation_chain_root` field points at
  a different APS root than the envelope carries. `walk()` fails specifically
  on check 6 (the cross-side link check); the script prints the failure and
  exits 0.

## Status

The APS side of the reference integration is complete and CI-green:

- [aeoess/hermes-aps-delegation](https://github.com/aeoess/hermes-aps-delegation)
  ships the delegation envelope, charter enforcement, and the round-trip test
  that this walker generalizes.
- This repo (`aeoess/hermes-audit-walker`) lifts the auditor walk out of that
  test into a real module + CLI.

The third repo in the integration,
[VeritasActa/hermes-decision-receipts](https://github.com/VeritasActa/hermes-decision-receipts),
is not yet published. While that repo is in flight, the worked examples and
tests here use a local mock of the expected receipt signer shape derived from
the #11692 thread. The real signer is now published at VeritasActa v0.1.0; the mock is swapped for it in
signer if the published shape matches the expected contract, and both sides
tag `v0.1.0`.

## License

Apache-2.0.

## Sibling repos

- [aeoess/hermes-aps-delegation](https://github.com/aeoess/hermes-aps-delegation)
- [VeritasActa/hermes-decision-receipts](https://github.com/VeritasActa/hermes-decision-receipts) at v0.1.0 (commit e00b1a1)
