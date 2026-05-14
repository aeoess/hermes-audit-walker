"""Offline audit walker for the APS x hermes-decision-receipts reference
integration committed in NousResearch/hermes-agent#11692.

Given exactly:
  - one signed APS delegation envelope,
  - one signed Hermes decision receipt,
  - the charter document the APS envelope was issued under,
  - the APS signer's public key (hex),
  - the receipt signer's public key (hex),

`walk()` validates the combined authority-plus-decision trace end-to-end
without any network, server, or fixture-side state. Seven checks, listed in
the order they fire:

  1. APS signature verifies under the APS signer's public key.
  2. APS statement canonical-integrity: re-canonicalizing the statement
     produces the signed payload bytes byte-for-byte.
  3. APS delegationChainRoot matches the digest recomputed from the
     charter document.
  4. Receipt signature verifies under the receipt signer's public key.
  5. Receipt's predicateType matches the in-toto Decision Receipt URI
     (the shared identifier across the two sides).
  6. Cross-side link: receipt.delegation_chain_root is the
     "sha256:"-prefixed form of APS.delegationChainRoot.sha256.
  7. Charter narrowing: APS decision's domain is in
     charter.scopes.skill_creation.domains, and skill_creation.allowed
     is True.

On full pass the function returns a ``WalkResult`` with each named check
recorded as passed. On any failure it raises ``WalkError`` naming which
check failed and why.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

from hermes_aps import PREDICATE_TYPE_DECISION_RECEIPT
from hermes_aps.canonical import canonical_json
from hermes_aps.verifier import charter_root_digest
from nacl.exceptions import BadSignatureError
from nacl.signing import VerifyKey

from ._mock_receipt import _jcs


class WalkError(Exception):
    """Raised when any of the seven checks fails. The message names the
    failing check and the specific reason.
    """


CHECK_NAMES: tuple[str, ...] = (
    "aps_signature",
    "aps_statement_canonical_integrity",
    "aps_delegation_chain_root_matches_charter",
    "receipt_signature",
    "shared_predicate_type",
    "cross_side_delegation_chain_root_link",
    "charter_narrowing",
)


@dataclass
class WalkResult:
    """Per-check result of a successful walk.

    Each attribute records whether that check passed. On a successful
    return from ``walk()``, every attribute is ``True``. The dataclass
    shape makes the CLI's per-check report straightforward to render.
    """

    aps_signature: bool = False
    aps_statement_canonical_integrity: bool = False
    aps_delegation_chain_root_matches_charter: bool = False
    receipt_signature: bool = False
    shared_predicate_type: bool = False
    cross_side_delegation_chain_root_link: bool = False
    charter_narrowing: bool = False

    notes: dict[str, str] = field(default_factory=dict)

    def all_passed(self) -> bool:
        return all(getattr(self, name) for name in CHECK_NAMES)


def walk(
    aps_envelope: dict[str, Any],
    decision_receipt: dict[str, Any],
    charter: dict[str, Any],
    aps_signer_public_key_hex: str,
    receipt_signer_public_key_hex: str,
) -> WalkResult:
    """Run the seven-check audit walk.

    Returns a ``WalkResult`` on success. Raises ``WalkError`` on any
    failed check, with the message naming the failing check.
    """
    result = WalkResult()

    # 1. APS signature.
    try:
        payload_bytes = aps_envelope["payload"].encode("utf-8")
        sig_hex = aps_envelope["signatures"][0]["sig"]
        VerifyKey(bytes.fromhex(aps_signer_public_key_hex)).verify(
            payload_bytes, bytes.fromhex(sig_hex)
        )
    except BadSignatureError as e:
        raise WalkError(
            "check 1 (aps_signature): Ed25519 verification failed under the "
            "provided APS signer public key"
        ) from e
    except (KeyError, IndexError, ValueError) as e:
        raise WalkError(
            f"check 1 (aps_signature): APS envelope is missing required fields ({e})"
        ) from e
    result.aps_signature = True

    # 2. APS statement canonical-integrity. Re-canonicalizing the parsed
    #    statement must reproduce the signed payload bytes exactly.
    try:
        statement = json.loads(aps_envelope["payload"])
    except (KeyError, ValueError) as e:
        raise WalkError(
            f"check 2 (aps_statement_canonical_integrity): APS payload is not "
            f"valid JSON ({e})"
        ) from e
    recomputed = canonical_json(statement)
    if recomputed != aps_envelope["payload"].encode("utf-8"):
        raise WalkError(
            "check 2 (aps_statement_canonical_integrity): re-canonicalizing the "
            "APS statement does not reproduce the signed payload bytes"
        )
    if statement.get("predicateType") != PREDICATE_TYPE_DECISION_RECEIPT:
        raise WalkError(
            "check 2 (aps_statement_canonical_integrity): APS predicateType is "
            f"{statement.get('predicateType')!r}, expected "
            f"{PREDICATE_TYPE_DECISION_RECEIPT!r}"
        )
    result.aps_statement_canonical_integrity = True

    # 3. APS delegationChainRoot matches the recomputed charter digest.
    expected_root = charter_root_digest(charter)
    try:
        aps_root = statement["predicate"]["delegationChainRoot"]
    except KeyError as e:
        raise WalkError(
            "check 3 (aps_delegation_chain_root_matches_charter): APS statement "
            f"is missing predicate.delegationChainRoot ({e})"
        ) from e
    if aps_root != expected_root:
        raise WalkError(
            "check 3 (aps_delegation_chain_root_matches_charter): APS "
            f"delegationChainRoot is {aps_root!r}, but recomputing the digest "
            f"from the supplied charter produces {expected_root!r}"
        )
    result.aps_delegation_chain_root_matches_charter = True

    # 4. Receipt signature.
    try:
        payload = decision_receipt["payload"]
        sig = decision_receipt["signature"]
    except KeyError as e:
        raise WalkError(
            f"check 4 (receipt_signature): decision receipt is missing "
            f"required field ({e})"
        ) from e
    try:
        VerifyKey(bytes.fromhex(receipt_signer_public_key_hex)).verify(
            _jcs(payload), bytes.fromhex(sig["sig"])
        )
    except BadSignatureError as e:
        raise WalkError(
            "check 4 (receipt_signature): Ed25519 verification failed under the "
            "provided receipt signer public key"
        ) from e
    except (KeyError, ValueError) as e:
        raise WalkError(
            f"check 4 (receipt_signature): receipt signature block is malformed ({e})"
        ) from e
    result.receipt_signature = True

    # 5. Shared predicateType.
    if payload.get("predicateType") != PREDICATE_TYPE_DECISION_RECEIPT:
        raise WalkError(
            "check 5 (shared_predicate_type): receipt predicateType is "
            f"{payload.get('predicateType')!r}, expected "
            f"{PREDICATE_TYPE_DECISION_RECEIPT!r}"
        )
    result.shared_predicate_type = True

    # 6. Cross-side delegation_chain_root link.
    expected_prefixed = f"sha256:{expected_root['sha256']}"
    actual_prefixed = payload.get("delegation_chain_root")
    if actual_prefixed != expected_prefixed:
        raise WalkError(
            "check 6 (cross_side_delegation_chain_root_link): receipt "
            f"delegation_chain_root is {actual_prefixed!r}, but the APS "
            f"envelope cross-references {expected_prefixed!r}"
        )
    result.cross_side_delegation_chain_root_link = True

    # 7. Charter narrowing.
    try:
        sc = charter["scopes"]["skill_creation"]
    except KeyError as e:
        raise WalkError(
            f"check 7 (charter_narrowing): charter is missing "
            f"scopes.skill_creation ({e})"
        ) from e
    if not sc.get("allowed", False):
        raise WalkError(
            "check 7 (charter_narrowing): charter.scopes.skill_creation.allowed "
            "is not True; the charter does not authorize skill creation"
        )
    try:
        domain = statement["predicate"]["metadata"]["domain"]
    except KeyError as e:
        raise WalkError(
            f"check 7 (charter_narrowing): APS predicate.metadata.domain is "
            f"missing ({e})"
        ) from e
    allowed_domains = sc.get("domains", [])
    if domain not in allowed_domains:
        raise WalkError(
            f"check 7 (charter_narrowing): APS decision domain {domain!r} is not "
            f"in charter.scopes.skill_creation.domains {allowed_domains!r}"
        )
    result.charter_narrowing = True

    return result
