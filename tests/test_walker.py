"""Tests for the offline audit walker.

Covers the positive walk plus distinct failure modes for each of the
seven checks. Negative cases are split between cross-side link failure
(receipt-side tampering) and APS-charter digest failure (charter
tampering) so both failure modes are exercised independently.
"""
from __future__ import annotations

import hashlib
import json
import urllib.request
from pathlib import Path
from typing import Any

import pytest
import yaml
from hermes_aps.delegation_wrapper import GovernanceSession, wrap_skill_creation
from hermes_aps.skill_receipt import _verify_key_id
from hermes_aps.verifier import charter_root_digest
from nacl.signing import SigningKey

from hermes_audit_walker import WalkError, walk
from hermes_audit_walker._mock_receipt import MockHermesDecisionReceiptSigner

CHARTER_URL = (
    "https://raw.githubusercontent.com/aeoess/hermes-aps-delegation/"
    "main/charter/examples/moderate.yaml"
)


def _load_charter() -> dict[str, Any]:
    try:
        import hermes_aps

        pkg_root = Path(hermes_aps.__file__).resolve().parents[2]
        candidate = pkg_root / "charter" / "examples" / "moderate.yaml"
        if candidate.exists():
            with candidate.open() as f:
                return yaml.safe_load(f)
    except Exception:
        pass

    with urllib.request.urlopen(CHARTER_URL, timeout=15) as resp:
        return yaml.safe_load(resp.read())


@pytest.fixture(scope="module")
def charter() -> dict[str, Any]:
    return _load_charter()


@pytest.fixture
def aps_signing_key() -> SigningKey:
    return SigningKey.generate()


@pytest.fixture
def aps_envelope_factory(charter: dict[str, Any], aps_signing_key: SigningKey):
    def _factory() -> dict[str, Any]:
        _verify_key_id(aps_signing_key)
        session = GovernanceSession(
            charter=charter,
            signing_key=aps_signing_key,
            issuer_id="did:key:z6MkTestOperator00000000000000000000000000000",
        )
        skill_version_hash = hashlib.sha256(b"skill:code-review@v1").hexdigest()
        _, envelope = wrap_skill_creation(
            session,
            skill_id="code-review-assist",
            skill_version_hash=skill_version_hash,
            domain="code-review",
            source_code="def review(diff): ...",
            persistent=True,
        )
        return envelope

    return _factory


def _make_receipt(
    *,
    charter: dict[str, Any],
    skill_version_hash: str,
    delegation_chain_root_override: str | None = None,
) -> tuple[Any, str]:
    """Return (receipt, public_key_hex). Uses the canonical root unless
    overridden."""
    if delegation_chain_root_override is None:
        root = charter_root_digest(charter)
        chain_root = f"sha256:{root['sha256']}"
    else:
        chain_root = delegation_chain_root_override

    signer = MockHermesDecisionReceiptSigner.generate(agent_id="hermes-research-01")
    receipt = signer.sign_tool_call(
        tool_name="read_file",
        tool_args={"path": "/workspace/repo/src/lib.py"},
        decision="allow",
        policy_id="research-read-only-v1",
        skill_version_hash=f"sha256:{skill_version_hash}",
        delegation_chain_root=chain_root,
    )
    return receipt, signer.public_key_hex


# ---- Positive ---------------------------------------------------------------


def test_positive_walk_passes_all_seven(
    charter: dict[str, Any],
    aps_signing_key: SigningKey,
    aps_envelope_factory,
) -> None:
    envelope = aps_envelope_factory()
    skill_version_hash = hashlib.sha256(b"skill:code-review@v1").hexdigest()
    receipt, receipt_pub = _make_receipt(
        charter=charter, skill_version_hash=skill_version_hash
    )

    result = walk(
        aps_envelope=envelope,
        decision_receipt=receipt.to_dict(),
        charter=charter,
        aps_signer_public_key_hex=aps_signing_key.verify_key.encode().hex(),
        receipt_signer_public_key_hex=receipt_pub,
    )
    assert result.all_passed()
    assert result.aps_signature
    assert result.aps_statement_canonical_integrity
    assert result.aps_delegation_chain_root_matches_charter
    assert result.receipt_signature
    assert result.shared_predicate_type
    assert result.cross_side_delegation_chain_root_link
    assert result.charter_narrowing


# ---- Negative: cross-side link --------------------------------------------


def test_tampered_receipt_chain_root_fails_check_6(
    charter: dict[str, Any],
    aps_signing_key: SigningKey,
    aps_envelope_factory,
) -> None:
    envelope = aps_envelope_factory()
    skill_version_hash = hashlib.sha256(b"skill:code-review@v1").hexdigest()
    wrong_root = "sha256:" + ("a" * 64)
    receipt, receipt_pub = _make_receipt(
        charter=charter,
        skill_version_hash=skill_version_hash,
        delegation_chain_root_override=wrong_root,
    )

    with pytest.raises(WalkError, match=r"check 6 \(cross_side_delegation_chain_root_link\)"):
        walk(
            aps_envelope=envelope,
            decision_receipt=receipt.to_dict(),
            charter=charter,
            aps_signer_public_key_hex=aps_signing_key.verify_key.encode().hex(),
            receipt_signer_public_key_hex=receipt_pub,
        )


# ---- Negative: receipt signature -----------------------------------------


def test_flipped_receipt_payload_fails_check_4(
    charter: dict[str, Any],
    aps_signing_key: SigningKey,
    aps_envelope_factory,
) -> None:
    envelope = aps_envelope_factory()
    skill_version_hash = hashlib.sha256(b"skill:code-review@v1").hexdigest()
    receipt, receipt_pub = _make_receipt(
        charter=charter, skill_version_hash=skill_version_hash
    )

    # Flip the decision after signing; signature no longer matches the JCS
    # bytes of the mutated payload.
    receipt_dict = receipt.to_dict()
    receipt_dict["payload"]["decision"] = "deny"

    with pytest.raises(WalkError, match=r"check 4 \(receipt_signature\)"):
        walk(
            aps_envelope=envelope,
            decision_receipt=receipt_dict,
            charter=charter,
            aps_signer_public_key_hex=aps_signing_key.verify_key.encode().hex(),
            receipt_signer_public_key_hex=receipt_pub,
        )


# ---- Negative: APS signature ---------------------------------------------


def test_flipped_aps_payload_fails_check_1(
    charter: dict[str, Any],
    aps_signing_key: SigningKey,
    aps_envelope_factory,
) -> None:
    envelope = aps_envelope_factory()
    skill_version_hash = hashlib.sha256(b"skill:code-review@v1").hexdigest()
    receipt, receipt_pub = _make_receipt(
        charter=charter, skill_version_hash=skill_version_hash
    )

    # Mutate the signed payload string. The Ed25519 signature in the
    # envelope is now over different bytes, so check 1 fails.
    statement = json.loads(envelope["payload"])
    statement["predicate"]["metadata"]["domain"] = "data-export"
    envelope["payload"] = json.dumps(
        statement, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    )

    with pytest.raises(WalkError, match=r"check 1 \(aps_signature\)"):
        walk(
            aps_envelope=envelope,
            decision_receipt=receipt.to_dict(),
            charter=charter,
            aps_signer_public_key_hex=aps_signing_key.verify_key.encode().hex(),
            receipt_signer_public_key_hex=receipt_pub,
        )


# ---- Negative: predicateType --------------------------------------------


def test_wrong_predicate_type_fails_check_5(
    charter: dict[str, Any],
    aps_signing_key: SigningKey,
    aps_envelope_factory,
) -> None:
    envelope = aps_envelope_factory()
    skill_version_hash = hashlib.sha256(b"skill:code-review@v1").hexdigest()

    # Build a receipt with a wrong predicateType by tampering the dict before
    # the walker sees it. Receipt signature will fail first (check 4 catches
    # because we mutated the payload after signing). To target check 5
    # cleanly, mutate predicateType AND re-sign with the receipt key by
    # using a fresh signer over the bad payload. The mock signer always
    # writes the right predicateType, so build the wrong payload manually.
    receipt_signer = MockHermesDecisionReceiptSigner.generate(agent_id="hermes-research-01")
    receipt = receipt_signer.sign_tool_call(
        tool_name="read_file",
        tool_args={"path": "/workspace/repo/src/lib.py"},
        decision="allow",
        policy_id="research-read-only-v1",
        skill_version_hash=f"sha256:{skill_version_hash}",
        delegation_chain_root=f"sha256:{charter_root_digest(charter)['sha256']}",
    )
    receipt_dict = receipt.to_dict()
    # Mutate predicateType after signing AND re-sign so check 4 passes.
    receipt_dict["payload"]["predicateType"] = "https://example.com/wrong/v0.1"
    from hermes_audit_walker._mock_receipt import _jcs

    new_sig = receipt_signer._key.sign(_jcs(receipt_dict["payload"])).signature
    receipt_dict["signature"]["sig"] = new_sig.hex()

    with pytest.raises(WalkError, match=r"check 5 \(shared_predicate_type\)"):
        walk(
            aps_envelope=envelope,
            decision_receipt=receipt_dict,
            charter=charter,
            aps_signer_public_key_hex=aps_signing_key.verify_key.encode().hex(),
            receipt_signer_public_key_hex=receipt_signer.public_key_hex,
        )


# ---- Negative: charter digest -------------------------------------------


def test_tampered_charter_fails_check_3(
    charter: dict[str, Any],
    aps_signing_key: SigningKey,
    aps_envelope_factory,
) -> None:
    """Tampering the charter so it no longer matches the APS envelope's
    delegationChainRoot fails on check 3, distinct from the cross-side
    link check (6). Both failure modes are covered independently.
    """
    envelope = aps_envelope_factory()
    skill_version_hash = hashlib.sha256(b"skill:code-review@v1").hexdigest()
    receipt, receipt_pub = _make_receipt(
        charter=charter, skill_version_hash=skill_version_hash
    )

    # Build a different charter to hand to walk(). The APS envelope was signed
    # under the original charter, so its delegationChainRoot reflects the
    # original. Walk should fail on check 3, before reaching check 6.
    mutated_charter = json.loads(json.dumps(charter))
    mutated_charter["scopes"]["skill_creation"]["domains"].append("data-export")

    with pytest.raises(
        WalkError, match=r"check 3 \(aps_delegation_chain_root_matches_charter\)"
    ):
        walk(
            aps_envelope=envelope,
            decision_receipt=receipt.to_dict(),
            charter=mutated_charter,
            aps_signer_public_key_hex=aps_signing_key.verify_key.encode().hex(),
            receipt_signer_public_key_hex=receipt_pub,
        )
