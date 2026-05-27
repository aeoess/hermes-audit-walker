"""04_real_signer_composition: APS composition path against the REAL
VeritasActa/hermes-decision-receipts ReceiptSigner at tag v0.1.0.

Round-trip script against the stable signer (commit e00b1a1). Mirrors the
positive round-trip in aeoess/hermes-aps-delegation
tests/composition/test_roundtrip_hermes_decision_receipts.py, but with the
real signer in place of the local mock.

Composition path: APS-side verify_chain (signature + monotonic narrowing +
charter link), then a chained v1 -> v2 receipt pair from the real signer
(exercising parent_skill_version_hash), then the seven-check audit walk over
the v2 receipt.
"""
from __future__ import annotations

import hashlib
import sys
from pathlib import Path

import yaml
from hermes_aps import PREDICATE_TYPE_DECISION_RECEIPT
from hermes_aps.delegation_wrapper import GovernanceSession, wrap_skill_creation
from hermes_aps.skill_receipt import _verify_key_id
from hermes_aps.verifier import TrustedKey, charter_root_digest, verify_chain
from nacl.signing import SigningKey

from hermes_audit_walker import WalkError, walk
from hermes_audit_walker._mock_receipt import _jcs as walker_jcs
from hermes_audit_walker.walker import CHECK_NAMES

# REAL signer, swapped in for MockHermesDecisionReceiptSigner.
from hermes_decision_receipts import ReceiptSigner
from hermes_decision_receipts.signer import _jcs_canonicalize


def _load_charter() -> dict:
    import hermes_aps

    search = [
        Path(hermes_aps.__file__).resolve().parents[2]
        / "charter" / "examples" / "moderate.yaml",
        Path.home() / "hermes-aps-delegation" / "charter" / "examples" / "moderate.yaml",
    ]
    for candidate in search:
        if candidate.exists():
            with candidate.open() as f:
                return yaml.safe_load(f)
    raise FileNotFoundError(
        "moderate.yaml charter not found; searched: "
        + ", ".join(str(p) for p in search)
    )


def main() -> int:
    charter = _load_charter()

    # APS side: governance session + trusted-key set, then the envelope.
    aps_key = SigningKey.generate()
    keyid = _verify_key_id(aps_key)
    session = GovernanceSession(
        charter=charter,
        signing_key=aps_key,
        issuer_id="did:key:z6MkTestOperatorRoundtrip0000000000000000000",
    )
    trusted = {keyid: TrustedKey(keyid=keyid, verify_key=aps_key.verify_key)}

    skill_v1 = hashlib.sha256(b"skill:code-review@v1").hexdigest()
    skill_v2 = hashlib.sha256(b"skill:code-review@v2").hexdigest()
    _, aps_envelope = wrap_skill_creation(
        session,
        skill_id="code-review-assist",
        skill_version_hash=skill_v2,
        domain="code-review",
        source_code="def review(diff): ...",
        persistent=True,
    )

    # APS-side chain verification (signature + monotonic narrowing + charter).
    verify_chain([aps_envelope], charter, charter_root_digest(charter), trusted)

    # Hermes side: REAL signer, chained v1 -> v2 receipts. The v2 receipt
    # carries parent_skill_version_hash and previousReceiptHash.
    expected_root = charter_root_digest(charter)
    aps_root_string = f"sha256:{expected_root['sha256']}"
    receipt_signer = ReceiptSigner.generate(agent_id="hermes-research-01")
    receipt_signer.sign_tool_call(
        tool_name="web_search",
        tool_args={"query": "Hermes benchmark methodology"},
        decision="allow",
        policy_id="research-read-only-v1",
        skill_version_hash=f"sha256:{skill_v1}",
        delegation_chain_root=aps_root_string,
    )
    receipt_v2 = receipt_signer.sign_tool_call(
        tool_name="read_file",
        tool_args={"path": "/workspace/repo/src/lib.py"},
        decision="allow",
        policy_id="research-read-only-v1",
        skill_version_hash=f"sha256:{skill_v2}",
        parent_skill_version_hash=f"sha256:{skill_v1}",
        delegation_chain_root=aps_root_string,
    )

    # ---- Reference-integrity checks (the real test) ------------------------
    payload = receipt_v2.payload
    env = receipt_v2.to_dict()
    jcs_identical = walker_jcs(payload) == _jcs_canonicalize(payload).encode("utf-8")
    integrity = {
        "JCS canonicalization byte-identical across boundary": jcs_identical,
        "envelope is exactly {payload, signature}": set(env) == {"payload", "signature"},
        "field skill_version_hash present": "skill_version_hash" in payload,
        "field parent_skill_version_hash present": "parent_skill_version_hash" in payload,
        "field delegation_chain_root present": "delegation_chain_root" in payload,
        "chained previousReceiptHash present": payload.get("previousReceiptHash") is not None,
        "predicateType exact string match": (
            payload.get("predicateType") == PREDICATE_TYPE_DECISION_RECEIPT
        ),
    }

    print("=== 04 APS composition path: REAL signer v0.1.0 ===")
    print("APS-side verify_chain: PASS (signature + narrowing + charter link)")
    print("Reference-integrity checks:")
    for name, ok in integrity.items():
        print(f"  {'PASS' if ok else 'FAIL'}  {name}")
    print()

    # ---- Seven-check audit walk over the v2 receipt -----------------------
    try:
        result = walk(
            aps_envelope=aps_envelope,
            decision_receipt=env,
            charter=charter,
            aps_signer_public_key_hex=aps_key.verify_key.encode().hex(),
            receipt_signer_public_key_hex=receipt_signer.public_key_hex,
        )
    except WalkError as e:
        print("Audit walk: FAIL")
        print(f"  {e}")
        return 1

    print("Audit walk: PASS")
    for name in CHECK_NAMES:
        print(f"  {'PASS' if getattr(result, name) else 'FAIL'}  {name}")

    all_ok = result.all_passed() and all(integrity.values())
    print()
    print(f"RESULT: {'GREEN' if all_ok else 'RED'}")
    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
