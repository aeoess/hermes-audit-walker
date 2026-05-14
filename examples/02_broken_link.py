"""02_broken_link: build a fully valid APS envelope and a fully valid decision
receipt, then tamper ONLY the receipt-side ``delegation_chain_root`` field.

Both artifacts remain individually well-formed (both signatures still verify
because we tamper the field AFTER signing-equivalent state but BEFORE signing
the receipt; in practice here we sign with a wrong root from the start so the
receipt's own signature is intact over its own payload). The cross-side link
no longer resolves, and ``walk()`` must fail specifically on the cross-side
delegation_chain_root link check (check 6).

Why this targets check 6 and not the APS-charter digest check (check 3):
tampering the charter would fail earlier on check 3 and make this example
misleading. The charter stays untouched. The APS envelope stays signed under
the real root. Only the receipt's reference to that root is wrong.

Expected output: FAIL on check 6 (cross_side_delegation_chain_root_link),
with all earlier checks (1-5) passing on the way.
"""
from __future__ import annotations

import hashlib
import sys
import urllib.request
from pathlib import Path

import yaml
from hermes_aps.delegation_wrapper import GovernanceSession, wrap_skill_creation
from hermes_aps.skill_receipt import _verify_key_id
from nacl.signing import SigningKey

from hermes_audit_walker import WalkError, walk
from hermes_audit_walker._mock_receipt import MockHermesDecisionReceiptSigner

CHARTER_URL = (
    "https://raw.githubusercontent.com/aeoess/hermes-aps-delegation/"
    "main/charter/examples/moderate.yaml"
)


def _load_charter() -> dict:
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


def main() -> int:
    charter = _load_charter()

    # Valid APS envelope under the real charter.
    aps_key = SigningKey.generate()
    _verify_key_id(aps_key)
    session = GovernanceSession(
        charter=charter,
        signing_key=aps_key,
        issuer_id="did:key:z6MkExample0000000000000000000000000000000",
    )
    skill_version_hash = hashlib.sha256(b"skill:code-review@v1").hexdigest()
    _, aps_envelope = wrap_skill_creation(
        session,
        skill_id="code-review-assist",
        skill_version_hash=skill_version_hash,
        domain="code-review",
        source_code="def review(diff): ...",
        persistent=True,
    )

    # Receipt with a WRONG delegation_chain_root. The receipt signature is
    # valid over its own (incorrect) payload; the artifact is well-formed.
    # The cross-side link to the APS envelope is what's broken.
    wrong_root_string = "sha256:" + ("0" * 64)
    receipt_signer = MockHermesDecisionReceiptSigner.generate(agent_id="hermes-research-01")
    receipt = receipt_signer.sign_tool_call(
        tool_name="read_file",
        tool_args={"path": "/workspace/repo/src/lib.py"},
        decision="allow",
        policy_id="research-read-only-v1",
        skill_version_hash=f"sha256:{skill_version_hash}",
        delegation_chain_root=wrong_root_string,
    )

    try:
        walk(
            aps_envelope=aps_envelope,
            decision_receipt=receipt.to_dict(),
            charter=charter,
            aps_signer_public_key_hex=aps_key.verify_key.encode().hex(),
            receipt_signer_public_key_hex=receipt_signer.public_key_hex,
        )
    except WalkError as e:
        msg = str(e)
        print("Audit walk: FAIL (expected for this example)")
        print(f"  {msg}")
        if "check 6 (cross_side_delegation_chain_root_link)" in msg:
            print("  Failure targets the intended check (6).")
            return 0
        print("  WARNING: failure did not target check 6 as intended.")
        return 1

    print("Audit walk: PASS (UNEXPECTED; this example should fail)")
    return 1


if __name__ == "__main__":
    sys.exit(main())
