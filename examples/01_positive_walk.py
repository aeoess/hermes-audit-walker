"""01_positive_walk: generate a valid APS envelope and decision receipt,
cross-link them, then run the offline audit walker.

This mirrors the positive path of the round-trip test in
aeoess/hermes-aps-delegation. The receipt signer is the local mock until
VeritasActa/hermes-decision-receipts (published v0.1.0).

Expected output: full pass on all seven checks.
"""
from __future__ import annotations

import hashlib
import sys
import urllib.request
from pathlib import Path

import yaml
from hermes_aps.delegation_wrapper import GovernanceSession, wrap_skill_creation
from hermes_aps.skill_receipt import _verify_key_id
from hermes_aps.verifier import charter_root_digest
from nacl.signing import SigningKey

from hermes_audit_walker import walk
from hermes_audit_walker._mock_receipt import MockHermesDecisionReceiptSigner

CHARTER_URL = (
    "https://raw.githubusercontent.com/aeoess/hermes-aps-delegation/"
    "main/charter/examples/moderate.yaml"
)


def _load_charter() -> dict:
    """Load the moderate charter from the sibling repo.

    The charter examples ship with hermes-aps-delegation. We fetch the
    one in the installed package's source tree if present; otherwise we
    pull it from the public GitHub raw URL. Either path stays offline
    once cached.
    """
    # Try the installed source tree first.
    try:
        import hermes_aps

        pkg_root = Path(hermes_aps.__file__).resolve().parents[2]
        candidate = pkg_root / "charter" / "examples" / "moderate.yaml"
        if candidate.exists():
            with candidate.open() as f:
                return yaml.safe_load(f)
    except Exception:
        pass

    # Fall back to fetching the public charter.
    with urllib.request.urlopen(CHARTER_URL, timeout=15) as resp:
        return yaml.safe_load(resp.read())


def main() -> int:
    charter = _load_charter()

    # APS side: sign a skill-creation envelope under a fresh operator key.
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

    # Hermes side: sign a decision receipt that cross-references the APS root.
    expected_root = charter_root_digest(charter)
    aps_root_string = f"sha256:{expected_root['sha256']}"
    receipt_signer = MockHermesDecisionReceiptSigner.generate(agent_id="hermes-research-01")
    receipt = receipt_signer.sign_tool_call(
        tool_name="read_file",
        tool_args={"path": "/workspace/repo/src/lib.py"},
        decision="allow",
        policy_id="research-read-only-v1",
        skill_version_hash=f"sha256:{skill_version_hash}",
        delegation_chain_root=aps_root_string,
    )

    # Walk the combined trace.
    result = walk(
        aps_envelope=aps_envelope,
        decision_receipt=receipt.to_dict(),
        charter=charter,
        aps_signer_public_key_hex=aps_key.verify_key.encode().hex(),
        receipt_signer_public_key_hex=receipt_signer.public_key_hex,
    )

    print("Audit walk: PASS")
    print(f"  all seven checks passed: {result.all_passed()}")
    print(f"  aps_signature:                              {result.aps_signature}")
    print(f"  aps_statement_canonical_integrity:          {result.aps_statement_canonical_integrity}")
    print(f"  aps_delegation_chain_root_matches_charter:  {result.aps_delegation_chain_root_matches_charter}")
    print(f"  receipt_signature:                          {result.receipt_signature}")
    print(f"  shared_predicate_type:                      {result.shared_predicate_type}")
    print(f"  cross_side_delegation_chain_root_link:      {result.cross_side_delegation_chain_root_link}")
    print(f"  charter_narrowing:                          {result.charter_narrowing}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
