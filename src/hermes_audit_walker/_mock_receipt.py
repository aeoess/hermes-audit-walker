"""Mock of the VeritasActa/hermes-decision-receipts ReceiptSigner.

The real signer is now published at
``VeritasActa/hermes-decision-receipts@v0.1.0`` (commit ``e00b1a1``,
2026-05-17). Worked examples 03 and 04 in ``examples/`` exercise the real
signer end-to-end; this mock is retained for offline tests that do not
need the real package installed (e.g. CI without git fetch, sandboxed
verifier walks).

Contract: payload + signature envelope, JCS canonicalization, Ed25519
signatures, ``delegation_chain_root`` cross-referencing the APS side,
predicateType ``https://veritasacta.com/attestation/decision-receipt/v0.1``.
The mock is byte-stable against the real signer for the worked-example
fixtures committed in ``tests/composition/`` of aeoess/hermes-aps-delegation.

Lifted verbatim from
``tests/composition/test_roundtrip_hermes_decision_receipts.py`` in
aeoess/hermes-aps-delegation.
"""
from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from nacl.exceptions import BadSignatureError
from nacl.signing import SigningKey, VerifyKey

from hermes_aps import PREDICATE_TYPE_DECISION_RECEIPT


def _jcs(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )


def _sha256_prefixed(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


@dataclass
class MockReceipt:
    payload: dict[str, Any]
    signature: dict[str, str]
    receipt_id: str

    def to_dict(self) -> dict[str, Any]:
        return {"payload": self.payload, "signature": self.signature}

    def verify(self, public_key_hex: str) -> bool:
        try:
            VerifyKey(bytes.fromhex(public_key_hex)).verify(
                _jcs(self.payload), bytes.fromhex(self.signature["sig"])
            )
            return True
        except BadSignatureError:
            return False


class MockHermesDecisionReceiptSigner:
    """Mirror of VeritasActa/hermes-decision-receipts ReceiptSigner."""

    def __init__(
        self,
        signing_key: SigningKey,
        issuer: str = "hermes-decision-receipts",
        agent_id: str = "hermes-research-01",
    ) -> None:
        self._key = signing_key
        self._issuer = issuer
        self._agent_id = agent_id
        self._session_id = f"sess_{os.urandom(6).hex()}"
        self._sequence = 0
        self._last_hash: str | None = None

    @classmethod
    def generate(cls, **kwargs: Any) -> MockHermesDecisionReceiptSigner:
        return cls(SigningKey.generate(), **kwargs)

    @property
    def public_key_hex(self) -> str:
        return self._key.verify_key.encode().hex()

    @property
    def kid(self) -> str:
        return f"sb:hermes:{self.public_key_hex[:12]}"

    def sign_tool_call(
        self,
        *,
        tool_name: str,
        tool_args: dict[str, Any],
        decision: str = "allow",
        policy_id: str | None = None,
        policy_hash: str | None = None,
        skill_version_hash: str | None = None,
        delegation_chain_root: str | None = None,
    ) -> MockReceipt:
        if decision not in {"allow", "deny", "require_approval", "compensated"}:
            raise ValueError(f"invalid decision: {decision!r}")

        args_bytes = json.dumps(
            tool_args, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode("utf-8")
        tool_input_hash = _sha256_prefixed(args_bytes)

        payload: dict[str, Any] = {
            "type": "hermes:decision",
            "spec": "draft-farley-acta-signed-receipts-01",
            "predicateType": PREDICATE_TYPE_DECISION_RECEIPT,
            "tool_name": tool_name,
            "tool_input_hash": tool_input_hash,
            "decision": decision,
            "issued_at": datetime.now(timezone.utc)
            .isoformat(timespec="milliseconds")
            .replace("+00:00", "Z"),
            "issuer_id": self._issuer,
            "agent_id": self._agent_id,
            "session_id": self._session_id,
            "sequence": self._sequence + 1,
            "previousReceiptHash": self._last_hash,
        }
        if policy_id is not None:
            payload["policy_id"] = policy_id
        if policy_hash is not None:
            payload["policy_hash"] = policy_hash
        if skill_version_hash is not None:
            payload["skill_version_hash"] = skill_version_hash
        if delegation_chain_root is not None:
            payload["delegation_chain_root"] = delegation_chain_root

        canonical = _jcs(payload)
        sig = self._key.sign(canonical).signature
        receipt_id = _sha256_prefixed(canonical)
        self._sequence += 1
        self._last_hash = receipt_id

        return MockReceipt(
            payload=payload,
            signature={"alg": "EdDSA", "kid": self.kid, "sig": sig.hex()},
            receipt_id=receipt_id,
        )
