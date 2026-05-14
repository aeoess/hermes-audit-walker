"""Command-line entry point for the offline audit walker.

Usage:
    hermes-audit-walk APS_ENVELOPE.json DECISION_RECEIPT.json CHARTER.yaml \\
        --aps-key HEX --receipt-key HEX

Prints a per-check report (one line per check, PASS or FAIL) and exits 0
on full pass, 1 on any failure.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

import yaml

from .walker import CHECK_NAMES, WalkError, walk


def _load_json(path: Path) -> Any:
    with path.open() as f:
        return json.load(f)


def _load_yaml(path: Path) -> Any:
    with path.open() as f:
        return yaml.safe_load(f)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="hermes-audit-walk",
        description=(
            "Offline audit walker for the APS x hermes-decision-receipts "
            "reference integration (NousResearch/hermes-agent#11692)."
        ),
    )
    parser.add_argument("aps_envelope", type=Path, help="Path to APS envelope JSON")
    parser.add_argument(
        "decision_receipt", type=Path, help="Path to Hermes decision receipt JSON"
    )
    parser.add_argument("charter", type=Path, help="Path to charter YAML")
    parser.add_argument(
        "--aps-key",
        required=True,
        metavar="HEX",
        help="APS signer public key (hex, Ed25519)",
    )
    parser.add_argument(
        "--receipt-key",
        required=True,
        metavar="HEX",
        help="Receipt signer public key (hex, Ed25519)",
    )

    args = parser.parse_args(argv)

    aps_envelope = _load_json(args.aps_envelope)
    decision_receipt = _load_json(args.decision_receipt)
    charter = _load_yaml(args.charter)

    try:
        result = walk(
            aps_envelope=aps_envelope,
            decision_receipt=decision_receipt,
            charter=charter,
            aps_signer_public_key_hex=args.aps_key,
            receipt_signer_public_key_hex=args.receipt_key,
        )
    except WalkError as e:
        print("Audit walk: FAIL")
        print(f"  {e}")
        return 1

    print("Audit walk: PASS")
    for name in CHECK_NAMES:
        status = "PASS" if getattr(result, name) else "FAIL"
        print(f"  {status:>4}  {name}")
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
