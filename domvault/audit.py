"""Hash-chained JSON audit receipts for DOMVault inspections, blocks, and action gates."""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Any

GENESIS_HASH = "0" * 64


@dataclass(frozen=True)
class AuditReceipt:
    seq: int
    timestamp: str
    event_type: str
    summary: str
    data: dict[str, Any]
    prev_hash: str
    receipt_hash: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _compute_hash(
    seq: int,
    timestamp: str,
    event_type: str,
    summary: str,
    data: dict[str, Any],
    prev_hash: str,
) -> str:
    payload = json.dumps(
        {
            "seq": seq,
            "timestamp": timestamp,
            "event_type": event_type,
            "summary": summary,
            "data": data,
            "prev_hash": prev_hash,
        },
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


class AuditLog:
    """Append-only SHA-256 hash-chained audit trail."""

    def __init__(self) -> None:
        self._receipts: list[AuditReceipt] = []

    @property
    def head_hash(self) -> str:
        return self._receipts[-1].receipt_hash if self._receipts else GENESIS_HASH

    def record(self, event_type: str, summary: str, data: dict[str, Any] | None = None) -> AuditReceipt:
        seq = len(self._receipts) + 1
        timestamp = datetime.now(timezone.utc).isoformat()
        payload_data = data or {}
        prev_hash = self.head_hash
        receipt_hash = _compute_hash(seq, timestamp, event_type, summary, payload_data, prev_hash)
        receipt = AuditReceipt(
            seq=seq,
            timestamp=timestamp,
            event_type=event_type,
            summary=summary,
            data=payload_data,
            prev_hash=prev_hash,
            receipt_hash=receipt_hash,
        )
        self._receipts.append(receipt)
        return receipt

    def verify_chain(self) -> tuple[bool, str]:
        prev = GENESIS_HASH
        for idx, receipt in enumerate(self._receipts, start=1):
            if receipt.seq != idx:
                return False, f"Sequence mismatch at index {idx}: got {receipt.seq}"
            if receipt.prev_hash != prev:
                return False, f"Broken prev_hash link at seq {receipt.seq}"
            expected = _compute_hash(
                receipt.seq,
                receipt.timestamp,
                receipt.event_type,
                receipt.summary,
                receipt.data,
                receipt.prev_hash,
            )
            if receipt.receipt_hash != expected:
                return False, f"Tampered receipt hash at seq {receipt.seq}"
            prev = receipt.receipt_hash
        return True, f"Verified {len(self._receipts)} hash-chained receipt(s)"

    def receipts(self) -> list[AuditReceipt]:
        return list(self._receipts)

    def to_list(self) -> list[dict[str, Any]]:
        return [r.to_dict() for r in self._receipts]
