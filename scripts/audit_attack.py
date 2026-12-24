"""scripts/audit_attack.py — Edit a stored audit entry the way an attacker with database access would.

Used by the tests and scripts/run_evaluation.py to check that verification notices.
The application itself has no code path that alters an existing entry.
"""

from __future__ import annotations

import json
from typing import Callable

from sqlalchemy.orm import Session

from core.audit import block_header, compute_block_hash
from core.crypto import canonical_json, hash_payload
from db.models import AuditBlock

MODES = ("edit_payload", "rewrite_block")
_FIELDS = ("payload_json", "payload_hash", "block_hash")


def tamper_block(db: Session, index: int, mode: str = "edit_payload") -> Callable[[Session], None]:
    """Alter entry `index` and return a function that puts the original values back.

    edit_payload  — change the event data only (hashes left as recorded)
    rewrite_block — change the data AND recompute its hashes consistently; the
                    signature and the next entry's link still expose it.
    """
    if mode not in MODES:
        raise ValueError(f"mode must be one of {MODES}")
    block = db.get(AuditBlock, index)
    if block is None:
        raise ValueError(f"entry #{index} does not exist")
    original = {f: getattr(block, f) for f in _FIELDS}
    payload = {**json.loads(block.payload_json), "tampered": "inserted by an attacker"}
    block.payload_json = canonical_json(payload).decode("ascii")
    if mode == "rewrite_block":
        block.payload_hash = hash_payload(payload)
        block.block_hash = compute_block_hash(block_header(block))
    db.flush()

    def restore(session: Session) -> None:
        row = session.get(AuditBlock, index)
        for field, value in original.items():
            setattr(row, field, value)
        session.flush()

    return restore
