"""Audit log: a signed, hash-linked record of every security event. Read-only over HTTP."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from api.deps import CurrentUser, current_user, get_db, limit_guest
from api.errors import ApiError
from core import audit
from core.crypto import get_keyring, public_key_pem

router = APIRouter(prefix="/audit", tags=["audit"])

NOTICE = ("Every entry is signed and contains the fingerprint of the entry before it, so editing, removing or "
          "reordering past entries is detected. Removing only the newest entries is detected by comparing with a "
          "signed head saved outside this server.")


def _entry(block, verification: dict, user: CurrentUser) -> dict:
    """An entry as this user may see it. The guest password is public, so guests do not see
    who signed in from where; the stored entry and its verification are unaffected."""
    data = audit.block_to_dict(block, verification)
    if user.is_guest:
        hidden = {"ip"} | ({"username"} if block.event_type == "LOGIN_FAILED" else set())
        data["payload"] = {k: "hidden from guests" if k in hidden else v for k, v in data["payload"].items()}
    return data


def _verification(db: Session, expected_head: dict | None = None) -> dict:
    return audit.verify_chain(audit.all_blocks(db), get_keyring(), expected_head)


@router.get("/merkle-root")
def merkle_root(_user: CurrentUser = Depends(current_user)):
    """The Merkle root right now, over every sealed report this instance has ever analysed."""
    from core.repository import default_ledger_path, repository_root
    return repository_root(default_ledger_path())


@router.get("/blocks")
def list_blocks(limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0),
                event_type: str | None = Query(None, max_length=48),
                user: CurrentUser = Depends(current_user), db: Session = Depends(get_db)):
    """Blocks, newest first, each with its verification result."""
    blocks = audit.all_blocks(db)
    result = audit.verify_chain(blocks, get_keyring())
    status = {r["index"]: r for r in result["blocks"]}
    chosen = [b for b in reversed(blocks) if event_type is None or b.event_type == event_type]
    return {
        "notice": NOTICE,
        "total": len(chosen),
        "chain": {k: result[k] for k in ("valid", "length", "first_invalid_index", "head", "merkle_root",
                                         "summary")},
        "items": [_entry(b, status[b.block_index], user) for b in chosen[offset:offset + limit]],
    }


@router.get("/blocks/{index}")
def get_block(index: int, user: CurrentUser = Depends(current_user), db: Session = Depends(get_db)):
    blocks = audit.all_blocks(db)
    position = next((i for i, b in enumerate(blocks) if b.block_index == index), None)
    if position is None:
        raise ApiError(404, "Entry not found.")
    result = audit.verify_chain(blocks, get_keyring())
    return _entry(blocks[position], result["blocks"][position], user)


@router.get("/blocks/{index}/proof")
def block_proof(index: int, _user: CurrentUser = Depends(current_user), db: Session = Depends(get_db)):
    try:
        return audit.block_inclusion_proof(db, index)
    except IndexError:
        raise ApiError(404, "Entry not found.") from None


class VerifyRequest(BaseModel):
    expected_head: dict | None = Field(default=None, description="A previously saved signed head['head']")


@router.post("/verify", dependencies=[Depends(limit_guest)])
def verify_chain(body: VerifyRequest | None = None, user: CurrentUser = Depends(current_user),
                 db: Session = Depends(get_db)):
    """Verify every block (and optionally compare with a saved head). The check itself is recorded."""
    result = _verification(db, body.expected_head if body else None)
    db.rollback()
    if result["valid"]:
        audit.record_event("CHAIN_VERIFIED", user.username, {"valid": True, "length": result["length"],
                                                              "head": result["head"]})
    # A broken chain is not extended: appending to a tampered chain would hide the evidence.
    return {"notice": NOTICE, **result}


@router.get("/head")
def signed_head(_user: CurrentUser = Depends(current_user), db: Session = Depends(get_db)):
    """Signed statement of the current head — save it to detect later deletion of blocks."""
    return audit.signed_head(db) or {}


@router.get("/keys")
def trusted_keys(_user: CurrentUser = Depends(current_user)):
    """Public keys accepted for signatures, for independent verification."""
    ring = get_keyring()
    return {"algorithm": "ECDSA-P256-SHA256",
            "keys": [{"key_id": k, "public_key_pem": public_key_pem(ring.get(k))} for k in ring.key_ids()]}
