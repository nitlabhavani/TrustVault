"""Document fingerprints and audit checkpoints.

Fingerprint: SHA-256 of the stored bytes, taken at upload and recomputed before every preview/download.
Checkpoints: (seq, chain-head hash) signed with HMAC-SHA256 under AUDIT_HMAC_KEY, which lives in the
environment, NOT in the database. An admin can export a checkpoint as a text receipt and keep it off-system;
check_receipt() then proves the live chain still matches it.

HONEST LIMITS: a hash chain alone cannot detect someone who rewrites the whole chain and its head. Checkpoints
held only in the database can be deleted by the same attacker; the OFFLINE receipt is what catches that. An
attacker with BOTH database superuser rights and the HMAC key can forge new checkpoints, but cannot forge a
receipt you already stored elsewhere.
"""
import hashlib
import hmac
import os
import re
from datetime import datetime, timezone
from sqlalchemy import text
from . import audit


class ChainBroken(Exception):
    pass


def fingerprint(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def check_document(doc):
    """Recompute the fingerprint of the stored bytes. A missing stored fingerprint counts as a failure."""
    actual = fingerprint(bytes(doc.content))
    return bool(doc.sha256) and hmac.compare_digest(actual, doc.sha256), actual


def _sign(seq, hash_, created_at) -> str:
    key = os.environ.get("AUDIT_HMAC_KEY", "").encode()
    if not key:
        raise RuntimeError("AUDIT_HMAC_KEY is not set")
    msg = f"trustvault-checkpoint|{seq}|{hash_}|{created_at}".encode()
    return hmac.new(key, msg, hashlib.sha256).hexdigest()


def create_checkpoint(db, admin_id):
    v = audit.verify(db)
    if not v["ok"]:
        raise ChainBroken("The audit chain is not valid; refusing to sign a checkpoint over it.")
    h = v["head"]
    if h["seq"] == 0:
        raise ValueError("The audit log is empty")
    created = datetime.now(timezone.utc).isoformat(timespec="seconds")
    mac = _sign(h["seq"], h["hash"], created)
    cp_id = db.execute(text("""INSERT INTO audit_checkpoints (seq, hash, hmac, created_at, created_by)
                               VALUES (:s,:h,:m,:c,:u) RETURNING id"""),
                       dict(s=h["seq"], h=h["hash"], m=mac, c=created, u=admin_id)).scalar()
    audit.record(db, admin_id, "checkpoint", detail=f"checkpoint #{cp_id} at seq={h['seq']}")
    return {"id": cp_id, "seq": h["seq"], "hash": h["hash"], "hmac": mac, "created_at": created}


def receipt_text(cp) -> str:
    return ("TRUSTVAULT AUDIT CHECKPOINT v1\n"
            f"seq: {cp['seq']}\nhash: {cp['hash']}\ncreated_at: {cp['created_at']}\nhmac: {cp['hmac']}\n")


_HEX64 = re.compile(r"^[0-9a-f]{64}$")


def parse_receipt(raw: str):
    fields = {}
    for line in raw.splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            fields[k.strip()] = v.strip()
    try:
        r = {"seq": int(fields["seq"]), "hash": fields["hash"], "created_at": fields["created_at"], "hmac": fields["hmac"]}
    except (KeyError, ValueError):
        return None
    if r["seq"] < 1 or not _HEX64.match(r["hash"]) or not _HEX64.match(r["hmac"]) or len(r["created_at"]) > 40:
        return None
    return r


def check_receipt(db, r):
    """Compare an off-system receipt with the live chain. Returns {'ok', 'problems'}."""
    problems = []
    if not hmac.compare_digest(_sign(r["seq"], r["hash"], r["created_at"]), r["hmac"]):
        problems.append("Signature invalid: this receipt was not issued with this server's audit key.")
    row = db.execute(text("SELECT hash FROM audit_log WHERE seq = :s"), {"s": r["seq"]}).first()
    if row is None:
        problems.append(f"Audit entry #{r['seq']} no longer exists: entries were deleted.")
    elif row.hash != r["hash"]:
        problems.append(f"Audit entry #{r['seq']} has a different hash than the receipt: the chain was rewritten.")
    return {"ok": not problems, "problems": problems}


def check_checkpoints(db):
    out = []
    for cp in db.execute(text("SELECT * FROM audit_checkpoints ORDER BY id")).mappings():
        entry = db.execute(text("SELECT hash FROM audit_log WHERE seq = :s"), {"s": cp["seq"]}).first()
        if not hmac.compare_digest(_sign(cp["seq"], cp["hash"], cp["created_at"]), cp["hmac"]):
            status = "forged_checkpoint"
        elif entry is None:
            status = "entry_missing"
        elif entry.hash != cp["hash"]:
            status = "chain_mismatch"
        else:
            status = "ok"
        out.append({**cp, "status": status})
    return out


def role_privileges(db):
    """Can the connected database role alter the audit tables? Reported honestly for the Integrity Center."""
    if db.get_bind().dialect.name != "postgresql":
        return {"supported": False,
                "note": "SQLite has no roles. Only the append-only triggers protect the audit tables here."}
    row = db.execute(text("""SELECT current_user AS who,
        has_table_privilege(current_user,'audit_log','UPDATE') OR has_table_privilege(current_user,'audit_log','DELETE')
          OR has_table_privilege(current_user,'audit_log','TRUNCATE') AS log_writable,
        has_table_privilege(current_user,'audit_checkpoints','UPDATE') OR has_table_privilege(current_user,'audit_checkpoints','DELETE')
          OR has_table_privilege(current_user,'audit_checkpoints','TRUNCATE') AS cp_writable""")).one()
    return {"supported": True, "who": row.who, "restricted": not (row.log_writable or row.cp_writable)}
