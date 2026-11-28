import hashlib
import secrets
from datetime import datetime, timezone

from data.models.models import ApiKey, Analyst

KEY_PREFIX = "vxdr_"
DISPLAY_PREFIX_LEN = 13


def hash_api_key(raw_key: str) -> str:
    return hashlib.sha256(raw_key.strip().encode("utf-8")).hexdigest()

def generate_api_key():
    raw_key = KEY_PREFIX + secrets.token_hex(24)
    return raw_key, hash_api_key(raw_key), raw_key[:DISPLAY_PREFIX_LEN]

def resolve_api_key(db, raw_key):
    if not raw_key or not isinstance(raw_key, str) or not raw_key.startswith(KEY_PREFIX):
        return None
    key_row = (
        db.query(ApiKey)
        .filter(ApiKey.key_hash == hash_api_key(raw_key), ApiKey.revoked == False)
        .first()
    )
    if key_row is None:
        return None
    owner = db.query(Analyst).filter(Analyst.id == key_row.owner_id, Analyst.active == True).first()
    if owner is None:
        return None
    return key_row

def touch_api_key(key_row):
    key_row.last_used_at = datetime.now(timezone.utc)