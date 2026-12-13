import base64
import json
import time

import crypto_provider as cp


def _b64u_encode(data: bytes) -> bytes:
    return base64.urlsafe_b64encode(data).rstrip(b"=")


def _b64u_decode(data: bytes) -> bytes:
    padding = b"=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + padding)


def _json_encode(obj: dict) -> bytes:
    return _b64u_encode(json.dumps(obj, separators=(",", ":")).encode("utf-8"))


def issue_jwt(alg: str, priv_key, payload: dict, ttl: int = 3600) -> str:
    now = int(time.time())
    header = {"alg": alg, "typ": "JWT"}
    claims = {**payload, "iat": now, "exp": now + ttl}

    signing_input = b".".join([_json_encode(header), _json_encode(claims)])
    sig = cp.sign(alg, priv_key, signing_input)
    return b".".join([signing_input, _b64u_encode(sig)]).decode("utf-8")


def verify_jwt(token: str | bytes, pub_key, expected_alg: str) -> dict | None:
    if isinstance(token, str):
        token = token.encode("utf-8")

    try:
        h_b64, p_b64, s_b64 = token.split(b".")
        header = json.loads(_b64u_decode(h_b64))
        payload = json.loads(_b64u_decode(p_b64))
        sig = _b64u_decode(s_b64)
    except Exception:
        return None

    if header.get("alg") != expected_alg:
        return None
    
    signing_input = h_b64 + b"." + p_b64
    if not cp.verify(expected_alg, pub_key, signing_input, sig):
        return None
    
    if payload.get("exp", 0) < int(time.time()):
        return None

    return payload