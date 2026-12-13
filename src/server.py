from fastapi import FastAPI, Header, HTTPException

import crypto_provider as cp
import jwt_engine as jwt

app = FastAPI()

KEYS = {alg: cp.keygen(alg) for alg in cp.ALGORITHMS}
SAMPLE_USER = {"sub": "user_001", "name": "Alice", "role": "user"}


@app.post("/login")
def login(alg: str = "ML-DSA-44"):
    if alg not in KEYS:
        raise HTTPException(status_code=400, detail="Unsupported algorithm")
    priv_key, _ = KEYS[alg]
    return {"token": jwt.issue_jwt(alg, priv_key, SAMPLE_USER)}


@app.get("/protected")
def protected(alg: str = "ML-DSA-44", authorization: str = Header(default="")):
    if alg not in KEYS:
        raise HTTPException(status_code=400, detail="Unsupported algorithm")
    if not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing Bearer token")

    token = authorization.removeprefix("Bearer ")
    _, pub_key = KEYS[alg]
    payload = jwt.verify_jwt(token, pub_key, expected_alg=alg)
    if payload is None:
        raise HTTPException(status_code=401, detail="Invalid or expired token")

    return {"status": "ok", "user": payload["sub"]}
