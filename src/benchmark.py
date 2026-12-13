import asyncio
import csv
import json
import sys
import time
from pathlib import Path

import httpx
import numpy as np

import crypto_provider as cp
import jwt_engine as jwt

PAYLOAD = {"sub": "user_001", "name": "Alice", "role": "user"}
BASE_URL = "http://127.0.0.1:8000"
ROOT_DIR = Path(__file__).resolve().parent.parent


def _save_csv(filename: str, rows: list[dict]):
    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=rows[0].keys())
        writer.writeheader()
        writer.writerows(rows)


def run_functional():
    rows = []
    pqc_algs = [a for a in cp.ALGORITHMS if a not in ("RS256", "ES256")]
    for alg in pqc_algs:
        priv, pub = cp.keygen(alg)
        _, wrong_pub = cp.keygen(alg)
        token = jwt.issue_jwt(alg, priv, PAYLOAD)

        # 1. Alur normal
        valid_ok = jwt.verify_jwt(token, pub, alg) is not None

        # 2. Manipulasi payload (user -> admin)
        h, p, s = token.split(".")
        tampered_claims = json.loads(jwt._b64u_decode(p.encode("utf-8")))
        tampered_claims["role"] = "admin"
        tampered_token = f"{h}.{jwt._json_encode(tampered_claims).decode("utf-8")}.{s}"
        tamper_rejected = jwt.verify_jwt(tampered_token, pub, alg) is None

        # 3. Mismatch kunci publik
        mismatch_rejected = jwt.verify_jwt(token, wrong_pub, alg) is None

        rows.append(
            {
                "algorithm": alg,
                "valid_ok": valid_ok,
                "tamper_rejected": tamper_rejected,
                "mismatch_rejected": mismatch_rejected,
            }
        )

    _save_csv(ROOT_DIR / "result" / "functional.csv", rows)


def run_perf_and_size(n: int = 100):
    perf_rows, size_rows = [], []

    for alg in cp.ALGORITHMS:
        t_kg, t_sign, t_ver = [], [], []
        priv, pub, token = None, None, ""

        for _ in range(n):
            t0 = time.perf_counter()
            priv, pub = cp.keygen(alg)
            t_kg.append((time.perf_counter() - t0) * 1000)

            t0 = time.perf_counter()
            token = jwt.issue_jwt(alg, priv, PAYLOAD)
            t_sign.append((time.perf_counter() - t0) * 1000)

            t0 = time.perf_counter()
            assert jwt.verify_jwt(token, pub, alg) is not None
            t_ver.append((time.perf_counter() - t0) * 1000)

        kg_m, kg_95 = np.percentile(t_kg, [50, 95])
        sg_m, sg_95 = np.percentile(t_sign, [50, 95])
        vr_m, vr_95 = np.percentile(t_ver, [50, 95])

        perf_rows.append({
            "alg": alg,
            "keygen_med_ms": round(kg_m, 3), "keygen_p95_ms": round(kg_95, 3),
            "sign_med_ms": round(sg_m, 3), "sign_p95_ms": round(sg_95, 3),
            "verify_med_ms": round(vr_m, 3), "verify_p95_ms": round(vr_95, 3),
        })

        priv_b, pub_b = cp.key_sizes(priv, pub)
        sig_b = len(jwt._b64u_decode(token.split(".")[2].encode("utf-8")))
        jwt_b = len(token.encode("utf-8"))

        size_rows.append({
            "alg": alg, "priv_bytes": priv_b, "pub_bytes": pub_b,
            "sig_bytes": sig_b, "jwt_bytes": jwt_b,
        })

    _save_csv(ROOT_DIR / "result" / "performance.csv", perf_rows)
    _save_csv(ROOT_DIR / "result" / "size.csv", size_rows)


async def run_load(concurrency: int = 20, duration_s: int = 20):
    rows = []

    async with httpx.AsyncClient(base_url=BASE_URL, timeout=10.0) as client:
        for alg in cp.ALGORITHMS:
            token = (await client.post("/login", params={"alg": alg})).json()["token"]
            headers = {"Authorization": f"Bearer {token}"}
            header_bytes = len(f"Authorization: Bearer {token}\r\n".encode("ascii"))

            ok = fail = 0
            t_start = time.perf_counter()
            t_end = t_start + duration_s

            async def worker():
                nonlocal ok, fail
                while time.perf_counter() < t_end:
                    try:
                        r = await client.get("/protected", params={"alg": alg}, headers=headers)
                        if r.status_code == 200:
                            ok += 1
                        else:
                            fail += 1
                    except Exception:
                        fail += 1

            await asyncio.gather(*(worker() for _ in range(concurrency)))

            elapsed = time.perf_counter() - t_start
            max_rps = ok / elapsed
            bw_mb_s = (ok * header_bytes) / (1024 * 1024) / elapsed
            bw_10k_mb = (10_000 * header_bytes) / (1024 * 1024)

            rows.append({
                "alg": alg,
                "ok": ok,
                "fail": fail,
                "max_rps": round(max_rps, 2),
                "bw_mb_per_s": round(bw_mb_s, 2),
                "bw_per_10k_req_mb": round(bw_10k_mb, 2),
            })

    _save_csv(ROOT_DIR / "result" / "load.csv", rows)

if __name__ == "__main__":
    run_functional()
    run_perf_and_size(n=100)
    asyncio.run(run_load(concurrency=20, duration_s=20))