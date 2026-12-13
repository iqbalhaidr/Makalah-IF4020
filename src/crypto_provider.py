from Crypto.Hash import SHA256
from Crypto.PublicKey import ECC, RSA, MLDSA, SLHDSA
from Crypto.Signature import DSS, pkcs1_15, mldsa, slhdsa

MLDSA_PARAMS = {
    "ML-DSA-44": MLDSA.ML_DSA_44,
    "ML-DSA-65": MLDSA.ML_DSA_65,
}

SLHDSA_PARAMS = {
    "SLH-DSA-SHA2-128s": SLHDSA.SLH_DSA_SHA2_128s,
    "SLH-DSA-SHA2-128f": SLHDSA.SLH_DSA_SHA2_128f,
}

ALGORITHMS = ["RS256", "ES256", *MLDSA_PARAMS, *SLHDSA_PARAMS]


def keygen(alg: str):
    if alg == "RS256":
        priv = RSA.generate(2048)
    elif alg == "ES256":
        priv = ECC.generate(curve="p256")
    elif alg.startswith("ML-DSA"):
        priv = MLDSA.generate(param_set=MLDSA_PARAMS[alg])
    elif alg.startswith("SLH-DSA"):
        priv = SLHDSA.generate(param_set=SLHDSA_PARAMS[alg])
    else:
        raise ValueError(f"Unsupported algorithm: {alg}")
    return priv, priv.public_key()


def sign(alg: str, priv_key, msg: bytes) -> bytes:
    if alg == "RS256":
        return pkcs1_15.new(priv_key).sign(SHA256.new(msg))
    if alg == "ES256":
        return DSS.new(priv_key, "fips-186-3").sign(SHA256.new(msg))
    if alg.startswith("ML-DSA"):
        return mldsa.new(priv_key).sign(msg)
    if alg.startswith("SLH-DSA"):
        return slhdsa.new(priv_key).sign(msg)
    raise ValueError(f"Unsupported algorithm: {alg}")


def verify(alg: str, pub_key, msg: bytes, sig: bytes) -> bool:
    try:
        if alg == "RS256":
            pkcs1_15.new(pub_key).verify(SHA256.new(msg), sig)
        elif alg == "ES256":
            DSS.new(pub_key, "fips-186-3").verify(SHA256.new(msg), sig)
        elif alg.startswith("ML-DSA"):
            mldsa.new(pub_key).verify(msg, sig)
        elif alg.startswith("SLH-DSA"):
            slhdsa.new(pub_key).verify(msg, sig)
        else:
            return False
        return True
    except (ValueError, TypeError):
        return False


def key_sizes(priv_key, pub_key) -> tuple[int, int]:
    return len(priv_key.export_key(format="DER")), len(pub_key.export_key(format="DER"))
