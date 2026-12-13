"""Independent reference implementation of docs/protocol.md §4.2, §6.3 and §7.

Generates vectors.json, which tests/vectors.rs checks the Rust crate against.
Written from the specification only (Python standard library + `cryptography`),
so that a misreading of the spec in Rust shows up as a mismatch.

Inputs are derived deterministically, so re-running reproduces the same file:

    python -I crates/crypto/tests/vectors/generate.py
"""

import hashlib
import hmac
import json
import pathlib
import struct

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat


def det(tag: str, n: int) -> bytes:
    """Deterministic pseudo-random test input."""
    out = b""
    i = 0
    while len(out) < n:
        out += hashlib.sha256(f"rapport-test-vector/{tag}/{i}".encode()).digest()
        i += 1
    return out[:n]


def lp(x: bytes) -> bytes:
    return struct.pack(">I", len(x)) + x


def sha256(x: bytes) -> bytes:
    return hashlib.sha256(x).digest()


def hmac256(key: bytes, msg: bytes) -> bytes:
    return hmac.new(key, msg, hashlib.sha256).digest()


# --- §7.1 transcript ---------------------------------------------------------

def transcript(session_id, request, accept, messages):
    th = sha256(b"rapport/v1/transcript" + lp(session_id) + lp(request) + lp(accept))
    th0 = th
    for m in messages:
        th = sha256(th + lp(m))
    return th0, th


# --- §7.2 key schedule (HKDF-SHA256 from `cryptography`, 32-byte outputs) -----

def hkdf32(salt: bytes, ikm: bytes, info: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=info).derive(ikm)


def schedule(k: bytes, th: bytes) -> dict:
    keys = {
        "k_c2a": hkdf32(th, k, b"rapport/v1/seal c2a"),
        "k_a2c": hkdf32(th, k, b"rapport/v1/seal a2c"),
        "k_conf_c": hkdf32(th, k, b"rapport/v1/confirm c"),
        "k_conf_a": hkdf32(th, k, b"rapport/v1/confirm a"),
        "k_export": hkdf32(th, k, b"rapport/v1/exporter"),
    }
    keys["confirm_c"] = hmac256(keys["k_conf_c"], b"rapport/v1/confirm" + th)
    keys["confirm_a"] = hmac256(keys["k_conf_a"], b"rapport/v1/confirm" + th)
    return keys


# --- §7.3 sealed messages ----------------------------------------------------

def seal(key: bytes, session_id: bytes, direction: int, seq: int, plaintext: bytes) -> bytes:
    seq_be = struct.pack(">Q", seq)
    nonce = b"\x00" * 4 + seq_be
    aad = b"rapport/v1/sealed" + session_id + bytes([direction]) + seq_be
    return ChaCha20Poly1305(key).encrypt(nonce, plaintext, aad)


# --- §4.2, §6.3.3, §6.3.4 signatures -----------------------------------------

def signatures(seed: bytes, nonce: bytes, device_id: str, th: bytes) -> dict:
    sk = Ed25519PrivateKey.from_private_bytes(seed)
    pk = sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    did = device_id.encode()
    return {
        "public_key": pk,
        "register": sk.sign(b"rapport/v1/register" + nonce + pk),
        "login": sk.sign(b"rapport/v1/login" + nonce + lp(did) + pk),
        "device_auth_agent": sk.sign(b"rapport/v1/device-auth/A" + th),
        "device_auth_controller": sk.sign(b"rapport/v1/device-auth/C" + th),
        "controller_possession": sk.sign(b"rapport/v1/controller-pop" + th),
        # §3.2 of the trusted-devices design: signed over the stored body.
        "controller_list_body": th + did,
        "controller_list": sk.sign(b"rapport/v1/controller-list" + th + did),
    }


# --- §6.3.3 DEVICE authentication -------------------------------------------

def x25519_pub(secret: bytes) -> bytes:
    return X25519PrivateKey.from_private_bytes(secret).public_key().public_bytes(
        Encoding.Raw, PublicFormat.Raw)


def device_auth(tag: str, request: bytes, accept: bytes, offer: bytes) -> dict:
    session_id = det(f"{tag}/sid", 16)
    c_secret = det(f"{tag}/c-eph", 32)
    a_secret = det(f"{tag}/a-eph", 32)
    agent_seed = det(f"{tag}/agent-seed", 32)
    controller_seed = det(f"{tag}/controller-seed", 32)
    e_c = x25519_pub(c_secret)
    e_a = x25519_pub(a_secret)
    k_c = X25519PrivateKey.from_private_bytes(c_secret).exchange(
        X25519PrivateKey.from_private_bytes(a_secret).public_key())
    k_a = X25519PrivateKey.from_private_bytes(a_secret).exchange(
        X25519PrivateKey.from_private_bytes(c_secret).public_key())
    assert k_c == k_a
    _, th = transcript(session_id, request, accept, [e_c, e_a])
    keys = schedule(k_c, th)
    agent = Ed25519PrivateKey.from_private_bytes(agent_seed)
    controller = Ed25519PrivateKey.from_private_bytes(controller_seed)
    return {
        "session_id": session_id,
        "connect_request": request,
        "connect_accept": accept,
        "controller_ephemeral_secret": c_secret,
        "agent_ephemeral_secret": a_secret,
        "agent_seed": agent_seed,
        "controller_seed": controller_seed,
        "controller_ephemeral_pk": e_c,
        "agent_ephemeral_pk": e_a,
        "k": k_c,
        "th": th,
        "agent_signature": agent.sign(b"rapport/v1/device-auth/A" + th),
        "agent_confirm": keys["confirm_a"],
        "controller_signature": controller.sign(b"rapport/v1/device-auth/C" + th),
        "controller_confirm": keys["confirm_c"],
        "offer": offer,
        "sealed_offer": seal(keys["k_c2a"], session_id, 0x01, 0, offer),
    }


# --- cases -------------------------------------------------------------------

def hexify(d: dict) -> dict:
    return {k: (v.hex() if isinstance(v, bytes) else v) for k, v in d.items()}


TRANSCRIPTS = [
    # Empty connect messages, no key-exchange values.
    dict(session_id=det("t0/sid", 16), connect_request=b"", connect_accept=b"", messages=[]),
    # OPAQUE-like: KE1 (96 bytes) and KE2 (320 bytes).
    dict(session_id=det("t1/sid", 16), connect_request=det("t1/req", 120),
         connect_accept=det("t1/acc", 90), messages=[det("t1/ke1", 96), det("t1/ke2", 320)]),
    # DEVICE-like: two X25519 public keys; includes an empty message.
    dict(session_id=det("t2/sid", 16), connect_request=det("t2/req", 7),
         connect_accept=det("t2/acc", 300), messages=[det("t2/eC", 32), b"", det("t2/eA", 32)]),
]


def main() -> None:
    out = {"transcript": [], "key_schedule": [], "sealed": [], "signatures": [], "device_auth": []}

    for t in TRANSCRIPTS:
        th0, th = transcript(t["session_id"], t["connect_request"], t["connect_accept"], t["messages"])
        out["transcript"].append({
            "session_id": t["session_id"].hex(),
            "connect_request": t["connect_request"].hex(),
            "connect_accept": t["connect_accept"].hex(),
            "messages": [m.hex() for m in t["messages"]],
            "th0": th0.hex(),
            "th": th.hex(),
        })

    for i, (t, k_len) in enumerate(zip(TRANSCRIPTS, [32, 64, 64])):
        _, th = transcript(t["session_id"], t["connect_request"], t["connect_accept"], t["messages"])
        k = det(f"ks{i}/k", k_len)
        out["key_schedule"].append({"transcript": i, "k": k.hex(), **hexify(schedule(k, th))})

    sealed_cases = [
        # (transcript, k_len, direction, plaintexts)
        (0, 32, 0x01, [b"", b"x", det("s0/offer", 1500)]),
        (1, 64, 0x02, [det("s1/answer", 2000), det("s1/cand", 120), b"end"]),
        (2, 32, 0x01, [det("s2/proof", 66), det("s2/totp", 8), det("s2/offer", 4096)]),
    ]
    for i, (ti, k_len, direction, plaintexts) in enumerate(sealed_cases):
        t = TRANSCRIPTS[ti]
        _, th = transcript(t["session_id"], t["connect_request"], t["connect_accept"], t["messages"])
        k = det(f"seal{i}/k", k_len)
        keys = schedule(k, th)
        key = keys["k_c2a"] if direction == 0x01 else keys["k_a2c"]
        out["sealed"].append({
            "transcript": ti,
            "k": k.hex(),
            "direction": "c2a" if direction == 0x01 else "a2c",
            "plaintexts": [p.hex() for p in plaintexts],
            "ciphertexts": [seal(key, t["session_id"], direction, seq, p).hex()
                            for seq, p in enumerate(plaintexts)],
        })

    for i, device_id in enumerate(["12345678903", "", "98765432109876"]):
        t = TRANSCRIPTS[i]
        _, th = transcript(t["session_id"], t["connect_request"], t["connect_accept"], t["messages"])
        seed = det(f"sig{i}/seed", 32)
        nonce = det(f"sig{i}/nonce", 32)
        out["signatures"].append({
            "transcript": i,
            "seed": seed.hex(),
            "server_nonce": nonce.hex(),
            "device_id": device_id,
            **hexify(signatures(seed, nonce, device_id, th)),
        })

    out["device_auth"].append(hexify(device_auth("dev0", det("dev0/req", 60), det("dev0/acc", 80), b"offer")))
    out["device_auth"].append(hexify(device_auth("dev1", b"", b"", det("dev1/offer", 700))))
    out["device_auth"].append(hexify(device_auth("dev2", det("dev2/req", 512), det("dev2/acc", 3), det("dev2/offer", 4096))))

    path = pathlib.Path(__file__).with_name("vectors.json")
    path.write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(f"wrote {path}")


if __name__ == "__main__":
    main()
