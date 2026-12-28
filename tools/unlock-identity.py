#!/usr/bin/env python3
"""Unlock a NordLocker identity private key with the Cloud password.

Reads one JSON object from stdin:
  {"salt_b64": ..., "encrypted_private_key_b64": ...,
   "public_key_b64": ..., "cloud_password": ...}
Writes one JSON object to stdout: {"private_key_b64": ...}
On failure writes {"error": "..."} to stderr and exits 1.

Method (verified against the live web client during development):
master key = libsodium crypto_pwhash (Argon2id, ops=3, mem=256MiB, out=32)
over the Cloud password with the identity salt; the encrypted private key
blob is 24-byte nonce || XChaCha20-Poly1305-IETF ciphertext of the 64-byte
Ed25519 secret key. The trailing 32 bytes must equal the public key.

The password arrives over a pipe from the login process and is never
printed, logged, or stored. This helper exists because Node has no
libsodium binding in the base image; it is the only Python in the project.
"""
import base64
import ctypes
import json
import sys


def b64d(s):
    s = s.strip()
    pad = "=" * (-len(s) % 4)
    try:
        return base64.urlsafe_b64decode(s + pad)
    except Exception:
        return base64.b64decode(s + pad)


def load_sodium():
    for name in ("libsodium.so.23", "libsodium.so"):
        try:
            return ctypes.CDLL(name)
        except OSError:
            continue
    raise RuntimeError("libsodium not found (install libsodium23)")


def unlock(salt, blob, public_key, password_bytes):
    sodium = load_sodium()
    sodium.sodium_init.restype = ctypes.c_int
    sodium.crypto_pwhash.argtypes = [
        ctypes.c_char_p, ctypes.c_ulonglong, ctypes.c_char_p,
        ctypes.c_ulonglong, ctypes.c_char_p, ctypes.c_ulonglong,
        ctypes.c_size_t, ctypes.c_int]
    sodium.crypto_pwhash.restype = ctypes.c_int
    sodium.crypto_aead_xchacha20poly1305_ietf_decrypt.argtypes = [
        ctypes.c_char_p, ctypes.POINTER(ctypes.c_ulonglong), ctypes.c_char_p,
        ctypes.c_char_p, ctypes.c_ulonglong, ctypes.c_char_p, ctypes.c_ulonglong,
        ctypes.c_char_p, ctypes.c_char_p]
    sodium.crypto_aead_xchacha20poly1305_ietf_decrypt.restype = ctypes.c_int
    if sodium.sodium_init() < 0:
        raise RuntimeError("libsodium init failed")
    if len(salt) != 16:
        raise RuntimeError(f"unexpected identity salt length {len(salt)}")
    master = ctypes.create_string_buffer(32)
    # alg 2 = crypto_pwhash_ALG_ARGON2ID13
    rc = sodium.crypto_pwhash(master, 32, password_bytes, len(password_bytes),
                              salt, 3, 268435456, 2)
    if rc != 0:
        raise RuntimeError("Argon2id key derivation failed (out of memory?)")
    nonce, cipher = blob[:24], blob[24:]
    plain = ctypes.create_string_buffer(len(cipher))
    plain_len = ctypes.c_ulonglong(0)
    rc = sodium.crypto_aead_xchacha20poly1305_ietf_decrypt(
        plain, ctypes.byref(plain_len), None, cipher, len(cipher),
        None, 0, nonce, master)
    if rc != 0:
        raise RuntimeError(
            "identity unlock failed: wrong Cloud password, or the identity "
            "format has changed")
    pt = plain.raw[:plain_len.value]
    if len(pt) != 64:
        raise RuntimeError(f"unexpected identity private key length {len(pt)}")
    if public_key and pt[32:] != public_key:
        raise RuntimeError("unlocked key does not match identity public key")
    return pt


def main():
    try:
        req = json.load(sys.stdin)
        pt = unlock(
            b64d(req["salt_b64"]),
            b64d(req["encrypted_private_key_b64"]),
            b64d(req["public_key_b64"]) if req.get("public_key_b64") else None,
            req["cloud_password"].encode(),
        )
    except Exception as e:  # never echo request contents
        print(json.dumps({"error": str(e)}), file=sys.stderr)
        return 1
    print(json.dumps({"private_key_b64": base64.b64encode(pt).decode()}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
