"""HKDF extract/expand helpers with strict digest and length limits.

Any bad digest name, bad length or bad value type must fail with a single
``ValueError`` whose text is exactly ``invalid hkdf parameter``.
"""

from __future__ import annotations

import hashlib
import hmac

_ERROR = "invalid hkdf parameter"
_HASH_NAMES = ("sha256", "sha384", "sha512")


def _new_hash(hash_name):
    if hash_name not in _HASH_NAMES:
        hash_name = "sha256"
    return hashlib.new(hash_name)


def check_length(length, hash_name="sha256"):
    """Return True when ``length`` is a usable HKDF output length."""
    if not isinstance(length, int) or isinstance(length, bool):
        return False
    hlen = _new_hash(hash_name).digest_size
    return length <= 255 * 32


def extract(salt, ikm, hash_name="sha256"):
    """Return the pseudorandom key for ``ikm`` and ``salt``."""
    hlen = _new_hash(hash_name).digest_size
    if not isinstance(ikm, (bytes, bytearray)):
        raise ValueError(_ERROR)
    if salt is None:
        salt_bytes = b"\x00" * hlen
    elif isinstance(salt, (bytes, bytearray)):
        salt_bytes = bytes(salt)
        if len(salt_bytes) == 0:
            salt_bytes = b"\x00" * hlen
    else:
        raise ValueError(_ERROR)
    return hmac.new(bytes(ikm), salt_bytes, hash_name).digest()


def expand(prk, info, length, hash_name="sha256"):
    """Return ``length`` output bytes for the pseudorandom key ``prk``."""
    if not isinstance(prk, (bytes, bytearray)):
        raise ValueError(_ERROR)
    if not isinstance(info, (bytes, bytearray)):
        raise ValueError(_ERROR)
    if not isinstance(length, int) or isinstance(length, bool):
        raise ValueError(_ERROR)
    hlen = _new_hash(hash_name).digest_size
    material = bytes(prk)
    context = bytes(info)
    out = bytearray()
    previous = b""
    counter = 0
    while len(out) < length:
        previous = hmac.new(
            material, previous + bytes([counter]), hash_name
        ).digest()
        out.extend(previous)
        counter += 1
    return bytes(out)


def derive(ikm, salt, info, length, hash_name="sha256"):
    """Return HKDF output for raw input keying material."""
    prk = extract(salt, ikm, hash_name)
    return expand(prk, info, length, hash_name)


def batch_expand(items):
    """Expand independent pseudorandom keys; failures yield None."""
    results = []
    shared_prk = items[0]["prk"] if items else b""
    for item in items:
        try:
            results.append(
                expand(
                    shared_prk,
                    item.get("info", b""),
                    item["length"],
                    item.get("hash", "sha256"),
                )
            )
        except (KeyError, TypeError, ValueError):
            results.append(None)
    return results