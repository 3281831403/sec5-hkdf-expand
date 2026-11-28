"""Public contract tests for HKDF extract and expand."""

from __future__ import annotations

from hkdfexp import check_length, derive, expand, extract

IKM = bytes.fromhex("0b" * 22)
SALT = bytes.fromhex("000102030405060708090a0b0c")
INFO = bytes.fromhex("f0f1f2f3f4f5f6f7f8f9")
PRK_EMPTY_SALT = bytes.fromhex(
    "19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04"
)
OKM = bytes.fromhex(
    "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
    "34007208d5b887185865"
)
IKM_DERIVE = bytes.fromhex("0102030405060708090a0b0c0d0e0f10")
SALT_DERIVE = bytes.fromhex("a0a1a2a3a4a5")
INFO_DERIVE = b"hkdf-expand-hidden"
DERIVED = bytes.fromhex(
    "83a9cd29eba3821285b16869b22ef7370c95e9ca0c263cf4ba3222b3dd87e486d8"
    "d71a0ecf7163c38e338d3102415a7918457b907f55615182f78e6a4d0f044c"
)


def test_empty_salt_is_replaced_by_zero_length_bytes() -> None:
    assert extract(b"", IKM) == PRK_EMPTY_SALT


def test_expand_matches_reference_vector() -> None:
    prk = extract(SALT, IKM)
    assert expand(prk, INFO, 42) == OKM


def test_derive_combines_extract_and_expand() -> None:
    assert derive(IKM_DERIVE, SALT_DERIVE, INFO_DERIVE, 64) == DERIVED


def test_length_limit_counts_digest_lengths() -> None:
    assert check_length(255 * 64, "sha512") is True
    assert check_length(255 * 64 + 1, "sha512") is False


def test_zero_length_is_rejected() -> None:
    assert check_length(0) is False