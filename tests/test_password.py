import pytest

from nodus_auth import (
    MAX_PASSWORD_BYTES,
    AuthError,
    PasswordTooLongError,
    hash_password,
    verify_password,
)


def test_hash_is_not_plaintext():
    h = hash_password("secret")
    assert h != "secret"
    assert h.startswith("$2b$")


def test_verify_correct_password():
    h = hash_password("correct-horse")
    assert verify_password("correct-horse", h) is True


def test_verify_wrong_password():
    h = hash_password("correct-horse")
    assert verify_password("wrong-horse", h) is False


def test_different_hashes_for_same_password():
    h1 = hash_password("same")
    h2 = hash_password("same")
    # bcrypt uses a random salt
    assert h1 != h2
    assert verify_password("same", h1) is True
    assert verify_password("same", h2) is True


# ── the 72-byte limit (bcrypt 5 raises past it; 4.x silently truncated) ─────────────

_AT_LIMIT = "a" * MAX_PASSWORD_BYTES
_OVER_LIMIT = "a" * (MAX_PASSWORD_BYTES + 1)


def test_the_limit_is_72_bytes():
    assert MAX_PASSWORD_BYTES == 72


def test_a_password_at_the_limit_hashes_and_verifies():
    h = hash_password(_AT_LIMIT)
    assert verify_password(_AT_LIMIT, h) is True


def test_setting_a_password_over_the_limit_is_refused():
    with pytest.raises(PasswordTooLongError):
        hash_password(_OVER_LIMIT)


def test_the_refusal_is_an_auth_error_and_a_value_error():
    """One `except AuthError` still catches the package; `ValueError` is what bcrypt 5 raises."""
    with pytest.raises(AuthError):
        hash_password(_OVER_LIMIT)
    with pytest.raises(ValueError):
        hash_password(_OVER_LIMIT)


def test_the_limit_counts_utf8_bytes_not_characters():
    # 24 three-byte characters = 72 bytes: allowed. 25 = 75 bytes: refused.
    assert verify_password("€" * 24, hash_password("€" * 24)) is True
    with pytest.raises(PasswordTooLongError):
        hash_password("€" * 25)


def test_a_hash_made_for_a_long_password_under_bcrypt_4_still_verifies():
    """0.2.x on bcrypt 4 hashed only the first 72 bytes of a longer password, and the user
    logs in with the whole thing. Refusing it at verify time would lock them out."""
    long_password = _AT_LIMIT + "-and-the-rest-bcrypt-never-read"
    legacy_hash = hash_password(long_password[:MAX_PASSWORD_BYTES])  # what bcrypt 4 stored
    assert verify_password(long_password, legacy_hash) is True


def test_verifying_a_long_wrong_password_is_false_not_an_error():
    h = hash_password("correct-horse")
    assert verify_password("x" * 200, h) is False


def test_premise_bcrypt_5_refuses_long_input():
    """Keeps the tests above honest: on bcrypt 5 the raw library raises past 72 bytes, so
    the only thing standing between a long password and a ValueError is this package."""
    bcrypt = pytest.importorskip("bcrypt")
    major = int(bcrypt.__version__.split(".")[0])
    if major < 5:
        pytest.skip(f"bcrypt {bcrypt.__version__} truncates instead of raising")
    with pytest.raises(ValueError):
        bcrypt.hashpw(_OVER_LIMIT.encode(), bcrypt.gensalt())
