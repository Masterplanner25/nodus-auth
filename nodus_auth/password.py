"""Password hashing and verification using bcrypt via passlib.

bcrypt reads only the first 72 bytes of a password. bcrypt 4.x silently ignored the
rest; bcrypt 5 raises ``ValueError`` instead. This module handles both the same way:

* **Setting a password** (``hash_password``) over :data:`MAX_PASSWORD_BYTES` UTF-8
  bytes raises :class:`PasswordTooLongError`. Silently truncating meant two long
  passwords sharing their first 72 bytes were interchangeable.
* **Checking a password** (``verify_password``) never refuses on length. It feeds
  bcrypt the first 72 bytes, byte for byte what bcrypt 4 hashed, so a hash stored
  under 0.2.x for a longer password still verifies with the full password. Refusing
  at verify time would lock those accounts out.
"""
from __future__ import annotations

from passlib.context import CryptContext

from .jwt import AuthError

#: bcrypt's input limit, in bytes of the UTF-8 encoding (not characters: a non-ASCII
#: character takes 2-4 bytes).
MAX_PASSWORD_BYTES = 72

_pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")


class PasswordTooLongError(AuthError, ValueError):
    """Raised by :func:`hash_password` for a password over :data:`MAX_PASSWORD_BYTES`.

    A caller's input error (answer it like a validation failure, e.g. a 400), not a
    misconfiguration. Also a ``ValueError``, which is what bcrypt 5 itself raises.
    """


def _bcrypt_secret(password: str) -> bytes:
    """The bytes bcrypt actually reads: the first 72 of the UTF-8 encoding."""
    return password.encode("utf-8")[:MAX_PASSWORD_BYTES]


def hash_password(password: str) -> str:
    """Return a bcrypt hash of *password*.

    Raises :class:`PasswordTooLongError` if *password* is over
    :data:`MAX_PASSWORD_BYTES` UTF-8 bytes.
    """
    if len(password.encode("utf-8")) > MAX_PASSWORD_BYTES:
        raise PasswordTooLongError(
            f"password is {len(password.encode('utf-8'))} bytes; bcrypt reads at most "
            f"{MAX_PASSWORD_BYTES} (UTF-8, so a non-ASCII character takes 2-4 bytes)"
        )
    return _pwd_context.hash(_bcrypt_secret(password))


def verify_password(plain: str, hashed: str) -> bool:
    """Return True if *plain* matches the bcrypt *hashed* value.

    Never raises on length: only the first :data:`MAX_PASSWORD_BYTES` bytes are
    compared, which is what bcrypt 4 hashed for a longer password.
    """
    return _pwd_context.verify(_bcrypt_secret(plain), hashed)
