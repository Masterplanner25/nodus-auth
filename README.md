# nodus-auth

**JWT issuance/validation, API key hashing, bcrypt passwords, and scoped
principals for AI-native platforms.**

Standalone auth primitives — no FastAPI required. All core functions work
with any Python web framework or no framework at all.

> **Status:** v0.3.0 — published on [PyPI](https://pypi.org/project/nodus-auth/).
>
> **0.1.x is not supported.** It signed and verified through `python-jose`,
> which carries an unfixed critical advisory (CVE-2026-85394). 0.2.0 moves to
> `PyJWT>=2.15.1` and refuses asymmetric key material under an HMAC
> algorithm — see [SECURITY.md](SECURITY.md).

---

## Install

```bash
pip install nodus-auth
```

> **bcrypt version note:** This package pins `bcrypt>=4.0.1,<5.0` because
> `passlib 1.7.4` is incompatible with bcrypt 5.x. Do not upgrade bcrypt
> beyond 4.x in the same environment.

---

## What it provides

| Component | Purpose |
|---|---|
| `KeyRing` / `create_access_token` / `decode_access_token` | JWT issuance and verification with key rotation |
| `hash_password` / `verify_password` | bcrypt password hashing via passlib |
| `generate_key` / `hash_key` | API key generation and SHA-256 storage hash |
| `AuthPrincipal` / `Scopes` | Resolved identity with scope-based access control |
| `LoginRequest` / `RegisterRequest` / `TokenResponse` | Pydantic request/response schemas |
| `parse_user_id` / `require_user_id` | UUID parsing helpers |
| `AuthSettings` | pydantic-settings config for SECRET_KEY, ALGORITHM, expiry |

---

## JWT tokens

```python
from nodus_auth import AuthSettings, create_access_token, decode_access_token, InvalidTokenError

settings = AuthSettings(SECRET_KEY="my-secret-key-at-least-32-bytes-long")
token = create_access_token({"sub": "user-123"}, settings=settings)

try:
    payload = decode_access_token(token, settings=settings)
    user_id = payload["sub"]
except InvalidTokenError:
    # expired, malformed, or wrong key
    ...
```

### Errors

Every error this package raises subclasses `AuthError`, so one `except` clause
covers it and you never have to name a type from the JWT library underneath.

| Error | When | Suggested response |
|---|---|---|
| `InvalidTokenError` | expired, malformed, or signature failed | 401 |
| `TokenCreationError` | the token could not be signed — e.g. an unsupported `ALGORITHM` | 500; it is your configuration |
| `InsecureKeyError` | asymmetric key material supplied for an HMAC algorithm | 500, and fix it before serving — see [SECURITY.md](SECURITY.md) |

`TokenCreationError` and `InsecureKeyError` are deliberately **not**
`InvalidTokenError`: both mean the server is misconfigured, and answering 401
would blame the client for an operator's mistake. `InsecureKeyError` in
particular means every token is forgeable, so it must not be absorbed by a 401
path.

### Key rotation

```python
from nodus_auth import KeyRing, create_access_token, decode_access_token, AuthSettings

key_v1 = "first-signing-key-at-least-32-bytes-long"
key_v2 = "second-signing-key-at-least-32-bytes-long"

ring = KeyRing(active=key_v1, grace_hours=24)
settings = AuthSettings(SECRET_KEY=key_v1)
token = create_access_token({"sub": "u1"}, settings=settings, key_ring=ring)

ring.rotate(key_v2)  # tokens signed with key_v1 still verify for 24 hours
payload = decode_access_token(token, settings=settings, key_ring=ring)  # OK
```

`decode_access_token` tries the active key first, then the previous key while
it is inside its grace window. The ring holds two keys: a second `rotate()`
drops the oldest. A token signed with a key that is no longer in the ring
raises `InvalidTokenError`.

---

## Passwords

```python
from nodus_auth import hash_password, verify_password

hashed = hash_password("correct-horse-battery-staple")
assert verify_password("correct-horse-battery-staple", hashed)
assert not verify_password("wrong-password", hashed)
```

bcrypt reads only the first 72 bytes of a password. `hash_password` refuses a longer
one with `PasswordTooLongError` (an `AuthError` and a `ValueError`; answer it as a
validation error). The limit is `MAX_PASSWORD_BYTES` UTF-8 **bytes**, not characters.
`verify_password` never refuses on length: it compares the first 72 bytes, so a hash
stored by 0.2.x for a longer password still verifies.

---

## API keys

```python
from nodus_auth import generate_key, hash_key

raw_key, key_hash = generate_key()
# Deliver raw_key to the caller once; store key_hash in the database
assert hash_key(raw_key) == key_hash
```

`generate_key()` returns a raw key of the form `nodus_<token>`, where the token
comes from `secrets.token_urlsafe(32)`; pass `prefix=` to change the prefix.
The raw key is never stored;
the SHA-256 hash is used for all comparisons.

---

## Scoped principals

```python
from nodus_auth import AuthPrincipal, Scopes

principal = AuthPrincipal(
    user_id="user-123",
    auth_type="api_key",
    scopes=[Scopes.MEMORY_READ, Scopes.FLOW_EXECUTE],
)
assert principal.has_scope(Scopes.FLOW_EXECUTE)
assert not principal.has_scope(Scopes.PLATFORM_ADMIN)
```

`auth_type` is `"jwt"` or `"api_key"`. Only an `"api_key"` principal is
scope-restricted: for `"jwt"`, `has_scope` always returns `True`. An `"api_key"`
principal holding `Scopes.PLATFORM_ADMIN` passes every `has_scope` check.

`Scopes` provides well-known constants: `FLOW_READ`, `FLOW_EXECUTE`,
`MEMORY_READ`, `MEMORY_WRITE`, `AGENT_RUN`, `WEBHOOK_MANAGE`, `PLATFORM_ADMIN`,
and `Scopes.ALL` listing all seven.

---

## AuthSettings

```python
from nodus_auth import AuthSettings

# Reads from environment variables: SECRET_KEY, ALGORITHM, ACCESS_TOKEN_EXPIRE_MINUTES
settings = AuthSettings()

# Or explicit:
settings = AuthSettings(
    SECRET_KEY="...",
    ALGORITHM="HS256",
    ACCESS_TOKEN_EXPIRE_MINUTES=60,
)
```

---

## User ID helpers

```python
from nodus_auth import parse_user_id, require_user_id, parse_user_ids

parse_user_id("550e8400-e29b-41d4-a716-446655440000")  # → UUID('550e8400-...')
parse_user_id("not-a-uuid")                             # → None
parse_user_id(None)                                     # → None

try:
    require_user_id("not-a-uuid")
except ValueError as exc:
    print(exc)                                          # user_id is required

parse_user_ids([
    "550e8400-e29b-41d4-a716-446655440000",
    "bad",
    "6ba7b810-9dad-11d1-80b4-00c04fd430c8",
])                                                      # → [UUID, UUID]  (skips failures)
```

---

## Dependencies

| Package | Version | Purpose |
|---|---|---|
| `PyJWT` | ≥2.15.1 | JWT encoding/decoding (floor is security-relevant — see SECURITY.md) |
| `passlib` | ≥1.9.5 | bcrypt password context (the libpass fork under the original name) |
| `bcrypt` | ≥4.0.1 | bcrypt backend (4.x and 5.x behave the same through this package) |
| `pydantic` | ≥2.0.0 | Schemas |
| `pydantic-settings` | ≥2.14.2 | `AuthSettings` from env vars |

---

## Development

```bash
pip install -e ".[dev]"
pytest tests/ -q
```

---

## License

MIT — see [LICENSE](LICENSE).
