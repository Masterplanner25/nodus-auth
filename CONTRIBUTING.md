# Contributing to nodus-auth

## Setup

```bash
git clone https://github.com/Masterplanner25/nodus-auth.git
cd nodus-auth
pip install -e ".[dev]" ruff==0.17.6
```

The `dev` extra brings `cryptography`, which `tests/test_hmac_key_guard.py` needs to
build real RSA and Ed25519 keys; without it that file fails to collect.

## Running tests and lint

```bash
pytest tests/ -q
ruff check .
```

## Code style

- Python 3.11+
- Type hints on all public functions (the package ships `py.typed`)
- Pydantic v2 for schemas

## Security rules

Each of these is pinned by a test. Read [SECURITY.md](SECURITY.md) first.

- **Do not lower the `PyJWT` floor.** It excludes fixed advisories and has to keep
  moving as PyJWT publishes fixes. `tests/test_pyjwt_backend.py` asserts the
  behaviours the floor buys, not the version string.
- **Do not bring back `python-jose`.** 0.1.x used it, and it has a critical advisory
  with no fixed release.
- **Keep the HMAC key guard** (`_require_secret_for_hmac` and `InsecureKeyError` in
  `nodus_auth/jwt.py`). It is not redundant with PyJWT's own check, and it must keep
  working without `cryptography`.
- **Everything raised is an `AuthError`.** `InsecureKeyError` and `TokenCreationError`
  are deliberately not `InvalidTokenError`: that one means a bad token (a 401), and
  these mean the deployment is misconfigured.
- **`bcrypt` stays `<5.0`.** passlib 1.7.4 is incompatible with bcrypt 5.x, and the fix
  needs a passlib release that does not exist yet.

## Names other packages import

Renaming or moving these breaks a consumer, even if the package root still exports the
name:

- nodus-sdk imports `KeyRing` and `AuthSettings` from the package root, constructs
  `KeyRing(active=...)`, and reads `AuthSettings.model_fields["SECRET_KEY"].default`.
- Other consumers import the submodules directly: `nodus_auth.jwt`,
  `nodus_auth.schemas` and `nodus_auth.keys`.

CI imports each of these from the installed wheel.

## Reporting a vulnerability

Privately, as [SECURITY.md](SECURITY.md) describes. Never as a public issue or PR.

## Submitting changes

`main` is protected. Every change goes through a pull request, including the
maintainer's.

1. Fork the repo, or create a branch from `main`.
2. Add tests for any new behaviour, and run a new negative test against the unfixed
   code to see it fail.
3. Add an entry under `## [Unreleased]` in `CHANGELOG.md`, in the same PR.
4. Open a pull request saying what changes and why.
5. CI (`.github/workflows/ci.yml`) runs the `test` job. It runs ruff and pytest on
   Python 3.11 and pytest on 3.12. It then builds the wheel and sdist, checks them with
   `twine check`, and imports the installed wheel without extras. The PR can merge only
   when `test` passes and the branch is up to date with `main`. Use "Update branch" on
   the PR if it falls behind.
