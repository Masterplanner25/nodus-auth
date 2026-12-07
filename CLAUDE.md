# nodus-auth — Claude instructions

## What this is, and where it sits

JWT issuance and verification with a rotating two-slot `KeyRing`, bcrypt password
hashing, API-key generation and hashing, `AuthPrincipal`/`Scopes`, and Pydantic request
schemas. Framework-free. Published to **PyPI** as `nodus-auth` (module `nodus_auth`).

- It does **not** depend on `nodus-lang` and is **not** a registered dependent (it is not
  in `tools/nodus_lang_dependents.json` in the language repo, `C:\dev\Coding Language`),
  so no nodus-lang gate runs this suite.
- **nodus-sdk depends on it** (`nodus-sdk[auth]`, floor `nodus-auth>=0.2.0`).
  `NodusSDKRuntime.attach_auth()` loads it with `_require("nodus_auth", "KeyRing",
  "AuthSettings")`, builds `KeyRing(active=secret)`, and reads
  `AuthSettings.model_fields["SECRET_KEY"].default` to refuse the published default key.
  So these must stay as they are: **`KeyRing` and `AuthSettings` exported from the package
  root, `KeyRing`'s `active=` keyword, and `SECRET_KEY` as a pydantic field with a
  default.** Renaming or removing one breaks nodus-sdk (it raises a version-mismatch
  error). nodus-sdk's own history of importing a name this package never had
  (`nodus_auth.tokens`) is in `C:\dev\nodus-sdk\CLAUDE.md` and the language repo's
  `docs/ecosystem/COMPANION_REPOS.md` § nodus-sdk.
- `C:\dev\claw` (repo `infinityclaw`) imports the **submodules** directly
  (`nodus_auth.jwt`, `nodus_auth.schemas`, `nodus_auth.keys`), so moving a name between
  submodules is a break there even if the root still exports it. It pinned
  `nodus-auth>=0.1.0,<0.2` until it moved to `>=0.3.0` for bcrypt 5.

## Running and testing

```powershell
cd C:\dev\nodus-auth
& "C:/dev/Coding Language/.venv/Scripts/python.exe" -m pytest -q
& "C:/dev/Coding Language/.venv/Scripts/python.exe" -m ruff check .
```

The language repo's `.venv` has this package installed editable, with PyJWT and
`cryptography`. `tests/test_hmac_key_guard.py` imports `cryptography` at module level (it
builds real RSA/Ed25519 keys), so a venv without the `[dev]` extra fails collection.

Run the whole suite and ruff before pushing.

**CI** (`.github/workflows/ci.yml`, since 2026-12-06) runs one job, `test`, on every push
and PR. It installs `.[dev]` on Python 3.11 (the floor), runs ruff (pinned in CI; its
rules are stated in `pyproject.toml`, so a newer ruff cannot change the verdict) and
pytest, and runs pytest again on 3.12. It builds the wheel and sdist, runs
`twine check`, and installs the wheel with no extras outside the checkout. There it
checks the names nodus-sdk and claw import (`KeyRing` and `AuthSettings` at the root;
`nodus_auth.jwt`, `.schemas` and `.keys`), that neither python-jose nor `cryptography`
is installed, and that a PEM public key is still refused under HS256 without
`cryptography`. `test` is the required status check on `main`, and the branch must be
up to date with `main`. The protection applies to admins too. Renaming the job means
changing the protection rule in the same change.

## Security rules (0.2.0, see CHANGELOG and SECURITY.md)

- **The `PyJWT>=2.15.1` floor is security-relevant. Never lower it.** It excludes fixed
  advisories (`>=2.14.0` for a DER public key accepted as an HMAC secret, `>=2.15.0` for
  two more). It has to keep moving as PyJWT publishes fixes. `tests/test_pyjwt_backend.py`
  asserts the *behaviours* the floor buys, not the version string, so keep it that way.
- **Do not bring back `python-jose`.** 0.1.x signed with it; it carries a critical
  advisory with no fixed release. `test_python_jose_is_not_a_dependency` pins this.
- **The HMAC key guard (`_require_secret_for_hmac`, `InsecureKeyError` in
  `nodus_auth/jwt.py`) is not redundant with PyJWT's own check. Keep it.** It is
  structural (an ASN.1 tag plus a self-consistent length) so it needs no `cryptography`;
  `test_the_guard_does_not_need_cryptography` pins that. A first-byte check alone would
  refuse legitimate secrets starting with `"0"` (`0x30` is the DER SEQUENCE tag), and the
  false-positive tests guard that.
- **Error hierarchy is the contract.** Everything raised is an `AuthError`.
  `InsecureKeyError` and `TokenCreationError` are deliberately **not** `InvalidTokenError`
  (that one means 401; these are operator misconfiguration). The hierarchy is asserted
  explicitly because `pytest.raises` passed either way when it was wrong.
- **An upstream report to PyJWT (2026-11-04) is private until resolved.** Commit
  `1dcc5b2` shortened SECURITY.md, CHANGELOG.md and docstrings to say only that it was
  reported. Do not write the detail into any file, commit, issue or PR here until it is
  resolved upstream.
- **bcrypt has no upper cap since 0.3.0**, and passlib's floor is 1.9.5 (the libpass
  fork; 1.7.4 cannot drive bcrypt 5). The cap used to block every consumer that needs
  bcrypt 5 (aindy-runtime 2.44.0 pins `bcrypt==5.1.0`, and claw needs both).
- **The 72-byte rule: refuse on SET, never on CHECK.** `hash_password` raises
  `PasswordTooLongError` past 72 UTF-8 bytes; `verify_password` feeds bcrypt the first
  72 bytes, byte-exact with bcrypt 4's silent truncation. Refusing in `verify_password`
  would lock out every account whose long password was stored under bcrypt 4.
  `tests/test_password.py` pins both halves (mutation-checked), and its premise test
  fails if the installed bcrypt 5 ever stops raising on its own.
- Vulnerability reports go privately (SECURITY.md), never as a public issue.

## Version: one place

`pyproject.toml` (`version =`). There is no `__version__` and no test pins it. The status
lines in `README.md` and `llms.txt` name the version as prose; update them at release.

The `.venv` editable install's metadata can lag the checkout: `pip show nodus-auth` there
reported 0.1.0 (requiring `python-jose`) while `pyproject.toml` says 0.2.0, because the
editable install predates the bump. The code that runs is the checkout's. Re-run
`python -m pip install -e . --no-deps` if metadata matters.

## Release

1. `CHANGELOG.md` `[Unreleased]` → `[X.Y.Z] — date`; bump `pyproject.toml`, README and
   `llms.txt` status lines.
2. Run the suite and ruff.
3. PR to `main` and merge it (`main` requires a PR).
4. Clear `dist/` (it holds older builds), then from a clean tree
   `python -m build` → `python -m twine check dist/*`.
5. `python -m twine upload dist/nodus_auth-X.Y.Z*` (account-scoped token in
   `~/.pypirc`). **Never write a token into any file in any repo.**
6. Tag `vX.Y.Z` and create the GitHub release **only after** the upload succeeds. 0.2.1
   was the first with a tag and a GitHub release; 0.1.0 and 0.2.0 were PyPI-only.
7. `pip install nodus-auth==X.Y.Z` in a fresh venv to confirm. PyPI's JSON API and simple
   index lag for minutes after an upload; that is not a failed upload.
8. If the release is a security fix, check `C:\dev\nodus-sdk`'s `[auth]` floor and
   claw's `<0.2` cap: a consumer capped below the fix does not get it.

## Repo mechanics

- Default branch `main`. Branch, PR, the user merges. Commit with the
  `Co-Authored-By: Claude <model you are running> <noreply@anthropic.com>` trailer.
- A commit or PR body with `fix`/`close`/`resolve` before `#N` closes issue N on merge,
  even after "not". Only use them for issues the change resolves.
- `CHANGELOG.md` entries go in `[Unreleased]` in the same PR as the change.
- `Session Handoff Summary.md` at the root is gitignored: local notes on where work
  stopped, never committed.
- Write files containing backslashes with the editor tools, not shell heredocs.
