# JWT Authentication with Refresh Token Rotation — Symfony

A long-lived access token is a stolen session waiting to happen. This project
shows the standard answer in Symfony: a **short-lived JWT access token**
(15 minutes, stateless) plus an **opaque refresh token** (7 days) that is
**rotated on every use**, stored only as a SHA-256 hash, and protected by
**reuse detection** — replaying an old refresh token revokes the whole
token family and forces a new login.

## How it works

| Piece | Design |
|---|---|
| Access token | JWT, HS256, `sub`/`email`/`iat`/`exp`/`jti`, 15 min TTL, verified with `hash_equals` |
| Refresh token | 256-bit opaque random value; only its SHA-256 hash is stored in the database |
| Rotation | Every `POST /api/refresh` revokes the presented token (`reason=rotated`) and issues a new pair in the same family |
| Reuse detection | Presenting an already-revoked token = treated as theft: the entire family is revoked (`reuse_detected`), including the newest token |
| Logout | Revokes the whole family; refresh afterwards returns `401` |
| Login errors | Unknown user and wrong password return the same generic `401 invalid_credentials` |

## Endpoints

```
POST /api/login    {email, password}      -> 200 {access_token, refresh_token, expires_in, ...}
GET  /api/me       Authorization: Bearer  -> 200 {id, email, name} | 401
POST /api/refresh  {refresh_token}        -> 200 new pair (rotated) | 401
POST /api/logout   {refresh_token}        -> 200 {revoked: true}
```

Error codes are machine-readable: `invalid_credentials`, `missing_token`,
`invalid_token`, `token_expired`, `invalid_refresh_token`,
`refresh_token_expired`, `refresh_token_revoked`,
`refresh_token_reuse_detected`, `validation_failed` (422).

## Run it

Requires PHP 8.2+ and Composer. SQLite is used locally; point `DATABASE_URL`
to MySQL in production (regenerate the migration for your platform).

```bash
cp .env.example .env        # set a real JWT_SECRET (32+ random chars)
composer install
php bin/console doctrine:schema:create
php bin/console app:seed-demo
php -S 127.0.0.1:8099 -t public
# open http://127.0.0.1:8099/ui.html  (demo@example.com / demo-password-123)
```

The demo UI walks the full story against the real backend: login, call the
protected route, rotate, replay the old token (blocked, family revoked),
try the newest token (also blocked), log in again, logout, and refresh
after logout (blocked).

## Tests

```bash
php vendor/bin/phpunit
```

10 tests, 35 assertions, against a real database: login pair shape, generic
401s, 422s, protected route with valid/missing/tampered/expired tokens,
rotation, reuse detection revoking the family, logout revocation and
unknown refresh tokens. CI runs the same suite on GitHub Actions.

## Honest limits

- **HS256 with a shared secret** fits a single backend. For multiple services
  verifying tokens independently, use RS256 with a key pair (e.g. Lexik JWT
  Authentication Bundle) so verifiers never hold the signing secret.
- Access tokens are stateless: logout revokes refresh, but an already-issued
  access token stays valid until it expires — that is exactly why its TTL
  is 15 minutes.
- The demo UI keeps tokens in memory for visibility. A real browser app
  should keep the refresh token in an `httpOnly`, `Secure`, `SameSite`
  cookie and the access token in memory only.
- No rate limiting / account lockout on login, no email verification, no
  password reset: out of scope for this focused example, required in
  production.
- `POST /api/demo/reset` exists only for the demo recording and is disabled
  unless `DEMO_RESET=1`. Never enable it in production.
