# FastAPI JWT Authentication Starter
[![CI](https://github.com/BoilerShelf/fastapi-jwt-auth-starter/actions/workflows/ci.yml/badge.svg)](https://github.com/BoilerShelf/fastapi-jwt-auth-starter/actions/workflows/ci.yml) [![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

FastAPI JWT authentication with refresh token rotation: a 15-minute access token in the response body and a rotating refresh token in an `HttpOnly` cookie, with PostgreSQL for the user table. It is a small backend for developers who want to see how to build JWT login in FastAPI before adding it to their own app.

It needs no API key. Docker Compose starts PostgreSQL, runs the migration and seeds a demo user.

Need the full application? See [Auth Boilerplate](https://www.boilershelf.com/store/micro-saas-products/auth-boilerplate?utm_source=github&utm_medium=readme&utm_campaign=fastapi-jwt-auth-starter).

## Example: JWT login response

A real login against the running app. The two tokens are replaced with `<JWT>`:

```text
HTTP/1.1 200 OK
set-cookie: refresh_token=<JWT>; HttpOnly; Max-Age=604800; Path=/api/v1/auth; SameSite=lax
cache-control: no-store

{"access_token":"<JWT>","token_type":"bearer","expires_in":900}
```

## Features

- Two JWTs signed with two different secrets: a 15-minute access token and a 7-day refresh token. Each carries a `type` claim, so one cannot be used as the other.
- A refresh cookie that page scripts cannot read: `HttpOnly`, `SameSite=Lax`, `Path=/api/v1/auth` (so it is sent only to the auth routes), and `Secure` when `COOKIE_SECURE=true`.
- Rotation on every refresh.
- The same `401` for a wrong password and an unknown email, so the API does not reveal which emails exist.
- Passwords stored as bcrypt hashes.
- A production guard: with `APP_ENV=production` the app refuses to start on the placeholder secrets or when both secrets are equal.
- The CORS settings that cookies need: a list of allowed origins, never `*`, and credentials allowed.

**Stack:** FastAPI, PostgreSQL, SQLAlchemy 2 (async), Alembic, PyJWT, bcrypt, Docker Compose, pytest.

## Quick start: run FastAPI JWT auth locally

Needs Docker.

```bash
git clone https://github.com/BoilerShelf/fastapi-jwt-auth-starter.git
cd fastapi-jwt-auth-starter
cp backend/.env.example backend/.env
docker compose up
```

The API listens on http://localhost:8000 and the interactive docs are at http://localhost:8000/docs. Log in as the demo user. `-c cookies.txt` saves the refresh cookie that the server sets:

```bash
curl -i -c cookies.txt -X POST http://localhost:8000/api/v1/auth/login \
  -H "Content-Type: application/json" \
  -d '{"email": "demo@example.com", "password": "demo-password-change-me"}'
```

The response body holds the access token, and the `Set-Cookie` header holds the refresh token, as in the [example output](#example-jwt-login-response) above.

Use the access token on a protected route, then refresh and log out with the cookie file (`-b` sends it, `-c` saves the new one):

```bash
curl http://localhost:8000/api/v1/auth/me -H "Authorization: Bearer <access_token>"
curl -b cookies.txt -c cookies.txt -X POST http://localhost:8000/api/v1/auth/refresh
curl -b cookies.txt -c cookies.txt -X POST http://localhost:8000/api/v1/auth/logout
```

Every refresh returns a new access token and sets a new refresh cookie. After logout the cookie is gone, and a refresh returns `401`.

## API endpoints

All routes are under `/api/v1/auth`. Errors share one shape: `{"error": {"code", "message", "details"}}`.

| Route | Needs | Success | Failure |
|---|---|---|---|
| `POST /login` | JSON `{"email", "password"}` | `200`: `{"access_token", "token_type": "bearer", "expires_in"}` and the refresh cookie | `401 INVALID_CREDENTIALS`, `422 VALIDATION_ERROR` |
| `POST /refresh` | The refresh cookie | `200`: a new access token and a new refresh cookie | `401 REFRESH_TOKEN_MISSING`, `REFRESH_TOKEN_EXPIRED` or `INVALID_REFRESH_TOKEN` |
| `POST /logout` | Nothing | `200`: `{"status": "logged_out"}` and the cookie cleared | none |
| `GET /me` | `Authorization: Bearer <access token>` | `200`: `{"id", "email"}` | `401 NOT_AUTHENTICATED` or `ACCESS_TOKEN_EXPIRED` |

An inactive user cannot log in or refresh. `GET /health` reports whether the database answers.

## Use it with a Next.js or React frontend

This repository has no user interface. If you build one, the pattern it is made for is:

- Call the auth routes with `fetch(..., { credentials: "include" })`, so the browser sends and stores the refresh cookie.
- Keep the access token in a variable in memory. Do not put it in `localStorage`, `sessionStorage` or a readable cookie.
- When a request returns `401 ACCESS_TOKEN_EXPIRED`, call `/refresh` once, then repeat the request. If several requests fail at the same moment, let them share one refresh call.
- On page load, call `/refresh` to restore the session.
- Add your site's address to `CORS_ORIGINS`.

## Configuration

All settings are environment variables, read from `backend/.env`. See `backend/.env.example`.

| Variable | Default in `.env.example` | Use |
|---|---|---|
| `DATABASE_URL` | local Compose PostgreSQL | Without Docker use `localhost:5435` instead of the host `db` |
| `JWT_SECRET`, `JWT_REFRESH_SECRET` | `change-me-...` placeholders | Two different secrets, at least 32 bytes each |
| `ACCESS_TOKEN_EXPIRE_MINUTES` | `15` | |
| `REFRESH_TOKEN_EXPIRE_DAYS` | `7` | |
| `COOKIE_SECURE` | `false` | `true` behind HTTPS |
| `APP_ENV` | `development` | `production` refuses the placeholder secrets |
| `DEMO_EMAIL`, `DEMO_PASSWORD` | `demo@example.com`, `demo-password-change-me` | The seeded user. Local development only |
| `CORS_ORIGINS` | `http://localhost:3000` | Comma-separated list of allowed browser origins |

## Before you deploy this

- Set both secrets to long random values that differ from each other.
- Set `COOKIE_SECURE=true` and serve the API over HTTPS.
- Remove the demo user and the demo values from your environment.
- Set `CORS_ORIGINS` to your own origins.
- Add what this starter leaves out (see below), starting with rate limiting.

## Run without Docker

Needs Python 3.12 or newer, [uv](https://docs.astral.sh/uv/) and a PostgreSQL database.

```bash
docker compose up -d db              # PostgreSQL on 127.0.0.1:5435
cd backend
cp .env.example .env                 # then use localhost:5435 in DATABASE_URL
uv sync
uv run alembic upgrade head
uv run python -m app.seed
uv run uvicorn main:app --port 8000
```

With plain `pip`: `python -m venv .venv`, activate it, `pip install -e .`, then run `alembic upgrade head`, `python -m app.seed` and `uvicorn main:app --port 8000`.

## Tests and linting

```bash
docker compose up -d db
cd backend
uv sync
uv run pytest
uv run ruff check . && uv run ruff format --check .
```

55 tests run against a real PostgreSQL, in a database of their own. They cover the login, refresh and logout flows, the cookie flags, rotation (a new cookie value on every refresh), the same `401` for a wrong password and an unknown email, missing, malformed, expired and wrongly signed tokens, an access token used as a refresh token and the reverse, inactive users, bcrypt hashing, the production guard and the seed. One test documents that an old refresh cookie still works after rotation, because the kit has no reuse detection. CI runs the linter, the tests and a secret scan on pull requests and on pushes to `main`.

## Project layout

```text
backend/
  main.py                    app factory, CORS, /health
  app/routers/auth.py        the four routes and the cookie
  app/services/auth.py       authenticate, issue and check tokens
  app/core/                  settings, database, token and password helpers, error shape
  app/models/user.py         the users table
  app/seed.py                creates the demo user
  alembic/                   one migration
  tests/
```


## What is not included

This is a starter that shows one login flow. It has no user interface, no signup, no email verification, no password reset, no roles, no admin area, no audit log, no rate limiting and no reuse detection for refresh tokens.

## Taking it further

To use this for real you would add: signup and email verification, password reset, roles, rate limiting on the login route, detection of a reused refresh token, and an audit log.

## Free kit or full kit

| | This free kit | [Auth Boilerplate](https://www.boilershelf.com/store/micro-saas-products/auth-boilerplate?utm_source=github&utm_medium=readme&utm_campaign=fastapi-jwt-auth-starter) |
|---|---|---|
| Interface | API only | Next.js and TypeScript web app |
| Sign-up and password reset | None | By email, with a 6-digit sign-up code |
| Roles and admin | None | Admin and user roles, super admin, admin area and activity log |
| Sign-in lock | None | After 5 wrong passwords |
| Database | PostgreSQL | MongoDB or PostgreSQL edition |
| Docker files | Included | Not included |

The full kit column comes from its product page. Editions differ.

## FAQ
**Does it need an API key or an external service?**
No. Docker Compose starts PostgreSQL, runs the migration and seeds a demo user.

**Why is the refresh token in a cookie and the access token in the response body?**
Page scripts cannot read an `HttpOnly` cookie, so the long-lived token is harder to steal. The short-lived access token stays in memory and expires after 15 minutes.

**Does it work with a Next.js or React frontend?**
Yes. See "Use it with a Next.js or React frontend" above for the `fetch` and CORS settings.

**Can I use it in a commercial project?**
Yes. It is MIT licensed.

## Learn more
- Guide: [FastAPI JWT Authentication With Rotating Refresh Tokens and a Next.js Frontend](https://www.boilershelf.com/articles/fastapi-jwt-refresh-token-rotation-nextjs?utm_source=github&utm_medium=readme&utm_campaign=fastapi-jwt-auth-starter)
- Full application: [Auth Boilerplate](https://www.boilershelf.com/store/micro-saas-products/auth-boilerplate?utm_source=github&utm_medium=readme&utm_campaign=fastapi-jwt-auth-starter) is paid source code for a complete authentication system.
- All kits: [boilershelf.com](https://www.boilershelf.com/?utm_source=github&utm_medium=readme&utm_campaign=fastapi-jwt-auth-starter)

## Contributing
Bug reports and small fixes are welcome. Please open an issue before a large change.

## License

MIT. See [LICENSE](LICENSE).
