# job-platform-auth-svc

Authentication service for the Vietnam Job Platform: sign-up, sign-in, JWT issuing (RS256 + JWKS), OAuth and account administration. .NET 10, port 5001.

## Run

Prerequisites: `mise`, Docker, PostgreSQL (from the infra stack), and `GITHUB_TOKEN` with `read:packages` for NuGet restore.

```bash
mise trust && mise install
mise run sync-env     # writes .env; or export the variables below
mise run run migrate
mise run run          # http://localhost:5001/health
```

Create the first admin once (set `ADMIN_BOOTSTRAP_EMAIL` and `ADMIN_BOOTSTRAP_PASSWORD`; 8+ characters, 1 uppercase, 1 digit):

```bash
mise run run bootstrap-admin
```

## Test

```bash
mise run build && mise run test && mise run format
mise run ef-check
```

Integration tests need Docker, or a local PostgreSQL given in `TEST_POSTGRES`.

## Configuration

`mise run run` loads the repo-root `.env` if it exists (its values override exported variables); a bare `dotnet run` does not. `mise run sync-env` (with the infra repo cloned next to this one; Git for Windows on Windows) writes `.env` with the dev values.

| Variable | Value for local development |
|---|---|
| `DATABASE_URL_AUTH` | same name in `.env` |
| `Jwt__SigningKeyPem` | `JWT_SIGNING_KEY_PEM` in `.env` |
| `EMAIL_SENDER` | `log` prints emails to the console; or set `SMTP_HOST` and related |

Production needs more (Redis, SMTP, internal tokens, trusted proxies): see [AGENTS.md](AGENTS.md).

## More

- Full stack: [job-platform-infra](https://github.com/dut-pbl6-2026/job-platform-infra#readme)
- Specification: [job-platform-docs](https://github.com/dut-pbl6-2026/job-platform-docs)
- Signing key rotation: [docs/jwt-key-rotation.md](docs/jwt-key-rotation.md)
