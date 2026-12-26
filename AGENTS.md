# AGENTS — job-platform-auth-svc

> Auth microservice. SRS: `job-platform-docs/docs/master-plan.md`, `docs/srs/en/{3-must-have-fr:AUTH-01,8-system-architecture,2-overall-description,6-nfr}`, `7-eir`. Git: `job-platform-docs/.github/git-strategy.md` (`feature/* → main`).

## Mise activation

Activate `mise` for bare `dotnet`/`infisical` without `mise exec`:

| Shell | Add to config file | Activate |
|-------|--------------------|----------|
| `bash` | `~/.bashrc` or `~/.bash_profile` | `eval "$(mise activate bash)"` |
| `zsh` | `~/.zshrc` | `eval "$(mise activate zsh)"` |
| `fish` | `~/.config/fish/config.fish` | `mise activate fish \| source` |
| `PowerShell` | `$PROFILE` | `mise activate pwsh \| Out-String \| Invoke-Expression` |

Agent uses `mise exec -- dotnet ...` / `mise exec -- infisical ...` due to non-interactive shell without `mise activate`; humans just use `dotnet` / `infisical` after `mise install`.

## Scope

`PBL6-12/13` MUST `AUTH-01` — `register/login/JWT/refresh/logout/forgot-reset` for Web+Mobile, `Port 5001` `net10.0`. Owner TM1 W1. DB `job_platform_auth`.

## Architecture — clean Api/Core/Infrastructure

```
src/Auth.Api            → Web API (Program.cs JWT Bearer + Swagger + /health; `migrate` and `bootstrap-admin` one-off commands)
src/Auth.Core           → Domain (User, RefreshToken, PasswordResetToken : Entity)
src/Auth.Infrastructure → Data (AuthDbContext Npgsql, Migrations) + Services (JwtTokenService, PasswordHasherService)
tests/Auth.Tests        → xunit
AuthService.sln         → mise run build/test
```

Dependency: `Api → Infrastructure → Core → SharedKernel` (`PackageReference JobPlatform.SharedKernel 0.4.0` via the GitHub Packages feed in `nuget.config`, never `ProjectReference` per `master-plan.md:132`). `MAINT-01` clean arch, `Result<T>` for domain failures not exceptions.

## SRS mapping (AUTH-01)

- `POST /api/auth/register` `202 Accepted` `{message}` for new and existing emails alike (no enumeration): new email → pending account + one-time 24h verification link (`POST /api/auth/verify-email`); existing email → notice to owner, no change. Login refuses unverified accounts with the same `401` as bad credentials. Pwd `8+1upper+1num`, `POST /api/auth/login` `200 {accessToken,refreshToken,user}` `401/403`, `POST /api/auth/refresh` 7/30d SHA256 rotation reuse→revoke family, `POST /api/auth/logout`, `GET /api/auth/me`, `POST /api/auth/forgot-password` 15min TTL 5/IP/h anti-enumeration, `POST /api/auth/resend-verification` `202 {message}` same body for unknown, verified and unverified emails; unverified gets a new 24h link through the outbox, `POST /api/auth/reset-password` revokes all tokens, `GET/POST /api/companies` linking `companyId` FK tax_code verified.
- Web cookie mode (`src/Auth.Api/Security/AuthCookies.cs`): with `X-Auth-Transport: cookie`, login and refresh set both tokens as HttpOnly cookies and return `accessToken: null`, `refreshToken: null`. Access token: `__Host-jp_at` (`Secure; SameSite=Strict; Path=/`, expires with the JWT), read as the bearer token by the gateway and by this service (`OnMessageReceived`) when there is no Authorization header. Refresh token: `__Secure-jp_rt` (`Path=/api/auth`, expires with the token). Refresh reads the body token first (moves an old localStorage session into the cookies), then the cookie; a rejected refresh and logout clear both cookies. A cookie without the header is ignored (CSRF guard). Without the header (mobile) nothing changes.
- `POST /api/auth/register-company` `202 Accepted` with one fixed `{message}` for every outcome (new sign-up, existing email, taken name/tax code, domain match): work email required (`422 WORK_EMAIL_REQUIRED`, free-provider list plus `FREE_EMAIL_DOMAINS`), `POST /api/internal/companies/availability` and `/domain-match` lookups on every request with the values in the body, `503` and nothing stored when a lookup fails, 5/IP/h. `POST /api/auth/verify-email` completes a personal or company sign-up; bad/expired/used token returns `422 VERIFICATION_TOKEN_INVALID`; verification creates the Company + admin Recruiter or a join request.
- Recruiter invite codes are bound to one email: job-svc `check`/`redeem` take `{code, email}`; a code presented with another address is `422 INVITE_CODE_INVALID`. Join requests are job-svc routes (`GET /api/companies/me/join-request`, `POST .../escalate`, admin list/approve/reject); the waiting period is `COMPANY_JOIN_REQUEST_TTL_DAYS` (default 7).
- Gateway `GW-01` validates JWT then forwards `X-User-Id/Role`.
- `GET /api/internal/users/{id}/email` (service-to-service, `AUTH_INTERNAL_TOKEN_FOR_NOTIF` bearer (notif-svc only), fail-closed 401, 404 unknown id). Not routed through the gateway.
- `POST /api/internal/users/{id}/link-company` (job-svc only, `AUTH_INTERNAL_TOKEN_FOR_JOB`, fail-closed 401): sets the user's `CompanyId` and role `Recruiter`; idempotent for the same Company, `409 ACCOUNT_ALREADY_HAS_COMPANY` for a different one. Not routed through the gateway.

## JWT (RS256, JWKS)

`SharedKernel JwtOptions`: `SectionName=Jwt`, `Issuer=Audience=job-platform`, `ExpiresMinutes=15` (`Jwt__ExpiresMinutes`). SharedKernel 0.4.0 removed `Secret`; no service holds a signing secret.
- Signing key: `Jwt__SigningKeyPem` (base64 of PKCS#8 RSA private PEM, 2048+ bits), required in every environment, no default. `Jwt__PreviousPublicKeys__N` lists public keys still published during rotation. Implementation: `src/Auth.Infrastructure/Services/JwtSigningKeys.cs`.
- `kid` = RFC 7638 thumbprint. `JwtTokenService.cs` signs `RsaSha256`, claims `sub`=`NameIdentifier`+`Email`+`Role`+`Jti`, expires `AddMinutes(Jwt:ExpiresMinutes)`, `RandomNumberGenerator 64B Base64` for refresh, `SHA256 Hex Lower` for `TokenHash` (128 char).
- Publishes `GET /.well-known/openid-configuration` and `GET /.well-known/jwks.json` (public members only). Not routed by the gateway.
- Own validation in `Program.cs` uses the in-memory key set: `ValidAlgorithms=[RS256]`, `TryAllIssuerSigningKeys=false`, `ValidateIssuer/Audience/Lifetime/IssuerSigningKey`, `ClockSkew=30s`.

## Data — EF Core (NFR `6-nfr.md:SEC-03,MAINT`)

- `AuthDbContext: DbSet<User,RefreshToken,PasswordResetToken,EmailVerificationToken,PendingCompanySignup,AuditLog,EmailOutboxMessage>` `UseNpgsql(ConnectionStrings:AuthDb / DATABASE_URL_AUTH)`. Fluent: `User Email unique 256 required FullName 128 Role 32 default User IsActive`, `RefreshToken TokenHash 128 required UserId FK ExpiresAt IsRevoked`, `PasswordResetToken same`.
- Migrations `src/Auth.Infrastructure/Data/Migrations/` — `mise run ef-check` (`dotnet ef migrations has-pending-model-changes`) in PR+CI, schema migration is a separate deploy step: `dotnet Auth.Api.dll migrate` (`Bootstrap/MigrateCommand.cs`, compose service `auth-migrate`). The web host never migrates on startup.
- `NFR REL-01` retry 3 exp backoff, pooling `MaxPoolSize=20` via infra `env`.

## HttpClient — outbound rules

- `BaseAddress` always ends with `/` (domain-only or subpath): `url.Trim().TrimEnd('/') + "/"` at registration.
- Relative request paths never start with `/` (leading slash discards `BaseAddress` subpath per RFC 3986).
- `Timeout = Timeout.InfiniteTimeSpan` on the client; timing owned by the resilience pipeline (no double-timeout).
- `Microsoft.Extensions.Http.Resilience` `AddStandardResilienceHandler` — retry transient GET `5xx/408`/timeouts only, never `4xx` business answers (`404`). Current: `AttemptTimeout 3s` + `TotalRequestTimeout 10s` for company validation (`JOB_SERVICE_URL`/`COMPANY_SERVICE_URL`, `Program.cs`).
- Fail-closed on exhausted resilience (`ExistsAsync → false`); ctor guards null `BaseAddress` fail-fast.

## Security (SRS 6 `SEC-*`)

`SEC-03 bcrypt WorkFactor=12` via `BCrypt.Net-Next 4.2.0` in `PasswordHasherService.cs: Hash/Verify` only, `SEC-09 refresh SHA256 indexed daily purge`, `SEC-04 TLS1.2+`, `SEC-05 SQLi param + XSS encode + CSRF token`, `SEC-06 layered rate limiting: gateway coarse per-IP 600/min (DDoS/bot) + auth-svc fine-grained per IP (fixed window in Redis `REDIS_URL`, shared across replicas, 500 ms timeout, fail-open on store error, 429): login 10/15min, register 10/h, refresh 30/15min, reset 10/h, forgot-password 5/h, resend-verification 5/h`, direct-to-service bypass loses DDoS layer (private networking once off free tier), `SEC-07 audit log auth`, `SEC-08 CV private` N/A for auth, `SEC-10 CORS trusted` via gateway.

## 2026 best practice (NFR `MAINT`)

- `dotnet 10.0.100` `net10.0` `nullable enable` `ImplicitUsings` file-scoped namespace, `ProblemDetails` + `UseExceptionHandler` + `ILogger` JSON `ERROR/WARN/INFO/DEBUG`, `GET /health` per `8-system-architecture.md`.
- `dotnet build --warnaserror` + `dotnet format --verify-no-changes` (mise `build/test/format`), `EF` alignment `EF10.0.4` + `Npgsql10.0.3` (MSB3277), coverage `>70%` `MAINT-02`.
- Never commit `.env` (`.gitignore`), `mise run sync-env` single source `../job-platform-infra/envs/.env.dev.example` (`DATABASE_URL_AUTH`, `Jwt__SigningKeyPem`).

## Outbound mail (env)

- Auth emails are outbox rows (`EmailOutboxMessages`, `src/Auth.Infrastructure/Services/EmailOutboxDispatcher.cs`). The request writes the row in the same `SaveChanges` as the account change and never waits for SMTP. `EmailOutboxWorker` polls every 5 s. Rows are claimed with `FOR UPDATE SKIP LOCKED` in a short transaction plus a 10-minute lease, then sent outside the transaction. Retry: 1, 2, 4, 8, 16, 30, 30 min; give up after `EmailOutboxRetryPolicy.MaxAttempts` (8) with an Error log naming the row id. The one-time link is cleared on sent or given up. Delivery is at-least-once.
- `IEmailSender.SendAsync` throws on failure. Never swallow a send error there: the dispatcher must see it to keep the row.

- `SMTP_HOST`, `SMTP_USER`, `SMTP_PASS`, `SMTP_FROM` required outside Development (startup throws, naming missing keys only). Optional `SMTP_PORT` (587), `SMTP_SSL` (true). Gmail: `smtp.gmail.com`, App Password, `SMTP_FROM` = `SMTP_USER`.
- `EMAIL_SENDER` (Development only): `log` = explicit opt-in to console logging (no delivery, link logged); `smtp` = force SMTP. Unset: SMTP if `SMTP_HOST` set, else startup throws. `log` outside Development throws.
- Selection: `src/Auth.Infrastructure/Services/EmailSenderSelection.cs` (resolved eagerly in `Program.cs`). Logs carry masked emails (`LogRedaction.MaskEmail`) or user ids, never bodies or tokens.

## Forwarded client IPs

- `TRUSTED_PROXIES` lists the gateway's network (CIDR or address, comma-separated); `ForwardedHeaders__KnownNetworks` is still read as a fallback. Only that peer's `X-Forwarded-For` is trusted (`ForwardLimit=1`, the entry the gateway appended). Required in Production: startup fails when it is empty or contains `0.0.0.0/0` or `::/0`. Production value: the gateway's subnet, for example `10.0.0.0/8` on the private network. Set the exact subnet in the deploy environment.
- Implementation: `src/Auth.Api/Networking/ForwardedProxyTrust.cs` (same rule as the gateway's `ForwardedProxyTrust`).

## Admin bootstrap (one-time)

- First Admin is created by `bootstrap-admin` (same binary, no HTTP host): `docker run --rm --env-file .env -e ADMIN_BOOTSTRAP_EMAIL -e ADMIN_BOOTSTRAP_PASSWORD auth bootstrap-admin`, or `dotnet run --project src/Auth.Api -- bootstrap-admin` locally.
- Env only: `ADMIN_BOOTSTRAP_EMAIL`, `ADMIN_BOOTSTRAP_PASSWORD` (policy: 8+, 1 upper, 1 digit). Missing or weak input exits `1`. Never log the password.
- Idempotent: an existing account with that email is untouched (exit `0`). New account: role `Admin`, email verified, migrations run first.
- One-time per environment. Implementation: `src/Auth.Api/Bootstrap/AdminBootstrapCommand.cs`; password policy in `src/Auth.Core/Security/PasswordPolicy.cs`.

## Workflow

```bash
mise trust && mise install
mise run sync-env && mise run verify # 14
mise run build && mise run test && mise run format
mise run ef-check
mise run run  # http://localhost:5001/health → {"status":"ok","service":"auth"}
```

`feature/* → main` (PR template: Changes/How to verify/Checklist bump the `JobPlatform.SharedKernel` `PackageReference` if the shared release changed).

## Token claim for downstream display names

The access token carries `full_name` (in addition to `sub`, `email`, `role`, `company_id`). app-svc
snapshots it on an application and uses it as the interview organiser; it is display data, never an
authorisation input.
