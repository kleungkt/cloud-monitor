# Cloud Monitor HEYUN US1 — Cloudflare Access full integration contract

## Goal

彻底移除 Cloud Monitor 自己的人用账号密码入口，让 `cloud-monitor-heyunus1.kevinleung.tech` 只依赖 Cloudflare Access 做人用身份认证。

## Existing deployment facts

- Worker name: `cloud-monitor-heyun-us1`
- Primary domain: `https://cloud-monitor-heyunus1.kevinleung.tech`
- Cloudflare Access app already exists: `Cloud Monitor HEYUN US1`
- Access policy mirrors `main.kevinleung.tech` internal users: Kevin + Kelsi
- D1 binding: `DB`, database `cloud-monitor-heyun-us1-db`, id `0ca0035e-cc31-49ba-9b45-1f136b65ce9a`
- KV binding: `KV`, id `3911e604f40f4b129001de9eeade262f`
- Cron: `* * * * *`

Do not print or commit API tokens, HEYUN credentials, Discord webhook secrets, or Cloudflare tokens.

## Required behavior

1. Browser/API auth must trust Cloudflare Access headers instead of the built-in JWT/password login:
   - `Cf-Access-Authenticated-User-Email`
   - `Cf-Access-Jwt-Assertion` when needed
   - optional identity metadata headers only if present
2. All existing protected `/api/*` routes should continue requiring an authenticated Access identity.
3. `/api/auth/me` should return the current Access user without requiring a Bearer token.
4. `/api/auth/login` should no longer accept username/password. Prefer returning HTTP 410 or a JSON message that password login is disabled.
5. Frontend should not render a username/password login page for the normal flow.
6. Frontend should load `/api/auth/me` directly, show the Access user identity in sidebar, and keep all existing dashboard/provider/monitor/settings flows working.
7. Logout should route to Cloudflare Access logout, e.g. `/cdn-cgi/access/logout?returnTo=/`, instead of clearing an app token only.
8. API helper should stop attaching `Authorization: Bearer <token>`; it should rely on Access cookie/session.
9. Keep cron/monitor/autorestart behavior unchanged.
10. Keep secrets out of repo and logs.

## Suggested implementation

- Replace or extend `src/auth.ts` with `accessAuthMiddleware` / `authMiddleware` that reads `Cf-Access-Authenticated-User-Email`.
- Context `user` can become an Access user shape. Existing route code mostly only checks existence via middleware and uses `getCurrentUser`; adjust types minimally.
- If local dev needs a bypass, guard it behind an explicit env var such as `DEV_ACCESS_EMAIL`; default must be deny without Access headers.
- Simplify frontend auth state: no token in localStorage, no password form.
- Preserve theme localStorage.

## Verification commands

Run before deploying:

```bash
npm exec tsc -- --noEmit
npm exec wrangler deploy --dry-run --outdir /tmp/cloud-monitor-access-dry-run
```

After deploy, verify externally:

```bash
curl -sS -D - -o /tmp/cm-unauth.txt https://cloud-monitor-heyunus1.kevinleung.tech/api/auth/me | sed -n '1,30p'
# Expected without Access cookie: Cloudflare Access 302/401, not app password login.
```

If deployment is performed, use:

```bash
npm exec wrangler deploy
```

Then update `/root/vaults/kk-family/aion/runtime-indexes/aion-hermes-runtime-index.md` with final Worker version and Access-only auth note.
