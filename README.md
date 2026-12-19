# dmail

Email inboxes for AI agents, on your own Cloudflare.

One Cloudflare Worker gives each agent a real address on your domain: it receives mail (Email Routing), sends mail (Email Sending), stores everything in D1 and R2, and exposes it through a REST API and an MCP server, with OAuth for MCP clients such as Claude and ChatGPT connectors.

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/jswallez/dmail)

Don't want to run it yourself? The hosted version is [dmail.me](https://dmail.me).

## What you get

- `<name>@your-domain` mailboxes, as many as you like, that never expire.
- Sign-in by emailed 6-digit code (no passwords), session tokens, per-address keys (`dm_live_…`, one mailbox) and account keys (`dm_acct_…`, every mailbox, pick with `?address=`).
- REST API and MCP server (Streamable HTTP) on the same Worker.
- OAuth 2.1 with PKCE and dynamic client registration, so MCP clients connect without pasting keys.
- Per-address storage quota, per-mail size limit, daily send limit, `.mbox` export.

## Deploy

Requirements: a Cloudflare account, a domain on Cloudflare, Node 20+ and pnpm.

```sh
git clone https://github.com/jswallez/dmail && cd dmail
pnpm install
# edit wrangler.toml: DOMAIN, CODE_FROM, ALLOWED_EMAILS (your email), routes
pnpm run deploy    # deploys (the D1 database and R2 bucket are created on first run), then applies migrations/
```

Then, in the Cloudflare dashboard:

1. **Email Routing** on your domain: add a catch-all rule that sends to the Worker `dmail`.
2. **Email Sending**: onboard the domain (SPF, DKIM, then DMARC) so the Worker can send from `CODE_FROM` and from your addresses.

Sign-up is closed until you set `ALLOWED_EMAILS`: your email, or a comma-separated list for your team. `"*"` lets anyone sign up, which turns your domain into a public mail service: only do it on purpose.

## Use it

```sh
API=https://api.example.com

# 1. sign up: a code is mailed to you
curl -X POST $API/v1/auth/start -H 'content-type: application/json' -d '{"email":"you@example.org"}'
curl -X POST $API/v1/auth/verify -H 'content-type: application/json' -d '{"identifier":"you@example.org","code":"123456"}'
# → {"token":"dm_sess_…"}

# 2. create an address for an agent
curl -X POST $API/v1/addresses -H "authorization: Bearer dm_sess_…" -H 'content-type: application/json' -d '{"name":"support-bot"}'
# → {"address":"support-bot@example.com","key":"dm_live_…"}   (the key is shown once)

# 3. the agent reads and sends with its key
curl $API/v1/messages -H "authorization: Bearer dm_live_…"
curl -X POST $API/v1/messages -H "authorization: Bearer dm_live_…" -H 'content-type: application/json' \
  -d '{"to":"someone@example.org","subject":"Hi","text":"Hello from my agent"}'
```

MCP: point your client at `https://mcp.example.com/` (or `https://<worker>/mcp`), with the key as a Bearer token or through OAuth. Tools: `list_addresses`, `list_messages`, `read_message`, `send_message`, `delete_message`.

## API

| Method | Path | Auth |
|---|---|---|
| GET | `/v1/availability?name=` | none |
| POST | `/v1/auth/start` `{email}` (sign up) · `/v1/auth/code` `{identifier}` (sign in) · `/v1/auth/verify` `{identifier, code}` | none |
| POST | `/v1/addresses` `{name}` → `{address, key}` | session or account key |
| GET | `/v1/account` · POST `/v1/account/key` · POST `/v1/addresses/:name/key` · POST `/v1/auth/signout` | session |
| GET | `/v1/addresses` | any key |
| GET | `/v1/messages?address=&limit=&before=&unread=&direction=` | any key |
| GET | `/v1/messages/:id` · `/v1/messages/:id/raw` · DELETE `/v1/messages/:id` | any key |
| GET | `/v1/export?address=` (`.mbox`) | any key |
| POST | `/v1/messages` `{to, subject, text, html, reply_to_id, address}` | any key |
| POST | `/` on `mcp.<domain>`, or `/mcp` | any key or OAuth token |
| GET | `/.well-known/oauth-protected-resource[/mcp]` · `/.well-known/oauth-authorization-server` | none |
| POST | `/oauth/register` · `/oauth/token` · GET POST `/oauth/authorize` · POST `/v1/oauth/revoke` | varies |

Keys are stored as SHA-256 only. Sign-in codes last 10 minutes, are single use, allow 5 tries and 5 codes an hour.

## Build on it

The package exports `createDmail(options)`, which returns the Worker handler (`fetch`, `email`, `scheduled`). `src/worker.ts` is simply `export default createDmail()`. Options let a product plug in its own rules:

```ts
import { createDmail } from "dmail";

export default createDmail({
  selfServeAddresses: false,          // addresses created by your own flow instead of POST /v1/addresses
  lifecycle: { state, describe },     // when an address is active, frozen or released
  availability,                       // your own name rules
  signInAllowlist: (env) => [...],    // who may sign in
  routes: async (env, req, ctx) => null, // extra routes, tried first
  scheduled: async (ctl, env) => {},  // cron work
});
```

The building blocks (`route`, `receive`, `handleMcp`, `handleOAuth`, `createAddress`, `sendMessage`, …) are exported too.

## Develop

```sh
cp .dev.vars.example .dev.vars
pnpm run db:migrate:local
pnpm dev          # DEV=1: sign-in codes are returned in the response, POST /v1/dev/inbound simulates a mail
pnpm test         # vitest in the Workers runtime (Miniflare), local D1 and R2
pnpm typecheck
```

## License

[AGPL-3.0](LICENSE). If you run a modified version as a service, publish your changes.
