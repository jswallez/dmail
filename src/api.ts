import type { Env } from "./env";
import type { Config } from "./config";
import { authenticate, bearer, hiddenSender, requestCode, resolveMailbox, signOut, verifyCode, type Caller } from "./auth";
import { HOUR, clientIp, limitClient } from "./limits";
import { createAddress, getOrCreateAccount, listAddresses, resetAccountKey, resetAddressKey } from "./accounts";
import { receive } from "./inbound";
import { memoryOutbox } from "./mailer";
import { deleteMessage, exportMailbox, listMessages, rawMessage, readMessage, sendMessage } from "./messages";
import { handleMcp } from "./mcp";
import { handleOAuth } from "./oauth";
import { HttpError, error, isEmail, json } from "./util";

export async function body(req: Request): Promise<any> {
  try { return await req.json(); } catch { throw new HttpError(400, "bad_json", "Body must be JSON"); }
}

export async function need<E extends Env>(env: E, cfg: Config<E>, req: Request, sessionOnly = false): Promise<Caller> {
  const c = await authenticate(env, cfg, bearer(req));
  if (!c) throw new HttpError(401, "unauthorized", "Missing or invalid key");
  if (sessionOnly && c.kind !== "session") throw new HttpError(403, "session_required", `Sign in on ${env.DOMAIN} for this`);
  return c;
}

/** Sign-in code mails one client may trigger per hour, whatever the identifiers (no mail cannon at third parties). */
const CODE_MAILS_PER_CLIENT_HOUR = 20;
/** Code guesses one client may make per hour, across every account (no spraying of codes over many accounts). */
const GUESSES_PER_CLIENT_HOUR = 30;

/** Dev only: no real mail goes out, so the code that was just "sent" is shown (only when one was). */
async function withDevCode(env: Env, send: () => Promise<{ sent: true }>): Promise<Record<string, unknown>> {
  const before = memoryOutbox.length;
  const sent: Record<string, unknown> = await send();
  if (env.DEV === "1" && memoryOutbox.length > before) sent.dev_code = memoryOutbox.at(-1)?.subject.slice(0, 6);
  return sent;
}

export async function route<E extends Env>(env: E, cfg: Config<E>, req: Request): Promise<Response> {
  const url = new URL(req.url);
  const p = url.pathname.replace(/\/+$/, "") || "/";
  const m = req.method;

  if (p.startsWith("/.well-known/") || p.startsWith("/oauth/") || p === "/v1/oauth/revoke") {
    const r = await handleOAuth(env, cfg, req, url, p);
    if (r) return r;
    // other discovery files, when the Worker also serves a site
    if (p.startsWith("/.well-known/") && m === "GET" && env.ASSETS) {
      const res = await env.ASSETS.fetch(req);
      // RFC 9727: the API catalog is a linkset
      if (p === "/.well-known/api-catalog" && res.ok) return new Response(res.body, { headers: { "content-type": "application/linkset+json" } });
      return res;
    }
  }
  // the product's own routes (billing, payments...)
  if (cfg.routes) {
    const r = await cfg.routes(env, req, { url, path: p, need: (sessionOnly) => need(env, cfg, req, sessionOnly) });
    if (r) return r;
  }
  if (url.hostname.startsWith("mcp.") && p === "/") return handleMcp(env, cfg, req);
  if (p === "/mcp") return handleMcp(env, cfg, req);

  const allow = cfg.signInAllowlist(env);
  const closed = () => new HttpError(403, "private", cfg.closedMessage);

  // public
  if (p === "/v1/availability" && m === "GET") {
    const a = await cfg.availability(env, url.searchParams.get("name") ?? "");
    return json(allow ? { ...a, private: true } : a);
  }
  if (p === "/v1/auth/code" && m === "POST") {
    const { identifier } = await body(req);
    if (!identifier) throw new HttpError(400, "identifier_required", "Type your email or a dmail address");
    await limitClient(env, req, "code", HOUR, CODE_MAILS_PER_CLIENT_HOUR);
    return json(await withDevCode(env, () => requestCode(env, cfg, String(identifier), clientIp(req))));
  }
  // sign up: the account (an email, nothing else) exists from the first code
  if (p === "/v1/auth/start" && m === "POST") {
    const { email } = await body(req);
    if (!isEmail(String(email ?? ""))) throw new HttpError(400, "bad_email", "Type a valid email");
    if (allow && !allow.includes(String(email).trim().toLowerCase())) throw closed();
    await limitClient(env, req, "code", HOUR, CODE_MAILS_PER_CLIENT_HOUR);
    await getOrCreateAccount(env, String(email));
    return json(await withDevCode(env, () => requestCode(env, cfg, String(email), clientIp(req))));
  }
  if (p === "/v1/auth/verify" && m === "POST") {
    const { identifier, code } = await body(req);
    await limitClient(env, req, "verify", HOUR, GUESSES_PER_CLIENT_HOUR);
    const { token, account } = await verifyCode(env, String(identifier ?? ""), String(code ?? ""), clientIp(req));
    return json({ token, email: account.primary_email });
  }

  // dev only (DEV=1): simulate an incoming mail
  if (p === "/v1/dev" && m === "GET") return json({ dev: env.DEV === "1" });
  if (p.startsWith("/v1/dev/")) {
    if (env.DEV !== "1") return error(404, "not_found", "No such endpoint");
    if (p === "/v1/dev/inbound" && m === "POST") {
      const { to, subject, text, from } = await body(req);
      const raw = [`From: ${from ?? "Test <test@example.com>"}`, `To: ${to}`, `Subject: ${subject ?? "Hello"}`,
        `Message-ID: <${crypto.randomUUID()}@example.com>`, `Date: ${new Date().toUTCString()}`,
        "Content-Type: text/plain; charset=utf-8", "", text ?? "Hi agent."].join("\r\n");
      const bytes = new TextEncoder().encode(raw);
      let rejected: string | undefined;
      const r = await receive(env, cfg, {
        from: "test@example.com", to: String(to), rawSize: bytes.length,
        raw: new Response(bytes).body!, setReject: (why) => { rejected = why; }, forward: async () => undefined,
      });
      return json({ ...r, rejected: rejected ?? r.rejected });
    }
  }

  // signed in
  if (p === "/v1/auth/signout" && m === "POST") {
    await need(env, cfg, req, true);
    await signOut(env, bearer(req)!);
    return json({ ok: true });
  }
  if (p === "/v1/account" && m === "GET") {
    const c = await need(env, cfg, req, true);
    const acct = await env.DB.prepare("SELECT primary_email, key_hint FROM accounts WHERE id = ?").bind(c.accountId).first<{ primary_email: string; key_hint: string | null }>();
    const addresses = await listAddresses(env, cfg, c.accountId);
    return json({
      email: acct!.primary_email,
      account_key: acct!.key_hint,
      addresses: addresses.map((a) => ({
        address: `${a.name}@${env.DOMAIN}`,
        key: a.key_hint,
        used_bytes: a.used_bytes,
        quota_bytes: a.quota_bytes,
        ...cfg.lifecycle.describe(a),
      })),
    });
  }
  if (p === "/v1/account/key" && m === "POST") {
    const c = await need(env, cfg, req, true);
    const { key, addressKeys } = await resetAccountKey(env, c.accountId, bearer(req));
    return json(Object.keys(addressKeys).length ? { key, address_keys: addressKeys } : { key });
  }
  const keyReset = p.match(/^\/v1\/addresses\/([^/]+)\/key$/);
  if (keyReset && m === "POST") {
    const c = await need(env, cfg, req, true);
    const name = decodeURIComponent(keyReset[1]).toLowerCase().replace(`@${env.DOMAIN}`, "");
    return json({ key: await resetAddressKey(env, c.accountId, name, bearer(req)) });
  }
  // self-serve provisioning: a session or an account key creates an address (off when a product provisions them itself)
  if (p === "/v1/addresses" && m === "POST" && cfg.selfServeAddresses) {
    const c = await need(env, cfg, req);
    // a connector (OAuth) never creates addresses: a key it minted would outlive the grant
    if (c.kind === "address" || c.via === "oauth") throw new HttpError(403, "account_required", "Use a session or an account key (dm_acct_) to create addresses");
    if (allow) {
      const acct = await env.DB.prepare("SELECT primary_email FROM accounts WHERE id = ?").bind(c.accountId).first<{ primary_email: string }>();
      if (!acct || !allow.includes(acct.primary_email.toLowerCase())) throw closed();
    }
    const { name } = await body(req);
    // a key minted by the account key is replaced when that key is reset (it may have leaked with it)
    return json(await createAddress(env, cfg, c.accountId, String(name ?? ""), c.kind === "account" ? "account_key" : null), 201);
  }

  // mail, with any key
  if (p === "/v1/addresses" && m === "GET") {
    const c = await need(env, cfg, req);
    const all = await listAddresses(env, cfg, c.accountId);
    return json({ addresses: all.filter((a) => c.kind !== "address" || a.name === c.address).map((a) => `${a.name}@${env.DOMAIN}`) });
  }
  if (p === "/v1/messages") {
    const c = await need(env, cfg, req);
    if (m === "GET") {
      const box = await resolveMailbox(env, cfg, c, url.searchParams.get("address"));
      return json(await listMessages(env, box, {
        limit: Number(url.searchParams.get("limit")) || undefined,
        before: Number(url.searchParams.get("before")) || undefined,
        unread: url.searchParams.get("unread") === "true",
        direction: url.searchParams.get("direction") ?? undefined,
      }, hiddenSender(env, c)));
    }
    if (m === "POST") {
      const input = await body(req);
      const box = await resolveMailbox(env, cfg, c, input.address ?? url.searchParams.get("address"));
      return json(await sendMessage(env, cfg, box, input, hiddenSender(env, c)), 201);
    }
  }
  if (p === "/v1/export" && m === "GET") {
    const c = await need(env, cfg, req);
    return exportMailbox(env, await resolveMailbox(env, cfg, c, url.searchParams.get("address")), hiddenSender(env, c));
  }
  const one = p.match(/^\/v1\/messages\/([^/]+)(\/raw)?$/);
  if (one) {
    const c = await need(env, cfg, req);
    const box = await resolveMailbox(env, cfg, c, url.searchParams.get("address"));
    const hide = hiddenSender(env, c);
    if (m === "GET" && one[2]) return rawMessage(env, box, one[1], hide);
    if (m === "GET") return json(await readMessage(env, box, one[1], hide));
    if (m === "DELETE") { await deleteMessage(env, box, one[1], hide); return json({ deleted: one[1] }); }
  }
  return error(404, "not_found", "No such endpoint");
}
