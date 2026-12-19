import type { Env } from "./env";
import type { Config } from "./config";
import { authenticate, bearer, signOut } from "./auth";
import { b64url, HttpError, json, newId, now, randomToken, safeEqual, sha256 } from "./util";
import { HOUR, limitClient } from "./limits";

/**
 * OAuth 2.1 authorization server for the MCP connectors (Claude, ChatGPT):
 * RFC 9728 + RFC 8414 metadata, RFC 7591 dynamic registration, authorization code + PKCE (S256),
 * refresh token rotation. The login page is the passwordless code flow of /v1/auth.
 * Tokens: dm_oat_ (access, 1 h) and dm_ort_ (refresh, 90 days); stored as SHA-256 only.
 */

const CODE_TTL = 10 * 60 * 1000;
const REQUEST_TTL = 30 * 60 * 1000;
const ACCESS_TTL = 3600 * 1000;
const REFRESH_TTL = 90 * 24 * 3600 * 1000;
const SCOPE = "mail";

const CORS = {
  "access-control-allow-origin": "*",
  "access-control-allow-methods": "GET, POST, OPTIONS",
  "access-control-allow-headers": "authorization, content-type, mcp-protocol-version",
  "access-control-max-age": "86400",
};

export const issuer = (env: Env) => (env.SITE_URL ?? `https://${env.DOMAIN}`).replace(/\/+$/, "");

/** RFC 9728 metadata URL that matches the MCP URL the client called. */
export function resourceMetadataUrl(req: Request): string {
  const url = new URL(req.url);
  const path = url.pathname.replace(/\/+$/, "");
  return `${url.origin}/.well-known/oauth-protected-resource${path === "" ? "" : path}`;
}

class OAuthError extends Error {
  constructor(public status: number, public code: string, description: string) { super(description); }
}

const oauthError = (e: OAuthError, extra: Record<string, string> = {}) =>
  json({ error: e.code, error_description: e.message }, e.status, { ...CORS, "cache-control": "no-store", ...extra });

/** Form-encoded (the standard) or JSON. */
async function params(req: Request): Promise<Record<string, string>> {
  const type = req.headers.get("content-type") ?? "";
  try {
    if (type.includes("application/json")) {
      const o = await req.json<Record<string, unknown>>();
      return Object.fromEntries(Object.entries(o ?? {}).map(([k, v]) => [k, String(v)]));
    }
    const f = await req.formData();
    const out: Record<string, string> = {};
    f.forEach((v, k) => { if (typeof v === "string") out[k] = v; });
    return out;
  } catch {
    throw new OAuthError(400, "invalid_request", "Unreadable body");
  }
}

// ---------- metadata ----------

function protectedResource(env: Env, url: URL, suffix: string) {
  return {
    resource: `${url.origin}${suffix}`,
    authorization_servers: [issuer(env)],
    bearer_methods_supported: ["header"],
    scopes_supported: [SCOPE],
    resource_name: "Dmail",
    resource_documentation: `${issuer(env)}/`,
  };
}

function authorizationServer(env: Env) {
  const iss = issuer(env);
  return {
    issuer: iss,
    authorization_endpoint: `${iss}/oauth/authorize`,
    token_endpoint: `${iss}/oauth/token`,
    registration_endpoint: `${iss}/oauth/register`,
    scopes_supported: [SCOPE],
    response_types_supported: ["code"],
    response_modes_supported: ["query"],
    grant_types_supported: ["authorization_code", "refresh_token"],
    token_endpoint_auth_methods_supported: ["none", "client_secret_post"],
    code_challenge_methods_supported: ["S256"],
    authorization_response_iss_parameter_supported: true,
  };
}

// ---------- clients ----------

type Client = { id: string; secret_hash: string | null; name: string; redirect_uris: string; auth_method: string };

function validRedirect(u: unknown): u is string {
  if (typeof u !== "string" || u.length > 2000) return false;
  let url: URL;
  try { url = new URL(u); } catch { return false; }
  if (url.hash || url.username || url.password) return false;
  if (url.protocol === "https:") return true;
  return url.protocol === "http:" && ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname);
}

async function register(env: Env, req: Request): Promise<Response> {
  await limitClient(env, req, "oauth-register", HOUR, 20);
  let meta: any;
  try { meta = await req.json(); } catch { throw new OAuthError(400, "invalid_client_metadata", "Body must be JSON"); }
  const uris = meta?.redirect_uris;
  if (!Array.isArray(uris) || !uris.length || uris.length > 10) throw new OAuthError(400, "invalid_redirect_uri", "redirect_uris must list 1 to 10 URLs");
  if (!uris.every(validRedirect)) throw new OAuthError(400, "invalid_redirect_uri", "Each redirect URI must be https, or http on localhost");
  const method = meta.token_endpoint_auth_method ?? "none";
  if (!["none", "client_secret_post", "client_secret_basic"].includes(method)) {
    throw new OAuthError(400, "invalid_client_metadata", "token_endpoint_auth_method must be none or client_secret_post");
  }
  const grants: unknown[] = meta.grant_types ?? ["authorization_code", "refresh_token"];
  if (!Array.isArray(grants) || grants.some((g) => g !== "authorization_code" && g !== "refresh_token")) {
    throw new OAuthError(400, "invalid_client_metadata", "Only authorization_code and refresh_token are supported");
  }
  const responses: unknown[] = meta.response_types ?? ["code"];
  if (!Array.isArray(responses) || responses.some((r) => r !== "code")) throw new OAuthError(400, "invalid_client_metadata", "Only the code response type is supported");
  const name = String(meta.client_name ?? "").trim().slice(0, 80);

  const id = `dmc_${randomToken(16)}`;
  const secret = method === "none" ? null : `dm_ocs_${randomToken(32)}`;
  await env.DB.prepare("INSERT INTO oauth_clients (id, secret_hash, name, redirect_uris, auth_method, created_at) VALUES (?, ?, ?, ?, ?, ?)")
    .bind(id, secret ? await sha256(secret) : null, name, JSON.stringify(uris), method, now()).run();
  // now and then: clients registered over a day ago that never got a grant nor a pending code are dropped
  if (Math.random() < 0.02) {
    await env.DB.prepare(
      `DELETE FROM oauth_clients WHERE created_at < ? AND id NOT IN (SELECT client_id FROM oauth_grants)
       AND id NOT IN (SELECT client_id FROM oauth_codes WHERE used = 0 AND expires_at > ?)`,
    ).bind(now() - 86400_000, now()).run();
  }
  return json({
    client_id: id,
    client_id_issued_at: Math.floor(now() / 1000),
    ...(secret ? { client_secret: secret, client_secret_expires_at: 0 } : {}),
    client_name: name || undefined,
    redirect_uris: uris,
    token_endpoint_auth_method: method,
    grant_types: ["authorization_code", "refresh_token"],
    response_types: ["code"],
    scope: SCOPE,
  }, 201, { ...CORS, "cache-control": "no-store" });
}

const getClient = (env: Env, id: string) =>
  env.DB.prepare("SELECT id, secret_hash, name, redirect_uris, auth_method FROM oauth_clients WHERE id = ?").bind(id).first<Client>();

/** The resource a client asks for must be this MCP server, on any of its hosts. */
function validResource(env: Env, r: string | null | undefined): boolean {
  if (!r) return true;
  try {
    const u = new URL(r);
    const hosts = [env.DOMAIN, `mcp.${env.DOMAIN}`, new URL(issuer(env)).host];
    return (u.protocol === "https:" && hosts.includes(u.host)) || (env.DEV === "1" && ["localhost", "127.0.0.1"].includes(u.hostname));
  } catch { return false; }
}

// ---------- authorize ----------

function redirectTo(uri: string, q: Record<string, string | null | undefined>): Response {
  const u = new URL(uri);
  for (const [k, v] of Object.entries(q)) if (v != null) u.searchParams.set(k, v);
  return new Response(null, { status: 302, headers: { location: u.toString(), "cache-control": "no-store" } });
}

const esc = (s: string) => s.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]!);

function page(title: string, inner: string, nonce?: string, script = ""): Response {
  const html = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<title>${esc(title)} · Dmail</title>
<link rel="icon" href="/mark.png">
<link rel="stylesheet" href="/style.css">
<style${nonce ? ` nonce="${nonce}"` : ""}>
  header .logo { color:#fff; text-decoration:none; }
  .oauth { width:100%; max-width:460px; margin:0 auto; }
  .oauth h1 { font-size:34px; }
  .oauth .card { padding:22px; margin-top:24px; }
  .oauth .field { margin-top:0; }
  .oauth .otp-in { margin-top:14px; }
  .oauth .lead { font-size:15px; }
  .oauth .pick { display:grid; gap:8px; margin-top:12px; }
  .oauth .pick label { display:flex; align-items:center; gap:12px; border:1.5px solid var(--line); border-radius:12px; padding:0 14px; height:50px; cursor:pointer; font-size:15px; }
  .oauth .pick label:has(input:checked) { border-color:var(--accent); }
  .oauth .pick input { accent-color:var(--accent); width:18px; height:18px; }
  .oauth .quiet { display:block; width:100%; margin-top:10px; background:none; border:0; color:var(--mute); font:inherit; font-size:14px; cursor:pointer; }
  .oauth [hidden] { display:none !important; }
  @media (min-width: 900px) { .oauth h1 { font-size:44px; } main { padding-top:64px; } }
</style>
</head>
<body>
<header><div class="in"><a class="logo" href="/"><img src="/mark.png" alt="">dmail</a></div></header>
<main><div class="oauth">${inner}</div></main>
${script ? `<script nonce="${nonce}">${script}</script>` : ""}
</body>
</html>`;
  return new Response(html, {
    status: 200,
    headers: {
      "content-type": "text/html; charset=utf-8",
      "cache-control": "no-store",
      "x-frame-options": "DENY",
      "referrer-policy": "no-referrer",
      "content-security-policy": `default-src 'self'; script-src 'nonce-${nonce ?? "none"}'; style-src 'self' 'nonce-${nonce ?? "none"}'; img-src 'self'; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'`,
    },
  });
}

function errorPage(message: string, status = 400): Response {
  const nonce = randomToken(12);
  const r = page("Cannot connect", `<h1>Cannot connect</h1><p class="sub">${esc(message)}</p>`, nonce);
  return new Response(r.body, { status, headers: r.headers });
}

async function authorizeGet(env: Env, req: Request, url: URL): Promise<Response> {
  await limitClient(env, req, "oauth-authorize", HOUR, 60);
  const q = url.searchParams;
  const clientId = q.get("client_id") ?? "";
  const redirectUri = q.get("redirect_uri") ?? "";
  const client = clientId ? await getClient(env, clientId) : null;
  if (!client) return errorPage("This app is not registered with Dmail. Go back to it and add the connector again.");
  if (!(JSON.parse(client.redirect_uris) as string[]).includes(redirectUri)) return errorPage("This app sent an address Dmail does not know. Go back to it and add the connector again.");

  // Errors are shown here, never sent back to the redirect URI: anyone can register a client with any URI,
  // so redirecting before the user has consented would make this page an open redirect.
  const state = q.get("state");
  const fail = (_error: string, description: string) => errorPage(`This app sent a bad request (${description}). Go back to it and connect again.`);
  if (q.get("response_type") !== "code") return fail("unsupported_response_type", "response_type must be code");
  const challenge = q.get("code_challenge") ?? "";
  if (!/^[A-Za-z0-9_-]{43,128}$/.test(challenge)) return fail("invalid_request", "code_challenge is required (PKCE)");
  if (q.get("code_challenge_method") !== "S256") return fail("invalid_request", "code_challenge_method must be S256");
  const resource = q.get("resource");
  if (!validResource(env, resource)) return fail("invalid_target", "Unknown resource");

  const requestId = randomToken(24);
  if (Math.random() < 0.02) await env.DB.prepare("DELETE FROM oauth_requests WHERE expires_at < ?").bind(now()).run();
  await env.DB.prepare("INSERT INTO oauth_requests (id_hash, client_id, redirect_uri, state, code_challenge, resource, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?)")
    .bind(await sha256(requestId), client.id, redirectUri, state, challenge, resource, now() + REQUEST_TTL).run();

  const name = client.name || new URL(redirectUri).hostname;
  const back = new URL(redirectUri).hostname;
  const nonce = randomToken(12);
  const inner = `
<h1>Connect ${esc(name)}</h1>
<p class="sub">Sign in to choose the mailbox it can use.</p>
<div class="card">
  <div id="s-id" hidden>
    <div class="field"><input id="ident" type="text" inputmode="email" autocomplete="username" autocapitalize="off" spellcheck="false" placeholder="Email or dmail address"></div>
    <button class="btn" id="send" type="button">Send code</button>
  </div>
  <div id="s-code" hidden>
    <p class="lead" id="sent"></p>
    <input class="otp-in" id="otp" inputmode="numeric" maxlength="6" autocomplete="one-time-code" placeholder="••••••">
    <button class="btn" id="confirm" type="button">Confirm</button>
    <button class="quiet" id="again" type="button">Use another email</button>
  </div>
  <form id="s-pick" method="post" action="/oauth/authorize" hidden>
    <input type="hidden" name="request" value="${requestId}">
    <input type="hidden" name="session" id="session">
    <input type="hidden" name="own" id="own" value="0">
    <p class="lead" id="pick-lead"></p>
    <div class="pick" id="boxes"></div>
    <button class="btn" id="allow" name="action" value="allow" type="submit" disabled>Allow</button>
    <button class="quiet" name="action" value="deny" type="submit">Cancel</button>
    <button class="quiet" id="switch" type="button" hidden>Use another email</button>
  </form>
  <div class="err" id="err"></div>
</div>
<p class="small">You will go back to ${esc(back)}.</p>`;
  const script = `
const $ = (id) => document.getElementById(id);
const NAME = ${JSON.stringify(name).replace(/</g, "\\u003c")};
const DOMAIN = ${JSON.stringify(env.DOMAIN)};
let ident = "";
function show(step) { for (const s of ["s-id", "s-code", "s-pick"]) $(s).hidden = s !== step; $("err").textContent = ""; }
function busy(btn, on) { btn.disabled = on; }
async function api(path, init = {}) {
  const r = await fetch(path, { ...init, headers: { "content-type": "application/json", ...(init.headers || {}) } });
  const data = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error((data.error && data.error.message) || "Something went wrong, try again");
  return data;
}
async function send() {
  ident = $("ident").value.trim();
  if (!ident) { $("err").textContent = "Type your email or a dmail address"; return; }
  busy($("send"), true);
  try {
    const r = await api("/v1/auth/code", { method: "POST", body: JSON.stringify({ identifier: ident }) });
    show("s-code");
    $("sent").textContent = r.to ? "Type the code sent to " + r.to + "." : "If this account exists, a code is on its way to its email.";
    $("otp").value = r.dev_code || "";
    $("otp").focus();
  } catch (e) { $("err").textContent = e.message; }
  busy($("send"), false);
}
async function confirm() {
  busy($("confirm"), true);
  try {
    const r = await api("/v1/auth/verify", { method: "POST", body: JSON.stringify({ identifier: ident, code: $("otp").value.trim() }) });
    await pick(r.token, true);
  } catch (e) { $("err").textContent = e.message; }
  busy($("confirm"), false);
}
async function pick(token, own) {
  const acct = await api("/v1/account", { headers: { authorization: "Bearer " + token } });
  $("session").value = token;
  $("own").value = own ? "1" : "0";
  $("switch").hidden = own;
  const list = acct.addresses.filter((a) => a.active).map((a) => a.address);
  const boxes = $("boxes");
  boxes.innerHTML = "";
  show("s-pick");
  if (!list.length) { $("pick-lead").textContent = "This account has no active dmail address yet."; $("allow").disabled = true; return; }
  if (list.length === 1) {
    $("pick-lead").textContent = NAME + " will read and send mail as " + list[0] + ".";
    boxes.innerHTML = '<input type="hidden" name="address">';
    boxes.firstChild.value = list[0];
    $("allow").disabled = false;
    return;
  }
  $("pick-lead").textContent = "Which mailbox can " + NAME + " use?";
  const typed = ident.toLowerCase().includes("@" + DOMAIN) ? ident.toLowerCase() : null;
  for (const value of [...list, "*"]) {
    const label = document.createElement("label");
    const input = document.createElement("input");
    input.type = "radio"; input.name = "address"; input.value = value;
    input.checked = value === typed;
    input.addEventListener("change", () => { $("allow").disabled = false; });
    const span = document.createElement("span");
    span.textContent = value === "*" ? "All my addresses" : value;
    if (value !== "*") span.className = "mono";
    label.append(input, span);
    boxes.append(label);
  }
  $("allow").disabled = !typed;
}
$("send").addEventListener("click", send);
$("ident").addEventListener("keydown", (e) => { if (e.key === "Enter") send(); });
$("confirm").addEventListener("click", confirm);
$("otp").addEventListener("keydown", (e) => { if (e.key === "Enter") confirm(); });
const restart = () => { show("s-id"); $("ident").focus(); };
$("again").addEventListener("click", restart);
$("switch").addEventListener("click", restart);
(async () => {
  const saved = localStorage.getItem("dm_session");
  if (saved) { try { await pick(saved, false); return; } catch {} }
  show("s-id");
  $("ident").focus();
})();`;
  return page(`Connect ${name}`, inner, nonce, script);
}

async function authorizePost<E extends Env>(env: E, cfg: Config<E>, req: Request): Promise<Response> {
  const f = await params(req).catch(() => ({} as Record<string, string>));
  const reqHash = await sha256(f.request ?? "");
  const pending = await env.DB.prepare(
    "SELECT client_id, redirect_uri, state, code_challenge, resource FROM oauth_requests WHERE id_hash = ? AND used = 0 AND expires_at > ?",
  ).bind(reqHash, now()).first<{ client_id: string; redirect_uri: string; state: string | null; code_challenge: string; resource: string | null }>();
  if (!pending) return errorPage("This page has expired. Go back to the app and connect again.");
  const used = await env.DB.prepare("UPDATE oauth_requests SET used = 1 WHERE id_hash = ? AND used = 0").bind(reqHash).run();
  if (!used.meta.changes) return errorPage("This page has expired. Go back to the app and connect again.");

  const back = (q: Record<string, string | null>) => redirectTo(pending.redirect_uri, { ...q, state: pending.state, iss: issuer(env) });
  if (f.action === "deny") return back({ error: "access_denied", error_description: "The user said no" });

  const caller = await authenticate(env, cfg, f.session ?? null);
  if (!caller || caller.kind !== "session") return errorPage("Your sign-in has expired. Go back to the app and connect again.", 401);
  let address: string | null = null;
  if (f.address && f.address !== "*") {
    const name = f.address.trim().toLowerCase().replace(`@${env.DOMAIN}`, "");
    const own = await env.DB.prepare("SELECT 1 FROM addresses WHERE name = ? AND account_id = ?").bind(name, caller.accountId).first();
    if (!own) return errorPage("This address is not on your account.", 403);
    address = name;
  } else if (f.address !== "*") {
    return errorPage("Pick a mailbox first.");
  }

  const code = randomToken(32);
  await env.DB.prepare(
    "INSERT INTO oauth_codes (code_hash, client_id, account_id, address, redirect_uri, code_challenge, resource, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
  ).bind(await sha256(code), pending.client_id, caller.accountId, address, pending.redirect_uri, pending.code_challenge, pending.resource, now() + CODE_TTL).run();
  // a session opened by this page only served this consent
  if (f.own === "1") await signOut(env, f.session!);
  return back({ code });
}

// ---------- token ----------

async function clientFor(env: Env, req: Request, p: Record<string, string>): Promise<Client> {
  let id = p.client_id;
  let secret = p.client_secret;
  const basic = req.headers.get("authorization")?.match(/^Basic\s+(\S+)$/i);
  if (basic) {
    try {
      const [u, s] = atob(basic[1]).split(":");
      id = decodeURIComponent(u);
      secret = decodeURIComponent(s ?? "");
    } catch { throw new OAuthError(401, "invalid_client", "Bad client credentials"); }
  }
  const client = id ? await getClient(env, id) : null;
  if (!client) throw new OAuthError(401, "invalid_client", "Unknown client");
  if (client.secret_hash && !(secret && safeEqual(await sha256(secret), client.secret_hash))) {
    throw new OAuthError(401, "invalid_client", "Bad client credentials");
  }
  return client;
}

async function issueTokens(env: Env, grantId: string) {
  const access = `dm_oat_${randomToken(32)}`;
  const refresh = `dm_ort_${randomToken(32)}`;
  await env.DB.batch([
    env.DB.prepare("DELETE FROM oauth_tokens WHERE grant_id = ? AND expires_at < ?").bind(grantId, now()),
    env.DB.prepare("INSERT INTO oauth_tokens (token_hash, grant_id, kind, expires_at) VALUES (?, ?, 'access', ?)").bind(await sha256(access), grantId, now() + ACCESS_TTL),
    env.DB.prepare("INSERT INTO oauth_tokens (token_hash, grant_id, kind, expires_at) VALUES (?, ?, 'refresh', ?)").bind(await sha256(refresh), grantId, now() + REFRESH_TTL),
  ]);
  return json(
    { access_token: access, token_type: "Bearer", expires_in: ACCESS_TTL / 1000, refresh_token: refresh, scope: SCOPE },
    200,
    { ...CORS, "cache-control": "no-store", pragma: "no-cache" },
  );
}

async function revokeGrant(env: Env, grantId: string) {
  await env.DB.batch([
    env.DB.prepare("UPDATE oauth_grants SET revoked = 1 WHERE id = ?").bind(grantId),
    env.DB.prepare("DELETE FROM oauth_tokens WHERE grant_id = ?").bind(grantId),
  ]);
}

async function token(env: Env, req: Request): Promise<Response> {
  const p = await params(req);
  const client = await clientFor(env, req, p);
  const bad = (d: string) => new OAuthError(400, "invalid_grant", d);

  if (p.grant_type === "authorization_code") {
    const codeHash = await sha256(p.code ?? "");
    const row = await env.DB.prepare(
      "SELECT client_id, account_id, address, redirect_uri, code_challenge, resource, expires_at, used, grant_id FROM oauth_codes WHERE code_hash = ?",
    ).bind(codeHash).first<{ client_id: string; account_id: string; address: string | null; redirect_uri: string; code_challenge: string; resource: string | null; expires_at: number; used: number; grant_id: string | null }>();
    if (!row || row.client_id !== client.id) throw bad("Unknown code");
    if (row.used) {
      // a replayed code: whatever it gave is revoked (OAuth 2.1, 4.1.3)
      if (row.grant_id) await revokeGrant(env, row.grant_id);
      throw bad("Code already used");
    }
    if (row.expires_at < now()) throw bad("Code expired");
    if (p.redirect_uri !== row.redirect_uri) throw bad("redirect_uri does not match");
    const verifier = p.code_verifier ?? "";
    if (!/^[A-Za-z0-9._~-]{43,128}$/.test(verifier)) throw bad("code_verifier is required");
    const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier)));
    if (!safeEqual(b64url(digest), row.code_challenge)) throw bad("PKCE check failed");
    if (p.resource && row.resource && p.resource !== row.resource) throw new OAuthError(400, "invalid_target", "resource does not match");
    const grantId = newId("grant");
    const claimed = await env.DB.prepare("UPDATE oauth_codes SET used = 1, grant_id = ? WHERE code_hash = ? AND used = 0").bind(grantId, codeHash).run();
    if (!claimed.meta.changes) throw bad("Code already used");
    await env.DB.prepare("INSERT INTO oauth_grants (id, client_id, account_id, address, created_at) VALUES (?, ?, ?, ?, ?)")
      .bind(grantId, client.id, row.account_id, row.address, now()).run();
    return issueTokens(env, grantId);
  }

  if (p.grant_type === "refresh_token") {
    const hash = await sha256(p.refresh_token ?? "");
    const row = await env.DB.prepare(
      "SELECT t.grant_id, t.rotated_at, g.client_id FROM oauth_tokens t JOIN oauth_grants g ON g.id = t.grant_id WHERE t.token_hash = ? AND t.kind = 'refresh' AND t.expires_at > ? AND g.revoked = 0",
    ).bind(hash, now()).first<{ grant_id: string; rotated_at: number | null; client_id: string }>();
    if (!row || row.client_id !== client.id) throw bad("Unknown or expired refresh token");
    // rotation: the old refresh token is spent now, and only one caller wins the race. A spent token shown again
    // means two parties hold it (one stole it): the whole grant is revoked (OAuth 2.1, 4.3.1).
    const spent = await env.DB.prepare("UPDATE oauth_tokens SET rotated_at = ? WHERE token_hash = ? AND rotated_at IS NULL").bind(now(), hash).run();
    if (row.rotated_at || !spent.meta.changes) {
      await revokeGrant(env, row.grant_id);
      throw bad("Refresh token already used");
    }
    return issueTokens(env, row.grant_id);
  }

  throw new OAuthError(400, "unsupported_grant_type", "grant_type must be authorization_code or refresh_token");
}

/** Every connected app of the account loses access at once. */
export async function revokeAccountGrants(env: Env, accountId: string): Promise<number> {
  // codes not exchanged yet die too: one issued just before the revoke must not open a fresh grant after it
  await env.DB.prepare("UPDATE oauth_codes SET used = 1 WHERE account_id = ? AND used = 0").bind(accountId).run();
  const ids = await env.DB.prepare("SELECT id FROM oauth_grants WHERE account_id = ? AND revoked = 0").bind(accountId).all<{ id: string }>();
  for (const g of ids.results) await revokeGrant(env, g.id);
  return ids.results.length;
}

// ---------- router ----------

/** Handles /.well-known/*, /oauth/* and /v1/oauth/revoke; null when the path is not ours. */
export async function handleOAuth<E extends Env>(env: E, cfg: Config<E>, req: Request, url: URL, p: string): Promise<Response | null> {
  const m = req.method;
  const isWellKnown = p.startsWith("/.well-known/");
  if (m === "OPTIONS" && (isWellKnown || p === "/oauth/token" || p === "/oauth/register")) {
    return new Response(null, { status: 204, headers: CORS });
  }
  try {
    if (isWellKnown && m === "GET") {
      const pr = p.match(/^\/\.well-known\/oauth-protected-resource(\/.*)?$/);
      if (pr) return json(protectedResource(env, url, pr[1] ?? ""), 200, CORS);
      if (/^\/\.well-known\/(oauth-authorization-server|openid-configuration)(\/.*)?$/.test(p)) return json(authorizationServer(env), 200, CORS);
      return null;
    }
    if (p === "/oauth/register" && m === "POST") return await register(env, req);
    if (p === "/oauth/authorize" && m === "GET") return await authorizeGet(env, req, url);
    if (p === "/oauth/authorize" && m === "POST") return await authorizePost(env, cfg, req);
    if (p === "/oauth/token" && m === "POST") return await token(env, req);
    if (p === "/v1/oauth/revoke" && m === "POST") {
      const c = await authenticate(env, cfg, bearer(req));
      if (!c) throw new HttpError(401, "unauthorized", "Missing or invalid key");
      if (c.kind !== "session") throw new HttpError(403, "session_required", `Sign in on ${env.DOMAIN} for this`);
      return json({ revoked: await revokeAccountGrants(env, c.accountId) });
    }
  } catch (e) {
    if (e instanceof OAuthError) return oauthError(e, e.code === "invalid_client" ? { "www-authenticate": "Basic" } : {});
    throw e;
  }
  return null;
}
