import type { Env } from "./env";
import type { AddressRow, Config } from "./config";
import { findAccountByIdentifier, type Account } from "./accounts";
import { sendMail } from "./mailer";
import { HttpError, isEmail, newId, now, randomToken, sha256, sixDigits } from "./util";
import { DAY, HOUR, take } from "./limits";

const CODE_TTL = 10 * 60 * 1000;
const SESSION_TTL = 30 * 24 * 3600 * 1000;
/** Codes mailed per identifier and client, per hour (the same answer for a known and an unknown identifier). */
const CODES_PER_HOUR = 5;
/** Codes mailed per account per hour, whoever asks: one client alone can never use the whole budget. */
const CODES_PER_ACCOUNT_HOUR = 20;
/** Code guesses per account and client per hour, and per account per day whatever the client. */
const GUESSES_PER_CLIENT_HOUR = 10;
const GUESSES_PER_DAY = 30;

/**
 * Sends a sign-in code to the account's primary email, whatever identifier was typed.
 * Unknown identifier (or one outside the allowlist): same answer, nothing sent (no account discovery through this door).
 * `ip` is the client's (CF-Connecting-IP), null outside Cloudflare.
 */
export async function requestCode<E extends Env>(env: E, cfg: Config<E>, identifier: string, ip: string | null = null): Promise<{ sent: true }> {
  const id = identifier.trim().toLowerCase();
  // counted before the lookup, so an unknown identifier hits the same 429 as a known one
  if (!(await take(env, `code:${id}:${ip ?? "-"}`, HOUR, CODES_PER_HOUR))) {
    throw new HttpError(429, "too_many_codes", "Too many codes, try again in an hour");
  }
  const account = await findAccountByIdentifier(env, id);
  // a retired account (its address was released) has no email to write to
  if (!account || !isEmail(account.primary_email)) return { sent: true };
  const allow = cfg.signInAllowlist(env);
  if (allow && !allow.includes(account.primary_email.toLowerCase())) return { sent: true };
  if (!(await take(env, `code-acct:${account.id}`, HOUR, CODES_PER_ACCOUNT_HOUR))) return { sent: true };
  const code = sixDigits();
  // A new code does not kill the previous one (two requests seconds apart, the first mail's code must still work).
  // Every unexpired code works; the guess counters (per account, per client) bound the guesses, not the codes.
  await env.DB.prepare("INSERT INTO login_codes (id, account_id, code_hash, expires_at, created_at) VALUES (?, ?, ?, ?, ?)")
    .bind(newId("code"), account.id, await sha256(`${account.id}:${code}`), now() + CODE_TTL, now()).run();
  await sendMail(env, {
    from: `Dmail <${env.CODE_FROM}>`,
    to: account.primary_email,
    subject: `${code} is your Dmail code`,
    text: `Your Dmail sign-in code: ${code}\n\nIt works for 10 minutes. If you did not ask for it, ignore this mail.`,
  });
  return { sent: true };
}

/**
 * Checks the code, opens a session. Every guess is counted before it is checked (one atomic statement per counter),
 * so parallel guesses cannot pass the limits. A wrong guess never kills a live code: a third party cannot burn the
 * owner's codes, only use up its own guesses.
 */
export async function verifyCode(env: Env, identifier: string, code: string, ip: string | null = null): Promise<{ token: string; account: Account }> {
  const account = await findAccountByIdentifier(env, identifier);
  const fail = () => new HttpError(401, "bad_code", "Wrong or expired code");
  if (!account) throw fail();
  const tooMany = () => new HttpError(429, "too_many_guesses", "Too many wrong codes, try again later");
  if (!(await take(env, `guess:${account.id}:${ip ?? "-"}`, HOUR, GUESSES_PER_CLIENT_HOUR))) throw tooMany();
  if (!(await take(env, `guess:${account.id}`, DAY, GUESSES_PER_DAY))) throw tooMany();
  const hash = await sha256(`${account.id}:${String(code).trim()}`);
  // spending the code is the check: of two parallel requests with the right code, only one opens a session
  const hit = await env.DB.prepare(
    "UPDATE login_codes SET used = 1 WHERE account_id = ? AND code_hash = ? AND used = 0 AND expires_at > ? RETURNING id",
  ).bind(account.id, hash, now()).first<{ id: string }>();
  if (!hit) {
    await env.DB.prepare("UPDATE login_codes SET attempts = attempts + 1 WHERE account_id = ? AND used = 0 AND expires_at > ?").bind(account.id, now()).run();
    throw fail();
  }
  // signed in: every code of this account is spent
  await env.DB.prepare("UPDATE login_codes SET used = 1 WHERE account_id = ? AND used = 0").bind(account.id).run();
  const token = `dm_sess_${randomToken(32)}`;
  await env.DB.prepare("INSERT INTO sessions (token_hash, account_id, expires_at) VALUES (?, ?, ?)")
    .bind(await sha256(token), account.id, now() + SESSION_TTL).run();
  return { token, account };
}

export async function signOut(env: Env, token: string): Promise<void> {
  await env.DB.prepare("DELETE FROM sessions WHERE token_hash = ?").bind(await sha256(token)).run();
}

/**
 * Who is calling. A session or an account-wide credential reaches every address of the account;
 * an address credential reaches its own mailbox only. `via: "oauth"` marks a connector's token:
 * it never sees the account's sign-in codes and cannot create addresses.
 */
export type Caller =
  | { kind: "session"; accountId: string; via?: undefined }
  | { kind: "account"; accountId: string; via: "key" | "oauth" }
  | { kind: "address"; accountId: string; address: string; via: "key" | "oauth" };

export function bearer(req: Request): string | null {
  const h = req.headers.get("authorization");
  const m = h?.match(/^Bearer\s+(\S+)$/i);
  return m ? m[1] : null;
}

/** The sender whose mails a caller must not see: the sign-in codes, hidden from connectors. */
export function hiddenSender(env: Env, caller: Caller): string | null {
  return caller.via === "oauth" ? env.CODE_FROM.toLowerCase() : null;
}

export async function authenticate<E extends Env>(env: E, cfg: Config<E>, token: string | null): Promise<Caller | null> {
  const caller = await identify(env, cfg, token);
  if (!caller) return null;
  // an account taken off the allowlist loses every credential, not only the sign-in door
  const allow = cfg.signInAllowlist(env);
  if (allow) {
    const a = await env.DB.prepare("SELECT primary_email FROM accounts WHERE id = ?").bind(caller.accountId).first<{ primary_email: string }>();
    if (!a || !allow.includes(a.primary_email.toLowerCase())) return null;
  }
  return caller;
}

async function identify<E extends Env>(env: E, cfg: Config<E>, token: string | null): Promise<Caller | null> {
  if (!token) return null;
  const hash = await sha256(token);
  if (token.startsWith("dm_sess_")) {
    const s = await env.DB.prepare("SELECT account_id FROM sessions WHERE token_hash = ? AND expires_at > ?").bind(hash, now()).first<{ account_id: string }>();
    return s ? { kind: "session", accountId: s.account_id } : null;
  }
  if (token.startsWith("dm_acct_")) {
    const a = await env.DB.prepare("SELECT id FROM accounts WHERE key_hash = ?").bind(hash).first<{ id: string }>();
    return a ? { kind: "account", accountId: a.id, via: "key" } : null;
  }
  if (token.startsWith("dm_oat_")) {
    // OAuth access token (src/oauth.ts): one picked mailbox, still owned by the account and not released, or every address
    const g = await env.DB.prepare(
      `SELECT g.account_id, g.address FROM oauth_tokens t JOIN oauth_grants g ON g.id = t.grant_id
       WHERE t.token_hash = ? AND t.kind = 'access' AND t.expires_at > ? AND g.revoked = 0`,
    ).bind(hash, now()).first<{ account_id: string; address: string | null }>();
    if (!g) return null;
    if (!g.address) return { kind: "account", accountId: g.account_id, via: "oauth" };
    const d = await env.DB.prepare("SELECT * FROM addresses WHERE name = ? AND account_id = ?").bind(g.address, g.account_id).first<AddressRow>();
    return d && cfg.lifecycle.state(d) !== "released" ? { kind: "address", accountId: g.account_id, address: g.address, via: "oauth" } : null;
  }
  if (token.startsWith("dm_live_")) {
    const d = await env.DB.prepare("SELECT * FROM addresses WHERE key_hash = ?").bind(hash).first<AddressRow>();
    // a released address is no longer its old owner's, even before the purge
    return d && cfg.lifecycle.state(d) !== "released" ? { kind: "address", accountId: d.account_id, address: d.name, via: "key" } : null;
  }
  return null;
}

/** Picks the mailbox a call is about; `address` may be a local part or a full address. */
export async function resolveMailbox<E extends Env>(env: E, cfg: Config<E>, caller: Caller, address?: string | null): Promise<string> {
  const wanted = address ? address.trim().toLowerCase().replace(`@${env.DOMAIN}`, "") : null;
  if (caller.kind === "address") {
    if (wanted && wanted !== caller.address) throw new HttpError(403, "wrong_address", "This key only reaches " + `${caller.address}@${env.DOMAIN}`);
    return caller.address;
  }
  if (wanted) {
    const own = await env.DB.prepare("SELECT * FROM addresses WHERE name = ? AND account_id = ?").bind(wanted, caller.accountId).first<AddressRow>();
    if (!own || cfg.lifecycle.state(own) === "released") throw new HttpError(404, "not_found", "No such address on this account");
    return wanted;
  }
  const rows = await env.DB.prepare("SELECT * FROM addresses WHERE account_id = ?").bind(caller.accountId).all<AddressRow>();
  const all = rows.results.filter((a) => cfg.lifecycle.state(a) !== "released");
  if (all.length === 1) return all[0].name;
  throw new HttpError(400, "address_required", "This key reaches several addresses: pass ?address=");
}
