import type { Env } from "./env";
import type { AddressRow, Config } from "./config";
import { HttpError, keyHint, newId, now, randomToken, sha256 } from "./util";

export type Account = { id: string; primary_email: string; key_hint: string | null };

export async function findAccountByEmail(env: Env, email: string): Promise<Account | null> {
  return env.DB.prepare("SELECT id, primary_email, key_hint FROM accounts WHERE primary_email = ?").bind(email.trim().toLowerCase()).first<Account>();
}

/** Sign-in identifier: the primary email or any address of the account. */
export async function findAccountByIdentifier(env: Env, identifier: string): Promise<Account | null> {
  const id = identifier.trim().toLowerCase();
  const local = id.endsWith(`@${env.DOMAIN}`) ? id.slice(0, -(env.DOMAIN.length + 1)) : !id.includes("@") ? id : null;
  if (local) {
    return env.DB.prepare(
      "SELECT a.id, a.primary_email, a.key_hint FROM accounts a JOIN addresses d ON d.account_id = a.id WHERE d.name = ?",
    ).bind(local).first<Account>();
  }
  return findAccountByEmail(env, id);
}

export async function getOrCreateAccount(env: Env, email: string): Promise<Account> {
  const e = email.trim().toLowerCase();
  const found = await findAccountByEmail(env, e);
  if (found) return found;
  const id = newId("acct");
  await env.DB.prepare("INSERT INTO accounts (id, primary_email, created_at) VALUES (?, ?, ?)").bind(id, e, now()).run();
  return { id, primary_email: e, key_hint: null };
}

export function newAddressKey() {
  return `dm_live_${randomToken(24)}`;
}
export function newAccountKey() {
  return `dm_acct_${randomToken(24)}`;
}

/**
 * Self-serve provisioning (POST /v1/addresses): gives `name` to the account, with no expiry.
 * A released name still in the table (custom lifecycles only) is purged first: the new owner starts empty.
 * Returns the address key, shown once.
 */
export async function createAddress<E extends Env>(
  env: E, cfg: Config<E>, accountId: string, rawName: string, mintedBy: "account_key" | null = null,
): Promise<{ address: string; key: string }> {
  const av = await cfg.availability(env, rawName, accountId);
  if (!av.available || av.renewal) throw new HttpError(409, av.reason ?? "unavailable", `${av.name}@${env.DOMAIN} is not available`);
  const row = await env.DB.prepare("SELECT * FROM addresses WHERE name = ?").bind(av.name).first<AddressRow>();
  if (row && cfg.lifecycle.state(row) === "released") await purgeAddress(env, av.name, row);
  const key = newAddressKey();
  await env.DB.prepare(
    "INSERT INTO addresses (name, account_id, key_hash, key_hint, expires_at, quota_bytes, created_at, minted_by) VALUES (?, ?, ?, ?, NULL, ?, ?, ?)",
  ).bind(av.name, accountId, await sha256(key), keyHint(key), Number(env.QUOTA_BYTES), now(), mintedBy).run();
  return { address: `${av.name}@${env.DOMAIN}`, key };
}

/**
 * Deletes a mailbox for good: every stored mail (R2 and D1), its OAuth grants, the address row.
 * The next owner of the name must never see the old one's mail.
 *
 * `expect`: the row as the caller saw it (owner and expiry). The purge happens only if the row is still exactly that,
 * checked inside the same atomic batch, so a name renewed or bought again in the meantime is never wiped.
 *
 * An account whose sign-in email was this very address (an agent bought it with no email) is retired in the same
 * batch: its sign-in email becomes unusable and its pending codes are spent, so the name's next owner never receives
 * that account's sign-in codes. Its other addresses keep working with their keys.
 */
export async function purgeAddress(
  env: Env, name: string, expect?: Pick<AddressRow, "account_id" | "expires_at">,
): Promise<{ purged: boolean; retiredAccountId?: string }> {
  const claimedAt = now();
  const guard = expect
    ? { sql: "EXISTS (SELECT 1 FROM addresses WHERE name = ? AND account_id = ? AND expires_at IS ?)", args: [name, expect.account_id, expect.expires_at] }
    : { sql: "EXISTS (SELECT 1 FROM addresses WHERE name = ?)", args: [name] };
  const own = `${name}@${env.DOMAIN}`;
  const ownAccounts = "account_id IN (SELECT id FROM accounts WHERE primary_email = ?)";
  const results = await env.DB.batch([
    env.DB.prepare(`DELETE FROM messages WHERE address = ? AND ${guard.sql}`).bind(name, ...guard.args),
    env.DB.prepare(`UPDATE oauth_grants SET revoked = 1 WHERE address = ? AND ${guard.sql}`).bind(name, ...guard.args),
    env.DB.prepare(`UPDATE login_codes SET used = 1 WHERE ${ownAccounts} AND ${guard.sql}`).bind(own, ...guard.args),
    env.DB.prepare(`UPDATE accounts SET primary_email = 'released:' || id WHERE primary_email = ? AND ${guard.sql} RETURNING id`).bind(own, ...guard.args),
    // last: every statement above still sees the row
    expect
      ? env.DB.prepare("DELETE FROM addresses WHERE name = ? AND account_id = ? AND expires_at IS ?").bind(name, expect.account_id, expect.expires_at)
      : env.DB.prepare("DELETE FROM addresses WHERE name = ?").bind(name),
  ]);
  const purged = (results[4].meta.changes ?? 0) > 0;
  if (!purged) return { purged };
  // the bodies: only what was stored before the claim (a new owner may already be receiving)
  for (const prefix of [`in/${name}/`, `out/${name}/`]) {
    let cursor: string | undefined;
    do {
      const page = await env.MAIL.list({ prefix, cursor, limit: 1000 });
      const old = page.objects.filter((o) => o.uploaded.getTime() <= claimedAt).map((o) => o.key);
      if (old.length) await env.MAIL.delete(old);
      cursor = page.truncated ? page.cursor : undefined;
    } while (cursor);
  }
  const retired = results[3].results as { id: string }[];
  return { purged, retiredAccountId: retired[0]?.id };
}

/** The account's addresses, active and frozen (a released one is no longer theirs, even before any purge). */
export async function listAddresses<E extends Env>(env: E, cfg: Config<E>, accountId: string): Promise<AddressRow[]> {
  const r = await env.DB.prepare("SELECT * FROM addresses WHERE account_id = ? ORDER BY created_at").bind(accountId).all<AddressRow>();
  return r.results.filter((a) => cfg.lifecycle.state(a) !== "released");
}

/** Ends every session of the account but `keep` (the caller's own token, when it is a session). */
export async function endOtherSessions(env: Env, accountId: string, keep?: string | null): Promise<void> {
  const keepHash = keep?.startsWith("dm_sess_") ? await sha256(keep) : "";
  await env.DB.prepare("DELETE FROM sessions WHERE account_id = ? AND token_hash != ?").bind(accountId, keepHash).run();
}

/**
 * A new account key. The old one stops working, and so does everything it could have handed out:
 * the account's other sessions end (`keepSession`, the caller's own, stays), and the address keys the old
 * account key minted are replaced (returned once, here).
 */
export async function resetAccountKey(env: Env, accountId: string, keepSession?: string | null): Promise<{ key: string; addressKeys: Record<string, string> }> {
  const key = newAccountKey();
  await env.DB.prepare("UPDATE accounts SET key_hash = ?, key_hint = ? WHERE id = ?").bind(await sha256(key), keyHint(key), accountId).run();
  await endOtherSessions(env, accountId, keepSession);
  const minted = await env.DB.prepare("SELECT name FROM addresses WHERE account_id = ? AND minted_by = 'account_key'").bind(accountId).all<{ name: string }>();
  const addressKeys: Record<string, string> = {};
  for (const { name } of minted.results) addressKeys[`${name}@${env.DOMAIN}`] = await rotateAddressKey(env, accountId, name);
  return { key, addressKeys };
}

/** A new key for one address; the account's other sessions end too (a reset is the owner taking back control). */
export async function resetAddressKey(env: Env, accountId: string, name: string, keepSession?: string | null): Promise<string> {
  const key = await rotateAddressKey(env, accountId, name);
  await endOtherSessions(env, accountId, keepSession);
  return key;
}

async function rotateAddressKey(env: Env, accountId: string, name: string): Promise<string> {
  const key = newAddressKey();
  const r = await env.DB.prepare("UPDATE addresses SET key_hash = ?, key_hint = ?, minted_by = NULL WHERE name = ? AND account_id = ?")
    .bind(await sha256(key), keyHint(key), name, accountId).run();
  if (!r.meta.changes) throw new HttpError(404, "not_found", "No such address on this account");
  return key;
}
