import type { Env } from "./env";
import type { Availability, Lifecycle } from "./config";

/** 1 to 32 chars, lowercase letters, digits, dots, dashes, underscores; starts and ends alphanumeric. */
export const NAME_RE = /^[a-z0-9](?:[a-z0-9._-]{0,30}[a-z0-9])?$/;

export function normalizeName(input: string): string {
  return input.trim().toLowerCase().replace(/@.*$/, "");
}

/** A name with a valid shape (no two separators in a row). */
export const validName = (name: string) => NAME_RE.test(name) && !/[._-]{2}/.test(name);

/** Local part of an address of `domain` without +tag, or null for another domain. */
export function localPart(address: string, domain: string): string | null {
  const m = address.trim().toLowerCase().match(/^([^@]+)@(.+)$/);
  if (!m || m[2] !== domain) return null;
  return m[1].split("+")[0];
}

/**
 * The engine's availability: a valid name, not in `reserved`, not held by a live (non released) address.
 * `forAccount`: the account's own address answers "yours".
 */
export async function coreAvailability(env: Env, lifecycle: Lifecycle, raw: string, forAccount?: string): Promise<Availability> {
  const name = normalizeName(raw);
  if (!validName(name)) return { name, available: false, reason: "invalid" };
  const row = await env.DB.prepare("SELECT * FROM addresses WHERE name = ?").bind(name).first<{ account_id: string; expires_at: number | null }>();
  if (row && lifecycle.state(row) !== "released") {
    return { name, available: false, reason: forAccount && row.account_id === forAccount ? "yours" : "taken" };
  }
  const reserved = await env.DB.prepare("SELECT 1 FROM reserved WHERE name = ?").bind(name).first();
  if (reserved) return { name, available: false, reason: "reserved" };
  return { name, available: true };
}
