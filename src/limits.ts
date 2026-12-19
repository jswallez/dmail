import type { Env } from "./env";
import { HttpError, now } from "./util";

/**
 * Takes one unit of a fixed-window counter, atomically (one statement, so parallel calls never both pass).
 * Returns false once `limit` units were taken in the current window.
 */
export async function take(env: Env, key: string, windowMs: number, limit: number): Promise<boolean> {
  const t = now();
  const start = Math.floor(t / windowMs) * windowMs;
  const row = await env.DB.prepare(
    `INSERT INTO counters (key, n, expires_at) VALUES (?, 1, ?)
     ON CONFLICT(key) DO UPDATE SET n = n + 1 WHERE n < ?
     RETURNING n`,
  ).bind(`${key}:${start}`, start + windowMs, limit).first<{ n: number }>();
  // now and then, sweep the windows that are over
  if (Math.random() < 0.01) await env.DB.prepare("DELETE FROM counters WHERE expires_at < ?").bind(t).run();
  return !!row;
}

/** Gives back a unit taken by `take` in the current window (the work it guarded did not happen). */
export async function giveBack(env: Env, key: string, windowMs: number): Promise<void> {
  const start = Math.floor(now() / windowMs) * windowMs;
  await env.DB.prepare("UPDATE counters SET n = MAX(0, n - 1) WHERE key = ?").bind(`${key}:${start}`).run();
}

/** `take`, or a 429. */
export async function limit(env: Env, key: string, windowMs: number, max: number, message = "Too many requests, try again later"): Promise<void> {
  if (!(await take(env, key, windowMs, max))) throw new HttpError(429, "rate_limited", message);
}

/**
 * The client's IP as Cloudflare saw it. null outside Cloudflare (tests, local scripts): per-client limits are then skipped,
 * the per-account ones still hold.
 */
export function clientIp(req: Request): string | null {
  return req.headers.get("cf-connecting-ip");
}

/** A per-client limit: no-op when the client IP is unknown. */
export async function limitClient(env: Env, req: Request, what: string, windowMs: number, max: number): Promise<void> {
  const ip = clientIp(req);
  if (ip) await limit(env, `${what}:ip:${ip}`, windowMs, max);
}

export const HOUR = 3600_000;
export const DAY = 86400_000;
