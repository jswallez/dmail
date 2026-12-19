import { env } from "cloudflare:test";
import worker from "../src/worker";
import { createAddress, getOrCreateAccount, memoryOutbox, resolveConfig, type InboundMail } from "../src/index";

export { env, memoryOutbox };

let n = 0;
/** Fresh, unique names so tests do not step on each other. */
export const uniq = (p = "agent") => `${p}${Date.now().toString(36)}${(n++).toString(36)}`;

export async function call(path: string, init: RequestInit & { key?: string; host?: string; json?: unknown } = {}, e = env) {
  const headers = new Headers(init.headers);
  if (init.key) headers.set("authorization", `Bearer ${init.key}`);
  let body = init.body;
  if (init.json !== undefined) { headers.set("content-type", "application/json"); body = JSON.stringify(init.json); }
  const req = new Request(`https://${init.host ?? "api.example.com"}${path}`, { ...init, headers, body });
  const res = await worker.fetch(req, e);
  const text = await res.text();
  let data: any = text;
  try { data = JSON.parse(text); } catch {}
  return { status: res.status, data, headers: res.headers };
}

export function rawEmail(o: { from?: string; to: string; subject?: string; text?: string; messageId?: string }) {
  return [
    `From: ${o.from ?? "Alice <alice@example.com>"}`,
    `To: ${o.to}`,
    `Subject: ${o.subject ?? "Hello"}`,
    `Message-ID: ${o.messageId ?? `<${uniq("m")}@example.com>`}`,
    "Date: Thu, 17 Dec 2026 10:00:00 +0000",
    "Content-Type: text/plain; charset=utf-8",
    "",
    o.text ?? "Hi agent, this is a test.",
  ].join("\r\n");
}

export function inbound(raw: string, to: string) {
  const bytes = new TextEncoder().encode(raw);
  const out = { rejected: null as string | null, forwardedTo: null as string | null };
  const msg: InboundMail = {
    from: "alice@example.com",
    to,
    raw: new Response(bytes).body!,
    rawSize: bytes.byteLength,
    setReject: (r) => { out.rejected = r; },
    forward: async (t) => { out.forwardedTo = t; },
  };
  return { msg, out };
}

export async function deliver(to: string, o: Partial<Parameters<typeof rawEmail>[0]> = {}) {
  const { msg, out } = inbound(rawEmail({ ...o, to }), to);
  await worker.email!(msg as unknown as ForwardableEmailMessage, env);
  return out;
}

/** An account (created if needed) gets one more address, directly (no HTTP). */
export async function provisionAddress(e: typeof env, email: string, name: string) {
  const account = await getOrCreateAccount(e, email);
  const r = await createAddress(e, resolveConfig(), account.id, name);
  return { ...r, account };
}

export async function newMailbox(email = `${uniq("owner")}@example.org`, name = uniq()) {
  const r = await provisionAddress(env, email, name);
  return { ...r, name, email, accountId: r.account.id };
}

/** Signs in through the real code flow (an existing account) and returns a session token. */
export async function signIn(identifier: string) {
  memoryOutbox.length = 0;
  const r = await call("/v1/auth/code", { method: "POST", json: { identifier } });
  const mail = memoryOutbox.at(-1)!;
  const code = mail.subject.slice(0, 6);
  const v = await call("/v1/auth/verify", { method: "POST", json: { identifier, code } });
  return { token: v.data.token as string, sentTo: mail.to, masked: r.data.to };
}

/** Signs up: /v1/auth/start creates the account and sends the code; returns a session token. */
export async function signUp(email: string) {
  memoryOutbox.length = 0;
  const start = await call("/v1/auth/start", { method: "POST", json: { email } });
  if (start.status !== 200) throw new Error(`auth/start ${start.status} ${JSON.stringify(start.data)}`);
  const code = memoryOutbox.at(-1)!.subject.slice(0, 6);
  const v = await call("/v1/auth/verify", { method: "POST", json: { identifier: email, code } });
  return v.data.token as string;
}
