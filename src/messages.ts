import PostalMime from "postal-mime";
import type { Env } from "./env";
import type { AddressRow, Config } from "./config";
import { sendMail } from "./mailer";
import { HttpError, isEmail, newId, now } from "./util";
import { DAY, giveBack, take } from "./limits";
import { snippetOf } from "./inbound";

export type MessageRow = {
  id: string; address: string; direction: "in" | "out"; from_addr: string; to_addr: string;
  subject: string; snippet: string; size: number; r2_key: string; read: number; created_at: number;
};

const publicRow = (env: Env, m: MessageRow) => ({
  id: m.id,
  mailbox: `${m.address}@${env.DOMAIN}`,
  direction: m.direction,
  from: m.from_addr,
  to: m.to_addr,
  subject: m.subject,
  snippet: m.snippet,
  size: m.size,
  read: !!m.read,
  date: new Date(m.created_at).toISOString(),
});

/**
 * `hide`: a sender whose received mails the caller must not see (the sign-in codes, for an OAuth connector).
 * Each read below filters on it, so a hidden mail is "not found" for that caller.
 */
const HIDE = "NOT (direction = 'in' AND lower(from_addr) = ?)";
const hideArg = (hide?: string | null) => hide ?? "\u0000";

export async function listMessages(env: Env, mailbox: string, opts: { limit?: number; before?: number; unread?: boolean; direction?: string } = {}, hide?: string | null) {
  const limit = Math.min(Math.max(opts.limit ?? 20, 1), 100);
  const clauses = ["address = ?", HIDE];
  const args: unknown[] = [mailbox, hideArg(hide)];
  if (opts.before) { clauses.push("created_at < ?"); args.push(opts.before); }
  if (opts.unread) clauses.push("read = 0 AND direction = 'in'");
  if (opts.direction === "in" || opts.direction === "out") { clauses.push("direction = ?"); args.push(opts.direction); }
  const r = await env.DB.prepare(`SELECT * FROM messages WHERE ${clauses.join(" AND ")} ORDER BY created_at DESC LIMIT ?`)
    .bind(...args, limit + 1).all<MessageRow>();
  const rows = r.results.slice(0, limit);
  return {
    messages: rows.map((m) => publicRow(env, m)),
    next_before: r.results.length > limit ? rows[rows.length - 1].created_at : null,
  };
}

async function getRow(env: Env, mailbox: string, id: string, hide?: string | null): Promise<MessageRow> {
  const m = await env.DB.prepare(`SELECT * FROM messages WHERE id = ? AND address = ? AND ${HIDE}`).bind(id, mailbox, hideArg(hide)).first<MessageRow>();
  if (!m) throw new HttpError(404, "not_found", "No such message");
  return m;
}

export async function readMessage(env: Env, mailbox: string, id: string, hide?: string | null) {
  const m = await getRow(env, mailbox, id, hide);
  const obj = await env.MAIL.get(m.r2_key);
  if (!obj) throw new HttpError(410, "gone", "Message body missing");
  const parsed = await PostalMime.parse(await obj.arrayBuffer());
  if (!m.read) await env.DB.prepare("UPDATE messages SET read = 1 WHERE id = ?").bind(id).run();
  return {
    ...publicRow(env, { ...m, read: 1 }),
    cc: (parsed.cc ?? []).map((a) => a.address),
    reply_to: (parsed.replyTo ?? []).map((a) => a.address),
    message_id: parsed.messageId ?? null,
    text: parsed.text ?? null,
    html: parsed.html ?? null,
    attachments: (parsed.attachments ?? []).map((a) => ({ filename: a.filename, mime_type: a.mimeType, size: typeof a.content === "string" ? a.content.length : a.content.byteLength })),
  };
}

export async function rawMessage(env: Env, mailbox: string, id: string, hide?: string | null): Promise<Response> {
  const m = await getRow(env, mailbox, id, hide);
  const obj = await env.MAIL.get(m.r2_key);
  if (!obj) throw new HttpError(410, "gone", "Message body missing");
  return new Response(obj.body, { headers: { "content-type": "message/rfc822" } });
}

export async function deleteMessage(env: Env, mailbox: string, id: string, hide?: string | null): Promise<void> {
  // the row is deleted first and only the request that deleted it gives its bytes back (parallel deletes count once)
  const m = await env.DB.prepare(`DELETE FROM messages WHERE id = ? AND address = ? AND ${HIDE} RETURNING size, r2_key`)
    .bind(id, mailbox, hideArg(hide)).first<{ size: number; r2_key: string }>();
  if (!m) throw new HttpError(404, "not_found", "No such message");
  await env.DB.prepare("UPDATE addresses SET used_bytes = MAX(0, used_bytes - ?) WHERE name = ?").bind(m.size, mailbox).run();
  await env.MAIL.delete(m.r2_key);
}

/** Takes `bytes` of the mailbox's quota, atomically; false when it would go past it. */
export async function reserveBytes(env: Env, mailbox: string, bytes: number): Promise<boolean> {
  const r = await env.DB.prepare("UPDATE addresses SET used_bytes = used_bytes + ? WHERE name = ? AND used_bytes + ? <= quota_bytes")
    .bind(bytes, mailbox, bytes).run();
  return r.meta.changes > 0;
}

export async function releaseBytes(env: Env, mailbox: string, bytes: number): Promise<void> {
  await env.DB.prepare("UPDATE addresses SET used_bytes = MAX(0, used_bytes - ?) WHERE name = ?").bind(bytes, mailbox).run();
}

export type SendInput = { to: string | string[]; subject: string; text?: string; html?: string; reply_to_id?: string };

export async function sendMessage<E extends Env>(env: E, cfg: Config<E>, mailbox: string, input: SendInput, hide?: string | null) {
  const to = (Array.isArray(input.to) ? input.to : [input.to]).map((s) => String(s).trim());
  if (!to.length || to.length > 10 || !to.every(isEmail)) throw new HttpError(400, "bad_to", "1 to 10 valid recipients");
  if (!input.subject && !input.reply_to_id) throw new HttpError(400, "bad_subject", "subject is required");
  if (!input.text && !input.html) throw new HttpError(400, "empty", "text or html is required");
  const box = await env.DB.prepare("SELECT * FROM addresses WHERE name = ?").bind(mailbox).first<AddressRow>();
  const state = box ? cfg.lifecycle.state(box) : "released";
  if (state === "released") throw new HttpError(410, "released", "This address was released");
  if (state === "frozen") throw new HttpError(402, "frozen", `This address is frozen: renew it on ${env.DOMAIN} to wake it`);

  let subject = input.subject;
  const headers: Record<string, string> = {};
  if (input.reply_to_id) {
    const orig = await readMessage(env, mailbox, input.reply_to_id, hide);
    subject ||= /^re:/i.test(orig.subject) ? orig.subject : `Re: ${orig.subject}`;
    if (orig.message_id) { headers["In-Reply-To"] = orig.message_id; headers["References"] = orig.message_id; }
  }
  const from = `${mailbox}@${env.DOMAIN}`;
  const id = newId("msg");
  const key = `out/${mailbox}/${id}.eml`;
  const copy = (messageId: string) => new TextEncoder().encode([
    `From: ${from}`, `To: ${to.join(", ")}`, `Subject: ${subject}`, `Date: ${new Date().toUTCString()}`, ...(messageId ? [`Message-ID: ${messageId}`] : []),
    ...Object.entries(headers).map(([k, v]) => `${k}: ${v}`), "Content-Type: text/plain; charset=utf-8", "", input.text ?? input.html ?? ""].join("\r\n"));

  // the daily limit and the copy's room in the quota are both taken before the mail leaves, atomically:
  // parallel sends cannot pass them, and deleting sent copies gives neither back
  const RESERVE_PAD = 1024; // room for the Message-ID, not known yet
  const reserved = copy("").byteLength + RESERVE_PAD;
  if (!(await take(env, `send:${mailbox}`, DAY, Number(env.SEND_PER_DAY)))) {
    throw new HttpError(429, "send_limit", `Daily limit of ${env.SEND_PER_DAY} mails reached`);
  }
  if (!(await reserveBytes(env, mailbox, reserved))) {
    await giveBack(env, `send:${mailbox}`, DAY);
    throw new HttpError(507, "mailbox_full", "Mailbox full: delete some mails to send again");
  }
  let messageId: string;
  try {
    messageId = await sendMail(env, { from, to, subject, text: input.text, html: input.html, headers: Object.keys(headers).length ? headers : undefined });
  } catch (e) {
    await giveBack(env, `send:${mailbox}`, DAY);
    await releaseBytes(env, mailbox, reserved);
    throw e;
  }

  // keep a copy, as an .eml-like record, so the agent can see what it sent
  const bytes = copy(messageId);
  await env.MAIL.put(key, bytes);
  await env.DB.batch([
    env.DB.prepare("INSERT INTO messages (id, address, direction, from_addr, to_addr, subject, snippet, size, r2_key, read, created_at, message_id) VALUES (?, ?, 'out', ?, ?, ?, ?, ?, ?, 1, ?, ?)")
      .bind(id, mailbox, from, to.join(", "), subject, snippetOf(input.text ?? input.html?.replace(/<[^>]+>/g, " ")), bytes.byteLength, key, now(), messageId || null),
    // the reservation becomes the copy's real size
    env.DB.prepare("UPDATE addresses SET used_bytes = MAX(0, used_bytes + ? - ?) WHERE name = ?").bind(bytes.byteLength, reserved, mailbox),
  ]);
  return { id, from, to, subject, message_id: messageId || null };
}

/** Every mail of the mailbox, oldest first, as one mbox file (what Gmail, Apple Mail and Thunderbird import). */
export function exportMailbox(env: Env, mailbox: string, hide?: string | null): Response {
  const enc = new TextEncoder();
  const { readable, writable } = new TransformStream<Uint8Array, Uint8Array>();
  (async () => {
    const w = writable.getWriter();
    try {
      let after = -1, afterId = "";
      for (;;) {
        const { results } = await env.DB.prepare(
          `SELECT id, r2_key, from_addr, created_at FROM messages WHERE address = ? AND ${HIDE} AND (created_at > ? OR (created_at = ? AND id > ?)) ORDER BY created_at, id LIMIT 100`,
        ).bind(mailbox, hideArg(hide), after, after, afterId).all<{ id: string; r2_key: string; from_addr: string; created_at: number }>();
        if (!results.length) break;
        for (const m of results) {
          after = m.created_at; afterId = m.id;
          const obj = await env.MAIL.get(m.r2_key);
          if (!obj) continue;
          const raw = (await obj.text()).replace(/\r\n/g, "\n").replace(/^(>*From )/gm, ">$1");
          const sender = (m.from_addr.match(/<([^>]+)>/)?.[1] ?? m.from_addr).trim() || "unknown";
          await w.write(enc.encode(`From ${sender} ${new Date(m.created_at).toUTCString()}\n${raw}${raw.endsWith("\n") ? "" : "\n"}\n`));
        }
      }
    } finally { await w.close(); }
  })();
  return new Response(readable, {
    headers: { "content-type": "application/mbox", "content-disposition": `attachment; filename="${mailbox}@${env.DOMAIN}.mbox"` },
  });
}
