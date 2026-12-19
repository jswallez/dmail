import PostalMime from "postal-mime";
import type { Env } from "./env";
import type { AddressRow, Config } from "./config";
import { localPart } from "./names";
import { newId, now } from "./util";

/** What the email() handler needs from a ForwardableEmailMessage (kept small so tests can build one). */
export interface InboundMail {
  from: string;
  to: string;
  raw: ReadableStream<Uint8Array>;
  rawSize: number;
  setReject(reason: string): void;
  forward(to: string, headers?: Headers): Promise<unknown>;
}

export function snippetOf(text: string | undefined): string {
  return (text ?? "").replace(/\s+/g, " ").trim().slice(0, 200);
}

export async function receive<E extends Env>(env: E, cfg: Config<E>, mail: InboundMail): Promise<{ stored?: string; forwarded?: string; rejected?: string }> {
  const name = localPart(mail.to, env.DOMAIN);
  if (!name) {
    mail.setReject(`Not a ${env.DOMAIN} address`);
    return { rejected: "domain" };
  }
  const fwd = cfg.forwardTo(env, name);
  if (fwd) {
    // a forwarded address: forwarded first so no mail is ever lost, then kept in Dmail too if it is a mailbox that may take it
    await mail.forward(fwd);
    const box = await env.DB.prepare("SELECT * FROM addresses WHERE name = ?").bind(name).first<AddressRow>();
    if (!box || cfg.lifecycle.state(box) !== "active" || mail.rawSize > Number(env.MAX_MESSAGE_BYTES)) return { forwarded: fwd };
    try {
      const kept = await store(env, mail, name);
      return { forwarded: fwd, ...kept };
    } catch (e) {
      if (!(e instanceof Full)) console.error("forwarded but not stored", e);
      return { forwarded: fwd };
    }
  }
  if (mail.rawSize > Number(env.MAX_MESSAGE_BYTES)) {
    mail.setReject("Message too large");
    return { rejected: "too_large" };
  }
  const box = await env.DB.prepare("SELECT * FROM addresses WHERE name = ?").bind(name).first<AddressRow>();
  const state = box ? cfg.lifecycle.state(box) : "released";
  if (!box || state === "released") {
    mail.setReject("No such mailbox");
    return { rejected: "unknown" };
  }
  if (state === "frozen") {
    // kept for its owner, but asleep: the sender learns it bounced, nothing is stored
    mail.setReject("Mailbox inactive");
    return { rejected: "frozen" };
  }
  try {
    return await store(env, mail, name);
  } catch (e) {
    if (!(e instanceof Full)) throw e;
    mail.setReject("Mailbox full");
    return { rejected: "full" };
  }
}

class Full extends Error {}

async function store(env: Env, mail: InboundMail, name: string): Promise<{ stored: string }> {
  const raw = new Uint8Array(await new Response(mail.raw).arrayBuffer());
  if (raw.byteLength > Number(env.MAX_MESSAGE_BYTES)) throw new Full();
  // the room is taken before anything is written, in one statement: parallel deliveries cannot all fit
  const room = await env.DB.prepare("UPDATE addresses SET used_bytes = used_bytes + ? WHERE name = ? AND used_bytes + ? <= quota_bytes")
    .bind(raw.byteLength, name, raw.byteLength).run();
  if (!room.meta.changes) throw new Full();
  try {
    const parsed = await PostalMime.parse(raw);
    const id = newId("msg");
    const key = `in/${name}/${id}.eml`;
    await env.MAIL.put(key, raw, { httpMetadata: { contentType: "message/rfc822" } });
    await env.DB.prepare(
      "INSERT INTO messages (id, address, direction, from_addr, to_addr, subject, snippet, size, r2_key, message_id, created_at) VALUES (?, ?, 'in', ?, ?, ?, ?, ?, ?, ?, ?)",
    ).bind(id, name, parsed.from?.address ?? mail.from, mail.to.toLowerCase(), parsed.subject ?? "", snippetOf(parsed.text), raw.byteLength, key, parsed.messageId ?? null, now()).run();
    return { stored: id };
  } catch (e) {
    await env.DB.prepare("UPDATE addresses SET used_bytes = MAX(0, used_bytes - ?) WHERE name = ?").bind(raw.byteLength, name).run();
    throw e;
  }
}
