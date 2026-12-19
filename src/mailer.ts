import type { Env, OutgoingMail } from "./env";
import { newId } from "./util";

/** Mails "sent" while MAILER=memory (dev and tests). */
export const memoryOutbox: OutgoingMail[] = [];

/** Sends one mail and returns its Message-ID. MAILER=cloudflare goes out through the Email Sending binding. */
export async function sendMail(env: Env, mail: OutgoingMail): Promise<string> {
  if (env.MAILER === "cloudflare") {
    if (!env.EMAIL) throw new Error("MAILER=cloudflare but no EMAIL binding");
    const r = await env.EMAIL.send(mail);
    return r?.messageId ?? "";
  }
  memoryOutbox.push(mail);
  return `<${newId("dev")}@${env.DOMAIN}>`;
}
