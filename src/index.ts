import type { Env } from "./env";
import type { Config, DmailOptions, Lifecycle } from "./config";
import { route } from "./api";
import { receive } from "./inbound";
import { defaultLifecycle } from "./lifecycle";
import { coreAvailability } from "./names";
import { HttpError, emailList, error } from "./util";

/** Fills in every default: the engine's functions take the result as `cfg`. */
/** Closed by default: an empty ALLOWED_EMAILS lets nobody sign up, "*" opens sign-up to anyone. */
function selfHostAllowlist(raw: string | undefined): string[] | null {
  return (raw ?? "").trim() === "*" ? null : emailList(raw) ?? [];
}

export function resolveConfig<E extends Env>(options: DmailOptions<E> = {}): Config<E> {
  const lifecycle: Lifecycle = { ...defaultLifecycle, ...options.lifecycle };
  return {
    selfServeAddresses: options.selfServeAddresses ?? true,
    lifecycle,
    availability: options.availability ?? ((env, raw, forAccount) => coreAvailability(env, lifecycle, raw, forAccount)),
    signInAllowlist: options.signInAllowlist ?? ((env) => selfHostAllowlist(env.ALLOWED_EMAILS)),
    closedMessage: options.closedMessage ?? "Sign-up is closed on this server",
    forwardTo: options.forwardTo ?? (() => null),
    routes: options.routes,
    scheduled: options.scheduled,
  };
}

/**
 * The Worker: REST API + MCP + OAuth (fetch), inbound mail (email), cron work (scheduled).
 * With no options it is the self-hosted engine: a signed-in account creates addresses freely, they never expire.
 * A product plugs its billing, lifecycle and routes in through `options`.
 */
export function createDmail<E extends Env = Env>(options: DmailOptions<E> = {}) {
  const cfg = resolveConfig(options);
  const worker = {
    async fetch(req: Request, env: E): Promise<Response> {
      // www.<domain> → the bare domain, path and query kept
      const u = new URL(req.url);
      if (u.hostname === `www.${env.DOMAIN}`) {
        u.hostname = env.DOMAIN;
        return Response.redirect(u.toString(), 301);
      }
      try {
        return await route(env, cfg, req);
      } catch (e) {
        if (e instanceof HttpError) return error(e.status, e.code, e.message);
        console.error(e);
        return error(500, "internal", "Something broke on our side");
      }
    },

    async email(message: ForwardableEmailMessage, env: E): Promise<void> {
      await receive(env, cfg, message);
    },

    async scheduled(controller: ScheduledController, env: E, ctx?: ExecutionContext): Promise<void> {
      await cfg.scheduled?.(controller, env, ctx);
    },
  } satisfies ExportedHandler<E>;
  return worker;
}

export type { Env, OutgoingMail } from "./env";
export type { AddressRow, AddressState, Availability, Config, DmailOptions, Lifecycle, RouteContext } from "./config";
export type { Account } from "./accounts";
export type { Caller } from "./auth";
export type { InboundMail } from "./inbound";
export type { MessageRow, SendInput } from "./messages";
export { route, need, body } from "./api";
export { receive, snippetOf } from "./inbound";
export { handleMcp } from "./mcp";
export { handleOAuth, issuer, resourceMetadataUrl } from "./oauth";
export { authenticate, bearer, hiddenSender, requestCode, resolveMailbox, signOut, verifyCode } from "./auth";
export { DAY, HOUR, clientIp, giveBack, limit, limitClient, take } from "./limits";
export {
  createAddress, endOtherSessions, findAccountByEmail, findAccountByIdentifier, getOrCreateAccount, listAddresses,
  newAccountKey, newAddressKey, purgeAddress, resetAccountKey, resetAddressKey,
} from "./accounts";
export { deleteMessage, exportMailbox, listMessages, rawMessage, readMessage, releaseBytes, reserveBytes, sendMessage } from "./messages";
export { memoryOutbox, sendMail } from "./mailer";
export { NAME_RE, coreAvailability, localPart, normalizeName, validName } from "./names";
export { defaultLifecycle, foreverState } from "./lifecycle";
export {
  HttpError, b64url, emailList, error, hmacHex, isEmail, json, keyHint, maskEmail, newId, now, randomToken, safeEqual, sha256, sixDigits,
} from "./util";
