import type { Env } from "./env";
import type { Caller } from "./auth";

/**
 * Lifecycle of an address, derived from its row (never stored):
 * - active: receives and sends;
 * - frozen: kept for its owner (mail readable, export works) but inbound mail bounces and sending is refused;
 * - released: no longer its owner's (keys stop working, the name may be taken again).
 */
export type AddressState = "active" | "frozen" | "released";

/** A row of `addresses`, with whatever extra columns a product adds. */
export type AddressRow = {
  name: string;
  account_id: string;
  expires_at: number | null;
  used_bytes: number;
  quota_bytes: number;
  key_hint: string;
  [column: string]: unknown;
};

export interface Lifecycle {
  /** The state of an address row at `at` (default: now). */
  state(a: Pick<AddressRow, "expires_at"> & Record<string, unknown>, at?: number): AddressState;
  /** Per-address fields shown in GET /v1/account, after address, key, used_bytes and quota_bytes. */
  describe(a: AddressRow): Record<string, unknown>;
}

/** `renewal`: the name is the caller's own and paying extends it (products with billing only). */
export type Availability = { name: string; available: boolean; reason?: "invalid" | "taken" | "reserved" | "yours"; renewal?: true };

export interface RouteContext {
  url: URL;
  /** Path without trailing slashes ("/" for the root). */
  path: string;
  /** The authenticated caller, or a 401 (403 when `sessionOnly` and the caller is a key). */
  need(sessionOnly?: boolean): Promise<Caller>;
}

export interface DmailOptions<E extends Env = Env> {
  /**
   * Billing / provisioning. true (default): a signed-in account creates addresses itself with POST /v1/addresses.
   * false: that route does not exist, addresses are provisioned elsewhere (after a payment, by an admin script...).
   */
  selfServeAddresses?: boolean;
  /** Default: addresses never expire (expires_at NULL); one given an expiry date is frozen past it, never released. */
  lifecycle?: Partial<Lifecycle>;
  /** Is a name free? Backs GET /v1/availability and POST /v1/addresses. Default: valid, not reserved, not taken. */
  availability?: (env: E, raw: string, forAccount?: string) => Promise<Availability>;
  /** Primary emails allowed to sign up and sign in; null = everyone, [] = nobody. Default: the ALLOWED_EMAILS var ("" = nobody, "*" = everyone). */
  signInAllowlist?: (env: E) => string[] | null;
  /** Message of the 403 a sign-up outside the allowlist gets. */
  closedMessage?: string;
  /** Inbound mail for `name` also goes to this verified destination (and is still stored when `name` is a mailbox). */
  forwardTo?: (env: E, name: string) => string | null | undefined;
  /** Extra routes, tried before the engine's own. Return null to fall through. */
  routes?: (env: E, req: Request, ctx: RouteContext) => Promise<Response | null | undefined> | Response | null | undefined;
  /** Cron trigger work (the engine itself has none). */
  scheduled?: (controller: ScheduledController, env: E, ctx?: ExecutionContext) => Promise<void> | void;
}

/** Options with every default filled in: what the engine's functions take as `cfg`. */
export interface Config<E extends Env = Env> {
  selfServeAddresses: boolean;
  lifecycle: Lifecycle;
  availability: (env: E, raw: string, forAccount?: string) => Promise<Availability>;
  signInAllowlist: (env: E) => string[] | null;
  closedMessage: string;
  forwardTo: (env: E, name: string) => string | null | undefined;
  routes?: DmailOptions<E>["routes"];
  scheduled?: DmailOptions<E>["scheduled"];
}
