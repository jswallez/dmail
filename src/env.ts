/** The Worker's bindings and vars the engine reads. A product built on top extends it with its own. */
export interface Env {
  DB: D1Database;
  MAIL: R2Bucket;
  /** The mail domain, e.g. "example.com": addresses are <name>@DOMAIN. */
  DOMAIN: string;
  /** Sender of the sign-in codes, e.g. "no-reply@example.com". */
  CODE_FROM: string;
  QUOTA_BYTES: string;
  SEND_PER_DAY: string;
  MAX_MESSAGE_BYTES: string;
  /** "cloudflare" sends through the EMAIL binding; anything else keeps mail in memory (dev, tests). */
  MAILER: string;
  /** Comma-separated primary emails allowed to sign up and sign in; empty = open to anyone. */
  ALLOWED_EMAILS?: string;
  /** Cloudflare Email Sending binding. */
  EMAIL?: { send(msg: OutgoingMail): Promise<{ messageId: string }> };
  /** Public base URL (OAuth issuer, links). Defaults to https://DOMAIN. */
  SITE_URL?: string;
  /** "1" only in local dev: visible sign-in codes, simulated inbound mail. */
  DEV?: string;
  /** Static assets, when the Worker also serves a site. */
  ASSETS?: Fetcher;
}

export interface OutgoingMail {
  from: string;
  to: string | string[];
  subject: string;
  text?: string;
  html?: string;
  replyTo?: string;
  headers?: Record<string, string>;
}
