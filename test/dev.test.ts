import { env } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import { call, provisionAddress, uniq } from "./helpers";

describe("dev endpoints", () => {
  it("are closed unless DEV=1", async () => {
    (env as any).DEV = "0";
    expect((await call("/v1/dev", { method: "GET" })).data.dev).toBe(false);
    expect((await call("/v1/dev/buy", { method: "POST", json: { name: uniq(), email: "a@b.co" } })).status).toBe(404);
    delete (env as any).DEV;
  });
  it("visible code and simulated inbound work with DEV=1", async () => {
    (env as any).DEV = "1";
    try {
      const name = uniq();
      await provisionAddress(env, `${uniq("o")}@example.org`, name);
      const code = await call("/v1/auth/code", { method: "POST", json: { identifier: `${name}@example.com` } });
      expect(code.data.dev_code).toMatch(/^\d{6}$/);
      const verify = await call("/v1/auth/verify", { method: "POST", json: { identifier: `${name}@example.com`, code: code.data.dev_code } });
      expect(verify.data.token).toMatch(/^dm_sess_/);
      const mail = await call("/v1/dev/inbound", { method: "POST", json: { to: `${name}@example.com`, subject: "Yo" } });
      expect(mail.data.stored).toBeTruthy();
    } finally { delete (env as any).DEV; }
  });
  it("auth/start opens an account for a new email and sends it a code", async () => {
    (env as any).DEV = "1";
    try {
      const email = `${uniq("n")}@example.org`;
      expect((await call("/v1/auth/start", { method: "POST", json: { email: "nope" } })).status).toBe(400);
      const r = await call("/v1/auth/start", { method: "POST", json: { email } });
      expect(r.data.dev_code).toMatch(/^\d{6}$/);
      const v = await call("/v1/auth/verify", { method: "POST", json: { identifier: email, code: r.data.dev_code } });
      expect(v.data.token).toMatch(/^dm_sess_/);
    } finally { delete (env as any).DEV; }
  });
});
