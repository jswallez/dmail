import { describe, expect, it } from "vitest";
import { call, deliver, env, memoryOutbox, newMailbox, signIn, signUp, uniq } from "./helpers";

const rpc = (key: string | undefined, method: string, params?: unknown, id: unknown = 1) =>
  call("/", { method: "POST", host: "mcp.example.com", key, json: { jsonrpc: "2.0", id, method, params } });

describe("self-host: sign up, create an address, use it", () => {
  it("signs in by code, creates an address, receives, lists, reads and sends", async () => {
    const email = `${uniq("dev")}@example.org`;
    const token = await signUp(email);
    expect(token).toBeTruthy();

    const name = uniq("bot");
    const created = await call("/v1/addresses", { method: "POST", key: token, json: { name } });
    expect(created.status).toBe(201);
    expect(created.data.address).toBe(`${name}@example.com`);
    const key = created.data.key as string;
    expect(key).toMatch(/^dm_/);

    const account = await call("/v1/account", { key: token });
    expect(account.data.email).toBe(email);
    expect(account.data.addresses[0]).toMatchObject({ address: `${name}@example.com`, active: true, state: "active", expires: null });

    const out = await deliver(`${name}@example.com`, { subject: "Ping", text: "Are you there?" });
    expect(out.rejected).toBeNull();

    const list = await call("/v1/messages", { key });
    expect(list.status).toBe(200);
    expect(list.data.messages).toHaveLength(1);
    const id = list.data.messages[0].id;
    const read = await call(`/v1/messages/${id}`, { key });
    expect(read.data.text.trim()).toBe("Are you there?");

    memoryOutbox.length = 0;
    const sent = await call("/v1/messages", { method: "POST", key, json: { to: "alice@example.org", subject: "Pong", text: "Yes" } });
    expect(sent.status).toBe(201);
    expect(memoryOutbox[0]).toMatchObject({ from: `${name}@example.com`, subject: "Pong" });
    const outbox = await call("/v1/messages?direction=out", { key });
    expect(outbox.data.messages).toHaveLength(1);
  });

  it("an address never expires by default", async () => {
    const box = await newMailbox();
    const row = await env.DB.prepare("SELECT expires_at FROM addresses WHERE name = ?").bind(box.name).first<{ expires_at: number | null }>();
    expect(row!.expires_at).toBeNull();
  });

  it("an account key creates addresses too, an address key cannot", async () => {
    const box = await newMailbox();
    const { token } = await signIn(box.email);
    const acct = await call("/v1/account/key", { method: "POST", key: token });
    const byAccount = await call("/v1/addresses", { method: "POST", key: acct.data.key, json: { name: uniq("two") } });
    expect(byAccount.status).toBe(201);
    const byAddress = await call("/v1/addresses", { method: "POST", key: box.key, json: { name: uniq("three") } });
    expect(byAddress.status).toBe(403);
    expect(byAddress.data.error.code ?? byAddress.data.code).toBe("account_required");
  });

  it("refuses taken, reserved and invalid names", async () => {
    const box = await newMailbox();
    const token = await signUp(`${uniq("other")}@example.org`);
    for (const name of [box.name, "postmaster", "a..b"]) {
      const r = await call("/v1/addresses", { method: "POST", key: token, json: { name } });
      expect(r.status).toBe(409);
    }
    const av = await call(`/v1/availability?name=${box.name}`);
    expect(av.data).toMatchObject({ available: false, reason: "taken" });
  });

  it("needs a key to create an address", async () => {
    const r = await call("/v1/addresses", { method: "POST", json: { name: uniq() } });
    expect(r.status).toBe(401);
  });

  it("bounces mail to an unknown name or another domain", async () => {
    expect((await deliver(`${uniq("nobody")}@example.com`)).rejected).toBeTruthy();
    expect((await deliver(`${uniq()}@elsewhere.org`)).rejected).toBeTruthy();
  });

  it("exposes no billing routes", async () => {
    expect((await call("/v1/checkout", { method: "POST", json: { name: "x" } })).status).toBe(404);
    expect((await call("/stripe/webhook", { method: "POST", body: "{}" })).status).toBe(404);
    expect((await call("/v1/agents/addresses", { method: "POST", json: { name: "x" } })).status).toBe(404);
  });
});

describe("self-host: ALLOWED_EMAILS", () => {
  it("only lets listed emails sign up and create addresses", async () => {
    const allowed = `${uniq("me")}@example.org`;
    const e = { ...env, ALLOWED_EMAILS: allowed };
    const no = await call("/v1/auth/start", { method: "POST", json: { email: `${uniq("stranger")}@example.org` } }, e);
    expect(no.status).toBe(403);
    expect(no.data.error?.code ?? no.data.code).toBe("private");
    const av = await call(`/v1/availability?name=${uniq()}`, {}, e);
    expect(av.data.private).toBe(true);
    const yes = await call("/v1/auth/start", { method: "POST", json: { email: allowed } }, e);
    expect(yes.status).toBe(200);
  });
});

describe("self-host: closed by default", () => {
  it("an empty ALLOWED_EMAILS lets nobody sign up", async () => {
    const e = { ...env, ALLOWED_EMAILS: "" };
    const no = await call("/v1/auth/start", { method: "POST", json: { email: `${uniq("anyone")}@example.org` } }, e);
    expect(no.status).toBe(403);
  });
});

describe("self-host: MCP", () => {
  it("lists tools and addresses", async () => {
    const box = await newMailbox();
    const tools = await rpc(box.key, "tools/list");
    expect(tools.data.result.tools.map((t: any) => t.name)).toEqual(["list_addresses", "list_messages", "read_message", "send_message", "delete_message"]);
    const addrs = await rpc(box.key, "tools/call", { name: "list_addresses", arguments: {} });
    expect(addrs.data.result.structuredContent.items).toEqual([box.address]);
    const onPath = await call("/mcp", { method: "POST", key: box.key, json: { jsonrpc: "2.0", id: 2, method: "ping" } });
    expect(onPath.status).toBe(200);
  });

  it("reads and answers a mail through tools", async () => {
    const box = await newMailbox();
    await deliver(box.address, { subject: "Ping", text: "Hello?" });
    const list = await rpc(box.key, "tools/call", { name: "list_messages", arguments: {} });
    const id = list.data.result.structuredContent.messages[0].id;
    memoryOutbox.length = 0;
    const sent = await rpc(box.key, "tools/call", { name: "send_message", arguments: { to: ["alice@example.org"], text: "Here", reply_to_id: id } });
    expect(sent.data.result.isError).toBeUndefined();
    expect(memoryOutbox[0]).toMatchObject({ from: box.address, subject: "Re: Ping" });
  });
});
