import { describe, expect, it } from "vitest";
import { call, deliver, env, inbound, newMailbox, rawEmail, signIn, uniq } from "./helpers";
import { authorize, pkce, registerClient, rpc, tokenCall, CLAUDE } from "./oauth-helpers";
import { getOrCreateAccount, purgeAddress, receive, resolveConfig } from "../src/index";

// One test per fixed flaw of the security audit (2026-12-19).

const send = (key: string, e = env, to = "bob@example.net") =>
  call("/v1/messages", { method: "POST", key, json: { to, subject: "Hi", text: "Hello" } }, e);

async function connect(box: { email: string; address: string }, address = box.address) {
  const c = await registerClient();
  const { verifier, challenge } = await pkce();
  const { location } = await authorize(c.client_id, { identifier: box.email, address, challenge });
  const t = await tokenCall({ grant_type: "authorization_code", code: location.searchParams.get("code")!, redirect_uri: CLAUDE, client_id: c.client_id, code_verifier: verifier });
  expect(t.status).toBe(200);
  return t.data.access_token as string;
}

describe("security fixes", () => {
  it("reserves administrator (a CA domain-validation mailbox)", async () => {
    const r = await call("/v1/availability?name=administrator");
    expect(r.data.available).toBe(false);
    expect(r.data.reason).toBe("reserved");
  });

  it("deleting sent copies does not give the daily send limit back", async () => {
    const box = await newMailbox();
    const e = { ...env, SEND_PER_DAY: "2" };
    const a = await send(box.key, e);
    const b = await send(box.key, e);
    expect([a.status, b.status]).toEqual([201, 201]);
    for (const id of [a.data.id, b.data.id]) expect((await call(`/v1/messages/${id}`, { method: "DELETE", key: box.key }, e)).status).toBe(200);
    expect((await send(box.key, e)).status).toBe(429);
  });

  it("parallel sends cannot pass the daily limit", async () => {
    const box = await newMailbox();
    const e = { ...env, SEND_PER_DAY: "3" };
    const all = await Promise.all(Array.from({ length: 8 }, () => send(box.key, e)));
    expect(all.filter((r) => r.status === 201).length).toBe(3);
    expect(all.filter((r) => r.status === 429).length).toBe(5);
  });

  it("a full mailbox cannot grow by sending", async () => {
    const box = await newMailbox();
    await env.DB.prepare("UPDATE addresses SET quota_bytes = 100 WHERE name = ?").bind(box.name).run();
    const r = await send(box.key);
    expect(r.status).toBe(507);
    // the refused send did not use the daily limit nor the quota
    const row = await env.DB.prepare("SELECT used_bytes FROM addresses WHERE name = ?").bind(box.name).first<{ used_bytes: number }>();
    expect(row!.used_bytes).toBe(0);
  });

  it("parallel deletes of one message give its bytes back once", async () => {
    const box = await newMailbox();
    await deliver(box.address);
    await deliver(box.address);
    const list = await call("/v1/messages", { key: box.key });
    const [one, two] = list.data.messages;
    const del = await Promise.all([1, 2, 3].map(() => call(`/v1/messages/${one.id}`, { method: "DELETE", key: box.key })));
    expect(del.filter((r) => r.status === 200).length).toBe(1);
    const row = await env.DB.prepare("SELECT used_bytes FROM addresses WHERE name = ?").bind(box.name).first<{ used_bytes: number }>();
    expect(row!.used_bytes).toBe(two.size);
  });

  it("parallel deliveries cannot all fit past the quota", async () => {
    const box = await newMailbox();
    const size = new TextEncoder().encode(rawEmail({ to: box.address, messageId: "<x@example.com>" })).byteLength;
    await env.DB.prepare("UPDATE addresses SET quota_bytes = ? WHERE name = ?").bind(size * 2 + 10, box.name).run();
    const outs = await Promise.all([1, 2, 3, 4].map(() => deliver(box.address, { messageId: "<x@example.com>" })));
    expect(outs.filter((o) => o.rejected === "Mailbox full").length).toBe(2);
  });

  it("a forwarded mailbox still forwards, but stores nothing when frozen or full", async () => {
    const cfg = resolveConfig({ forwardTo: () => "owner@example.org" });
    const frozen = await newMailbox();
    await env.DB.prepare("UPDATE addresses SET expires_at = ? WHERE name = ?").bind(Date.now() - 1000, frozen.name).run();
    const a = inbound(rawEmail({ to: frozen.address }), frozen.address);
    expect(await receive(env, cfg, a.msg)).toEqual({ forwarded: "owner@example.org" });
    const full = await newMailbox();
    await env.DB.prepare("UPDATE addresses SET quota_bytes = 10 WHERE name = ?").bind(full.name).run();
    const b = inbound(rawEmail({ to: full.address }), full.address);
    expect(await receive(env, cfg, b.msg)).toEqual({ forwarded: "owner@example.org" });
    const n = await env.DB.prepare("SELECT COUNT(*) AS n FROM messages WHERE address IN (?, ?)").bind(frozen.name, full.name).first<{ n: number }>();
    expect(n!.n).toBe(0);
  });

  it("a connector never sees the account's sign-in codes", async () => {
    const box = await newMailbox();
    await deliver(box.address, { from: "Dmail <no-reply@example.com>", subject: "123456 is your Dmail code" });
    await deliver(box.address, { subject: "a normal mail" });
    const token = await connect(box);
    const listed = await rpc(token, "tools/call", { name: "list_messages", arguments: {} });
    const subjects = listed.data.result.structuredContent.messages.map((m: any) => m.subject);
    expect(subjects).toEqual(["a normal mail"]);
    // the address key, its owner's, still sees it (agent accounts sign in this way)
    const own = await call("/v1/messages", { key: box.key });
    const code = own.data.messages.find((m: any) => m.subject.includes("Dmail code"));
    expect(code).toBeTruthy();
    const read = await rpc(token, "tools/call", { name: "read_message", arguments: { id: code.id } });
    expect(read.data.result.isError).toBe(true);
    const del = await rpc(token, "tools/call", { name: "delete_message", arguments: { id: code.id } });
    expect(del.data.result.isError).toBe(true);
  });

  it("a connector with every address cannot create addresses", async () => {
    const box = await newMailbox();
    const token = await connect(box, "*");
    const r = await call("/v1/addresses", { method: "POST", key: token, json: { name: uniq("minted") } });
    expect(r.status).toBe(403);
  });

  it("revoking every connector also kills codes not exchanged yet", async () => {
    const box = await newMailbox();
    const c = await registerClient();
    const { verifier, challenge } = await pkce();
    const { location } = await authorize(c.client_id, { identifier: box.email, address: box.address, challenge });
    const { token: session } = await signIn(box.email);
    expect((await call("/v1/oauth/revoke", { method: "POST", key: session })).status).toBe(200);
    const t = await tokenCall({ grant_type: "authorization_code", code: location.searchParams.get("code")!, redirect_uri: CLAUDE, client_id: c.client_id, code_verifier: verifier });
    expect(t.status).toBe(400);
  });

  it("resetting the account key ends other sessions and replaces the address keys the old key minted", async () => {
    const box = await newMailbox();
    const mine = (await signIn(box.email)).token;
    const other = (await signIn(box.email)).token;
    const acctKey = (await call("/v1/account/key", { method: "POST", key: mine })).data.key;
    const minted = await call("/v1/addresses", { method: "POST", key: acctKey, json: { name: uniq("minted") } });
    expect(minted.status).toBe(201);
    const reset = await call("/v1/account/key", { method: "POST", key: mine });
    expect(reset.status).toBe(200);
    expect(Object.keys(reset.data.address_keys)).toEqual([minted.data.address]);
    expect((await call("/v1/messages", { key: minted.data.key })).status).toBe(401);
    expect((await call("/v1/messages", { key: reset.data.address_keys[minted.data.address] })).status).toBe(200);
    expect((await call("/v1/messages?address=" + box.address, { key: acctKey })).status).toBe(401);
    expect((await call("/v1/account", { key: other })).status).toBe(401);
    expect((await call("/v1/account", { key: mine })).status).toBe(200);
    // the address created with a session is not touched
    expect((await call("/v1/messages", { key: box.key })).status).toBe(200);
  });

  it("an address key reset ends the account's other sessions", async () => {
    const box = await newMailbox();
    const mine = (await signIn(box.email)).token;
    const other = (await signIn(box.email)).token;
    expect((await call(`/v1/addresses/${box.name}/key`, { method: "POST", key: mine })).status).toBe(200);
    expect((await call("/v1/account", { key: other })).status).toBe(401);
    expect((await call("/v1/account", { key: mine })).status).toBe(200);
  });

  it("an account taken off the allowlist loses every credential", async () => {
    const box = await newMailbox();
    const session = (await signIn(box.email)).token;
    const closed = { ...env, ALLOWED_EMAILS: "someone-else@example.org" };
    expect((await call("/v1/messages", { key: box.key }, closed)).status).toBe(401);
    expect((await call("/v1/account", { key: session }, closed)).status).toBe(401);
    expect((await call("/v1/messages", { key: box.key })).status).toBe(200);
  });

  it("a purge checks the row it was decided on, atomically", async () => {
    const box = await newMailbox();
    await deliver(box.address);
    const stale = await purgeAddress(env, box.name, { account_id: box.accountId, expires_at: 12345 });
    expect(stale.purged).toBe(false);
    expect((await call("/v1/messages", { key: box.key })).data.messages.length).toBe(1);
    const done = await purgeAddress(env, box.name, { account_id: box.accountId, expires_at: null });
    expect(done.purged).toBe(true);
    expect((await call("/v1/messages", { key: box.key })).status).toBe(401);
  });

  it("a purged address retires the account that signed in with it: the next owner never gets its codes", async () => {
    const name = uniq("agent");
    const own = `${name}@example.com`;
    const acct = await getOrCreateAccount(env, own);
    const other = uniq("second");
    await env.DB.batch([
      env.DB.prepare("INSERT INTO addresses (name, account_id, key_hash, key_hint, quota_bytes, created_at) VALUES (?, ?, ?, 'h', 1000000, 0)").bind(name, acct.id, uniq("h")),
      env.DB.prepare("INSERT INTO addresses (name, account_id, key_hash, key_hint, quota_bytes, created_at) VALUES (?, ?, ?, 'h', 1000000, 0)").bind(other, acct.id, uniq("h")),
    ]);
    const r = await purgeAddress(env, name);
    expect(r).toEqual({ purged: true, retiredAccountId: acct.id });
    // a new owner of the name gets a fresh account; asking a code for the old account's other address sends nothing
    const fresh = await getOrCreateAccount(env, own);
    expect(fresh.id).not.toBe(acct.id);
    const { memoryOutbox } = await import("./helpers");
    memoryOutbox.length = 0;
    expect((await call("/v1/auth/code", { method: "POST", json: { identifier: other } })).data).toEqual({ sent: true });
    expect(memoryOutbox.length).toBe(0);
  });
});
