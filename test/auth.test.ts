import { describe, expect, it } from "vitest";
import { call, provisionAddress, env, memoryOutbox, newMailbox, signIn, uniq } from "./helpers";

describe("sign in by code", () => {
  it("sends the code to the primary email when the primary email is typed", async () => {
    const box = await newMailbox();
    const s = await signIn(box.email);
    expect(s.sentTo).toBe(box.email);
    expect(s.token).toMatch(/^dm_sess_/);
  });

  it("sends the code to the primary email when a dmail address is typed", async () => {
    const box = await newMailbox();
    const s = await signIn(`${box.name}@example.com`);
    expect(s.sentTo).toBe(box.email);
    // the answer never names the owner's email, even masked (it would tell who owns the address)
    expect(s.masked).toBeUndefined();
    expect(s.token).toMatch(/^dm_sess_/);
  });

  it("one account, many addresses, one primary email", async () => {
    const email = `${uniq("multi")}@example.org`;
    const a = await provisionAddress(env, email, uniq("one"));
    const b = await provisionAddress(env, email, uniq("two"));
    expect(a.account.id).toBe(b.account.id);
    const s = await signIn(b.address);
    const acct = await call("/v1/account", { key: s.token });
    expect(acct.data.email).toBe(email);
    expect(acct.data.addresses.map((x: any) => x.address)).toEqual([a.address, b.address]);
  });

  it("says nothing about unknown identifiers and sends nothing", async () => {
    memoryOutbox.length = 0;
    const r = await call("/v1/auth/code", { method: "POST", json: { identifier: "nobody@nowhere.dev" } });
    expect(r.status).toBe(200);
    expect(r.data).toEqual({ sent: true });
    expect(memoryOutbox.length).toBe(0);
  });

  it("refuses a wrong code, never lets wrong guesses kill the owner's code, and a code works once", async () => {
    const box = await newMailbox();
    memoryOutbox.length = 0;
    await call("/v1/auth/code", { method: "POST", json: { identifier: box.email } });
    const code = memoryOutbox[0].subject.slice(0, 6);
    const wrong = code === "000000" ? "111111" : "000000";
    const attacker = { "cf-connecting-ip": "203.0.113.7" };
    for (let i = 0; i < 5; i++) {
      expect((await call("/v1/auth/verify", { method: "POST", headers: attacker, json: { identifier: box.email, code: wrong } })).status).toBe(401);
    }
    // a third party's wrong guesses do not burn the code the owner received
    expect((await call("/v1/auth/verify", { method: "POST", json: { identifier: box.email, code } })).status).toBe(200);
    expect((await call("/v1/auth/verify", { method: "POST", json: { identifier: box.email, code } })).status).toBe(401);
  });

  it("caps code guesses per client and per account, even in parallel", async () => {
    const box = await newMailbox();
    memoryOutbox.length = 0;
    await call("/v1/auth/code", { method: "POST", json: { identifier: box.email } });
    const code = memoryOutbox[0].subject.slice(0, 6);
    const wrong = code === "000000" ? "111111" : "000000";
    const ip = { "cf-connecting-ip": "203.0.113.8" };
    const all = await Promise.all(Array.from({ length: 25 }, () =>
      call("/v1/auth/verify", { method: "POST", headers: ip, json: { identifier: box.email, code: wrong } })));
    expect(all.filter((r) => r.status === 401).length).toBe(10);
    expect(all.filter((r) => r.status === 429).length).toBe(15);
    // the right code from that client is refused too until the hour is over
    expect((await call("/v1/auth/verify", { method: "POST", headers: ip, json: { identifier: box.email, code } })).status).toBe(429);
    // 30 guesses a day per account, whatever the clients
    for (let i = 0; i < 20; i++) {
      await call("/v1/auth/verify", { method: "POST", headers: { "cf-connecting-ip": `198.51.100.${i % 3}` }, json: { identifier: box.email, code: wrong } });
    }
    expect((await call("/v1/auth/verify", { method: "POST", json: { identifier: box.email, code } })).status).toBe(429);
  });

  it("caps the code mails one client can trigger, whatever the identifiers", async () => {
    const ip = { "cf-connecting-ip": "203.0.113.9" };
    const codes = [];
    for (let i = 0; i < 21; i++) codes.push((await call("/v1/auth/code", { method: "POST", headers: ip, json: { identifier: `${uniq("x")}@example.net` } })).status);
    expect(codes.slice(0, 20).every((s) => s === 200)).toBe(true);
    expect(codes[20]).toBe(429);
  });

  it("a second code does not kill the first", async () => {
    const box = await newMailbox();
    memoryOutbox.length = 0;
    await call("/v1/auth/code", { method: "POST", json: { identifier: box.email } });
    await call("/v1/auth/code", { method: "POST", json: { identifier: box.email } });
    const first = memoryOutbox[0].subject.slice(0, 6), second = memoryOutbox[1].subject.slice(0, 6);
    expect((await call("/v1/auth/verify", { method: "POST", json: { identifier: box.email, code: first } })).status).toBe(200);
    // signed in: the other code is spent too
    expect((await call("/v1/auth/verify", { method: "POST", json: { identifier: box.email, code: second } })).status).toBe(401);
  });

  it("caps codes at 5 an hour", async () => {
    const box = await newMailbox();
    for (let i = 0; i < 5; i++) expect((await call("/v1/auth/code", { method: "POST", json: { identifier: box.email } })).status).toBe(200);
    expect((await call("/v1/auth/code", { method: "POST", json: { identifier: box.email } })).status).toBe(429);
  });

  it("sign out kills the session", async () => {
    const box = await newMailbox();
    const { token } = await signIn(box.email);
    expect((await call("/v1/auth/signout", { method: "POST", key: token })).status).toBe(200);
    expect((await call("/v1/account", { key: token })).status).toBe(401);
  });
});

describe("keys", () => {
  it("an address key cannot manage the account", async () => {
    const box = await newMailbox();
    expect((await call("/v1/account", { key: box.key })).status).toBe(403);
  });

  it("reset gives a new address key and the old one stops at once", async () => {
    const box = await newMailbox();
    const { token } = await signIn(box.email);
    expect((await call("/v1/messages", { key: box.key })).status).toBe(200);
    const r = await call(`/v1/addresses/${box.name}/key`, { method: "POST", key: token });
    expect(r.data.key).toMatch(/^dm_live_/);
    expect((await call("/v1/messages", { key: box.key })).status).toBe(401);
    expect((await call("/v1/messages", { key: r.data.key })).status).toBe(200);
  });

  it("account key reaches every address with ?address=, and reset revokes it", async () => {
    const email = `${uniq("acct")}@example.org`;
    const a = await provisionAddress(env, email, uniq("aa"));
    const b = await provisionAddress(env, email, uniq("bb"));
    const { token } = await signIn(email);
    const k1 = (await call("/v1/account/key", { method: "POST", key: token })).data.key;
    expect(k1).toMatch(/^dm_acct_/);
    expect((await call("/v1/messages", { key: k1 })).data.error.code).toBe("address_required");
    expect((await call(`/v1/messages?address=${a.address}`, { key: k1 })).status).toBe(200);
    expect((await call(`/v1/messages?address=${b.address.split("@")[0]}`, { key: k1 })).status).toBe(200);
    const k2 = (await call("/v1/account/key", { method: "POST", key: token })).data.key;
    expect((await call(`/v1/messages?address=${a.address}`, { key: k1 })).status).toBe(401);
    expect((await call(`/v1/messages?address=${a.address}`, { key: k2 })).status).toBe(200);
    expect((await call("/v1/addresses", { key: k2 })).data.addresses).toEqual([a.address, b.address]);
  });

  it("an address key never reaches another mailbox, even on the same account", async () => {
    const email = `${uniq("iso")}@example.org`;
    const a = await provisionAddress(env, email, uniq("ia"));
    const b = await provisionAddress(env, email, uniq("ib"));
    expect((await call(`/v1/messages?address=${b.address}`, { key: a.key! })).status).toBe(403);
    expect((await call("/v1/addresses", { key: a.key! })).data.addresses).toEqual([a.address]);
  });

  it("an account key cannot reach another account's address", async () => {
    const mine = await newMailbox();
    const theirs = await newMailbox();
    const { token } = await signIn(mine.email);
    const k = (await call("/v1/account/key", { method: "POST", key: token })).data.key;
    expect((await call(`/v1/messages?address=${theirs.address}`, { key: k })).status).toBe(404);
  });
});
