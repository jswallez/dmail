import { describe, expect, it } from "vitest";
import { call, deliver, env, memoryOutbox, newMailbox } from "./helpers";

describe("receiving", () => {
  it("stores a mail and the agent reads it", async () => {
    const box = await newMailbox();
    const out = await deliver(box.address, { to: box.address, subject: "Invoice 42", text: "Please pay." });
    expect(out.rejected).toBeNull();
    const list = await call("/v1/messages", { key: box.key });
    expect(list.data.messages).toHaveLength(1);
    expect(list.data.messages[0]).toMatchObject({ subject: "Invoice 42", from: "alice@example.com", direction: "in", read: false, snippet: "Please pay." });
    const one = await call(`/v1/messages/${list.data.messages[0].id}`, { key: box.key });
    expect(one.data.text.trim()).toBe("Please pay.");
    expect((await call("/v1/messages?unread=true", { key: box.key })).data.messages).toHaveLength(0);
    const raw = await call(`/v1/messages/${list.data.messages[0].id}/raw`, { key: box.key });
    expect(raw.headers.get("content-type")).toBe("message/rfc822");
    expect(raw.data).toContain("Subject: Invoice 42");
  });

  it("accepts plus tags", async () => {
    const box = await newMailbox();
    const out = await deliver(`${box.name}+news@example.com`);
    expect(out.rejected).toBeNull();
    expect((await call("/v1/messages", { key: box.key })).data.messages).toHaveLength(1);
  });

  it("bounces unknown and expired addresses", async () => {
    expect((await deliver("nobody-here@example.com")).rejected).toBe("No such mailbox");
    const box = await newMailbox();
    await env.DB.prepare("UPDATE addresses SET expires_at = 1 WHERE name = ?").bind(box.name).run();
    expect((await deliver(box.address)).rejected).toBe("Mailbox inactive");
  });

  it("bounces when the mailbox is full and counts storage", async () => {
    const box = await newMailbox();
    await deliver(box.address);
    const used = (await env.DB.prepare("SELECT used_bytes FROM addresses WHERE name = ?").bind(box.name).first<{ used_bytes: number }>())!.used_bytes;
    expect(used).toBeGreaterThan(100);
    await env.DB.prepare("UPDATE addresses SET quota_bytes = ? WHERE name = ?").bind(used + 10, box.name).run();
    expect((await deliver(box.address)).rejected).toBe("Mailbox full");
  });

  it("delete frees the space", async () => {
    const box = await newMailbox();
    await deliver(box.address);
    const id = (await call("/v1/messages", { key: box.key })).data.messages[0].id;
    expect((await call(`/v1/messages/${id}`, { method: "DELETE", key: box.key })).status).toBe(200);
    expect((await call(`/v1/messages/${id}`, { key: box.key })).status).toBe(404);
    const used = (await env.DB.prepare("SELECT used_bytes FROM addresses WHERE name = ?").bind(box.name).first<{ used_bytes: number }>())!.used_bytes;
    expect(used).toBe(0);
  });

  it("pages with next_before", async () => {
    const box = await newMailbox();
    for (let i = 0; i < 3; i++) { await deliver(box.address, { to: box.address, subject: `n${i}` }); await new Promise((r) => setTimeout(r, 5)); }
    const p1 = await call("/v1/messages?limit=2", { key: box.key });
    expect(p1.data.messages.map((m: any) => m.subject)).toEqual(["n2", "n1"]);
    const p2 = await call(`/v1/messages?limit=2&before=${p1.data.next_before}`, { key: box.key });
    expect(p2.data.messages.map((m: any) => m.subject)).toEqual(["n0"]);
    expect(p2.data.next_before).toBeNull();
  });
});

describe("sending", () => {
  it("sends from the dmail address and keeps a copy", async () => {
    const box = await newMailbox();
    memoryOutbox.length = 0;
    const r = await call("/v1/messages", { method: "POST", key: box.key, json: { to: "bob@example.com", subject: "Hi", text: "Hello Bob" } });
    expect(r.status).toBe(201);
    expect(memoryOutbox[0]).toMatchObject({ from: box.address, to: ["bob@example.com"], subject: "Hi", text: "Hello Bob" });
    const sent = await call("/v1/messages?direction=out", { key: box.key });
    expect(sent.data.messages[0]).toMatchObject({ direction: "out", to: "bob@example.com", subject: "Hi" });
  });

  it("replies in the thread", async () => {
    const box = await newMailbox();
    await deliver(box.address, { to: box.address, subject: "Question", messageId: "<q1@example.com>" });
    const id = (await call("/v1/messages", { key: box.key })).data.messages[0].id;
    memoryOutbox.length = 0;
    await call("/v1/messages", { method: "POST", key: box.key, json: { to: "alice@example.com", text: "Answer", reply_to_id: id } });
    expect(memoryOutbox[0].subject).toBe("Re: Question");
    expect(memoryOutbox[0].headers).toEqual({ "In-Reply-To": "<q1@example.com>", References: "<q1@example.com>" });
  });

  it("checks input, expiry and the daily limit", async () => {
    const box = await newMailbox();
    expect((await call("/v1/messages", { method: "POST", key: box.key, json: { to: "not-an-email", subject: "x", text: "x" } })).status).toBe(400);
    expect((await call("/v1/messages", { method: "POST", key: box.key, json: { to: "a@b.co", subject: "x" } })).status).toBe(400);
    await env.DB.prepare("UPDATE addresses SET expires_at = ? WHERE name = ?").bind(Date.now() - 86400_000, box.name).run();
    expect((await call("/v1/messages", { method: "POST", key: box.key, json: { to: "a@b.co", subject: "x", text: "x" } })).status).toBe(402);

    const busy = await newMailbox();
    const limit = Number(env.SEND_PER_DAY);
    for (let i = 0; i < limit; i++) {
      expect((await call("/v1/messages", { method: "POST", key: busy.key, json: { to: "a@b.co", subject: `m${i}`, text: "x" } })).status).toBe(201);
    }
    expect((await call("/v1/messages", { method: "POST", key: busy.key, json: { to: "a@b.co", subject: "one too many", text: "x" } })).status).toBe(429);
  });
});
