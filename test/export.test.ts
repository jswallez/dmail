import { describe, expect, it } from "vitest";
import { call, deliver, newMailbox } from "./helpers";

describe("export", () => {
  it("gives every mail of the mailbox as one mbox, and only that mailbox", async () => {
    const a = await newMailbox();
    const b = await newMailbox();
    await deliver(`${a.name}@example.com`, { to: "", subject: "First", text: "From the start\nhello" });
    await deliver(`${a.name}@example.com`, { to: "", subject: "Second" });
    await deliver(`${b.name}@example.com`, { to: "", subject: "Not yours" });
    const r = await call("/v1/export", { key: a.key });
    expect(r.status).toBe(200);
    expect(r.headers.get("content-type")).toBe("application/mbox");
    const mbox = String(r.data);
    expect(mbox.match(/^From \S+ /gm)?.length).toBe(2);
    expect(mbox).toContain("Subject: First");
    expect(mbox).toContain("Subject: Second");
    expect(mbox).toContain(">From the start");
    expect(mbox).not.toContain("Not yours");
  });
  it("needs a key", async () => {
    expect((await call("/v1/export")).status).toBe(401);
  });
});
