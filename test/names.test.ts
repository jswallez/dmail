import { describe, expect, it } from "vitest";
import { call, newMailbox } from "./helpers";

describe("availability", () => {
  it("says a fresh valid name is free", async () => {
    const r = await call("/v1/availability?name=jarvis-free");
    expect(r.data).toEqual({ name: "jarvis-free", available: true });
  });
  it("refuses bad names", async () => {
    for (const n of ["-jarvis", "a-", ".", "jar vis", "a..b", "x".repeat(40), "Jarvis!"]) {
      expect((await call(`/v1/availability?name=${encodeURIComponent(n)}`)).data.available).toBe(false);
    }
  });
  it("accepts one and two letter names (a@example.com is buyable)", async () => {
    expect((await call("/v1/availability?name=q")).data).toEqual({ name: "q", available: true });
    expect((await call("/v1/availability?name=qz")).data).toEqual({ name: "qz", available: true });
    expect((await call(`/v1/availability?name=${"x".repeat(32)}`)).data.available).toBe(true);
    expect((await call(`/v1/availability?name=${"x".repeat(33)}`)).data.available).toBe(false);
  });
  it("lowercases and strips the domain", async () => {
    expect((await call("/v1/availability?name=JarvisCase@example.com")).data.name).toBe("jarviscase");
  });
  it("keeps system names reserved", async () => {
    expect((await call("/v1/availability?name=postmaster")).data.reason).toBe("reserved");
    expect((await call("/v1/availability?name=abuse")).data.reason).toBe("reserved");
  });
  it("says taken once created", async () => {
    const { name } = await newMailbox();
    expect((await call(`/v1/availability?name=${name}`)).data).toMatchObject({ available: false, reason: "taken" });
  });
});

import { keyHint } from "../src/util";
describe("keyHint", () => {
  it("never shows more than the prefix, 4 chars and the last 4, even with _ in the random part", () => {
    expect(keyHint("dm_live_RK__TSj23qxNK4BCnJiHg4rtNSj_ed-m")).toBe("dm_live_RK__••••••••ed-m");
    expect(keyHint("dm_acct_abcdefgh_ijklmnop")).toBe("dm_acct_abcd••••••••mnop");
  });
});
