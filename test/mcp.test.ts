import { describe, expect, it } from "vitest";
import { call, deliver, memoryOutbox, newMailbox } from "./helpers";

const rpc = (key: string | undefined, method: string, params?: unknown, id: unknown = 1) =>
  call("/", { method: "POST", host: "mcp.example.com", key, json: { jsonrpc: "2.0", id, method, params } });

describe("MCP", () => {
  it("asks for auth the OAuth way", async () => {
    const r = await rpc(undefined, "initialize");
    expect(r.status).toBe(401);
    expect(r.headers.get("www-authenticate")).toContain("resource_metadata=");
  });

  it("initializes and lists tools", async () => {
    const box = await newMailbox();
    const init = await rpc(box.key, "initialize", { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "t", version: "1" } });
    expect(init.data.result.serverInfo.name).toBe("dmail");
    const notif = await call("/", { method: "POST", host: "mcp.example.com", key: box.key, json: { jsonrpc: "2.0", method: "notifications/initialized" } });
    expect(notif.status).toBe(202);
    const tools = await rpc(box.key, "tools/list");
    expect(tools.data.result.tools.map((t: any) => t.name)).toEqual(["list_addresses", "list_messages", "read_message", "send_message", "delete_message"]);
  });

  it("reads and answers a mail through tools", async () => {
    const box = await newMailbox();
    await deliver(box.address, { to: box.address, subject: "Ping", text: "Are you there?" });
    const list = await rpc(box.key, "tools/call", { name: "list_messages", arguments: {} });
    const id = list.data.result.structuredContent.messages[0].id;
    const read = await rpc(box.key, "tools/call", { name: "read_message", arguments: { id } });
    expect(read.data.result.structuredContent.text.trim()).toBe("Are you there?");
    memoryOutbox.length = 0;
    const sent = await rpc(box.key, "tools/call", { name: "send_message", arguments: { to: ["alice@example.com"], text: "Yes", reply_to_id: id } });
    expect(sent.data.result.isError).toBeUndefined();
    expect(memoryOutbox[0]).toMatchObject({ from: box.address, subject: "Re: Ping" });
    const addrs = await rpc(box.key, "tools/call", { name: "list_addresses", arguments: {} });
    expect(addrs.data.result.structuredContent.items).toEqual([box.address]);
  });

  it("turns tool errors into isError results", async () => {
    const box = await newMailbox();
    const r = await rpc(box.key, "tools/call", { name: "read_message", arguments: { id: "msg_nope" } });
    expect(r.data.result.isError).toBe(true);
    expect((await rpc(box.key, "nope/method")).data.error.code).toBe(-32601);
  });

  it("also answers on /mcp", async () => {
    const box = await newMailbox();
    const r = await call("/mcp", { method: "POST", key: box.key, json: { jsonrpc: "2.0", id: 9, method: "ping" } });
    expect(r.data).toEqual({ jsonrpc: "2.0", id: 9, result: {} });
  });
});
