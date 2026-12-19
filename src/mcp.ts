import type { Env } from "./env";
import type { Config } from "./config";
import { authenticate, bearer, hiddenSender, resolveMailbox, type Caller } from "./auth";
import { listAddresses } from "./accounts";
import { deleteMessage, listMessages, readMessage, sendMessage } from "./messages";
import { resourceMetadataUrl } from "./oauth";
import { HttpError, json } from "./util";

/**
 * MCP over Streamable HTTP (JSON responses, no SSE). Auth: Bearer API key, or an OAuth
 * access token from the Claude and ChatGPT connectors (src/oauth.ts).
 */
const PROTOCOL = "2025-06-18";

const addressProp = { address: { type: "string", description: "Which dmail address (only needed when the key reaches several)" } };

const TOOLS = [
  { name: "list_addresses", description: "List the dmail addresses this key can use.", inputSchema: { type: "object", properties: {} } },
  {
    name: "list_messages",
    description: "List mails in a dmail mailbox, newest first.",
    inputSchema: { type: "object", properties: { ...addressProp, limit: { type: "number" }, unread: { type: "boolean" }, direction: { type: "string", enum: ["in", "out"] }, before: { type: "number", description: "Paging cursor from next_before" } } },
  },
  { name: "read_message", description: "Read one mail (text, html, attachments list). Marks it read.", inputSchema: { type: "object", properties: { ...addressProp, id: { type: "string" } }, required: ["id"] } },
  {
    name: "send_message",
    description: "Send a mail from the dmail address. Pass reply_to_id to answer a received mail in its thread.",
    inputSchema: {
      type: "object",
      properties: { ...addressProp, to: { type: "array", items: { type: "string" } }, subject: { type: "string" }, text: { type: "string" }, html: { type: "string" }, reply_to_id: { type: "string" } },
      required: ["to"],
    },
  },
  { name: "delete_message", description: "Delete one mail for good.", inputSchema: { type: "object", properties: { ...addressProp, id: { type: "string" } }, required: ["id"] } },
];

async function callTool<E extends Env>(env: E, cfg: Config<E>, caller: Caller, name: string, args: any): Promise<unknown> {
  if (name === "list_addresses") {
    const all = await listAddresses(env, cfg, caller.accountId);
    return all.filter((a) => caller.kind !== "address" || a.name === caller.address).map((a) => `${a.name}@${env.DOMAIN}`);
  }
  const box = await resolveMailbox(env, cfg, caller, args?.address);
  // a connector never sees the account's sign-in codes (it could turn them into a full session)
  const hide = hiddenSender(env, caller);
  switch (name) {
    case "list_messages": return listMessages(env, box, args ?? {}, hide);
    case "read_message": return readMessage(env, box, String(args.id), hide);
    case "send_message": return sendMessage(env, cfg, box, args, hide);
    case "delete_message": await deleteMessage(env, box, String(args.id), hide); return { deleted: args.id };
  }
  throw new HttpError(400, "unknown_tool", `Unknown tool ${name}`);
}

const rpcResult = (id: unknown, result: unknown) => json({ jsonrpc: "2.0", id, result });
const rpcError = (id: unknown, code: number, message: string) => json({ jsonrpc: "2.0", id, error: { code, message } });

export async function handleMcp<E extends Env>(env: E, cfg: Config<E>, req: Request): Promise<Response> {
  if (req.method === "GET") return new Response("Method Not Allowed", { status: 405, headers: { allow: "POST" } });
  if (req.method !== "POST") return new Response("Method Not Allowed", { status: 405 });
  const caller = await authenticate(env, cfg, bearer(req));
  if (!caller) {
    return json({ error: "unauthorized" }, 401, {
      "www-authenticate": `Bearer resource_metadata="${resourceMetadataUrl(req)}"`,
    });
  }
  let msg: any;
  try { msg = await req.json(); } catch { return rpcError(null, -32700, "Parse error"); }
  if (Array.isArray(msg)) return rpcError(null, -32600, "Batches are not supported");
  const { id, method, params } = msg ?? {};
  if (id === undefined || id === null) return new Response(null, { status: 202 }); // notification
  switch (method) {
    case "initialize":
      return rpcResult(id, {
        protocolVersion: params?.protocolVersion ?? PROTOCOL,
        capabilities: { tools: {} },
        serverInfo: { name: "dmail", version: "0.1.0" },
        instructions: `Your agent's own email address at ${env.DOMAIN}: list, read, send and delete its mails.`,
      });
    case "ping": return rpcResult(id, {});
    case "tools/list": return rpcResult(id, { tools: TOOLS });
    case "tools/call":
      try {
        const out = await callTool(env, cfg, caller, params?.name, params?.arguments ?? {});
        return rpcResult(id, { content: [{ type: "text", text: JSON.stringify(out, null, 2) }], structuredContent: Array.isArray(out) ? { items: out } : out });
      } catch (e) {
        const m = e instanceof HttpError ? e.message : "Internal error";
        if (!(e instanceof HttpError)) console.error(e);
        return rpcResult(id, { content: [{ type: "text", text: m }], isError: true });
      }
    default: return rpcError(id, -32601, `Method not found: ${method}`);
  }
}
