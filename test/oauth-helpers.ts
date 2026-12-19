import { expect } from "vitest";
import { call, signIn } from "./helpers";
import { b64url } from "../src/util";

export const CLAUDE = "https://claude.ai/api/mcp/auth_callback";
export const CHATGPT = "https://chatgpt.com/connector_platform_oauth_redirect";

export const form = (o: Record<string, string>) => ({
  headers: { "content-type": "application/x-www-form-urlencoded" },
  body: new URLSearchParams(o).toString(),
});

export async function pkce() {
  const verifier = b64url(crypto.getRandomValues(new Uint8Array(32)));
  const challenge = b64url(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier))));
  return { verifier, challenge };
}

export async function registerClient(redirect = CLAUDE, extra: Record<string, unknown> = {}) {
  const r = await call("/oauth/register", { method: "POST", host: "example.com", json: { client_name: "Claude", redirect_uris: [redirect], token_endpoint_auth_method: "none", ...extra } });
  expect(r.status).toBe(201);
  return r.data;
}

/** Runs the authorize page the way the browser does: GET the page, sign in by code, POST Allow. */
export async function authorize(clientId: string, opts: { identifier: string; address: string; redirect?: string; challenge: string; state?: string }) {
  const redirect = opts.redirect ?? CLAUDE;
  const q = new URLSearchParams({ response_type: "code", client_id: clientId, redirect_uri: redirect, code_challenge: opts.challenge, code_challenge_method: "S256", state: opts.state ?? "st8", resource: "https://mcp.example.com" });
  const pageRes = await call(`/oauth/authorize?${q}`, { host: "example.com" });
  expect(pageRes.status).toBe(200);
  const request = String(pageRes.data).match(/name="request" value="([^"]+)"/)![1];
  const { token } = await signIn(opts.identifier);
  const r = await call("/oauth/authorize", { method: "POST", host: "example.com", redirect: "manual", ...form({ request, session: token, own: "1", address: opts.address, action: "allow" }) });
  expect(r.status).toBe(302);
  return { location: new URL(r.headers.get("location")!), session: token };
}

export async function tokenCall(o: Record<string, string>) {
  return call("/oauth/token", { method: "POST", host: "example.com", ...form(o) });
}

export const rpc = (key: string, method: string, params?: unknown) =>
  call("/", { method: "POST", host: "mcp.example.com", key, json: { jsonrpc: "2.0", id: 1, method, params } });

