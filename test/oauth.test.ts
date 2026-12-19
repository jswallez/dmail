import { describe, expect, it } from "vitest";
import { call, provisionAddress, deliver, env, newMailbox, signIn, uniq } from "./helpers";
import { b64url } from "../src/util";

import { CHATGPT, CLAUDE, authorize, form, pkce, registerClient, rpc, tokenCall } from "./oauth-helpers";

describe("OAuth for MCP connectors", () => {
  it("publishes protected resource and authorization server metadata, with CORS", async () => {
    const pr = await call("/.well-known/oauth-protected-resource", { host: "mcp.example.com" });
    expect(pr.status).toBe(200);
    expect(pr.data.resource).toBe("https://mcp.example.com");
    expect(pr.data.authorization_servers).toEqual(["https://example.com"]);
    expect(pr.headers.get("access-control-allow-origin")).toBe("*");
    const suffixed = await call("/.well-known/oauth-protected-resource/mcp", { host: "example.com" });
    expect(suffixed.data.resource).toBe("https://example.com/mcp");

    const as = await call("/.well-known/oauth-authorization-server", { host: "example.com" });
    expect(as.data).toMatchObject({
      issuer: "https://example.com",
      authorization_endpoint: "https://example.com/oauth/authorize",
      token_endpoint: "https://example.com/oauth/token",
      registration_endpoint: "https://example.com/oauth/register",
      code_challenge_methods_supported: ["S256"],
      grant_types_supported: ["authorization_code", "refresh_token"],
      token_endpoint_auth_methods_supported: ["none", "client_secret_post"],
      response_types_supported: ["code"],
    });
    const pre = await call("/oauth/token", { method: "OPTIONS", host: "example.com" });
    expect(pre.status).toBe(204);
    expect(pre.headers.get("access-control-allow-origin")).toBe("*");
  });

  it("points the MCP 401 to the metadata of the URL that was called", async () => {
    const root = await call("/", { method: "POST", host: "mcp.example.com", json: { jsonrpc: "2.0", id: 1, method: "ping" } });
    expect(root.status).toBe(401);
    expect(root.headers.get("www-authenticate")).toBe('Bearer resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource"');
    const mcp = await call("/mcp", { method: "POST", host: "example.com", json: { jsonrpc: "2.0", id: 1, method: "ping" } });
    expect(mcp.headers.get("www-authenticate")).toBe('Bearer resource_metadata="https://example.com/.well-known/oauth-protected-resource/mcp"');
  });

  it("registers public and confidential clients, Claude and ChatGPT callbacks included", async () => {
    const c = await registerClient(CLAUDE);
    expect(c.client_id).toMatch(/^dmc_/);
    expect(c.client_secret).toBeUndefined();
    const g = await registerClient(CHATGPT, { token_endpoint_auth_method: "client_secret_post" });
    expect(g.client_secret).toMatch(/^dm_ocs_/);
    expect((await registerClient("http://localhost:6274/oauth/callback")).client_id).toBeTruthy();
    for (const bad of ["http://evil.example/cb", "javascript:alert(1)", "https://x.example/cb#frag"]) {
      const r = await call("/oauth/register", { method: "POST", host: "example.com", json: { redirect_uris: [bad] } });
      expect(r.status).toBe(400);
      expect(r.data.error).toBe("invalid_redirect_uri");
    }
  });

  it("serves the sign-in page in one card, and refuses unknown clients and redirect URIs", async () => {
    const c = await registerClient();
    const { challenge } = await pkce();
    const q = (o: Record<string, string>) => new URLSearchParams({ response_type: "code", client_id: c.client_id, redirect_uri: CLAUDE, code_challenge: challenge, code_challenge_method: "S256", state: "s", ...o });
    const ok = await call(`/oauth/authorize?${q({})}`, { host: "example.com" });
    expect(ok.status).toBe(200);
    expect(ok.headers.get("content-type")).toContain("text/html");
    expect(ok.headers.get("x-frame-options")).toBe("DENY");
    for (const s of ["Connect Claude", "Email or dmail address", "Send code", "Confirm", "All my addresses", "Allow", "/style.css"]) expect(ok.data).toContain(s);
    expect(ok.data).not.toContain("—");
    expect((await call(`/oauth/authorize?${q({ client_id: "dmc_nope" })}`, { host: "example.com" })).status).toBe(400);
    const wrong = await call(`/oauth/authorize?${q({ redirect_uri: "https://claude.ai/other" })}`, { host: "example.com", redirect: "manual" });
    expect(wrong.status).toBe(400);
    expect(wrong.headers.get("location")).toBeNull();
    // a bad request is shown here, never redirected: anyone can register any redirect URI (no open redirect)
    const noPkce = await call(`/oauth/authorize?${q({ code_challenge_method: "plain" })}`, { host: "example.com", redirect: "manual" });
    expect(noPkce.status).toBe(400);
    expect(noPkce.headers.get("location")).toBeNull();
    expect(noPkce.data).toContain("code_challenge_method must be S256");
  });

  it("authorize, token, then MCP tools/list with the access token", async () => {
    const box = await newMailbox();
    const c = await registerClient();
    const { verifier, challenge } = await pkce();
    const { location, session } = await authorize(c.client_id, { identifier: box.email, address: box.address, challenge, state: "xyz" });
    expect(location.origin + location.pathname).toBe(CLAUDE);
    expect(location.searchParams.get("state")).toBe("xyz");
    expect(location.searchParams.get("iss")).toBe("https://example.com");
    const code = location.searchParams.get("code")!;
    // the page's throwaway session is closed once used
    expect((await call("/v1/account", { key: session })).status).toBe(401);

    const t = await tokenCall({ grant_type: "authorization_code", code, redirect_uri: CLAUDE, client_id: c.client_id, code_verifier: verifier, resource: "https://mcp.example.com" });
    expect(t.status).toBe(200);
    expect(t.headers.get("cache-control")).toBe("no-store");
    expect(t.data).toMatchObject({ token_type: "Bearer", expires_in: 3600 });
    expect(t.data.access_token).toMatch(/^dm_oat_/);
    expect(t.data.refresh_token).toMatch(/^dm_ort_/);

    const tools = await rpc(t.data.access_token, "tools/list");
    expect(tools.status).toBe(200);
    expect(tools.data.result.tools.map((x: any) => x.name)).toContain("list_messages");
    const addrs = await rpc(t.data.access_token, "tools/call", { name: "list_addresses", arguments: {} });
    expect(addrs.data.result.structuredContent.items).toEqual([box.address]);

    // a code works once, and its replay revokes what it gave
    const again = await tokenCall({ grant_type: "authorization_code", code, redirect_uri: CLAUDE, client_id: c.client_id, code_verifier: verifier });
    expect(again.data.error).toBe("invalid_grant");
    expect((await rpc(t.data.access_token, "tools/list")).status).toBe(401);
  });

  it("refuses a wrong PKCE verifier and a different redirect_uri", async () => {
    const box = await newMailbox();
    const c = await registerClient(CLAUDE, { redirect_uris: [CLAUDE, "https://claude.ai/other_callback"] });
    const { verifier, challenge } = await pkce();
    const a = await authorize(c.client_id, { identifier: box.email, address: box.address, challenge });
    const code = a.location.searchParams.get("code")!;
    const other = (await pkce()).verifier;
    const r1 = await tokenCall({ grant_type: "authorization_code", code, redirect_uri: CLAUDE, client_id: c.client_id, code_verifier: other });
    expect(r1.status).toBe(400);
    expect(r1.data.error).toBe("invalid_grant");
    const r2 = await tokenCall({ grant_type: "authorization_code", code, redirect_uri: "https://claude.ai/other_callback", client_id: c.client_id, code_verifier: verifier });
    expect(r2.data.error).toBe("invalid_grant");
    const r3 = await tokenCall({ grant_type: "authorization_code", code, redirect_uri: CLAUDE, client_id: "dmc_nope", code_verifier: verifier });
    expect(r3.status).toBe(401);
    expect(r3.data.error).toBe("invalid_client");
    // the code is still good for the right verifier and redirect
    expect((await tokenCall({ grant_type: "authorization_code", code, redirect_uri: CLAUDE, client_id: c.client_id, code_verifier: verifier })).status).toBe(200);
  });

  it("rotates refresh tokens and rejects the old one", async () => {
    const box = await newMailbox();
    const c = await registerClient(CHATGPT, { token_endpoint_auth_method: "client_secret_post" });
    const { verifier, challenge } = await pkce();
    const a = await authorize(c.client_id, { identifier: box.email, address: box.address, challenge, redirect: CHATGPT });
    const code = a.location.searchParams.get("code")!;
    const noSecret = await tokenCall({ grant_type: "authorization_code", code, redirect_uri: CHATGPT, client_id: c.client_id, code_verifier: verifier });
    expect(noSecret.data.error).toBe("invalid_client");
    const t = await tokenCall({ grant_type: "authorization_code", code, redirect_uri: CHATGPT, client_id: c.client_id, client_secret: c.client_secret, code_verifier: verifier });
    expect(t.status).toBe(200);

    const r = await tokenCall({ grant_type: "refresh_token", refresh_token: t.data.refresh_token, client_id: c.client_id, client_secret: c.client_secret });
    expect(r.status).toBe(200);
    expect(r.data.refresh_token).not.toBe(t.data.refresh_token);
    expect((await rpc(r.data.access_token, "ping")).data.result).toEqual({});
    const old = await tokenCall({ grant_type: "refresh_token", refresh_token: t.data.refresh_token, client_id: c.client_id, client_secret: c.client_secret });
    expect(old.status).toBe(400);
    expect(old.data.error).toBe("invalid_grant");
    // a spent refresh token shown again means it leaked: the whole grant is revoked, the new tokens die with it
    expect((await tokenCall({ grant_type: "refresh_token", refresh_token: r.data.refresh_token, client_id: c.client_id, client_secret: c.client_secret })).status).toBe(400);
    expect((await rpc(r.data.access_token, "ping")).status).toBe(401);
  });

  it("an address-scoped token cannot reach another address; All my addresses can", async () => {
    const email = `${uniq("multi")}@example.org`;
    const one = await provisionAddress(env, email, uniq("one"));
    const two = await provisionAddress(env, email, uniq("two"));
    await deliver(two.address, { to: two.address, subject: "Secret" });
    const c = await registerClient();

    const p1 = await pkce();
    const a1 = await authorize(c.client_id, { identifier: one.address, address: one.address, challenge: p1.challenge });
    const t1 = await tokenCall({ grant_type: "authorization_code", code: a1.location.searchParams.get("code")!, redirect_uri: CLAUDE, client_id: c.client_id, code_verifier: p1.verifier });
    const scoped = t1.data.access_token;
    const denied = await rpc(scoped, "tools/call", { name: "list_messages", arguments: { address: two.address } });
    expect(denied.data.result.isError).toBe(true);
    expect((await call(`/v1/messages?address=${two.address}`, { key: scoped })).status).toBe(403);
    const mine = await rpc(scoped, "tools/call", { name: "list_addresses", arguments: {} });
    expect(mine.data.result.structuredContent.items).toEqual([one.address]);

    const p2 = await pkce();
    const a2 = await authorize(c.client_id, { identifier: email, address: "*", challenge: p2.challenge });
    const t2 = await tokenCall({ grant_type: "authorization_code", code: a2.location.searchParams.get("code")!, redirect_uri: CLAUDE, client_id: c.client_id, code_verifier: p2.verifier });
    const all = await rpc(t2.data.access_token, "tools/call", { name: "list_messages", arguments: { address: two.address } });
    expect(all.data.result.structuredContent.messages[0].subject).toBe("Secret");
  });

  it("cannot pick an address of another account, and Cancel goes back with access_denied", async () => {
    const mine = await newMailbox();
    const theirs = await newMailbox();
    const c = await registerClient();
    const { challenge } = await pkce();
    const q = new URLSearchParams({ response_type: "code", client_id: c.client_id, redirect_uri: CLAUDE, code_challenge: challenge, code_challenge_method: "S256", state: "s1" });
    const reqOf = async () => String((await call(`/oauth/authorize?${q}`, { host: "example.com" })).data).match(/name="request" value="([^"]+)"/)![1];
    const { token } = await signIn(mine.email);
    const steal = await call("/oauth/authorize", { method: "POST", host: "example.com", redirect: "manual", ...form({ request: await reqOf(), session: token, address: theirs.address, action: "allow" }) });
    expect(steal.status).toBe(403);
    const cancel = await call("/oauth/authorize", { method: "POST", host: "example.com", redirect: "manual", ...form({ request: await reqOf(), session: token, action: "deny" }) });
    expect(new URL(cancel.headers.get("location")!).searchParams.get("error")).toBe("access_denied");
    const forged = await call("/oauth/authorize", { method: "POST", host: "example.com", redirect: "manual", ...form({ request: "made-up", session: token, address: mine.address, action: "allow" }) });
    expect(forged.status).toBe(400);
  });

  it("revokes every connected app of the account from a session", async () => {
    const box = await newMailbox();
    const c = await registerClient();
    const { verifier, challenge } = await pkce();
    const a = await authorize(c.client_id, { identifier: box.email, address: box.address, challenge });
    const t = await tokenCall({ grant_type: "authorization_code", code: a.location.searchParams.get("code")!, redirect_uri: CLAUDE, client_id: c.client_id, code_verifier: verifier });
    // an address key reset leaves OAuth alone
    const { token } = await signIn(box.email);
    await call(`/v1/addresses/${box.name}/key`, { method: "POST", key: token });
    expect((await rpc(t.data.access_token, "ping")).status).toBe(200);
    expect((await call("/v1/oauth/revoke", { method: "POST", key: t.data.access_token })).status).toBe(403);
    const r = await call("/v1/oauth/revoke", { method: "POST", key: token });
    expect(r.data).toEqual({ revoked: 1 });
    expect((await rpc(t.data.access_token, "ping")).status).toBe(401);
    expect((await tokenCall({ grant_type: "refresh_token", refresh_token: t.data.refresh_token, client_id: c.client_id })).data.error).toBe("invalid_grant");
  });
});
