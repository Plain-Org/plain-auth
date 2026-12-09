import assert from "node:assert/strict";
import { verifyOAuthQueryParams } from "@better-auth/oauth-provider";
import { createHash, randomUUID } from "node:crypto";

export async function exerciseBrowserAuthorization({ server, issuer, db }) {
  const base = server.baseURL + "/api/auth";
  const callback = "https://reports.example.test/browser?tab=details";
  const json = (path, body, headers) => server.send(new Request(base + path, {
    method: "POST", headers: { "content-type": "application/json", origin: server.baseURL, ...headers }, body: JSON.stringify(body),
  }));
  const signup = await json("/sign-up/email", { name: "Browser owner", email: "authorize-browser@issuer.test", password: "browser authorization fixture" });
  assert.equal(signup.status, 200);
  const owner = (await signup.json()).user.id;
  const cookie = signup.headers.getSetCookie().map(v => v.split(";")[0]).join("; ");
  const registration = await json("/oauth2/register", { redirect_uris: [callback], grant_types: ["authorization_code"],
    scope: "reports", token_endpoint_auth_method: "none" }, { cookie });
  assert.equal(registration.status, 201);
  const app = await registration.json();
  const verifier = randomUUID() + randomUUID();
  const digest = value => createHash("sha256").update(value).digest("base64url");
  const params = { response_type: "code", client_id: app.client_id, redirect_uri: callback,
    scope: "reports", state: randomUUID(), prompt: "none", code_challenge_method: "S256", code_challenge: digest(verifier) };
  async function authorize(extra = {}, { method = "GET", headers = { cookie }, fetchResult = false } = {}) {
    const q = new URLSearchParams(Object.entries({ ...params, ...extra }).filter(([, value]) => value !== undefined));
    const target = base + "/oauth2/authorize" + (method === "GET" ? "?" + q : "?client_id=ignored-query");
    const res = await server.send(new Request(target, { method, mode: fetchResult ? "cors" : "same-origin", redirect: "manual", headers: {
      ...headers, ...(method === "POST" && { "content-type": "application/x-www-form-urlencoded", origin: server.baseURL }),
      ...(fetchResult && { accept: "application/json" }),
    }, ...(method === "POST" && { body: q }) }));
    if (fetchResult) {
      assert.equal(res.status, 200);
      const body = await res.json();
      assert.equal(body.redirect, true);
      return new URL(body.url, server.baseURL);
    }
    assert.equal(res.status, 302);
    return new URL(res.headers.get("location"), server.baseURL);
  }
  function rejected(u, code) {
    assert.equal(u.origin + u.pathname, "https://reports.example.test/browser");
    assert.equal(u.searchParams.get("error"), code);
    assert.equal(u.searchParams.get("state"), params.state);
    assert.equal(u.searchParams.get("iss"), base);
    assert.equal(u.searchParams.has("code"), false);
  }
  rejected(await authorize({}, { headers: {} }), "login_required");
  rejected(await authorize(), "consent_required");
  const untrusted = await authorize({ redirect_uri: "https://unregistered.example.test/return" });
  assert.equal(untrusted.origin + untrusted.pathname, base + "/error");
  assert.equal(untrusted.searchParams.has("state"), false);
  rejected(await authorize({ code_challenge: "" }), "invalid_request");
  rejected(await authorize({ scope: "unapproved" }), "invalid_scope");
  const timestamp = new Date().toISOString();
  db.prepare("INSERT INTO oauthConsent(id,clientId,userId,referenceId,scopes,createdAt,updatedAt) VALUES(?,?,?,?,?,?,?)")
    .run(randomUUID(), app.client_id, owner, "other-tenant", '["reports"]', timestamp, timestamp);
  rejected(await authorize(), "consent_required");
  async function consentPage(prompt) {
    const page = await authorize({ scope: "reports email", prompt, state: "signed ~* 中文 &+" });
    assert.equal(page.pathname, "/consent");
    const raw = page.search.slice(1);
    assert.equal(await verifyOAuthQueryParams(raw, "local-conformance-0123456789-abcdefghijk"), true);
    assert.equal(page.searchParams.get("client_id"), app.client_id);
    return raw;
  }
  async function decide(query, body) {
    const res = await json("/oauth2/consent", { oauth_query: query, ...body }, { cookie });
    return { status: res.status, body: await res.json() };
  }
  // A decision names the signed request it answers.
  const unsigned = await json("/oauth2/consent", { accept: true }, { cookie });
  assert.equal(unsigned.status, 400);
  assert.deepEqual(await unsigned.json(), { error: "invalid_request", error_description: "missing oauth query" });
  // A present signed query is verified first, then the body's types, then
  // the session, and the checks leave the prompt usable.
  const ordered = await consentPage();
  const forged = await json("/oauth2/consent", { accept: "yes", oauth_query: ordered + "&tampered=1" });
  assert.equal(forged.status, 400);
  assert.equal((await forged.json()).error, "invalid_signature");
  const mistyped = await json("/oauth2/consent", { accept: "yes", oauth_query: ordered });
  assert.equal(mistyped.status, 400);
  assert.deepEqual(await mistyped.json(), { code: "VALIDATION_ERROR", message: "[body.accept] Invalid input: expected boolean, received string" });
  const incomplete = await json("/oauth2/consent", { oauth_query: ordered, scope: 1 }, { cookie });
  assert.equal(incomplete.status, 400);
  assert.deepEqual(await incomplete.json(), { code: "VALIDATION_ERROR", message: "[body.accept] Invalid input: expected boolean, received undefined; [body.scope] Invalid input: expected string, received number" });
  assert.equal((await json("/oauth2/consent", { accept: true, oauth_query: ordered })).status, 401);
  const denied = await decide(ordered, { accept: false });
  assert.equal(denied.status, 200);
  assert.equal(denied.body.redirect, true);
  const denial = new URL(denied.body.url);
  assert.equal(denial.searchParams.get("error"), "access_denied");
  assert.equal(denial.searchParams.get("state"), "signed ~* 中文 &+");
  rejected(await authorize(), "consent_required");
  const signed = await consentPage("consent");
  const altered = new URLSearchParams(signed);
  altered.set("state", "changed");
  assert.equal((await decide(altered.toString(), { accept: true })).body.error, "invalid_signature");
  assert.equal((await decide(signed, { accept: true, scope: "offline_access" })).body.error, "invalid_request");
  const accepted = await decide(signed, { accept: true, scope: "reports" });
  assert.equal(accepted.status, 200, JSON.stringify(accepted.body));
  assert.equal(accepted.body.redirect, true);
  const reply = new URL(accepted.body.url);
  assert.equal(reply.searchParams.get("state"), "signed ~* 中文 &+");
  assert.equal(reply.searchParams.get("iss"), base);
  assert.ok(reply.searchParams.get("code"));
  const exchange = await server.send(new Request(base + "/oauth2/token", { method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ grant_type: "authorization_code", client_id: app.client_id, redirect_uri: callback,
      code: reply.searchParams.get("code"), code_verifier: verifier }) }));
  assert.equal(exchange.status, 200);
  assert.equal((await exchange.json()).scope, "reports");
  const approved = db.prepare("SELECT scopes FROM oauthConsent WHERE clientId=? AND userId=? AND referenceId IS NULL").get(app.client_id, owner);
  assert.deepEqual(JSON.parse(approved.scopes), ["reports"]);
  rejected(await authorize({ scope: "email" }), "consent_required");
  rejected(await authorize({ max_age: "0" }), "login_required");
  const full = await decide(await consentPage("consent"), { accept: true });
  assert.equal(full.status, 200);
  assert.ok(new URL(full.body.url).searchParams.get("code"));
  const laterDenial = await decide(await consentPage("consent"), { accept: false });
  assert.equal(new URL(laterDenial.body.url).searchParams.get("error"), "access_denied");
  const retained = db.prepare("SELECT scopes FROM oauthConsent WHERE clientId=? AND userId=? AND referenceId IS NULL").get(app.client_id, owner);
  assert.deepEqual(JSON.parse(retained.scopes), ["reports", "email"]);
  // A client that skips consent gets a code without one, but prompt=consent
  // still opens the consent page.
  const consentRows = db.prepare("SELECT * FROM oauthConsent WHERE clientId=? AND userId=?").all(app.client_id, owner);
  db.prepare("DELETE FROM oauthConsent WHERE clientId=? AND userId=?").run(app.client_id, owner);
  db.prepare("UPDATE oauthClient SET skipConsent=1 WHERE clientId=?").run(app.client_id);
  assert.ok((await authorize()).searchParams.get("code"), "a client that skips consent did not get a code");
  const forcedConsent = await consentPage("consent");
  assert.equal(new URLSearchParams(forcedConsent).has("code"), false);
  assert.ok(new URL((await decide(forcedConsent, { accept: true })).body.url).searchParams.get("code"));
  db.prepare("UPDATE oauthClient SET skipConsent=0 WHERE clientId=?").run(app.client_id);
  db.prepare("DELETE FROM oauthConsent WHERE clientId=? AND userId=?").run(app.client_id, owner);
  const insertConsent = db.prepare("INSERT INTO oauthConsent(id,clientId,userId,referenceId,scopes,createdAt,updatedAt) VALUES(?,?,?,?,?,?,?)");
  for (const row of consentRows) insertConsent.run(row.id, row.clientId, row.userId, row.referenceId, row.scopes, row.createdAt, row.updatedAt);
  // Denying a request whose client was disabled meanwhile lands on the
  // server's error page.
  const pending = await consentPage("consent");
  db.prepare("UPDATE oauthClient SET disabled=1 WHERE clientId=?").run(app.client_id);
  const orphaned = await decide(pending, { accept: false });
  db.prepare("UPDATE oauthClient SET disabled=0 WHERE clientId=?").run(app.client_id);
  assert.equal(orphaned.status, 200);
  assert.equal(orphaned.body.redirect, true);
  const errorPage = new URL(orphaned.body.url);
  assert.equal(errorPage.origin + errorPage.pathname, base + "/error", "a denial for a disabled client went to its callback");
  assert.equal(errorPage.searchParams.get("error"), "access_denied");
  for (const [method, consumer] of [["GET", "self"], ["POST", "peer"]]) {
    const u = await authorize({ max_age: "3600" }, { method, fetchResult: method === "POST" });
    assert.equal(u.searchParams.get("tab"), "details");
    assert.equal(u.searchParams.get("state"), params.state);
    assert.equal(u.searchParams.get("iss"), base);
    const code = u.searchParams.get("code");
    assert.match(code, /^[a-zA-Z0-9]{32}$/);
    const record = db.prepare("SELECT * FROM verification WHERE identifier=?").get(digest(code));
    assert.equal(Date.parse(record.expiresAt) - Date.parse(record.updatedAt), 600_000);
    const value = JSON.parse(record.value);
    assert.equal(value.userId, owner);
    assert.equal(value.query.max_age, undefined);
    assert.equal(value.query.redirect_uri, callback);
    const tokenBase = consumer === "self" ? base : "http://issuer.localhost/api/auth";
    const req = new Request(tokenBase + "/oauth2/token", { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ grant_type: "authorization_code", code, client_id: app.client_id, code_verifier: verifier, redirect_uri: callback }) });
    const res = consumer === "self" ? await server.send(req) : await issuer.handler(req);
    const output = await res.json();
    assert.equal(res.status, 200, JSON.stringify(output));
    assert.ok(output.access_token);
    assert.equal(output.scope, "reports");
  }
  // The user lists the personal consent and the tenant's, and narrowing the
  // personal one makes the dropped scope need consent again.
  const listed = await server.send(new Request(base + "/oauth2/get-consents", { headers: { cookie } }));
  assert.equal(listed.status, 200);
  const consents = (await listed.json()).filter(c => c.clientId === app.client_id);
  const personal = consents.find(c => c.referenceId === undefined || c.referenceId === null);
  assert.deepEqual(personal.scopes, ["reports", "email"]);
  assert.deepEqual(consents.find(c => c.referenceId === "other-tenant").scopes, ["reports"]);
  const narrowed = await json("/oauth2/update-consent", { id: personal.id, update: { scopes: ["reports"] } }, { cookie });
  assert.equal(narrowed.status, 200);
  rejected(await authorize({ scope: "email" }), "consent_required");
  assert.ok((await authorize()).searchParams.get("code"), "the narrowed consent no longer covered its remaining scope");
  // Consent is kept per user and per client: another user, or another
  // client of the same user, still needs consent.
  const second = await json("/sign-up/email", { name: "Other browser user", email: "authorize-browser-other@issuer.test", password: "browser authorization fixture" });
  assert.equal(second.status, 200);
  const secondCookie = second.headers.getSetCookie().map(v => v.split(";")[0]).join("; ");
  rejected(await authorize({}, { headers: { cookie: secondCookie } }), "consent_required");
  const sibling = await json("/oauth2/register", { redirect_uris: [callback], grant_types: ["authorization_code"],
    scope: "reports", token_endpoint_auth_method: "none" }, { cookie });
  assert.equal(sibling.status, 201);
  rejected(await authorize({ client_id: (await sibling.json()).client_id }), "consent_required");
  // Once the user deletes the consent, a silent authorization needs it again.
  const grant = db.prepare("SELECT id FROM oauthConsent WHERE clientId=? AND userId=? AND referenceId IS NULL").get(app.client_id, owner);
  const removed = await json("/oauth2/delete-consent", { id: grant.id }, { cookie });
  assert.equal(removed.status, 200);
  rejected(await authorize(), "consent_required");
}
