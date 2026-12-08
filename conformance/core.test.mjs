import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { once } from "node:events";
import { createHash } from "node:crypto";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { createInterface } from "node:readline";
import { DatabaseSync } from "node:sqlite";
import test, { after } from "node:test";
import { fileURLToPath } from "node:url";
import { betterAuth } from "better-auth";
import { passkey } from "@better-auth/passkey";
import { passkeyClient } from "@better-auth/passkey/client";
import { haveIBeenPwned } from "better-auth/plugins/haveibeenpwned";
import { createAuthClient } from "better-auth/client";
import { getMigrations } from "better-auth/db/migration";
import { customSession, emailOTP, organization, twoFactor, magicLink, oneTimeToken, jwt } from "better-auth/plugins";
import { customSessionClient, emailOTPClient, organizationClient, twoFactorClient, magicLinkClient, oneTimeTokenClient, jwtClient } from "better-auth/client/plugins";
import { createOTP } from "@better-auth/utils/otp";
import { base32 } from "@better-auth/utils/base32";

const harness = fileURLToPath(new URL(".", import.meta.url));
const email = "fixture@example.test";
const name = "Local Fixture";
const password = "local-conformance-password";

test("both runtimes publish the email login preference and persist it on the user", async (t) => {
  const { lastLoginMethod } = await import("better-auth/plugins");
  const cookieName = "authn.last_used_login_method";
  for (const setup of [
    () => reference(t, [lastLoginMethod({ storeInDatabase: true, cookieName })]),
    () => goFixture(t, ["last-login-method"]),
  ]) {
    const { client, requests } = instrument(await setup());
    const result = await client.signUp.email({ email, name, password });
    assert.equal(result.error, null);
    const cookie = requests.at(-1).cookies.find(item => item.name === cookieName);
    assert.ok(cookie, "registration should publish the preference");
    assert.ok(cookie.attributes.includes("max-age=2592000"));
    assert.ok(!cookie.attributes.includes("httponly"));
    const session = await client.getSession();
    assert.equal(session.data.user.lastLoginMethod, "email");
  }
});

async function reference(t, plugins = [], settings = {}) {
  const database = new DatabaseSync(":memory:");
  t.after(() => database.close());
  const baseURL = "http://reference.localhost";
  const options = Object.assign({
    advanced: { cookiePrefix: "authn" },
    baseURL,
    database,
    plugins,
    secret: "local-conformance-0123456789-abcdefghijk",
    emailAndPassword: { enabled: true },
    telemetry: { enabled: false },
  }, settings);
  await (await getMigrations(options)).runMigrations();
  const auth = betterAuth(options);
  return { baseURL, send: (request) => auth.handler(request), database, api: auth.api };
}

test("the pinned Stripe client manages owner billing and observes renewals on both runtimes", async (t) => {
  const { billingLifecycle } = await import("./stripe-lifecycle-fixture.mjs");
  await billingLifecycle(t, { reference, goFixture, instrument });
});

test("OpenAPI returns the pinned core and enabled username contracts over HTTP", async (t) => {
  const { compareOpenAPI } = await import("./openapi-contract.mjs");
  await compareOpenAPI(t, goFixture);
});

test("the OpenAPI reference page sends requests from Chrome and shows each response", async (t) => {
  const { referencePageRequests } = await import("./openapi-reference-page.mjs");
  await referencePageRequests(t, goFixture);
});

let fixtureBuild;
let buildDirectory;

async function buildFixture() {
  buildDirectory = await mkdtemp(join(tmpdir(), "authn-fixture-binary-"));
  const binary = join(buildDirectory, "fixture");
  const build = spawnSync("go", ["build", "-o", binary, "./fixture"], {
    cwd: harness, encoding: "utf8", timeout: 180_000,
  });
  if (build.error) throw build.error;
  assert.equal(build.status, 0, build.stderr);
  return binary;
}

after(async () => {
  if (buildDirectory) await rm(buildDirectory, { recursive: true, force: true });
});

async function goFixture(t, profiles = [], env = {}) {
  const binary = await (fixtureBuild ??= buildFixture());
  const dir = await mkdtemp(join(tmpdir(), "authn-conformance-"));
  let child;
  let exited;
  t.after(async () => {
    if (child && child.exitCode === null && !child.signalCode) {
      child.kill();
      await exited;
    }
    await rm(dir, { recursive: true, force: true });
  });
  const databasePath = join(dir, "auth.db");
  child = spawn(binary, [databasePath, ...profiles], { env: { ...process.env, ...env }, stdio: ["ignore", "pipe", "inherit"] });
  exited = once(child, "exit");
  const lines = createInterface({ input: child.stdout });
  const signal = AbortSignal.timeout(15_000);
  const [baseURL] = await Promise.race([
    once(lines, "line", { signal }),
    exited.then(([code]) => { throw new Error("Go fixture exited before listening (" + code + ")"); }),
  ]);
  lines.close();
  return { baseURL, send: fetch, databasePath };
}

// The official client calls this fetch hook for both runtimes. Each client owns
// one origin and a fresh, root-path cookie jar for this loopback HTTP fixture.
function instrument({ baseURL, basePath, send }, plugins = []) {
  const cookies = new Map();
  const requests = [];
  const client = createAuthClient({ baseURL, ...(basePath && {basePath}), plugins, fetchOptions: {
    customFetchImpl: async (url, options) => {
      assert.equal(new URL(url).origin, baseURL);
      const headers = new Headers(options.headers);
      headers.set("origin", baseURL);
      headers.set("user-agent", "authn-conformance");
      headers.set("x-forwarded-for", "127.0.0.1");
      if (cookies.size) {
        headers.set("cookie", [...cookies].map(([k, v]) => k + "=" + v).join("; "));
      }
      const request = new Request(url, { ...options, headers, redirect: "manual" });
      const response = await send(request);
      const cookieHeaders = [];
      for (const header of response.headers.getSetCookie()) {
        const [pair, ...attrs] = header.split(/;\s*/);
        const eq = pair.indexOf("=");
        const key = pair.slice(0, eq);
        const value = pair.slice(eq + 1);
        const attributes = attrs.map((a) => a.toLowerCase()).sort();
        if (attributes.includes("max-age=0")) cookies.delete(key);
        else cookies.set(key, value);
        cookieHeaders.push({ name: key, attributes });
      }
      cookieHeaders.sort((a, b) => a.name.localeCompare(b.name));
      requests.push({ method: request.method, path: new URL(url).pathname,
        status: response.status, cookies: cookieHeaders });
      return response;
    },
  } });
  return { client, requests };
}

// Preserve equality relationships between generated IDs and tokens across calls.
// Datetimes vary per run; assert that they parse and check the session lifetime.
function normalize(value, ids, key = "") {
  if (value === null || value === undefined) return value;
  if (value instanceof Date || ["createdAt", "updatedAt", "expiresAt"].includes(key)) {
    assert.ok(Number.isFinite(new Date(value).getTime()), "invalid " + key);
    return "<date>";
  }
  if (typeof value === "object") {
    return Object.fromEntries(Object.keys(value).sort().map((k) => [k, normalize(value[k], ids, k)]));
  }
  if (["id", "userId", "token"].includes(key)) {
    assert.equal(typeof value, "string");
    assert.ok(value.length);
    if (!ids.has(value)) ids.set(value, (key === "token" ? "token-" : "id-") + ids.size);
    return ids.get(value);
  }
  return value;
}

async function accountFlow(server) {
  const health = await server.send(new Request(server.baseURL + "/api/auth/ok"));
  assert.equal(health.status, 200);
  assert.match(health.headers.get("content-type"), /application\/json/);
  assert.deepEqual(await health.json(), { ok: true });
  const { client, requests } = instrument(server);
  const ids = new Map();
  const bodies = [];
  function record(result) {
    if (result.error) {
      const { code, message, status } = result.error;
      bodies.push({ code, message, status });
    } else {
      bodies.push(normalize(result.data, ids));
    }
    return result.data;
  }
  assert.equal(record(await client.getSession()), null);
  const registered = record(await client.signUp.email({ email, name, password }));
  assert.equal(registered?.user.email, email);
  const active = record(await client.getSession());
  assert.equal(active?.session.userId, registered.user.id);
  assert.equal(active.session.token, registered.token);
  assert.ok(Math.abs(+active.session.expiresAt - +active.session.createdAt - 604800000) < 1000);
  assert.ok(record(await client.signOut())?.success);
  assert.equal(record(await client.getSession()), null);
  record(await client.signIn.email({ email, password: "incorrect-password" }));
  const signedIn = record(await client.signIn.email({ email, password }));
  assert.equal(signedIn?.user.id, registered.user.id);
  assert.notEqual(signedIn.token, registered.token);
  assert.equal(record(await client.getSession())?.session.token, signedIn.token);
  assert.ok(record(await client.signOut())?.success); // final sign-out
  assert.equal(record(await client.getSession()), null);
  return { requests, bodies };
}

test("the official client sees the same email account and session lifecycle", async (t) => {
  const expected = await accountFlow(await reference(t));
  const actual = await accountFlow(await goFixture(t));
  assert.deepEqual(actual, expected);
});

test("a shared SQLite account consumes reference verification and password reset links in Go", async (t) => {
  const go = await goFixture(t);
  const db = new DatabaseSync(go.databasePath);
  t.after(() => db.close());
  let verification;
  let reset;
  const auth = betterAuth({
    advanced: { cookiePrefix: "authn" },
    baseURL: go.baseURL, database: db,
    secret: "local-conformance-0123456789-abcdefghijk",
    emailAndPassword: {
      enabled: true,
      sendResetPassword: async (message) => { reset = message; },
    },
    emailVerification: {
      sendVerificationEmail: async (message) => { verification = message; },
    },
    telemetry: { enabled: false },
  });
  const person = { email: "links@example.test", name: "Mail Fixture", password: "old fixture password" };
  const { user } = await auth.api.signUpEmail({ body: person });
  await auth.api.sendVerificationEmail({ body: { email: person.email } });
  assert.equal(verification.user.id, user.id);
  const verified = await fetch(go.baseURL + "/api/auth/verify-email?" + new URLSearchParams({ token: verification.token }));
  assert.equal(verified.status, 200);
  assert.deepEqual(await verified.json(), { status: true, user: null });
  await auth.api.requestPasswordReset({ body: { email: person.email, redirectTo: "/recover" } });
  assert.equal(reset.user.id, user.id);
  const callback = await fetch(reset.url, { redirect: "manual" });
  assert.equal(callback.status, 302);
  assert.equal(new URL(callback.headers.get("location")).searchParams.get("token"), reset.token);
  const newPassword = "replacement fixture password";
  const change = () => fetch(go.baseURL + "/api/auth/reset-password", {
    method: "POST", headers: { "content-type": "application/json" },
    body: JSON.stringify({ token: reset.token, newPassword }),
  });
  assert.equal((await change()).status, 200);
  assert.equal((await change()).status, 400);
  const signedIn = await auth.api.signInEmail({ body: { email: person.email, password: newPassword } });
  assert.equal(signedIn.user.id, user.id);
  assert.equal(signedIn.user.emailVerified, true);
});

test("the official organization client can create, select, invite and accept across both runtimes", async (t) => {
  for (const target of [await reference(t, [organization()]), await goFixture(t, ["organization"])]) {
    const owner = instrument(target, [organizationClient()]).client;
    const invitee = instrument(target, [organizationClient()]).client;
    function ok(response) { assert.equal(response.error, null); return response.data; }
    const creator = ok(await owner.signUp.email({ email: "owner@example.test", name, password })).user;
    const recipient = ok(await invitee.signUp.email({ email: "member@example.test", name, password })).user;
    const org = ok(await owner.organization.create({ name: "Team Example", slug: "team-example" }));
    assert.equal(org.members[0].userId, creator.id);
    assert.equal(org.members[0].role, "owner");
    assert.equal(ok(await owner.getSession()).session.activeOrganizationId, org.id);
    assert.deepEqual(ok(await invitee.organization.list()), []);
    const denied = await invitee.organization.getOrganization({ query: { organizationId: org.id } });
    assert.equal(denied.error?.status, 403);
    const pending = ok(await owner.organization.inviteMember({ email: recipient.email, role: "member" }));
    assert.equal(pending.organizationId, org.id);
    const accepted = ok(await invitee.organization.acceptInvitation({ invitationId: pending.id }));
    assert.equal(accepted.invitation.status, "accepted");
    assert.equal(accepted.member.role, "member");
    assert.equal(accepted.member.userId, recipient.id);
    assert.deepEqual(ok(await invitee.organization.list()).map((item) => item.id), [org.id]);
    ok(await invitee.organization.setActive({ organizationId: null }));
    assert.equal(ok(await invitee.organization.getOrganization()), null);
    assert.equal(ok(await invitee.organization.setActive({ organizationSlug: org.slug })).id, org.id);
  }
});

test("authenticator enrollment and backup challenges work through the public client", async (t) => {
  function ok(response) { assert.equal(response.error, null); return response.data; }
  for (const target of [await reference(t, [twoFactor()]), await goFixture(t, ["two-factor"])]) {
    const { client } = instrument(target, [twoFactorClient()]);
    const user = ok(await client.signUp.email({ email, name, password })).user;
    const enrollment = ok(await client.twoFactor.enable({ password }));
    const uri = new URL(enrollment.totpURI);
    assert.equal(uri.protocol, "otpauth:");
    const generator = createOTP(base32.decode(uri.searchParams.get("secret")));
    assert.equal(ok(await client.twoFactor.verifyTotp({ code: await generator.totp() })).user.id, user.id);
    assert.equal(ok(await client.getSession()).user.twoFactorEnabled, true);
    ok(await client.signOut());
    assert.equal(ok(await client.signIn.email({ email, password })).twoFactorRedirect, true);
    assert.equal(ok(await client.getSession()), null);
    const [used, spare] = enrollment.backupCodes;
    assert.equal(ok(await client.twoFactor.verifyBackupCode({ code: used })).user.id, user.id);
    assert.equal(ok(await client.getSession()).user.id, user.id);
    ok(await client.signOut());
    assert.equal(ok(await client.signIn.email({ email, password })).twoFactorRedirect, true);
    assert.ok((await client.twoFactor.verifyBackupCode({ code: used })).error);
    assert.equal(ok(await client.twoFactor.verifyBackupCode({ code: spare })).user.id, user.id);
  }
});

test("the two-factor client reports the methods, replaces backup codes and turns the factor off on both runtimes", async (t) => {
  function ok(response) { assert.equal(response.error, null, JSON.stringify(response.error)); return response.data; }
  for (const target of [await reference(t, [twoFactor()]), await goFixture(t, ["two-factor"])]) {
    const redirects = [];
    const { client } = instrument(target, [twoFactorClient({ onTwoFactorRedirect: (context) => { redirects.push(context.twoFactorMethods); } })]);
    ok(await client.signUp.email({ email, name, password }));
    const enrollment = ok(await client.twoFactor.enable({ password }));
    const generator = createOTP(base32.decode(new URL(enrollment.totpURI).searchParams.get("secret")));
    ok(await client.twoFactor.verifyTotp({ code: await generator.totp() }));
    ok(await client.signOut());
    ok(await client.signIn.email({ email, password }));
    assert.deepEqual(redirects, [["totp"]]);
    ok(await client.twoFactor.verifyBackupCode({ code: enrollment.backupCodes[0] }));
    // New backup codes replace the old ones.
    const renewed = ok(await client.twoFactor.generateBackupCodes({ password }));
    assert.equal(renewed.status, true);
    assert.equal(renewed.backupCodes.length, 10);
    ok(await client.signOut());
    ok(await client.signIn.email({ email, password }));
    assert.ok((await client.twoFactor.verifyBackupCode({ code: enrollment.backupCodes[1] })).error);
    ok(await client.twoFactor.verifyBackupCode({ code: renewed.backupCodes[0] }));
    // With the factor off, a password sign-in completes at once.
    assert.equal(ok(await client.twoFactor.disable({ password })).status, true);
    ok(await client.signOut());
    const direct = ok(await client.signIn.email({ email, password }));
    assert.equal(direct.twoFactorRedirect, undefined);
    assert.equal(typeof direct.token, "string");
    assert.equal(redirects.length, 2);
  }
});

test("the official client enforces the password range policy on credential writes", async (t) => {
  const blocked = "local breached fixture with a synthetic range";
  const safe = "local clean fixture with a different synthetic range";
  const digest = createHash("sha1").update(blocked).digest("hex").toUpperCase();
  const go = await goFixture(t, [], { CONFORMANCE_SYNTHETIC_BREACH: digest });
  const upstream = await reference(t, [haveIBeenPwned()]);
  let ranges = 0;
  t.mock.method(globalThis, "fetch", async (input, init) => {
    const r = new Request(input, init);
    const u = new URL(r.url);
    assert.equal(u.origin, "https://api.pwnedpasswords.com");
    assert.match(u.pathname, /^\/range\/[A-F0-9]{5}$/);
    assert.equal(r.headers.get("add-padding"), "true");
    ranges++;
    return new Response(u.pathname.endsWith(digest.slice(0, 5)) ? digest.slice(5) + ":3\r\n" : "0".repeat(35) + ":0\r\n", {
      headers: { "content-type": "text/plain" },
    });
  });
  for (const server of [upstream, go]) {
    const { client } = instrument(server);
    const signUp = (password) => client.signUp.email({ email, name, password });
    const denied = await signUp(blocked);
    assert.equal(denied.error?.status, 400);
    assert.equal(denied.error.code, "PASSWORD_COMPROMISED");
    assert.equal((await signUp(safe)).data?.user.email, email);
    const change = await client.changePassword({ currentPassword: safe, newPassword: blocked });
    assert.equal(change.error?.code, "PASSWORD_COMPROMISED");
    const before = ranges;
    assert.equal((await client.signIn.email({ email, password: safe })).data?.user.email, email);
    assert.equal(ranges, before);
  }
  assert.equal(ranges, 3);
});

test("shared SQLite verifies hashed magic links in either runtime", async (t) => {
  const go = await goFixture(t, [], { CONFORMANCE_MAILBOX: "1" });
  const database = new DatabaseSync(go.databasePath);
  t.after(() => database.close());
  let sent;
  const ref = betterAuth({
    advanced: { cookiePrefix: "authn" },
    baseURL: go.baseURL, database, secret: "local-conformance-0123456789-abcdefghijk",
    plugins: [magicLink({storeToken:"hashed", sendMagicLink: async (message) => { sent = message; }})],
    emailAndPassword: {enabled: true}, telemetry: {enabled: false},
  });
  const browser = instrument(go, [magicLinkClient()]).client;
  const official = instrument({baseURL:go.baseURL,send:(r)=>ref.handler(r)},[magicLinkClient()]).client;
  const mailbox = "shared-inbox@example.test";
  assert.equal((await official.signIn.magicLink({email:mailbox,name})).data.status,true);
  const goUser = (await browser.magicLink.verify({query:{token:sent.token}})).data.user;
  assert.equal(goUser.emailVerified,true);
  assert.equal(goUser.email,mailbox);
  assert.equal((await browser.signIn.magicLink({email:mailbox})).data.status,true);
  const fromGo = JSON.parse(await readFile(join(dirname(go.databasePath),"mailbox.json"),"utf8"));
  const verified = await official.magicLink.verify({query:{token:fromGo.Token}});
  assert.equal(verified.error,null);
  assert.equal(verified.data.user.id,goUser.id);
  const replay = await fetch(fromGo.URL,{redirect:"manual"});
  assert.equal(replay.status,302);
  assert.equal(new URL(replay.headers.get("location")).searchParams.get("error"),"INVALID_TOKEN");
});

test("stored provider account selection, refresh, and user info match the reference", async (t) => {
  const { providerCredentials } = await import("./provider-credentials.mjs");
  await providerCredentials(t, goFixture);
});

test("shared SQLite transfers a session with one-time tokens from either runtime", async (t) => {
  const go = await goFixture(t, [], { CONFORMANCE_TRANSFER: "1" });
  const database = new DatabaseSync(go.databasePath);
  t.after(() => database.close());
  const ref = betterAuth({
    advanced: { cookiePrefix: "authn" },
    baseURL: go.baseURL, database, secret: "local-conformance-0123456789-abcdefghijk",
    plugins: [oneTimeToken({storeToken:"hashed"})],
    emailAndPassword: {enabled: true}, telemetry: {enabled:false},
  });
  const official = instrument({baseURL:go.baseURL,send:(r)=>ref.handler(r)},[oneTimeTokenClient()]).client;
  const receiver = instrument(go,[oneTimeTokenClient()]).client;
  const original = (await official.signUp.email({email,name,password})).data;
  const fromReference = (await official.oneTimeToken.generate()).data.token;
  const accepted = (await receiver.oneTimeToken.verify({token:fromReference})).data;
  assert.equal(accepted.session.token,original.token);
  assert.equal(accepted.user.id,original.user.id);
  assert.equal((await official.oneTimeToken.verify({token:fromReference})).error.status,400);
  const fromGo = (await receiver.oneTimeToken.generate()).data.token;
  const third = instrument({baseURL:go.baseURL,send:(r)=>ref.handler(r)},[oneTimeTokenClient()]).client;
  assert.equal((await third.oneTimeToken.verify({token:fromGo})).data.session.token,original.token);
  assert.equal((await third.getSession()).data.user.id,original.user.id);
  assert.equal((await receiver.oneTimeToken.verify({token:fromGo})).error.status,400);
});

test("the official passkey client obtains registration and discoverable login options", async (t) => {
  const config = { rpID: "example.test", rpName: "Local Test", origin: "https://accounts.example.test", authenticatorSelection: { userVerification: "required" } };
  for (const server of [await reference(t, [passkey(config)]), await goFixture(t, ["passkey"])]) {
    const { client } = instrument(server, [passkeyClient()]);
    const login = await client.passkey.generateAuthenticateOptions();
    assert.equal(login.error, null);
    assert.equal(login.data.rpId, config.rpID);
    assert.equal(login.data.userVerification, "required");
    assert.ok(login.data.challenge.length >= 22);
    assert.equal((await client.signUp.email({ email, name, password })).data.user.email, email);
    const creation = await client.passkey.generateRegisterOptions();
    assert.equal(creation.error, null);
    assert.deepEqual(creation.data.rp, { id: config.rpID, name: config.rpName });
    assert.ok(creation.data.user.id.length > 0);
    assert.ok(creation.data.pubKeyCredParams.some((p) => p.type === "public-key" && p.alg === -7));
    assert.deepEqual((await client.passkey.listUserPasskeys()).data, []);
  }
});

test("the official client reads the configured custom session response", async (t) => {
  const ref = await reference(t, [customSession(async ({ user }) => ({ viewer: user.email }))]);
  const go = await goFixture(t, [], { CONFORMANCE_SESSION_VIEW: "1" });
  for (const server of [ref, go]) {
    const { client } = instrument(server, [customSessionClient()]);
    assert.equal((await client.getSession()).data, null);
    assert.equal((await client.signUp.email({ email, name, password })).error, null);
    assert.deepEqual((await client.getSession()).data, { viewer: email });
  }
});

test("isolated issuers publish public keys and issue verifiable service tokens", async (t) => {
  const { createLocalJWKSet, createRemoteJWKSet, customFetch, jwtVerify } = await import("jose");
  const issued = [];
  const payloads = [];
  for (const target of [await reference(t, [jwt()]), await goFixture(t, ["jwt"])]) {
    const { client } = instrument(target, [jwtClient()]);
    const keys = (await client.jwks()).data;
    assert.equal(keys.keys.length, 1);
    assert.equal(keys.keys[0].d, undefined);
    const registration = await client.signUp.email({ email, name, password });
    assert.equal(registration.error, null);
    const response = await client.token();
    assert.equal(response.error, null);
    const token = response.data.token;
    const jwks = createLocalJWKSet(keys);
    const { payload, protectedHeader } = await jwtVerify(token, jwks, {
      algorithms: ["EdDSA"], issuer: target.baseURL, audience: target.baseURL,
    });
    assert.equal(payload.sub, registration.data.user.id);
    assert.equal(payload.exp - payload.iat, 900);
    assert.equal(protectedHeader.kid, keys.keys[0].kid);
    // A verifier that fetches the key set from the server accepts it too.
    const remote = createRemoteJWKSet(new URL(target.baseURL + "/api/auth/jwks"), { [customFetch]: (url, options) => target.send(new Request(url, options)) });
    const fetched = await jwtVerify(token, remote, { issuer: target.baseURL, audience: target.baseURL });
    assert.equal(fetched.payload.sub, registration.data.user.id);
    assert.equal(fetched.protectedHeader.kid, keys.keys[0].kid);
    // The default payload is the whole user.
    const user = registration.data.user;
    assert.deepEqual([payload.id, payload.name, payload.email, payload.emailVerified, payload.image ?? null], [user.id, user.name, user.email, user.emailVerified, user.image ?? null]);
    const claims = Object.keys(payload).filter((name) => !["iat", "exp", "iss", "aud", "sub"].includes(name)).sort();
    payloads.push(Object.fromEntries(claims.map((name) => [name, payload[name] === null ? "null" : typeof payload[name]])));
    issued.push({ token, jwks });
  }
  assert.deepEqual(payloads[1], payloads[0]);
  assert.deepEqual(Object.keys(payloads[0]), ["createdAt", "email", "emailVerified", "id", "image", "name", "updatedAt"]);
  await assert.rejects(jwtVerify(issued[0].token, issued[1].jwks));
  await assert.rejects(jwtVerify(issued[1].token, issued[0].jwks));
});

test("the published client reads the key set at a configured path on both runtimes", async (t) => {
  const keyPath = "/.well-known/jwks.json";
  for (const target of [await reference(t, [jwt({ jwks: { jwksPath: keyPath } })]), await goFixture(t, ["jwt"], { CONFORMANCE_JWKS_PATH: keyPath })]) {
    const { client } = instrument(target, [jwtClient({ jwks: { jwksPath: keyPath } })]);
    const configured = await client.jwks();
    assert.equal(configured.error, null);
    assert.equal(configured.data.keys.length, 1);
    assert.equal(configured.data.keys[0].d, undefined);
    const { client: unconfigured } = instrument(target, [jwtClient()]);
    assert.equal((await unconfigured.jwks()).error.status, 404);
  }
});

test("device grants created in either runtime can issue a first-party session in the other", async (t) => {
  const { deviceAuthorization } = await import("better-auth/plugins");
  const { deviceAuthorizationClient } = await import("better-auth/client/plugins");
  const go = await goFixture(t, ["device-authorization"]);
  const db = new DatabaseSync(go.databasePath);
  t.after(() => db.close());
  const refOrigin = "http://reference.localhost";
  const refAuth = betterAuth({ baseURL: refOrigin, database: db, secret: "local-conformance-0123456789-abcdefghijk",
    plugins: [deviceAuthorization()], emailAndPassword: { enabled: true }, telemetry: { enabled: false } });
  const ref = { baseURL: refOrigin, send: (req) => refAuth.handler(req) };
  const identities = new Map();
  for (const runtime of [go, ref]) {
    const owner = instrument(runtime, [deviceAuthorizationClient()]).client;
    const login = identities.size ? await owner.signIn.email({ email, password }) : await owner.signUp.email({ email, password, name });
    assert.equal(login.error, null);
    identities.set(runtime, owner);
  }
  for (const [issuer, redeemer] of [[ref, go], [go, ref]]) {
    const machine = instrument(issuer, [deviceAuthorizationClient()]).client;
    const otherMachine = instrument(redeemer, [deviceAuthorizationClient()]).client;
    const { data: code, error } = await machine.device.code({ client_id: "console", scope: "read" });
    assert.equal(error, null);
    const review = await identities.get(redeemer).device({ query: { user_code: code.user_code } });
    assert.equal(review.data?.scope, "read");
    assert.equal(review.data?.client_id, "console");
    assert.deepEqual((await identities.get(issuer).device.approve({ userCode: code.user_code })).data, { success: true });
    const args = { client_id: "console", device_code: code.device_code, grant_type: "urn:ietf:params:oauth:grant-type:device_code" };
    const grant = await otherMachine.device.token(args);
    assert.equal(grant.error, null);
    assert.equal(grant.data.token_type, "Bearer");
    assert.equal(grant.data.scope, "read");
    const persisted = db.prepare('SELECT u.email FROM session s JOIN user u ON u.id=s.userId WHERE s.token=?').get(grant.data.access_token);
    assert.equal(persisted.email, email);
    assert.equal((await machine.device.token(args)).error.error, "invalid_grant");
    const denied = await machine.device.code({ client_id: "console" });
    await identities.get(redeemer).device({ query: { user_code: denied.data.user_code } });
    assert.equal((await identities.get(issuer).device.deny({ userCode: denied.data.user_code })).data.success, true);
    assert.equal((await otherMachine.device.token({ ...args, device_code: denied.data.device_code })).error.error, "access_denied");
  }
});


test("shared SQLite accepts email OTP codes and prevents replay across runtimes", async (t) => {
  const go = await goFixture(t, [], { AUTH_TEST_EMAIL_OTP_MAILBOX: "1" });
  const database = new DatabaseSync(go.databasePath);
  t.after(() => database.close());
  let sent;
  const ref = betterAuth({
    baseURL: go.baseURL, database, secret: "local-conformance-0123456789-abcdefghijk",
    plugins: [emailOTP({ storeOTP: "hashed", changeEmail: {enabled:true, verifyCurrentEmail:true}, sendVerificationOTP: async (m) => { sent = m; } })],
    emailAndPassword: { enabled: true }, telemetry: { enabled: false },
  });
  const official = instrument({baseURL: go.baseURL, send: (r) => ref.handler(r)}, [emailOTPClient()]).client;
  const browser = instrument(go, [emailOTPClient()]).client;
  const email = "otp-inbox@example.test";
  assert.equal((await official.emailOtp.sendVerificationOtp({ email, type: "sign-in" })).data.success, true);
  const firstCode = sent.otp;
  // The client toggles its session signal after Go's successful answers.
  let signals = 0;
  browser.$store.listen("$sessionSignal", () => signals++);
  const settle = () => new Promise(resolve => setTimeout(resolve, 30));
  await settle();
  const before = signals;
  const login = await browser.signIn.emailOtp({ email, otp: firstCode, name: "Mailbox" });
  assert.equal(login.data?.user.emailVerified, true);
  await settle();
  assert.equal(signals, before + 1, "the session signal did not toggle after an email code sign-in");
  assert.equal((await official.signIn.emailOtp({ email, otp: firstCode })).error?.code, "INVALID_OTP");
  assert.equal((await browser.forgetPassword.emailOtp({ email })).data.success, true);
  const forgotten = JSON.parse(await readFile(join(dirname(go.databasePath), "email-otp.json"), "utf8"));
  assert.equal(forgotten.Type, "forget-password");
  assert.equal(forgotten.Email, email);
  assert.equal((await browser.emailOtp.requestPasswordReset({ email })).data.success, true);
  const delivered = JSON.parse(await readFile(join(dirname(go.databasePath), "email-otp.json"), "utf8"));
  assert.equal(delivered.Type, "forget-password");
  // Checking a code at Go neither accepts a wrong one nor spends the right one.
  const wrong = delivered.OTP.slice(0, -1) + ((Number(delivered.OTP.at(-1)) + 1) % 10);
  const signalsBeforeCheck = signals;
  assert.equal((await browser.emailOtp.checkVerificationOtp({ email, otp: wrong, type: "forget-password" })).error?.code, "INVALID_OTP");
  assert.equal((await browser.emailOtp.checkVerificationOtp({ email, otp: delivered.OTP, type: "forget-password" })).data.success, true, "the client's code check failed at Go");
  await settle();
  assert.equal(signals, signalsBeforeCheck);
  assert.equal((await official.emailOtp.checkVerificationOtp({ email, otp: delivered.OTP, type: "forget-password" })).data.success, true);
  assert.equal((await official.emailOtp.resetPassword({ email, otp: delivered.OTP, password })).data.success, true);
  assert.equal((await browser.emailOtp.resetPassword({ email, otp: delivered.OTP, password })).error?.code, "INVALID_OTP");
  assert.equal((await browser.signIn.email({ email, password })).data?.user.id, login.data.user.id);
  assert.equal((await official.signIn.email({ email, password })).data?.user.id, login.data.user.id);
  const currentProof = await ref.api.createVerificationOTP({body: {email, type:"email-verification"}});
  const newEmail = "updated-otp@example.test";
  const signalsBeforeChange = signals;
  assert.equal((await browser.emailOtp.requestEmailChange({newEmail, otp:currentProof})).data?.success, true);
  await settle();
  assert.equal(signals, signalsBeforeChange + 1, "the session signal did not toggle after an email change request");
  const change = JSON.parse(await readFile(join(dirname(go.databasePath),"email-otp.json"),"utf8"));
  assert.equal(change.Type,"change-email");
  assert.equal((await official.emailOtp.changeEmail({newEmail, otp:change.OTP})).data?.success,true);
  assert.equal((await browser.getSession()).data?.user.email, newEmail);
  assert.equal((await browser.emailOtp.sendVerificationOtp({email:newEmail, type:"email-verification"})).data?.success,true);
  const existing = JSON.parse(await readFile(join(dirname(go.databasePath),"email-otp.json"),"utf8"));
  assert.equal((await official.emailOtp.requestEmailChange({newEmail:email,otp:existing.OTP})).data?.success,true);
  assert.equal(sent.email,email);
  assert.equal((await browser.emailOtp.changeEmail({newEmail:email,otp:sent.otp})).data?.success,true);
  assert.equal((await browser.getSession()).data?.user.email,email);
});

test("the official multi-session client remembers, switches and revokes accounts per device", async (t) => {
  const { multiSession } = await import("better-auth/plugins");
  const { multiSessionClient } = await import("better-auth/client/plugins");
  for (const runtime of [await reference(t, [multiSession({ maximumSessions: 2 })]),
    await goFixture(t, [], { CONFORMANCE_MULTI_SESSION: "1" })]) {
    const device = instrument(runtime, [multiSessionClient()]).client;
    const second = instrument(runtime, [multiSessionClient()]).client;
    const api = device.multiSession;
    assert.deepEqual((await api.listDeviceSessions()).data, []);
    const logins = [];
    for (const label of ["alice", "bob", "carol"]) {
      const result = await device.signUp.email({ email: label + "@example.test", name: label, password });
      assert.equal(result.error, null);
      logins.push(result.data.token);
    }
    const rows = (await api.listDeviceSessions()).data;
    assert.deepEqual(rows.map((r) => r.user.name).sort(), ["alice", "bob"]);
    assert.equal((await device.getSession()).data.session.token, logins[2]);
    assert.equal((await api.setActive({ sessionToken: logins[2] })).error.code, "INVALID_SESSION_TOKEN");
    assert.equal((await second.multiSession.setActive({ sessionToken: logins[0] })).error.code, "INVALID_SESSION_TOKEN");
    assert.equal((await api.setActive({ sessionToken: logins[0] })).data.session.token, logins[0]);
    assert.equal((await device.getSession()).data.user.name, "alice");
    assert.deepEqual((await api.revoke({ sessionToken: logins[0] })).data, { status: true });
    assert.equal((await device.getSession()).data.user.name, "bob");
    assert.equal((await api.setActive({ sessionToken: logins[0] })).error.code, "INVALID_SESSION_TOKEN");
    assert.equal((await second.signIn.email({ email: "bob@example.test", password })).error, null);
    assert.deepEqual((await device.signOut()).data, { success: true });
    assert.deepEqual((await api.listDeviceSessions()).data, []);
    assert.equal((await second.getSession()).data.user.name, "bob");
  }
});

test("custom session projection on the device list is opt-in", async (t) => {
  const { multiSession } = await import("better-auth/plugins");
  const { multiSessionClient } = await import("better-auth/client/plugins");
  for (const enabled of [false, true]) {
    const plugins = [multiSession(), customSession(async ({ user }) => ({ viewer: user.email }), {},
      { shouldMutateListDeviceSessionsEndpoint: enabled })];
    const fixtures = [await reference(t, plugins), await goFixture(t, [], {
      CONFORMANCE_MULTI_SESSION: "1", CONFORMANCE_SESSION_VIEW: "1", CONFORMANCE_DEVICE_VIEW: enabled ? "1" : "0",
    })];
    for (const runtime of fixtures) {
      const { client } = instrument(runtime, [multiSessionClient(), customSessionClient()]);
      const first = await client.signUp.email({ email, password, name });
      assert.equal(first.error, null);
      assert.equal((await client.signUp.email({ email: "second@example.test", password, name })).error, null);
      const rows = (await client.multiSession.listDeviceSessions()).data;
      if (enabled) {
        assert.deepEqual(rows.map((r) => Object.keys(r)), [["viewer"], ["viewer"]]);
        assert.deepEqual(rows.map((r) => r.viewer).sort(), [email, "second@example.test"].sort());
      } else {
        assert.deepEqual(rows.map((r) => r.user.email).sort(), [email, "second@example.test"].sort());
      }
      assert.equal((await client.multiSession.setActive({ sessionToken: first.data.token })).data.user.email, email);
    }
  }
});

test("organization teams manage memberships and scoped invitations with the official client", async (t) => {
  const teamOptions = { teams: { enabled: true } };
  for (const runtime of [await reference(t, [organization(teamOptions)]),
    await goFixture(t, ["organization-teams"])]) {
    const make = () => instrument(runtime, [organizationClient(teamOptions)]).client;
    const owner = make(), alice = make(), outsider = make();
    const ok = (res) => { assert.equal(res.error, null, JSON.stringify(res.error)); return res.data; };
    const boss = ok(await owner.signUp.email({ name, email, password })).user;
    const peer = ok(await alice.signUp.email({ name: "Alice", email: "alice@example.test", password })).user;
    ok(await outsider.signUp.email({ name: "Other", email: "other@example.test", password }));
    const org = owner.organization;
    const group = ok(await org.create({ name: "Studio", slug: "studio" }));
    const initial = ok(await org.listTeams())[0];
    assert.equal(initial.name, "Studio");
    assert.equal(ok(await owner.getSession()).session.activeTeamId, initial.id);
    const made = ok(await org.createTeam({ name: "Editing" }));
    assert.equal(made.organizationId, group.id);
    assert.equal(ok(await org.updateTeam({ teamId: made.id, data: { name: "Editorial" } })).name, "Editorial");
    assert.equal((await org.setActiveTeam({ teamId: made.id })).error.code, "USER_IS_NOT_A_MEMBER_OF_THE_TEAM");
    const member = ok(await org.addTeamMember({ teamId: made.id, userId: boss.id }));
    assert.equal(ok(await org.addTeamMember({ teamId: made.id, userId: boss.id })).id, member.id);
    assert.equal(ok(await org.setActiveTeam({ teamId: made.id })).id, made.id);
    const otherGroup = ok(await outsider.organization.create({ name: "Independent", slug: "independent" }));
    const foreign = ok(await outsider.organization.listTeams())[0];
    assert.equal((await org.inviteMember({ email: peer.email, role: "member", organizationId: group.id, teamId: foreign.id })).error.code, "TEAM_NOT_FOUND");
    assert.equal((await org.updateTeam({ teamId: foreign.id, data: { organizationId: group.id, name: "Invalid" } })).error.code, "TEAM_NOT_FOUND");
    assert.equal((await outsider.organization.listTeams({ query: { organizationId: group.id } })).error.code, "YOU_ARE_NOT_ALLOWED_TO_ACCESS_THIS_ORGANIZATION");
    const invitation = ok(await org.inviteMember({ email: peer.email, role: "member", teamId: [initial.id, made.id] }));
    ok(await alice.organization.acceptInvitation({ invitationId: invitation.id }));
    assert.deepEqual(ok(await alice.organization.listUserTeams()).map((t) => t.name).sort(), ["Editorial", "Studio"]);
    const set = ok(await alice.organization.setActiveTeam({ teamId: made.id }));
    assert.equal(set.id, made.id);
    assert.deepEqual(ok(await alice.organization.listTeamMembers()).map((m) => m.userId).sort(), [boss.id, peer.id].sort());
    assert.equal((await alice.organization.createTeam({ name: "Denied" })).error.code, "YOU_ARE_NOT_ALLOWED_TO_CREATE_TEAMS_IN_THIS_ORGANIZATION");
    assert.deepEqual(ok(await org.removeTeamMember({ teamId: made.id, userId: peer.id })), { message: "Team member removed successfully." });
    assert.equal((await alice.organization.listTeamMembers({ query: { teamId: made.id } })).error.code, "USER_IS_NOT_A_MEMBER_OF_THE_TEAM");
    ok(await org.setActiveTeam({ teamId: initial.id }));
    assert.deepEqual(ok(await org.removeTeam({ teamId: made.id })), { message: "Team removed successfully." });
    assert.deepEqual(ok(await org.listTeams()).map((t) => t.id), [initial.id]);
    assert.equal(otherGroup.id, ok(await outsider.getSession()).session.activeOrganizationId);
  }
});

test("the pinned One Tap client signs in to Go with a nonce issued by the application host", async (t) => {
  const { oneTapClient, anonymousClient } = await import("better-auth/client/plugins");
  const { generateKeyPair, exportJWK, SignJWT } = await import("jose");
  const { publicKey, privateKey } = await generateKeyPair("RS256", { extractable: true });
  const key = await exportJWK(publicKey);
  const go = await goFixture(t, ["anonymous"], { CONFORMANCE_ONE_TAP_JWKS: JSON.stringify({ keys: [{ ...key, alg: "RS256", kid: "local" }] }), CONFORMANCE_DISABLE_DIRECT_ID_TOKEN: "google", CONFORMANCE_ACCOUNT_FIELDS: "1" });
  const clientId = "fixture.apps.googleusercontent.com";
  const { client } = instrument(go, [oneTapClient({ clientId }), anonymousClient()]);
  const guest = await client.signIn.anonymous();
  assert.equal(guest.data.user.isAnonymous, true);
  const { data } = await client.$fetch("/test/host-challenge", { method: "POST", body: {} });
  assert.equal(data.clientId, clientId);
  const name = "Host-bound Google user", email = "host-nonce@example.test";
  const credential = await new SignJWT({ nonce: data.nonce, name, email, email_verified: true })
    .setProtectedHeader({ alg: "RS256", kid: "local" }).setSubject("subject").setIssuer("https://accounts.google.com")
    .setAudience(clientId).setIssuedAt().setExpirationTime("5m").sign(privateKey);
  let init;
  const previous = globalThis.window;
  globalThis.window = { document: {}, googleScriptInitialized: true, google: { accounts: { id: {
    initialize(config) { init = config; }, prompt() { init.callback({ credential }); },
  } } } };
  t.after(() => { if (previous === undefined) delete globalThis.window; else globalThis.window = previous; });
  await client.oneTap({ nonce: data.nonce, fetchOptions: {} });
  assert.equal(init.nonce, data.nonce);
  assert.equal((await client.getSession()).data.user.email, email);
  const db = new DatabaseSync(go.databasePath);
  try { assertOneTapAccount(db, guest.data.user.id); }
  finally { db.close(); }
  const replay = await client.$fetch("/one-tap/callback", { method: "POST", body: { idToken: credential } });
  assert.equal(replay.error.status, 400);
});

test("independent organization servers share team invitations, memberships and seat counts", async (t) => {
  const go = await goFixture(t, ["organization-teams"]);
  const db = new DatabaseSync(go.databasePath);
  t.after(() => db.close());
  const options = { teams: { enabled: true } };
  const auth = betterAuth({ baseURL: "http://reference.localhost", database: db,
    secret: "local-conformance-0123456789-abcdefghijk", plugins: [organization(options)],
    emailAndPassword: { enabled: true }, telemetry: { enabled: false } });
  const ref = { baseURL: "http://reference.localhost", send: (req) => auth.handler(req) };
  const ok = (res) => { assert.equal(res.error, null, JSON.stringify(res.error)); return res.data; };
  for (const [index, [issuer, recipient]] of [[go, ref], [ref, go]].entries()) {
    const owner = instrument(issuer, [organizationClient(options)]).client;
    const member = instrument(recipient, [organizationClient(options)]).client;
    const boss = ok(await owner.signUp.email({ name, email: "owner" + index + "@example.test", password })).user;
    const peer = ok(await member.signUp.email({ name, email: "peer" + index + "@example.test", password })).user;
    ok(await owner.organization.create({ name, slug: "org-" + index }));
    const group = ok(await owner.organization.createTeam({ name: "Shared" }));
    const invite = ok(await owner.organization.inviteMember({ email: peer.email, role: "member", teamId: group.id }));
    ok(await member.organization.acceptInvitation({ invitationId: invite.id }));
    const persisted = db.prepare('SELECT "id","membershipKey" FROM "teamMember" WHERE "teamId"=? AND "userId"=?').get(group.id, peer.id);
    assert.equal(persisted.membershipKey, createHash("sha256").update(JSON.stringify([group.id, peer.id])).digest("base64url"));
    assert.equal(ok(await owner.organization.addTeamMember({ teamId: group.id, userId: peer.id })).id, persisted.id);
    ok(await owner.organization.addTeamMember({ teamId: group.id, userId: boss.id }));
    const listed = ok(await member.organization.listTeamMembers({ query: { teamId: group.id } }));
    assert.deepEqual(listed.map((m) => m.userId).sort(), [boss.id, peer.id].sort());
    assert.ok(listed.every((m) => !("membershipKey" in m)));
    assert.equal(db.prepare('SELECT "memberCount" FROM "team" WHERE "id"=?').get(group.id).memberCount, 2);
    ok(await owner.organization.removeTeamMember({ teamId: group.id, userId: peer.id }));
    assert.equal(db.prepare('SELECT "memberCount" FROM "team" WHERE "id"=?').get(group.id).memberCount, 1);
  }
});

test("the public client completes delivered second-factor codes and remembers its browser", async (t) => {
  let sent;
  const ts = await reference(t,[twoFactor({otpOptions:{storeOTP:"hashed", sendOTP:async(data)=>{sent=data;}}})]);
  const go = await goFixture(t,["two-factor"],{AUTH_TEST_FACTOR_MAILBOX:"1"});
  const ok = (response) => {assert.equal(response.error,null);return response.data;};
  for (const target of [ts,go]) {
    const {client}=instrument(target,[twoFactorClient()]);
    const user=ok(await client.signUp.email({email,name,password})).user;
    assert.equal(ok(await client.twoFactor.enable({method:"otp",password})).method,"otp");
    ok(await client.signOut());
    const challenge=ok(await client.signIn.email({email,password}));
    assert.equal(challenge.twoFactorRedirect,true);
    assert.deepEqual(challenge.twoFactorMethods,["otp"]);
    assert.equal(ok(await client.twoFactor.sendOtp({})).status,true);
    let code;
    if(target===go) {
      const delivered=JSON.parse(await readFile(join(dirname(go.databasePath),"factor-otp.json"),"utf8"));
      assert.equal(delivered.User.id,user.id);code=delivered.Code;
    }else{assert.equal(sent.user.id,user.id);code=sent.otp;}
    assert.equal(ok(await client.twoFactor.verifyOtp({code,trustDevice:true})).user.id,user.id);
    ok(await client.signOut());
    const remembered=ok(await client.signIn.email({email,password}));
    assert.equal(remembered.user.id,user.id);
    assert.ok(remembered.token);
    assert.equal(ok(await client.getSession()).user.id,user.id);
  }
});

test("the official admin client manages roles, bans, sessions and impersonation on shared accounts", async (t) => {
  const { admin } = await import("better-auth/plugins");
  const { adminClient } = await import("better-auth/client/plugins");
  const go = await goFixture(t, ["admin"]);
  const db = new DatabaseSync(go.databasePath);
  t.after(() => db.close());
  const ref = betterAuth({ baseURL: "http://reference.localhost", database: db, plugins: [admin()],
    secret: "local-conformance-0123456789-abcdefghijk", emailAndPassword: { enabled: true }, telemetry: { enabled: false } });
  const ts = { baseURL: "http://reference.localhost", send: (request) => ref.handler(request) };
  const ok = (res) => { assert.equal(res.error, null, JSON.stringify(res.error)); return res.data; };
  const bootstrap = instrument(go, [adminClient()]).client;
  const account = ok(await bootstrap.signUp.email({ name, email, password })).user;
  db.prepare('UPDATE "user" SET "role"=? WHERE "id"=?').run("admin", account.id);
  for (const [i, [source, other]] of [[go, ts], [ts, go]].entries()) {
    const actor = instrument(source, [adminClient()]).client;
    const target = instrument(other, [adminClient()]).client;
    const original = ok(await actor.signIn.email({ email, password, rememberMe: false }));
    const api = actor.admin;
    assert.equal(ok(await api.hasPermission({ permissions: { user: ["list"] } })).success, true);
    const created = ok(await api.createUser({ email: "admin-target" + i + "@example.test", name: "Target", password })).user;
    assert.equal((await api.createUser({ email: "not-an-email", name: "Invalid" })).error.code, "INVALID_EMAIL");
    ok(await api.setRole({ userId: created.id, role: "user" }));
    const auth = ok(await target.signIn.email({ email: created.email, password }));
    assert.equal((await target.admin.getUser({ query: { id: account.id } })).error.code, "YOU_ARE_NOT_ALLOWED_TO_GET_USER");
    assert.equal(ok(await api.getUser({ query: { id: created.id } })).role, "user");
    assert.equal(ok(await api.updateUser({ userId: created.id, data: { name: "Updated" } })).name, "Updated");
    const page = ok(await api.listUsers({ query: { searchValue: created.email, searchField: "email", limit: 1 } }));
    assert.equal(page.total, 1);
    assert.equal(page.users[0].id, created.id);
    const listed = ok(await api.listUserSessions({ userId: created.id })).sessions;
    assert.equal(listed.length, 1);
    assert.equal(listed[0].userId, created.id);
    if (source === go) assert.notEqual(listed[0].token, auth.token);
    assert.deepEqual(ok(await api.revokeUserSession({ sessionToken: listed[0].token })), { success: true });
    assert.equal(ok(await target.getSession()), null);
    assert.equal(ok(await api.banUser({ userId: created.id, banReason: "Fixture", banExpiresIn: 1800 })).user.banReason, "Fixture");
    assert.equal((await target.signIn.email({ email: created.email, password })).error.code, "BANNED_USER");
    assert.equal(ok(await api.unbanUser({ userId: created.id })).user.banned, false);
    assert.deepEqual(ok(await api.setUserPassword({ userId: created.id, newPassword: password + "-changed" })), { status: true });
    ok(await target.signIn.email({ email: created.email, password: password + "-changed" }));
    const delegated = ok(await api.impersonateUser({ userId: created.id }));
    assert.equal(delegated.session.impersonatedBy, account.id);
    assert.equal(ok(await actor.getSession()).user.id, created.id);
    const restored = ok(await api.stopImpersonating());
    assert.equal(restored.user.id, account.id);
    assert.equal(restored.session.token, original.token);
    const direct = await api.stopImpersonating();
    assert.deepEqual([direct.error.status, direct.error.code, direct.error.message], [400, undefined, "You are not impersonating anyone"]);
    assert.deepEqual(ok(await api.revokeUserSessions({ userId: created.id })), { success: true });
    assert.equal(ok(await target.getSession()), null);
    assert.deepEqual(ok(await api.removeUser({ userId: created.id })), { success: true });
    const missing = (await api.getUser({ query: { id: created.id } })).error;
    assert.deepEqual([missing.status, missing.code, missing.message], [404, "USER_NOT_FOUND", "User not found"]);
    // The status text is the transport's reason phrase: NOT_FOUND from the
    // other runtime, Not Found from Go's HTTP server.
    assert.ok(["NOT_FOUND", "Not Found"].includes(missing.statusText), missing.statusText);
  }
});

test("the pinned anonymous client signs in, upgrades and deletes guests on either server", async(t)=>{
  const { anonymous } = await import("better-auth/plugins");
  const { anonymousClient } = await import("better-auth/client/plugins");
  for (const runtime of [await reference(t,[anonymous()]), await goFixture(t,["anonymous"])]) {
    const { client } = instrument(runtime,[anonymousClient()]);
    const guest = await client.signIn.anonymous();
    assert.equal(guest.error,null);
    assert.equal(guest.data.user.isAnonymous,true);
    assert.match(guest.data.user.email,/@anonymous\.placeholder\.invalid$/);
    assert.equal((await client.getSession()).data.user.id,guest.data.user.id);
    const repeated=await client.signIn.anonymous();
    assert.equal(repeated.error.code,"ANONYMOUS_USERS_CANNOT_SIGN_IN_AGAIN_ANONYMOUSLY");
    const signup=await client.signUp.email({name,email,password});
    assert.equal(signup.error,null);
    assert.notEqual(signup.data.user.id,guest.data.user.id);
    assert.equal((await client.getSession()).data.user.isAnonymous,false);
    assert.equal((await client.deleteAnonymousUser()).error.code,"USER_IS_NOT_ANONYMOUS");
    await client.signOut();
    assert.equal((await client.signIn.anonymous()).data.user.isAnonymous,true);
    assert.equal((await client.deleteAnonymousUser()).data.success,true);
    assert.equal((await client.getSession()).data,null);
    if (runtime.databasePath) {
      const db=new DatabaseSync(runtime.databasePath);
      try { assert.equal(db.prepare('SELECT count(*) AS n FROM user WHERE isAnonymous').get().n,0); }
      finally { db.close(); }
    }
  }
});

test("the pinned username client shares normalized identities, display names and renames across servers", async (t) => {
  const { username } = await import("better-auth/plugins");
  const { usernameClient } = await import("better-auth/client/plugins");
  const ok = (result) => { assert.equal(result.error, null, JSON.stringify(result.error)); return result.data; };
  for (const displayUsername of [true, false]) {
    const go = await goFixture(t, [displayUsername ? "username" : "username-only"]);
    const db = new DatabaseSync(go.databasePath);
    t.after(() => db.close());
    const ref = betterAuth({ baseURL: "http://reference.localhost", database: db, plugins: [username({ displayUsername })],
      secret: "local-conformance-0123456789-abcdefghijk", emailAndPassword: { enabled: true }, telemetry: { enabled: false } });
    const js = { baseURL: "http://reference.localhost", send: (request) => ref.handler(request) };
    for (const [i, [source, other]] of [[go, js], [js, go]].entries()) {
      const actor = instrument(source, [usernameClient({ displayUsername })]).client;
      const alternate = instrument(other, [usernameClient({ displayUsername })]).client;
      const address = "username" + i + "@example.test";
      const raw = "Display_Only" + i, next = "Renamed." + i;
      const initial = ok(await actor.signUp.email({ name, email: address, password, displayUsername: raw })).user;
      assert.equal(initial.username, raw.toLowerCase());
      assert.equal(initial.displayUsername, displayUsername ? raw : undefined);
      assert.deepEqual(ok(await alternate.isUsernameAvailable({ username: raw })), { available: false });
      assert.equal((await alternate.signIn.username({ username: raw, password: "wrong" })).error.code, "INVALID_USERNAME_OR_PASSWORD");
      const signed = ok(await alternate.signIn.username({ username: raw, password, rememberMe: false, callbackURL: "/welcome?ref=name" }));
      assert.equal(signed.user.id, initial.id);
      assert.equal(signed.redirect, true);
      assert.equal(signed.url, "/welcome?ref=name");
      ok(await alternate.updateUser({ username: next }));
      const current = ok(await actor.getSession()).user;
      assert.equal(current.username, next.toLowerCase());
      assert.equal(current.displayUsername, displayUsername ? raw : undefined);
      assert.deepEqual(ok(await actor.isUsernameAvailable({ username: raw })), { available: true });
      assert.equal((await alternate.isUsernameAvailable({ username: "ab" })).error.code, "USERNAME_TOO_SHORT");
      if (displayUsername) {
        ok(await alternate.updateUser({ displayUsername: null }));
        const visible = ok(await actor.getSession()).user;
        assert.equal(visible.displayUsername, null);
        assert.equal(visible.username, next.toLowerCase());
      }
      ok(await actor.updateUser({ username: null }));
      const cleared = ok(await alternate.getSession()).user;
      assert.equal(cleared.username, null);
      assert.equal(cleared.displayUsername, displayUsername ? null : undefined);
      assert.deepEqual(ok(await alternate.isUsernameAvailable({ username: next })), { available: true });
      assert.equal((await alternate.signIn.username({ username: next, password })).error.code, "INVALID_USERNAME_OR_PASSWORD");
      const noName = ok(await actor.signUp.email({ name, email: "no." + address, password })).user;
      assert.equal(noName.username, null);
      assert.equal(noName.displayUsername, displayUsername ? null : undefined);
    }
  }
});

test("the pinned API key client manages owner credentials on both runtimes", async (t) => {
  const { apiKey, defaultKeyHasher } = await import("@better-auth/api-key");
  const { apiKeyClient } = await import("@better-auth/api-key/client");
  const plugin = () => apiKey({ enableMetadata: true });
  // Each runtime's response shapes and a new key's defaults, compared below.
  const shapes = [];
  const defaultFields = ["enabled", "expiresAt", "lastRefillAt", "lastRequest", "permissions", "prefix", "rateLimitEnabled", "rateLimitMax", "rateLimitTimeWindow", "refillAmount", "refillInterval", "remaining", "requestCount"];
  for (const runtime of [await reference(t, [plugin()]), await goFixture(t, ["api-key"])]) {
    const { client } = instrument(runtime, [apiKeyClient()]);
    const account = await client.signUp.email({ name, email, password });
    assert.equal(account.error, null);
    const made = await client.apiKey.create({ name: "Client", prefix: "test_", metadata: { env: "ci" } });
    assert.equal(made.error, null);
    const row = made.data;
    assert.equal(row.referenceId, account.data.user.id);
    assert.equal(row.configId, "default");
    assert.equal(row.start, row.key.slice(0, 6));
    assert.equal(row.key.length, 69);
    assert.deepEqual(row.metadata, { env: "ci" });
    const shape = { created: Object.keys(row).sort(), defaults: Object.fromEntries(defaultFields.map((k) => [k, row[k]])) };
    const read = await client.apiKey.get({ query: { id: row.id } });
    assert.equal(read.error, null);
    assert.equal(read.data.key, undefined);
    assert.deepEqual([read.data.id, read.data.name, read.data.start, read.data.metadata], [row.id, row.name, row.start, row.metadata]);
    shape.read = Object.keys(read.data).sort();
    await new Promise((resolve) => setTimeout(resolve, 5));
    const change = await client.apiKey.update({ keyId: row.id, name: "Renamed" });
    assert.equal(change.error, null);
    assert.equal(change.data.name, "Renamed");
    assert.equal(change.data.key, undefined);
    assert.equal(change.data.id, row.id);
    // Go stamps a saved update; the other runtime's database storage keeps
    // the creation time.
    if (runtime.databasePath) assert.ok(new Date(change.data.updatedAt) > new Date(row.updatedAt));
    else assert.equal(new Date(change.data.updatedAt).getTime(), new Date(row.updatedAt).getTime());
    shape.update = Object.keys(change.data).sort();
    if (runtime.databasePath) {
      const database = new DatabaseSync(runtime.databasePath);
      try {
        const saved = database.prepare('SELECT key FROM apikey WHERE id=?').get(row.id);
        assert.equal(saved.key, await defaultKeyHasher(row.key));
        const peer = betterAuth({ baseURL: runtime.baseURL, database, secret: "local-conformance-0123456789-abcdefghijk", plugins: [plugin()], telemetry: { enabled: false } });
        const verified = await peer.api.verifyApiKey({ body: { key: row.key } });
        assert.equal(verified.valid, true);
        assert.equal(verified.key.id, row.id);
        assert.equal(verified.key.key, undefined);
        const source = await peer.api.createApiKey({ body: { userId: row.referenceId, name: "Reference key", permissions: { reports: ["read"] } } });
        const application = await fetch(runtime.baseURL + "/reports", { headers: { "X-API-Key": source.key } });
        assert.equal(application.status, 200);
        assert.deepEqual(await application.json(), { owner: row.referenceId, id: source.id });
        const spent = database.prepare('SELECT requestCount FROM apikey WHERE id=?').get(source.id);
        assert.equal(spent.requestCount, 1);
        assert.equal((await client.apiKey.delete({ keyId: source.id })).data.success, true);
      } finally { database.close(); }
    }
    const result = await client.apiKey.list({ query: { limit: 4, offset: 0 } });
    assert.equal(result.error, null);
    assert.equal(result.data.total, 1);
    assert.equal(result.data.apiKeys[0].id, row.id);
    assert.equal(result.data.apiKeys[0].key, undefined);
    shape.list = Object.keys(result.data).sort();
    shape.page = [result.data.limit, result.data.offset];
    shape.entry = Object.keys(result.data.apiKeys[0]).sort();
    const unpaged = await client.apiKey.list();
    assert.equal(unpaged.error, null);
    shape.unpaged = [Object.keys(unpaged.data).sort(), unpaged.data.limit ?? null, unpaged.data.offset ?? null];
    shapes.push(shape);
    const removed = await client.apiKey.delete({ keyId: row.id });
    assert.equal(removed.data.success, true);
    assert.equal((await client.apiKey.get({ query: { id: row.id } })).error.code, "KEY_NOT_FOUND");
  }
  // Every response returns the whole key record; only creation returns the
  // secret.
  const fields = ["configId", "createdAt", "enabled", "expiresAt", "id", "lastRefillAt", "lastRequest", "metadata", "name", "permissions", "prefix", "rateLimitEnabled", "rateLimitMax", "rateLimitTimeWindow", "referenceId", "refillAmount", "refillInterval", "remaining", "requestCount", "start", "updatedAt"];
  assert.deepEqual(shapes[0].created, [...fields, "key"].sort());
  for (const response of ["read", "update", "entry"]) assert.deepEqual(shapes[0][response], fields, response);
  assert.deepEqual(shapes[0].list, ["apiKeys", "limit", "offset", "total"]);
  assert.deepEqual(shapes[0].page, [4, 0]);
  assert.deepEqual(shapes[0].defaults, { enabled: true, expiresAt: null, lastRefillAt: null, lastRequest: null, permissions: null, prefix: "test_", rateLimitEnabled: true, rateLimitMax: 10, rateLimitTimeWindow: 86400000, refillAmount: null, refillInterval: null, remaining: null, requestCount: 0 });
  assert.deepEqual(shapes[1], shapes[0]);
});

test("official clients share organization key ownership and API-key sessions", async (t) => {
  const { apiKey } = await import("@better-auth/api-key");
  const { apiKeyClient } = await import("@better-auth/api-key/client");
  const configs = [
    { configId: "default", enableSessionForAPIKeys: true },
    { configId: "teams", references: "organization", enableSessionForAPIKeys: true, apiKeyHeaders: "x-team-key" },
  ];
  const runtimes = [
    await reference(t, [organization(), twoFactor(), apiKey(configs)]),
    await goFixture(t, ["organization", "two-factor", "api-key"], { AUTH_TEST_API_KEY_SESSIONS: "1" }),
  ];
  const ok = (response) => {
    assert.equal(response.error, null, JSON.stringify(response.error));
    return response.data;
  };
  for (const runtime of runtimes) {
    const make = () => instrument(runtime, [apiKeyClient(), organizationClient(), twoFactorClient()]).client;
    const owner = make();
    const user = ok(await owner.signUp.email({ name, email, password })).user;
    const org = ok(await owner.organization.create({ name: "Engineering", slug: "engineering" }));
    const team = ok(await owner.apiKey.create({ configId: "teams", organizationId: org.id, name: "Team" }));
    assert.equal(team.referenceId, org.id);
    assert.equal(ok(await owner.apiKey.list({ query: { organizationId: org.id } })).apiKeys[0].id, team.id);
    assert.equal(ok(await owner.apiKey.list()).total, 0);
    assert.equal((await owner.apiKey.get({ query: { id: team.id, configId: "default" } })).error.code, "KEY_NOT_FOUND");
    assert.equal(ok(await owner.apiKey.update({ keyId: team.id, configId: "teams", name: "Deploy" })).name, "Deploy");
    const automation = make();
    const wrongOwner = await automation.getSession({ fetchOptions: { headers: { "x-team-key": team.key } } });
    assert.equal(wrongOwner.error.code, "INVALID_REFERENCE_ID_FROM_API_KEY");
    assert.equal(ok(await owner.apiKey.delete({ keyId: team.id, configId: "teams" })).success, true);

    const personal = ok(await owner.apiKey.create({ configId: "default", name: "Automation" }));
    const fromKey = { headers: { "x-api-key": personal.key } };
    const current = ok(await automation.getSession({ fetchOptions: fromKey }));
    assert.equal(current.user.id, user.id);
    assert.equal(current.session.id, personal.id);
    assert.equal(current.session.token, personal.key);
    const invite = ok(await automation.organization.inviteMember({
      organizationId: org.id, email: "invitee@example.test", role: "member", fetchOptions: fromKey,
    }));
    assert.equal(invite.email, "invitee@example.test");
    assert.equal(ok(await owner.apiKey.delete({ keyId: personal.id })).success, true);
    assert.equal((await automation.getSession({ fetchOptions: fromKey })).error.code, "INVALID_API_KEY");

    const enrollmentKey = ok(await owner.apiKey.create({ name: "Authenticator enrollment" }));
    const fromEnrollmentKey = { headers: { "x-api-key": enrollmentKey.key } };
    const enrollment = ok(await automation.twoFactor.enable({ password, fetchOptions: fromEnrollmentKey }));
    const secret = new URL(enrollment.totpURI).searchParams.get("secret");
    const otp = await createOTP(base32.decode(secret)).totp();
    const confirmed = ok(await automation.twoFactor.verifyTotp({ code: otp, fetchOptions: fromEnrollmentKey }));
    assert.equal(confirmed.user.id, user.id);
    assert.equal(ok(await make().getSession({ fetchOptions: fromEnrollmentKey })).user.twoFactorEnabled, true);
  }
});

test("the browser client receives localized API errors in both runtimes", async (t) => {
  const { localization } = await import("./i18n-contract.mjs");
  await localization(t, { reference, goFixture, instrument });
});

test("SCIM directory Users interoperate through both HTTP handlers and the same canonical SQLite records", async t => {
  const { directoryContract } = await import("./scim-contract.mjs");
  await directoryContract(t, goFixture);
});

test("the official phone client verifies, links and recovers accounts on both runtimes", async (t) => {
  const { comparePhone } = await import("./phone-contract.mjs");
  await comparePhone(t, { reference, goFixture, instrument });
});

test("SCIM Enterprise and multi-valued User attributes share canonical rows and PATCH behavior across runtimes", async t => {
  const { enterpriseProfileContract } = await import("./scim-contract.mjs");
  await enterpriseProfileContract(t, goFixture);
});

test("SCIM Group membership changes share the same SQL edges and HTTP behavior across implementations", async t => {
  const { groupContract } = await import("./scim-contract.mjs");
  await groupContract(t, goFixture);
});

test("the official admin client assigns, clears and explicitly verifies phone numbers", async (t) => {
  const { comparePhoneAdministration } = await import("./phone-admin-contract.mjs");
  await comparePhoneAdministration(t, { reference, goFixture, instrument });
});

test("explicit social signup is bound to the initiating request on both runtimes", async t => {
  const { explicitSignup } = await import("./social-signup.mjs");
  await explicitSignup(t, { reference, goFixture, instrument });
});

test("the published client passes one-request authorization options for social sign-in and account linking", async t => {
  const { authorizationParameters } = await import("./social-signup.mjs");
  await authorizationParameters(t, { reference, goFixture, instrument });
});

test("organization billing selects the authorized customer and reconciles its recurring plan", async t => {
  const { organizationBilling } = await import("./stripe-organization-fixture.mjs");
  await organizationBilling(t, { reference, goFixture, instrument });
});

test("sign-up and organization Stripe customers stay in step with their accounts on both runtimes", async t => {
  const { organizationCustomerSync } = await import("./stripe-organization-fixture.mjs");
  await organizationCustomerSync(t, { reference, goFixture, instrument });
});

test("SCIM dynamic bearer verification matches the pinned callback and tenant isolation contract", async t => {
  const { dynamicContract } = await import("./scim-contract.mjs");
  await dynamicContract(t, goFixture);
});

test("the released passkey client enrolls without a session and signs in with a real browser authenticator", {timeout:60000}, async (t) => {
  const { comparePasskeyFirst } = await import("./passkey-first-browser.mjs");
  await comparePasskeyFirst(t, { goFixture, instrument });
});

test("provider sign-out returns a scoped end-session URL after revoking the local session", async t => {
  const { compareSocialLogout } = await import("./social-logout.mjs");
  await compareSocialLogout(t, { reference, goFixture, instrument });
});

test("managed SCIM directory credentials interoperate across the native and pinned server-only catalogs", async t => {
  const { managedCatalog } = await import("./scim-managed.mjs");
  await managedCatalog(t, goFixture);
});

test("organization administrators confirm cancellation and manage single-seat plan changes on both runtimes", async t => {
  const { organizationManagement } = await import("./stripe-lifecycle-fixture.mjs");
  await organizationManagement(t, { reference, goFixture, instrument });
});

test("SCIM directory retirement preserves terminal bindings and reconciles either runtime’s provisioned accounts", async t => {
  const { managedCatalog } = await import("./scim-managed.mjs");
  await managedCatalog(t, goFixture, { retirement: true });
});

test("trusted organization membership grants can be read by either server and its browser client", async t => {
  const go = await goFixture(t, ["organization-teams"]);
  const binary = await fixtureBuild;
  const db = new DatabaseSync(go.databasePath);
  t.after(() => db.close());
  const options = { teams: { enabled: true } };
  const baseURL = "http://reference.localhost";
  const auth = betterAuth({ baseURL, database: db, secret: "local-conformance-0123456789-abcdefghijk",
    plugins: [organization(options)], emailAndPassword: { enabled: true }, telemetry: { enabled: false } });
  const ref = { baseURL, send: req => auth.handler(req) };
  const ok = result => { assert.equal(result.error, null, JSON.stringify(result.error)); return result.data; };
  for (const [index, [writer, reader]] of [[go, ref], [ref, go]].entries()) {
    const owner = instrument(writer, [organizationClient(options)]).client;
    const peer = instrument(reader, [organizationClient(options)]).client;
    ok(await owner.signUp.email({ name, email: "grant-owner"+index+"@example.test", password }));
    const user = ok(await peer.signUp.email({ name, email: "grant-peer"+index+"@example.test", password })).user;
    const group = ok(await owner.organization.create({ name: "Grant", slug: "grant-"+index }));
    const team = ok(await owner.organization.createTeam({ name: "Platform" }));
    const body = { organizationId: group.id, userId: user.id, role: ["admin","member"], teamId: team.id };
    let grant;
    if (writer === go) {
      const child = spawnSync(binary, ["add-organization-member", go.databasePath], {
        encoding: "utf8", input: JSON.stringify({ ...body, roles: body.role })
      });
      assert.equal(child.status, 0, child.stderr);
      grant = JSON.parse(child.stdout);
    } else {
      grant = await auth.api.addMember({ body });
    }
    assert.equal(grant.role, "admin,member");
    assert.equal(grant.userId, user.id);
    assert.equal(grant.organizationId, group.id);
    assert.equal(db.prepare('SELECT id FROM member WHERE organizationId=? AND userId=?').get(group.id,user.id).id, grant.id);
    assert.equal(ok(await peer.getSession()).session.activeOrganizationId ?? null, null);
    assert.deepEqual(ok(await peer.organization.list()).map(o => o.id), [group.id]);
    assert.deepEqual(ok(await peer.organization.listUserTeams()).map(t => t.id), [team.id]);
    assert.equal(db.prepare('SELECT memberCount FROM team WHERE id=?').get(team.id).memberCount, 1);
    const response = await reader.send(new Request(reader.baseURL+"/api/auth/organization/add-member", {
      method: "POST", headers: {"Content-Type":"application/json"}, body: JSON.stringify(body),
    }));
    assert.equal(response.status, 404);
  }
});

test("static trusted-origin wildcards authorize cookie-backed changes and callbacks on both servers", async (t) => {
  const { compareWildcardOrigins } = await import("./trusted-origins.mjs");
  await compareWildcardOrigins(t, goFixture);
});

test("the released organization client removes members and leaves through both HTTP servers", async t => {
  const {compareOrganizationRemoval} = await import("./organization-removal.mjs");
  await compareOrganizationRemoval(t,{reference,goFixture,instrument});
});

test("the official SSO client registers and reads redacted OIDC providers across implementations", async t => {
  const {providerCatalog} = await import("./sso-providers.mjs");
  await providerCatalog(t, {goFixture,instrument,fixtureBinary:()=>fixtureBuild});
});

test("enterprise OIDC browser sessions survive an implementation change for both callback URLs", async t => {
  const {compareEnterpriseBrowser} = await import("./sso-browser.mjs");
  await compareEnterpriseBrowser(t,{goFixture,instrument});
});

test("the pinned client bills one organization seat per member on both runtimes", async t => {
  const { organizationBilling } = await import("./stripe-organization-fixture.mjs");
  await organizationBilling(t, { reference, goFixture, instrument }, { automatic: true });
});


test("the released client signs in with a preprovisioned Base32 authenticator on both runtimes", async (t) => {
  const { symmetricEncrypt } = await import("better-auth/crypto");
  const seed = "JBSWY3DPEHPK3PXP";
  const ts = await reference(t, [twoFactor()]);
  const go = await goFixture(t, ["two-factor"]);
  const binary = await fixtureBuild;
  function ok(response) { assert.equal(response.error, null); return response.data; }

  for (const runtime of [ts, go]) {
    const client = instrument(runtime, [twoFactorClient()]).client;
    const user = ok(await client.signUp.email({ email, name, password })).user;
    ok(await client.signOut());
    if (runtime === go) {
      const imported = spawnSync(binary, ["import-totp", go.databasePath], {
        input: JSON.stringify({ userID: user.id, secret: seed.toLowerCase() }), encoding: "utf8",
      });
      assert.equal(imported.status, 0, imported.stderr);
    } else {
      const key = "local-conformance-0123456789-abcdefghijk";
      const secret = await symmetricEncrypt({ key, data: "base32:" + seed.toLowerCase() });
      const backup = await symmetricEncrypt({ key, data: "[]" });
      ts.database.prepare('INSERT INTO "twoFactor" ("id","userId","secret","backupCodes") VALUES(?,?,?,?)')
        .run("imported-fixture", user.id, secret, backup);
      ts.database.prepare('UPDATE "user" SET "twoFactorEnabled"=1 WHERE "id"=?').run(user.id);
    }
    const signIn = ok(await client.signIn.email({ email, password }));
    assert.deepEqual(signIn.twoFactorMethods, ["totp"]);
    const code = await createOTP(base32.decode(seed)).totp();
    assert.equal(ok(await client.twoFactor.verifyTotp({ code })).user.id, user.id);
    const { totpURI } = ok(await client.twoFactor.getTotpUri({ password }));
    assert.equal(new URL(totpURI).searchParams.get("secret"), seed);
  }
});

test("the pinned client bills a fixed organization base and a separate quantity per member", async t => {
  const { organizationBilling } = await import("./stripe-organization-fixture.mjs");
  await organizationBilling(t, { reference, goFixture, instrument }, { automatic: true, separate: true });
});

test("application key validators control sessions on both runtimes", async (t) => {
  const { apiKey } = await import("@better-auth/api-key");
  const { apiKeyClient } = await import("@better-auth/api-key/client");
  const setups = [
    () => reference(t, [apiKey({
      enableSessionForAPIKeys: true, customAPIKeyValidator: ({key}) => key.startsWith("worker_"),
    })]),
    () => goFixture(t, ["api-key"], {CONFORMANCE_KEY_VALIDATOR_PREFIX: "worker_"}),
  ];
  for (const setup of setups) {
    const runtime = await setup();
    const { client } = instrument(runtime, [apiKeyClient()]);
    const account = await client.signUp.email({ email, name, password });
    assert.equal(account.error, null);
    for (const prefix of ["worker_", "service_"]) {
      const issued = await client.apiKey.create({ name: "Job", prefix });
      assert.equal(issued.error, null);
      const response = await runtime.send(new Request(runtime.baseURL + "/api/auth/get-session", {
        headers: {"X-API-Key": issued.data.key},
      }));
      const body = await response.json();
      if (prefix === "worker_") {
        assert.equal(response.status, 200);
        assert.equal(body.user.id, account.data.user.id);
        assert.equal(body.session.id, issued.data.id);
      } else {
        assert.equal(response.status, 403);
        assert.equal(body.code, "INVALID_API_KEY");
      }
    }
  }
});

test("signed-out key routes and the server-only purge answer alike on both runtimes", async t => {
  const { apiKey } = await import("@better-auth/api-key");
  const { apiKeyClient } = await import("@better-auth/api-key/client");
  const runtimes = [await reference(t, [apiKey()]), await goFixture(t, ["api-key"])];
  for (const runtime of runtimes) {
    const { client } = instrument(runtime, [apiKeyClient()]);
    const refused = async (pending, status, code) => {
      const { error } = await pending;
      assert.equal(error?.status, status, runtime.baseURL);
      assert.equal(error?.code, code, runtime.baseURL);
    };
    await refused(client.apiKey.get({ query: { id: "missing" } }), 401, "UNAUTHORIZED");
    await refused(client.apiKey.list(), 401, "UNAUTHORIZED");
    await refused(client.apiKey.delete({ keyId: "missing" }), 401, "UNAUTHORIZED");
    await refused(client.apiKey.create({ name: "Signed out" }), 401, "UNAUTHORIZED_SESSION");
    await refused(client.apiKey.update({ keyId: "missing", name: "Signed out" }), 401, "UNAUTHORIZED_SESSION");
    assert.equal((await client.signUp.email({ name, email, password })).error, null);
    const purge = await client.apiKey.deleteAllExpiredApiKeys();
    assert.equal(purge.error?.status, 404, "the server-only purge was served over HTTP");
  }
});

test("a rate-limited API key session answers RATE_LIMITED with a retry delay on both runtimes", async t => {
  const { apiKey } = await import("@better-auth/api-key");
  const { apiKeyClient } = await import("@better-auth/api-key/client");
  const runtimes = [
    await reference(t, [apiKey({ enableSessionForAPIKeys: true })]),
    await goFixture(t, ["organization", "api-key"], { AUTH_TEST_API_KEY_SESSIONS: "1" }),
  ];
  for (const runtime of runtimes) {
    const { client } = instrument(runtime, [apiKeyClient()]);
    assert.equal((await client.signUp.email({ email, name, password })).error, null);
    const issued = await client.apiKey.create({ name: "Budget" });
    assert.equal(issued.error, null);
    const read = () => runtime.send(new Request(runtime.baseURL + "/api/auth/get-session", {
      headers: { "X-API-Key": issued.data.key },
    }));
    for (let i = 0; i < 10; i++) {
      assert.equal((await read()).status, 200, "a key within its default budget of ten was refused");
    }
    const response = await read();
    const body = await response.json();
    assert.equal(response.status, 429);
    assert.equal(body.code, "RATE_LIMITED");
    assert.equal(body.message, "Rate limit exceeded.");
    assert.ok(Number.isInteger(body.details.tryAgainIn) && body.details.tryAgainIn > 86400000 - 60000 && body.details.tryAgainIn <= 86400000, "a rate-limited key session gave no retry delay");
  }
});

test("the released organization client updates member roles on both servers", async t => {
  const {compareMemberRoles} = await import("./organization-role.mjs");
  await compareMemberRoles(t, {reference, goFixture, instrument});
});

test("SCIM User roles share canonical profile data and filtered PATCH behavior", async t => {
  const {roleProfileContract} = await import("./scim-contract.mjs");
  await roleProfileContract(t, goFixture);
});

test("the custom session client infers its configured response and public options", () => {
  const result = spawnSync(process.execPath, [
    join(harness, "node_modules/typescript/bin/tsc"), "--noEmit", "--strict", "--skipLibCheck",
    "--module", "NodeNext", "--target", "ES2022", "custom-session-types.mts",
  ], { cwd: harness, encoding: "utf8", timeout: 60_000 });
  if (result.error) throw result.error;
  assert.equal(result.status, 0, result.stdout + result.stderr);
});

test("the pinned client bills an annual organization base and a yearly seat per member", async t => {
  const { organizationBilling } = await import("./stripe-organization-fixture.mjs");
  await organizationBilling(t, { reference, goFixture, instrument }, { automatic: true, separate: true, annual: true });
});

test("the official SSO client proves all registered domains using local DNS", async t => {
  const {compareSSODomains} = await import("./sso-domains.mjs");
  await compareSSODomains(t, {goFixture, instrument});
});

test("bearer sessions match the pinned header, identity and revocation contract", async t => {
  const { bearer } = await import("better-auth/plugins");
  const { exerciseBearer } = await import("./bearer-contract.mjs");
  for (const signedOnly of [false, true]) {
    const servers = [
      await reference(t, [bearer(signedOnly ? {requireSignature: true} : undefined)]),
      await goFixture(t, [], {CONFORMANCE_BEARER: signedOnly ? "signed" : "default"}),
    ];
    for (const server of servers) await exerciseBearer(server, signedOnly);
  }
});

test("session reads retire only the base and canonical cache chunks when caching is disabled", async t => {
  const {checkCacheCleanup} = await import("./session-cache-cleanup.mjs");
  for (const server of [await reference(t), await goFixture(t)]) await checkCacheCleanup(server);
});

test("custom session matches the released GET override, protected headers, query and SQL failure behavior", async t => {
  const {compareCustomSession} = await import("./custom-session-contract.mjs");
  await compareCustomSession(t, { reference, goFixture });
});

test("pinned custom session reads expose the enabled core cookie-cache contract", async t => {
  const {pinnedCookieCacheContract} = await import("./custom-session-contract.mjs");
  await pinnedCookieCacheContract(t, reference);
});

test("ordinary session GET and deferred POST work without a custom session plugin", async t => {
  const { compareOrdinarySession } = await import("./custom-session-contract.mjs");
  await compareOrdinarySession(t, { reference, goFixture });
});

test("Apple native bundle IDs and explicit audiences select the same signed identities on both runtimes", async t => {
  const {compareAppleNative} = await import("./apple-native.mjs");
  await compareAppleNative(t, {reference, goFixture, instrument});
});

test("custom key generators and credential extractors work across runtimes", async (t) => {
  const { apiKey } = await import("@better-auth/api-key");
  const { apiKeyClient } = await import("@better-auth/api-key/client");
  const runtimes = [
    await reference(t, [apiKey({
      enableSessionForAPIKeys: true, defaultPrefix: "app_", defaultKeyLength: 32,
      customKeyGenerator: ({length, prefix}) => "host-" + prefix + "Q".repeat(length),
      customAPIKeyGetter: (ctx) => ctx.headers?.get("X-Managed-Key") ?? null,
    })]),
    await goFixture(t, ["api-key"], { CONFORMANCE_KEY_HOOKS: "1" }),
  ];
  for (const runtime of runtimes) {
    const {client} = instrument(runtime, [apiKeyClient()]);
    const owner = await client.signUp.email({email,name,password});
    assert.equal(owner.error, null);
    for (const input of [{name:"default"}, {name:"explicit",prefix:"job_"}]) {
      const created = await client.apiKey.create(input);
      assert.equal(created.error, null);
      assert.equal(created.data.key, "host-" + (input.prefix ?? "app_") + "Q".repeat(32));
      const read = async (headers) => {
        const response = await runtime.send(new Request(runtime.baseURL + "/api/auth/get-session", {headers}));
        assert.equal(response.status, 200);
        return response.json();
      };
      const session = await read({"X-Managed-Key": created.data.key});
      assert.equal(session.user.id, owner.data.user.id);
      assert.equal(session.session.id, created.data.id);
      assert.equal(await read({"X-Api-Key":created.data.key}), null);
    }
  }
});

test("the pinned client bills annual seat-only organizations one yearly item for all members", async t => {
  const { organizationBilling } = await import("./stripe-organization-fixture.mjs");
  await organizationBilling(t, { reference, goFixture, instrument }, { automatic: true, annual: true });
});

test("SCIM Group projection preserves shared source keys across directory runtimes", async t => {
  const {groupProjectionContract} = await import("./scim-contract.mjs");
  await groupProjectionContract(t, goFixture);
});

test("both runtimes exchange signed compact session cache cookies and scoped chunks", async t => {
  const { compareCompactSessionCache } = await import("./session-cache-compact.mjs");
  await compareCompactSessionCache(t, { reference, goFixture });
});

test("custom session projects exchanged compact snapshots and fresh deferred reads", async t => {
  const { compareCompactProjection } = await import("./session-cache-compact.mjs");
  await compareCompactProjection(t, { reference, goFixture });
});

test("ordinary deferred POST and GET share compact cache and authoritative query behavior", async t => {
  const { compareDeferredCompactSession } = await import("./session-cache-compact.mjs");
  await compareDeferredCompactSession(t, { reference, goFixture });
});

test("application loggers receive a verification delivery error only when enabled", async t => {
  for (const muted of [false, true]) {
    const referenceLevels = [];
    const server = await reference(t, [], {
      logger: { level: "error", disabled: muted, log: level => referenceLevels.push(level) },
      emailVerification: { sendOnSignUp: true, sendVerificationEmail: async () => { throw new Error("private fixture sender error"); } },
    });
    const go = await goFixture(t, [], { CONFORMANCE_LOG_LEVEL: muted ? "silent" : "error" });
    for (const runtime of [server, go]) {
      const { client } = instrument(runtime);
      const result = await client.signUp.email({name, email, password});
      assert.equal(result.error, null);
      assert.equal((await client.getSession()).data.user.email, email);
    }
    const log = await readFile(go.databasePath + ".log", "utf8");
    const goLevels = log.trim() ? log.trim().split("\n").map(line => JSON.parse(line).level.toLowerCase()) : [];
    assert.deepEqual(referenceLevels, muted ? [] : ["error"]);
    assert.deepEqual(goLevels, referenceLevels);
    assert.ok(!log.includes("private fixture sender error") && !log.includes(email) && !log.includes(password));
  }
});

test("host error reporters finish before the response and preserve endpoint failures", async t => {
  const { createAuthEndpoint } = await import("better-auth/api");
  for (const fail of [false, true]) {
    let reported = 0;
    const levels = [];
    const ref = await reference(t, [{id: "report-errors", endpoints: {
      fail: createAuthEndpoint("/report-failure", {method:"GET"}, async () => {throw new Error("private endpoint failure");}),
    }}], {
      onAPIError: { onError: async () => {
        await new Promise(resolve => setImmediate(resolve));
        reported++;
        if (fail) throw new Error("private reporting failure");
      } },
      logger:{level:"error", log:level=>levels.push(level)},
    });
    const go = await goFixture(t, [], { CONFORMANCE_LOG_LEVEL:"error", CONFORMANCE_ERROR_REPORTER:fail ? "fail":"ok" });
    for (const runtime of [ref, go]) {
      const response = await runtime.send(new Request(runtime.baseURL + "/api/auth/report-failure"));
      assert.equal(response.status, 500);
      assert.ok(!(await response.text()).includes("private reporting failure"));
    }
    assert.equal(reported, 1);
    assert.equal(await readFile(go.databasePath + ".report", "utf8"), "GET");
    assert.deepEqual(levels, fail ? ["error"] : []);
    const diagnostics = (await readFile(go.databasePath + ".log", "utf8")).trim();
    assert.equal(diagnostics.length > 0, fail);
    assert.ok(!diagnostics.includes("private"));
  }
});

test("both runtimes render the same styled error page for each customization", async t => {
  const { compareErrorPage } = await import("./error-page.mjs");
  await compareErrorPage(t, { reference, goFixture });
});

test("the released popup client signs in and receives provider errors on both runtimes", async t => {
  const { comparePopup } = await import("./oauth-popup.mjs");
  await comparePopup(t, { reference, goFixture });
});

test("Chrome signs in through a real popup at top level and inside a cross-site iframe", async t => {
  const { chromePopup } = await import("./oauth-popup-chrome.mjs");
  await chromePopup(t, goFixture);
});

test("disabled HTTP paths suppress core, username and JWT endpoints on a custom mount", async t => {
  const {username} = await import("better-auth/plugins");
  const disabledPaths = ["/sign-in/email", "/is-username-available", "/token"];
  const ref = await reference(t, [username(), jwt({disableSettingJwtHeader:true})], {basePath:"/identity", disabledPaths});
  const go = await goFixture(t, ["username", "jwt"], {CONFORMANCE_DISABLED_PATHS:disabledPaths.join(" "), CONFORMANCE_OPENAPI:"1", CONFORMANCE_MUTE_JWT_HEADER:"1"});
  for (const runtime of [ref, go]) {
    const send = (path,method="GET",body,headers={}) => runtime.send(new Request(runtime.baseURL + "/identity" + path,{
      method, headers:{origin:runtime.baseURL, ...body && {"content-type":"application/json"},...headers},body:body && JSON.stringify(body),
    }));
    const signup = await send("/sign-up/email","POST",{email,name,password,username:"account123"});
    assert.equal(signup.status,200);
    const cookie = signup.headers.getSetCookie().map(v=>v.split(";")[0]).join("; ");
    const session = await send("/get-session","GET",undefined,{cookie});
    assert.equal((await session.json()).user.email,email);
    assert.equal(session.headers.get("set-auth-jwt"),null);
    assert.equal((await send("/token","GET",undefined,{cookie})).status,404);
    assert.equal((await send("/sign-in/email","POST",{email,password})).status,404);
    assert.equal((await send("/is-username-available","POST",{username:"available123"})).status,404);
    assert.equal((await send("/ok")).status,200);
  }
});

test("custom password callbacks open stored credentials from either runtime and rotate them", async (t) => {
  const { pbkdf2Sync, randomBytes, timingSafeEqual } = await import("node:crypto");
  const go = await goFixture(t, [], { CONFORMANCE_PASSWORD_CODEC: "1" });
  const database = new DatabaseSync(go.databasePath);
  t.after(() => database.close());
  const derive = (raw, salt) => pbkdf2Sync(raw, salt, 600_000, 32, "sha256");
  const codec = {
    hash: async (raw) => {
      const salt = randomBytes(16);
      return ["fixture-v1", salt.toString("hex"), derive(raw, salt).toString("hex")].join("$");
    },
    verify: async ({ hash, password }) => {
      const [format, salt, encoded] = hash.split("$");
      return format === "fixture-v1" && timingSafeEqual(derive(password, Buffer.from(salt, "hex")), Buffer.from(encoded, "hex"));
    },
  };
  const auth = betterAuth({ baseURL: go.baseURL, database, secret: "local-conformance-0123456789-abcdefghijk",
    emailAndPassword: { enabled: true, password: codec }, telemetry: { enabled: false } });
  const peer = { baseURL: go.baseURL, send: req => auth.handler(req) };
  for (const [i, [writer, reader]] of [[go, peer], [peer, go]].entries()) {
    const address = "codec-" + i + "@example.test";
    const original = "Vérify this passphrase 🔑";
    const changed = "A replacement passphrase 🔑";
    const create = instrument(writer).client;
    const login = instrument(reader).client;
    assert.equal((await create.signUp.email({ name, email: address, password: original })).error, null);
    assert.match(database.prepare("SELECT a.password FROM account a JOIN user u ON u.id=a.userId WHERE u.email=?").get(address).password,
      /^fixture-v1\$[0-9a-f]{32}\$[0-9a-f]{64}$/);
    assert.equal((await login.signIn.email({ email: address, password: "incorrect password" })).error?.code, "INVALID_EMAIL_OR_PASSWORD");
    assert.equal((await login.signIn.email({ email: address, password: original })).error, null);
    assert.equal((await login.changePassword({ currentPassword: original, newPassword: changed })).error, null);
    assert.equal((await create.signIn.email({ email: address, password: original })).error?.code, "INVALID_EMAIL_OR_PASSWORD");
    assert.equal((await create.signIn.email({ email: address, password: changed })).error, null);
  }
});

test("both runtimes exchange jwt browser snapshots, short sessions, and chunks", async t => {
  const { exchangeSessionCache } = await import("./session-cache-compact.mjs");
  await exchangeSessionCache(t, { reference, goFixture }, "jwt");
});

test("both runtimes check jwt cache key rollover and removal", async t => {
  const { compareJOSESessionRollover } = await import("./session-cache-compact.mjs");
  await compareJOSESessionRollover(t, { reference, goFixture }, "jwt");
});

test("enterprise SAML metadata, signed assertion and repeat sign-in through the pinned client", async t => {
  const { compareEnterpriseSAML } = await import("./sso-saml.mjs");
  await compareEnterpriseSAML(t, {goFixture,instrument});
});

test("enterprise SAML works with hidden metadata and private signup", async t => {
  const { compareEnterpriseSAML } = await import("./sso-saml.mjs");
  await compareEnterpriseSAML(t, {goFixture,instrument,privateDeployment:true});
});

test("password reset callbacks on both runtimes observe committed credentials, revocation and email OTP promotion ordering", async t => {
  const { comparePasswordResetHook } = await import("./password-reset-hook.mjs");
  await comparePasswordResetHook(t, { reference, goFixture, instrument });
});

test("enterprise SAML imports a directory XML document and rotates its signing certificate through the released client", async t => {
  const {compareEnterpriseSAML}=await import("./sso-saml.mjs");
  await compareEnterpriseSAML(t,{goFixture,instrument,inline:true});
});

test("the released email client keeps duplicate profiles private and notifies only the stored owner", async (t) => {
  const { existingSignUp } = await import("./existing-signup.mjs");
  await existingSignUp(t, {reference, goFixture, instrument});
});

test("validateUserInfo refuses an email sign-up the same way on both runtimes", async (t) => {
  const { compareSignUpValidation } = await import("./user-validation.mjs");
  await compareSignUpValidation(t, {reference, goFixture, instrument});
});

test("customSyntheticUser shapes the duplicate sign-up profile the same way on both runtimes", async (t) => {
  const { compareSyntheticUser } = await import("./synthetic-user.mjs");
  await compareSyntheticUser(t, {reference, goFixture, instrument});
});

for (const format of ["compact", "jwt"]) {
  test("the official client exchanges callback-versioned " + format + " snapshots across replicas", async t => {
    const { compareSessionCacheVersions } = await import("./session-cache-version.mjs");
    await compareSessionCacheVersions(t, { reference, goFixture, instrument }, format);
  });
}

test("email password length options count UTF-16 units and admit prior shorter passwords", async t => {
  const { comparePasswordBounds } = await import("./email-password-options.mjs");
  await comparePasswordBounds(t, {reference, goFixture, instrument});
});

test("email password and signup switches control registration and existing account login independently", async t => {
  const { comparePasswordSwitches } = await import("./email-password-options.mjs");
  await comparePasswordSwitches(t, {reference, goFixture, instrument});
});

test("enterprise SAML performs reviewed IdP-initiated sign-in and rejects a repeated assertion", async t => {
  const {compareEnterpriseSAML}=await import("./sso-saml.mjs");
  for (const encrypted of [false,true]) await t.test(encrypted ? "encrypted" : "signed", t=>compareEnterpriseSAML(t,{goFixture,instrument,portal:true,encrypted}));
});

test("enterprise SAML accepts an independently encrypted signed assertion through the released client", async t => {
  const {compareEnterpriseSAML}=await import("./sso-saml.mjs");
  await compareEnterpriseSAML(t,{goFixture,instrument,encrypted:true});
});

test("the released billing client buys one metered price without a Checkout quantity on both runtimes", async t => {
  const { meteredCheckout } = await import("./stripe-organization-fixture.mjs");
  for (const organization of [false, true]) {
    await t.test(organization ? "organization" : "user", t => meteredCheckout(t, { reference, goFixture, instrument }, organization));
  }
});

test("magic-link delivery forwards request metadata and preserves first, returning and closed-signup destinations", async t => {
  const {compareMagicLinkDelivery} = await import("./magic-link-delivery.mjs");
  await compareMagicLinkDelivery(t, {reference, goFixture, instrument});
});

test("the released client buys a licensed base with two metered add-ons for personal and organization accounts", async t => {
  const { meteredCheckout } = await import("./stripe-organization-fixture.mjs");
  for (const organization of [false, true]) {
    await t.test(organization ? "organization" : "user", t => meteredCheckout(t, { reference, goFixture, instrument }, organization, true));
  }
});

test("both runtimes verify ordinary mail links and sign in only on first use", async t => {
  const { compareVerifiedEmailSignIn } = await import("./email-verification-session.mjs");
  await compareVerifiedEmailSignIn(t, {reference, goFixture, instrument});
});

test("signed subscription updates call the host observer before OnEvent on both runtimes, including redeliveries", async t => {
  const { subscriptionUpdateCallback } = await import("./stripe-lifecycle-fixture.mjs");
  await subscriptionUpdateCallback(t, { reference, goFixture, instrument });
});

test("social sign-in can require explicit account linking even for a trusted verified provider", async t => {
  const {compareImplicitLinking}=await import("./social-link-policy.mjs");
  await compareImplicitLinking(t,{reference,goFixture,instrument});
});

test("trusted providers link an unverified provider email to a verified owner on both runtimes", async t => {
  const {compareTrustedProviders}=await import("./social-link-options.mjs");
  await compareTrustedProviders(t,{reference,goFixture,instrument});
});

test("an OAuth callback whose state cannot be used reaches the error page with the same code on both runtimes", async t => {
  const {compareCallbackState}=await import("./oauth-callback-state.mjs");
  await compareCallbackState(t,{reference,goFixture,instrument});
});

test("explicit links refuse a different provider email unless allowDifferentEmails is on, on both runtimes", async t => {
  const {compareDifferentEmailLinks}=await import("./social-link-options.mjs");
  await compareDifferentEmailLinks(t,{reference,goFixture,instrument});
});

test("updateUserInfoOnLink copies the provider's name and image when an identity is linked, on both runtimes", async t => {
  const {compareLinkProfileCopy}=await import("./social-link-options.mjs");
  await compareLinkProfileCopy(t,{reference,goFixture,instrument});
});

test("a plan change with line items updates the subscription's items directly with the same form on both runtimes", async t => {
  const { multiItemPlanChange } = await import("./stripe-lifecycle-fixture.mjs");
  await multiItemPlanChange(t, { reference, goFixture, instrument });
});

test("signed Stripe lifecycle deliveries distinguish dashboard creation, pending cancellation, updates, and deletion on both runtimes", async t => {
  const { subscriptionLifecycleCallbacks } = await import("./stripe-lifecycle-fixture.mjs");
  await subscriptionLifecycleCallbacks(t, { reference, goFixture, instrument });
});

test("enterprise SAML logs out a recorded IdP session through a signed Redirect response", async t => {
  const {compareEnterpriseSAML}=await import("./sso-saml.mjs");
  await compareEnterpriseSAML(t,{goFixture,instrument,logout:true});
});

test("mail verification callbacks observe the same committed transitions and retries through the released client", async t => {
  const { compareVerificationObservers } = await import("./email-verification-observers.mjs");
  await compareVerificationObservers(t, {reference, goFixture, instrument});
});

test("signed Checkout completion delivers a retrieved subscription and local owner after early lifecycle events on both runtimes", async t => {
  const { checkoutCompletionObserver } = await import("./stripe-organization-fixture.mjs");
  for (const organization of [false, true]) {
    await t.test(organization ? "organization" : "personal", t =>
      checkoutCompletionObserver(t, { reference, goFixture, instrument }, organization));
  }
});

test("enterprise SAML accepts signed directory logout and returns a correlated signed acknowledgement", async t => {
  const {compareEnterpriseSAML}=await import("./sso-saml.mjs");
  await compareEnterpriseSAML(t,{goFixture,instrument,logout:true,incoming:true});
});

test("signed Stripe trial checkout uses the selected reference's history across plans on both runtimes", async t => {
  const { trialEligibility } = await import("./stripe-organization-fixture.mjs");
  for (const group of [false, true]) for (const prior of [false, true]) {
    await t.test((group ? "organization" : "personal") + (prior ? " with prior trial" : " first trial"),
      t => trialEligibility(t, { reference, goFixture, instrument }, group, prior));
  }
});

test("signed trial start, conversion, and expiry invoke each plan callback in order on both runtimes", async t => {
  const { trialCallbacks } = await import("./stripe-organization-fixture.mjs");
  for (const target of ["active", "incomplete_expired"]) {
    await t.test(target, t => trialCallbacks(t, { reference, goFixture, instrument }, target));
  }
  await t.test("trial callbacks without subscription observers",
    t => trialCallbacks(t, { reference, goFixture, instrument }, "active", true));
});

test("organization profile edits and slug availability match for owners, admins and other sessions", async t => {
  const { compareOrganizationProfiles } = await import("./organization-profile.mjs");
  await compareOrganizationProfiles(t, {reference, goFixture, instrument});
});

test("both runtimes exchange configured session fields and enforce update visibility through the released client", async t => {
  const {compareSessionFields} = await import("./session-fields.mjs");
  await compareSessionFields(t,{reference,goFixture,instrument});
});

test("Ethereum wallet sign-in verifies actual signatures, cross-chain ownership and one-time nonces on shared SQLite", async t => {
  const { walletSignIn } = await import("./siwe-wallet.mjs");
  await walletSignIn(t, { reference, goFixture, instrument });
});

test("both runtimes share configured user fields through signup, signin and owner updates", async t => {
  const { compareUserFields } = await import("./user-fields.mjs");
  await compareUserFields(t, { reference, goFixture, instrument });
});

test("session transfer storage modes and request-aware generation agree across both runtimes", async t => {
  const { compareTransferOptions } = await import("./transfer-options.mjs");
  await compareTransferOptions(t, { reference, goFixture, instrument });
});

test("stored verification identifiers hash the purpose-prefixed identifier on both runtimes", async t => {
  const { compareStoredIdentifiers } = await import("./verification-identifiers.mjs");
  await compareStoredIdentifiers(t, { reference, goFixture, instrument });
});

test("the released organization client observes validated input, merged changes and committed profile updates", async t => {
  const { compareOrganizationProfileHooks } = await import("./organization-profile-hooks.mjs");
  await compareOrganizationProfileHooks(t, { reference, goFixture, instrument });
});

test("Ethereum host callbacks bind the signed address and chain and populate the first wallet profile", async t => {
  const { walletCallbacks } = await import("./siwe-wallet.mjs");
  await walletCallbacks(t, { reference, goFixture, instrument });
});

test("session transfers match the released client generation guards, deadlines and cookie issuance", async t => {
  const { transferContract } = await import("./transfer-options.mjs");
  await transferContract(t, { reference, goFixture, instrument });
});

test("both runtimes register email OTP users with configured fields and preserve returning profiles", async t => {
  const { compareEmailOTPUserFields } = await import("./user-fields.mjs");
  await compareEmailOTPUserFields(t, { reference, goFixture, instrument });
});

test("transferred sessions publish only the current owner's configured user and session fields", async t => {
  const { compareTransferFields } = await import("./transfer-fields.mjs");
  await compareTransferFields(t, { reference, goFixture, instrument });
});

test("Ethereum wallet contact mode reserves unverified mailboxes without linking existing accounts on either server", async t => {
  const { walletContact } = await import("./siwe-contact.mjs");
  await walletContact(t, { reference, goFixture, instrument });
});

test("magic links create configured profile defaults and preserve verified mailbox owners' fields", async t => {
  const { magicLinkFields } = await import("./magic-link-fields.mjs");
  await magicLinkFields(t, { reference, goFixture, instrument });
});

test("local social callbacks exchange mapped user fields and ignore browser profile data", async t => {
  const { compareSocialUserFields } = await import("./social-user-fields.mjs");
  const harness = { reference, goFixture, instrument };
  await t.test("application defaults", t => compareSocialUserFields(t, harness, true));
  await t.test("required mapped claims", t => compareSocialUserFields(t, harness, false));
});

test("Chrome imports signed browser fixture cookies, switches owners and observes revocation", {timeout: 60000}, async t => {
  const { browserFixtureCookies } = await import("./browser-fixture-cookies.mjs");
  await browserFixtureCookies(t, goFixture);
});

test("Ethereum clients exchange signed wallet identities using one custom physical schema", async t => {
  const {walletSchema}=await import("./siwe-schema.mjs");
  await walletSchema(t,{reference,goFixture,instrument});
});

test("phone verification uses configured user inputs only when creating an owner", async t => {
  const { comparePhoneUserFields } = await import("./phone-user-fields.mjs");
  const fixture = { reference, goFixture, instrument };
  await t.test("writable fields and resolver identity", t => comparePhoneUserFields(t, fixture, false));
  await t.test("static defaults and number as name", t => comparePhoneUserFields(t, fixture, true));
});

test("administrative creation persists public and protected profile fields under live grants", async t => {
  const { adminFields } = await import("./admin-fields.mjs");
  await adminFields(t, { goFixture, reference, instrument });
});

test("OpenAPI describes configured writable profile fields and their live registration requirements", async (t) => {
  const { compareProfileFieldSchemas } = await import("./openapi-contract.mjs");
  await compareProfileFieldSchemas(t, reference, goFixture);
});

test("OAuth proxy exchanges on production and completes login only on the originating preview", async t => {
  const { compareProxyDeployments } = await import("./oauth-proxy.mjs");
  await compareProxyDeployments(t, { reference, goFixture, instrument });
});

test("Chrome signs in across sites through the registered callback and keeps the session on the preview", async t => {
  const { browserProxySignIn } = await import("./oauth-proxy.mjs");
  await browserProxySignIn(t, goFixture);
});

test("Chrome returns a proxied OAuth popup to its opener with the preview session", async t => {
  const { browserProxyPopup } = await import("./oauth-proxy.mjs");
  await browserProxyPopup(t, goFixture);
});

test("configured date fields persist public instants across profile and session clients", async t => {
  const { compareDateFields } = await import("./date-fields.mjs");
  await compareDateFields(t, { reference, goFixture, instrument });
});

test("computed additional fields honor trusted ownership, explicit input and per-session defaults", async t => {
  const { compareComputedFields } = await import("./computed-fields.mjs");
  await compareComputedFields(t, { reference, goFixture, instrument });
});

test("social callbacks refresh existing profiles across both servers when the provider opts in", async t => {
  const {compareSocialProfileSync} = await import("./social-user-fields.mjs");
  await compareSocialProfileSync(t, {reference, goFixture, instrument});
});

test("providers require a verified mailbox before issuing a session on either server", async t => {
  const {compareProviderEmailVerification} = await import("./social-user-fields.mjs");
  for (const mode of ["default", "resend", "quiet", "no-sender", "delivery-error", "ungated"]) {
    await t.test(mode, t => compareProviderEmailVerification(t, {reference, goFixture, instrument}, mode));
  }
});

test("returning sign-ins respect stored provider credentials and explicit scope grants", async t => {
  const {compareAccountUpdateOnSignIn} = await import("./social-user-fields.mjs");
  for (const preserve of [false, true]) {
    await t.test(preserve ? "preserve" : "default", t => compareAccountUpdateOnSignIn(t, {reference, goFixture, instrument}, preserve));
  }
});

test("providers can disable client ID tokens for sign-in and account linking", async t => {
  const {compareDisabledIDTokenSignIn} = await import("./apple-native.mjs");
  await compareDisabledIDTokenSignIn(t, {reference, goFixture, instrument});
});

test("signed providers map declared account fields through registration, return and explicit linking", async t => {
  const {compareAccountFields} = await import("./apple-native.mjs");
  for (const preserve of [false, true]) {
    await t.test(preserve ? "preserve" : "update", t => compareAccountFields(t, {reference, goFixture, instrument}, preserve));
  }
});

test("browser callbacks map account fields on explicit links and reject invalid updates atomically", async t => {
  const {compareBrowserAccountFields} = await import("./account-fields.mjs");
  await compareBrowserAccountFields(t, {reference, goFixture, instrument});
});

function assertOneTapAccount(db, previousUser) {
  assert.equal(db.prepare("SELECT COUNT(*) AS n FROM user WHERE id=?").get(previousUser).n, 0, "One Tap did not retire the current guest");
  const mapped = db.prepare("SELECT grantKind, ownerClass FROM account WHERE providerId='google'").get();
  assert.deepEqual({...mapped}, {grantKind:null, ownerClass:"member"}, "One Tap should apply creation defaults and skip provider mapping");
}

test("screen all seven default password writes and preserve rejected account changes", async (t) => {
  const { comparePasswordScreening } = await import("./password-screening.mjs");
  await comparePasswordScreening(t, { reference, goFixture, instrument });
});

test("Go protected-resource discovery agrees with the OAuth resource client", async t => {
  const { compareResourceDiscovery } = await import("./resource-discovery.mjs");
  await compareResourceDiscovery(t, goFixture);
});

test("protected APIs return the same Bearer and DPoP challenges as the released provider", async t => {
  const { compareResourceChallenges } = await import("./resource-challenges.mjs");
  await compareResourceChallenges(t, goFixture);
});

test("a loopback HTTP resource gets the same challenge on both runtimes", async t => {
  const { compareLoopbackChallenge } = await import("./resource-challenges.mjs");
  await compareLoopbackChallenge(t, goFixture);
});

test("DPoP proofs enforce sender binding and shared single use across runtimes", async t => {
  const { compareDPoPProofs } = await import("./dpop-proofs.mjs");
  await compareDPoPProofs(t, goFixture);
});

test("OIDC UserInfo returns the subject of independently issued ID tokens and enforces signed and opaque access grants", async t => {
  const { compareUserInfo } = await import("./oauth-userinfo.mjs");
  await compareUserInfo(t, { reference, goFixture });
});

test("OAuth resource administrators interoperate through a shared SQL registry", async t => {
  const { compareResourceRegistry } = await import("./resource-registry.mjs");
  await compareResourceRegistry(t, goFixture);
});

test("configured OAuth audiences seed consistently across restarts", async t => {
  const { compareResourceSeeds } = await import("./resource-seeds.mjs");
  await compareResourceSeeds(t, goFixture);
});

test("signed-in users manage their stored OAuth consents", async t => {
  const { compareOAuthConsents } = await import("./oauth-consent.mjs");
  await compareOAuthConsents(t, reference, goFixture);
});

test("signed-in accounts read, list and delete OAuth client registrations", async t => {
  const { compareClientDirectory } = await import("./oauth-client-directory.mjs");
  await compareClientDirectory(t, reference, goFixture);
});

test("OAuth post-login selection binds consent and tokens to the active organization", async t => {
  const { comparePostLogin } = await import("./oauth-post-login.mjs");
  await comparePostLogin(t, reference, goFixture);
});

test("external social sign-in resumes the issuer request and redeems the new session's authorization code", async t => {
  const { compareSocialAuthorization } = await import("./oauth-social-authorization.mjs");
  await compareSocialAuthorization(t, reference, goFixture);
});

test("enterprise OIDC sign-in resumes issuer authorization on shared and directory callbacks", async t => {
  const { compareEnterpriseAuthorization } = await import("./oauth-enterprise-authorization.mjs");
  await compareEnterpriseAuthorization(t, reference, goFixture);
});

test("OAuth dynamic client registration handles sessions, initial tokens and open registration", async t => {
  const { compareClientRegistration } = await import("./oauth-registration.mjs");
  await compareClientRegistration(t, reference, goFixture);
});

test("machine clients obtain signed and opaque access tokens for their registered resources", async t => {
  const { compareResourceMachineTokens } = await import("./oauth-resource-machine-tokens.mjs");
  await compareResourceMachineTokens(t, { reference, goFixture });
});

test("a client ends the user's session with an ID token hint or the user's confirmation", async t => {
  const { compareEndSession } = await import("./oauth-end-session.mjs");
  await compareEndSession(t, { reference, goFixture });
});

test("ending a session sends a back-channel logout token to the client that held its tokens", async t => {
  const { compareBackchannelLogout } = await import("./oauth-backchannel-logout.mjs");
  await compareBackchannelLogout(t, { reference, goFixture });
});

test("a provider extension adds discovery fields without replacing the provider's", async t => {
  const { compareExtensionMetadata } = await import("./oauth-extensions.mjs");
  await compareExtensionMetadata(t, { reference, goFixture });
});

test("a resource server verifies bearer access tokens as the other runtime does", async t => {
  const { compareResourceVerifier } = await import("./resource-verifier.mjs");
  await compareResourceVerifier(t, goFixture);
});

test("a protected MCP route answers requests as the other runtime's MCP handler does", async t => {
  const { compareMcpHandler } = await import("./mcp.mjs");
  await compareMcpHandler(t, goFixture);
});

test("a resource server introspects access tokens as the other runtime does", async t => {
  const { compareRemoteVerifier } = await import("./resource-verifier.mjs");
  await compareRemoteVerifier(t, goFixture);
});

test("a provider extension grant issues client tokens through the provider", async t => {
  const { compareExtensionGrant } = await import("./oauth-extensions.mjs");
  await compareExtensionGrant(t, { reference, goFixture });
});

test("a pushed authorization request resolves through the host callback", async t => {
  const { compareRequestURI } = await import("./oauth-request-uri.mjs");
  await compareRequestURI(t, { reference, goFixture });
});

test("a required openid scope refuses authorization requests that omit it", async t => {
  const { compareRequiredOpenID } = await import("./oauth-require-openid.mjs");
  await compareRequiredOpenID(t, { reference, goFixture });
});

test("a machine client discovers its issuer and verifies a token through advertised endpoints", async t => {
  const { compareIssuerMetadata } = await import("./oauth-issuer-metadata.mjs");
  await compareIssuerMetadata(t, { reference, goFixture });
});

test("a browser issuer without openid publishes its RFC 8414 document", async t => {
  const { compareBrowserIssuerMetadata } = await import("./oauth-issuer-metadata.mjs");
  await compareBrowserIssuerMetadata(t, { reference, goFixture });
});

test("organization selection authorizes IDs and slugs and isolates denial to one login", async t => {
  const { compareOrganizationSelection } = await import("./organization-selection.mjs");
  await compareOrganizationSelection(t, { reference, goFixture, instrument });
});

test("organization selectors distinguish omitted IDs from JSON null on both runtimes", async t => {
  const options = {teams: {enabled: true}};
  for (const runtime of [await reference(t, [organization(options)]), await goFixture(t, ["organization-teams"])]) {
    const owner = instrument(runtime, [organizationClient(options)]).client;
    const ok = res => { assert.equal(res.error, null, JSON.stringify(res.error)); return res.data; };
    ok(await owner.signUp.email({name, email, password}));
    const org = owner.organization;
    const group = ok(await org.create({name: "Studio", slug: "studio"}));
    const [initial] = ok(await org.listUserTeams({query: {organizationId: group.id}}));
    assert.equal((await org.setActive({organizationId: null, organizationSlug: null})).error.status, 400);
    assert.equal(ok(await owner.getSession()).session.activeOrganizationId, group.id);
    assert.equal(ok(await org.setActive({organizationSlug: "studio"})).id, group.id);
    assert.equal(ok(await owner.$fetch("/organization/set-active", {method: "POST", body: {}})).id, group.id);
    assert.equal(ok(await owner.$fetch("/organization/set-active-team", {method: "POST", body: {}})).id, initial.id);
    assert.equal(ok(await org.setActiveTeam({teamId: ""})).id, initial.id);
    assert.equal(ok(await org.setActiveTeam({teamId: null})), null);
    assert.equal(ok(await org.setActiveTeam({teamId: ""})), null);
    assert.equal(ok(await owner.getSession()).session.activeOrganizationId, group.id);
    assert.equal(ok(await org.setActive({organizationId: null})), null);
    assert.equal(ok(await owner.$fetch("/organization/set-active", {method: "POST", body: {}})), null);
  }
});

test("OpenID code and refresh exchanges issue independently verifiable ID tokens", async t => {
  const {compareIDTokens} = await import("./oauth-id-tokens.mjs");
  await compareIDTokens(t, reference, goFixture);
});

test("operator ID-token claims use current identity, scopes and metadata across refresh", async t => {
  const {compareIDTokens} = await import("./oauth-id-tokens.mjs");
  await compareIDTokens(t, reference, goFixture, true);
});

test("active membership follows the calling session and returns its current public profile", async t => {
  for (const server of [await reference(t, [organization()]), await goFixture(t, ["organization"])]) {
    const connect = () => instrument(server, [organizationClient()]).client;
    const first = connect(), second = connect();
    const ok = reply => {
      assert.equal(reply.error, null, JSON.stringify(reply.error));
      return reply.data;
    };
    const denied = (reply, status, code) => {
      assert.equal(reply.error?.status, status);
      assert.equal(reply.error?.code, code);
    };
    denied(await first.organization.getActiveMember(), 401, "UNAUTHORIZED");
    const user = ok(await first.signUp.email({email, name, password})).user;
    ok(await second.signIn.email({email, password}));
    denied(await first.organization.getActiveMember(), 400, "NO_ACTIVE_ORGANIZATION");
    const a = ok(await first.organization.create({name: "A", slug: "active-a"}));
    const b = ok(await first.organization.create({name: "B", slug: "active-b"}));
    ok(await second.organization.setActive({organizationId: a.id}));
    for (const [session, expected] of [[first, b], [second, a]]) {
      const active = ok(await session.organization.getActiveMember());
      assert.deepEqual(Object.keys(active).sort(), ["createdAt","id","organizationId","role","user","userId"]);
      assert.equal(active.organizationId, expected.id);
      assert.equal(active.id, expected.members[0].id);
      assert.equal(active.role, "owner");
      assert.equal(active.userId, user.id);
      assert.deepEqual(active.user, {id: user.id, email, name, image: null});
    }
    ok(await second.updateUser({name: "Updated member"}));
    const member = ok(await first.$fetch("/organization/get-active-member", {query: {organizationId: a.id, userId: "another-account"}}));
    assert.equal(member.organizationId, b.id);
    assert.equal(member.user.name, "Updated member");
    const db = server.database ?? new DatabaseSync(server.databasePath);
    try {
      db.prepare('UPDATE "member" SET "role" = ? WHERE "id" = ?').run("admin,member", b.members[0].id);
      assert.equal(ok(await first.organization.getActiveMember()).role, "admin,member");
      db.prepare('DELETE FROM "member" WHERE "id" = ?').run(a.members[0].id);
      denied(await second.organization.getActiveMember(), 400, "MEMBER_NOT_FOUND");
      assert.equal(ok(await first.organization.getActiveMember()).id, b.members[0].id);
    } finally {
      if (!server.database) db.close();
    }
  }
});

test("member role lookups require a shared organization and preserve the session selection", async t => {
  const {compareRoleLookup} = await import("./organization-role.mjs");
  await compareRoleLookup(t, {reference, goFixture, instrument});
});

test("organization member directories paginate, filter and join profiles within the current membership", async t => {
  const {compareMemberDirectory} = await import("./organization-directory.mjs");
  await compareMemberDirectory(t, {reference, goFixture, instrument});
});

test("fixed and application-resolved membership limits govern admissions and directory defaults", async t => {
  const { compareMembershipLimits } = await import("./organization-capacity.mjs");
  await compareMembershipLimits(t, { reference, goFixture, instrument, fixtureBinary: () => fixtureBuild });
});

test("the full organization lookup projects members, teams and authorized invitations on both servers", async t => {
  const { compareFullOrganization } = await import("./organization-full.mjs");
  await compareFullOrganization(t, { reference, goFixture, instrument });
});

test("organization invitation lists enforce current permissions and preserve team targets on both servers", async t => {
  const { compareOrganizationInvitations } = await import("./organization-invitations.mjs");
  await compareOrganizationInvitations(t, { reference, goFixture, instrument });
});

test("verified recipients list pending invitations across organizations without selecting another mailbox", async t => {
  const { compareRecipientInbox } = await import("./organization-invitations.mjs");
  await compareRecipientInbox(t, { reference, goFixture, instrument });
});

test("invitation details resolve the current inviter and enforce recipient verification on both servers", async t => {
  const { compareInvitationDetails } = await import("./organization-invitations.mjs");
  await compareInvitationDetails(t, { reference, goFixture, instrument });
});

test("invitation recipients decline pending grants and preserve their session selections", async t => {
  const { compareInvitationRejection } = await import("./organization-invitations.mjs");
  await compareInvitationRejection(t, { reference, goFixture, instrument });
});

test("organization administrators cancel invitations independently of membership and team access", async t => {
  const { compareInvitationCancellation } = await import("./organization-invitations.mjs");
  await compareInvitationCancellation(t, { reference, goFixture, instrument });
});

test("host invitation hooks run around authorized rejection and cancellation", async t => {
  const { compareInvitationHooks } = await import("./invitation-hooks.mjs");
  await compareInvitationHooks(t, { reference, goFixture, instrument });
});

test("invitation acceptance hooks observe committed organization and team membership", async t => {
  const { compareInvitationHooks } = await import("./invitation-hooks.mjs");
  await compareInvitationHooks(t, { reference, goFixture, instrument }, true);
});

test("organization invitation acceptance validates opaque IDs and normalizes the granted role", async t => {
  const { compareInvitationAcceptance } = await import("./organization-invitations.mjs");
  await compareInvitationAcceptance(t, { reference, goFixture, instrument });
});

test("host invitation email receives the issuer, destination and request on issue and resend", async t => {
  const { compareInvitationDelivery } = await import("./invitation-delivery.mjs");
  await compareInvitationDelivery(t, { reference, goFixture, instrument });
});

test("invitation creation observers run once per new grant after mail delivery", async t => {
  const { compareInvitationCreation } = await import("./invitation-creation.mjs");
  await compareInvitationCreation(t, { reference, goFixture, instrument });
});

test("invitation issuance validates request types and stores normalized mailbox and role lists", async t => {
  const { compareInvitationInput } = await import("./invitation-input.mjs");
  await compareInvitationInput(t, { reference, goFixture, instrument });
});

test("host invitation lifetimes apply to new grants and resends", async t => {
  const { compareInvitationExpiration } = await import("./invitation-expiration.mjs");
  await compareInvitationExpiration(t, { reference, goFixture, instrument });
});

test("hosts can replace a pending invitation while explicit resends retain the original grant", async t => {
  const { compareInvitationReplacement } = await import("./invitation-expiration.mjs");
  await compareInvitationReplacement(t, { reference, goFixture, instrument });
});

test("organization invitation quotas count live grants and support host policies", async t => {
  const { compareInvitationLimits } = await import("./invitation-limits.mjs");
  await compareInvitationLimits(t, { reference, goFixture, instrument });
});

test("hosts customize fresh invitation proposals before delivery and persistence", async t => {
  const { compareInvitationPreparation } = await import("./invitation-preparation.mjs");
  await compareInvitationPreparation(t, { reference, goFixture, instrument });
});

test("invitation team targets preserve ordering, empty shapes and tenant profile semantics", async t => {
  const { compareInvitationTeamTargets } = await import("./invitation-team-targets.mjs");
  await compareInvitationTeamTargets(t, { reference, goFixture, instrument });
});

test("organization permission queries evaluate live built-in memberships without changing session selection", async t => {
  const { compareOrganizationPermissions } = await import("./organization-permissions.mjs");
  await compareOrganizationPermissions(t, { reference, goFixture, instrument });
});

test("custom organization roles govern grants, teams, invitations and creator succession", async t => {
  const { compareCustomOrganizationRoles } = await import("./organization-custom-roles.mjs");
  await compareCustomOrganizationRoles(t, { reference, goFixture, instrument });
});

test("trusted member grants retain normalized role labels and team membership", async t => {
  const { compareServerGrantRoles } = await import("./organization-server-grants.mjs");
  await compareServerGrantRoles(t, { reference, goFixture, instrument, fixtureBinary: () => fixtureBuild });
});

test("organization team hooks see the same team, changes, account and organization at both runtimes", async t => {
  const { compareOrganizationTeamHooks } = await import("./organization-team-hooks.mjs");
  await compareOrganizationTeamHooks(t, { reference, goFixture, instrument, fixtureBinary: () => fixtureBuild });
});

test("organization member hooks see the same member, account and organization at both runtimes", async t => {
  const { compareOrganizationMemberHooks } = await import("./organization-member-hooks.mjs");
  await compareOrganizationMemberHooks(t, { reference, goFixture, instrument, fixtureBinary: () => fixtureBuild });
});

test("stored roles govern live organization operations across independent applications", async t => {
  const { compareStoredOrganizationRoles } = await import("./organization-stored-roles.mjs");
  await compareStoredOrganizationRoles(t, { goFixture, instrument });
});

test("organization role directory uses live tenant permissions and leaves session selections intact", async t => {
  const { compareOrganizationRoleDirectory } = await import("./organization-role-directory.mjs");
  await compareOrganizationRoleDirectory(t, { reference, goFixture, instrument });
});

test("organization role deletion requires live authority and an unassigned role in the destination", async t => {
  const { compareOrganizationRoleDeletion } = await import("./organization-delete-role.mjs");
  await compareOrganizationRoleDeletion(t, { reference, goFixture, instrument });
});

test("organization role creation enforces resource delegation and per-tenant capacity", async t => {
  const { compareOrganizationRoleCreation } = await import("./organization-create-role.mjs");
  await compareOrganizationRoleCreation(t, { reference, goFixture, instrument });
});

test("organization role updates replace grants and rename one tenant definition without changing memberships", async t => {
  const { compareOrganizationRoleUpdates } = await import("./organization-update-role.mjs");
  await compareOrganizationRoleUpdates(t, { reference, goFixture, instrument });
});

test("organization role fields round-trip between independent applications", async t => {
  const { compareOrganizationRoleFields } = await import("./organization-role-fields.mjs");
  await compareOrganizationRoleFields(t, { goFixture, instrument });
});

test("organization, member, invitation and team fields round-trip between runtimes", async t => {
  const { compareOrganizationFields } = await import("./organization-fields.mjs");
  await compareOrganizationFields(t, { goFixture, instrument });
});

test("organization roles store structured values across runtimes", async t => {
  const { compareStructuredRoleFields } = await import("./organization-role-fields.mjs");
  await compareStructuredRoleFields(t, { goFixture, instrument });
});

test("organization team creation applies the host limit to authenticated and trusted callers", async t => {
  const { compareTeamLimits } = await import("./organization-team-limits.mjs");
  await compareTeamLimits(t, { reference, goFixture, instrument, fixtureBinary: () => fixtureBuild });
});
