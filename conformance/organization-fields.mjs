import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import { betterAuth } from "better-auth";
import { organization } from "better-auth/plugins";
import { organizationClient } from "better-auth/client/plugins";

function ok(result) {
  assert.equal(result.error, null, JSON.stringify(result.error));
  return result.data;
}

// Both applications share one database configured with the same organization,
// member, invitation and team fields.
export async function compareOrganizationFields(t, { goFixture, instrument }) {
  const schema = {
    organization: { additionalFields: {
      tier: { type: "string", fieldName: "org_tier", required: false, defaultValue: "free" },
      seats: { type: "number", required: false, input: false, defaultValue: 5 },
    } },
    member: { additionalFields: { title: { type: "string", required: false, defaultValue: "staff" } } },
    invitation: { additionalFields: {
      note: { type: "string", required: false },
      labels: { type: "string[]", required: false },
    } },
    team: { additionalFields: { color: { type: "string", required: false } } },
  };
  const go = await goFixture(t, ["organization-teams"], { CONFORMANCE_ORG_FIELDS: "1" });
  const db = new DatabaseSync(go.databasePath);
  t.after(() => db.close());
  const options = { teams: { enabled: true }, schema };
  const baseURL = "http://reference.localhost";
  const reference = betterAuth({
    baseURL, database: db, secret: "local-conformance-0123456789-abcdefghijk",
    emailAndPassword: { enabled: true }, rateLimit: { enabled: false },
    telemetry: { enabled: false }, plugins: [organization(options)],
  });
  const connect = server => instrument(server, [organizationClient(options)]).client;
  const left = connect(go), right = connect({ baseURL, send: req => reference.handler(req) });
  const credentials = { email: "fields@example.test", password: "local-org-fields-password" };
  ok(await left.signUp.email({ ...credentials, name: "Owner" }));
  ok(await right.signIn.email(credentials));
  for (const [name, writer, reader] of [["Go", left, right], ["reference", right, left]]) {
    await t.test(name + " writes fields that the other implementation returns", async () => {
      const slug = name.toLowerCase() + "-fields";
      const created = ok(await writer.organization.create({ name, slug, tier: "pro", seats: 99 }));
      assert.deepEqual([created.tier, created.seats, created.members[0].title], ["pro", 5, "staff"]);
      const scope = { organizationId: created.id };
      const full = ok(await reader.organization.getFullOrganization({ query: scope }));
      assert.deepEqual([full.tier, full.seats, full.members[0].title, full.teams[0].color], ["pro", 5, "staff", null]);
      const updated = ok(await writer.organization.update({ ...scope, data: { tier: "enterprise", seats: 1 } }));
      assert.deepEqual([updated.tier, updated.seats], ["enterprise", 5]);
      const reread = ok(await reader.organization.getFullOrganization({ query: scope }));
      assert.deepEqual([reread.tier, reread.seats], ["enterprise", 5]);
      const invitation = ok(await writer.organization.inviteMember({ ...scope, email: slug + "@example.test", role: "member", note: "hello", labels: ["a"] }));
      assert.deepEqual([invitation.note, invitation.labels], ["hello", ["a"]]);
      const invitations = ok(await reader.organization.listInvitations({ query: scope }));
      assert.deepEqual([invitations[0].note, invitations[0].labels], ["hello", ["a"]]);
      const team = ok(await writer.organization.createTeam({ ...scope, name: "Ops", color: "blue" }));
      assert.equal(team.color, "blue");
      const listed = ok(await reader.organization.listTeams({ query: scope }));
      assert.equal(listed.find(item => item.id === team.id).color, "blue");
      const changed = ok(await reader.organization.updateTeam({ teamId: team.id, data: { ...scope, color: "red" } }));
      assert.deepEqual([changed.color, changed.name], ["red", "Ops"]);
      const teams = ok(await writer.organization.listTeams({ query: scope }));
      assert.equal(teams.find(item => item.id === team.id).color, "red");
      assert.equal(db.prepare("select org_tier from organization where id=?").get(created.id).org_tier, "enterprise");
    });
  }
  await t.test("both refuse a field of the wrong type alike", async () => {
    const body = { name: "Bad", slug: "bad-fields", tier: 7 };
    const [a, b] = [await left.organization.create(body), await right.organization.create(body)];
    assert.equal(a.error?.status, 400);
    const shape = e => ({ status: e.status, code: e.code, message: e.message });
    assert.deepEqual(shape(a.error), shape(b.error));
  });
}
