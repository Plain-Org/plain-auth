import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFile } from "node:fs/promises";
import { organization } from "better-auth/plugins";
import { organizationClient } from "better-auth/client/plugins";

// The ten team hooks see the same team, changes, account and organization
// at both runtimes: on the default team, creation, renaming, team
// membership and deletion. A before hook's refusal changes nothing, its
// name replaces the requested one, and an after hook's failure keeps the
// change. Re-adding a team member runs the hooks again only at the other
// runtime (documented difference).
export async function compareOrganizationTeamHooks(t, { reference, goFixture, instrument, fixtureBinary }) {
  const events = [];
  const slug = name => name.toLowerCase().split(/\s+/).filter(Boolean).join("-");
  const fail = () => { throw new Error("private team fixture"); };
  const plugin = organization({ teams: { enabled: true }, organizationHooks: {
    async beforeCreateTeam({ team, user, organization }) {
      events.push(structuredClone({ stage: "before-create", team, user, organization }));
      if (team.name === "blocked") fail();
      return { data: { name: slug(team.name) } };
    },
    async afterCreateTeam({ team, user, organization }) {
      events.push(structuredClone({ stage: "after-create", team, user, organization }));
      if (team.name === "after-failure") fail();
    },
    async beforeUpdateTeam({ team, updates, user, organization }) {
      events.push(structuredClone({ stage: "before-update", team, updates, user, organization }));
      if (updates.name) return { data: { ...updates, name: slug(updates.name) } };
    },
    async afterUpdateTeam({ team, user, organization }) {
      events.push(structuredClone({ stage: "after-update", team, user, organization }));
    },
    async beforeDeleteTeam({ team, user, organization }) {
      events.push(structuredClone({ stage: "before-delete", team, user, organization }));
      if (team.name === "protected") fail();
    },
    async afterDeleteTeam({ team, user, organization }) {
      events.push(structuredClone({ stage: "after-delete", team, user, organization }));
    },
    async beforeAddTeamMember({ teamMember, team, user, organization }) {
      events.push(structuredClone({ stage: "before-add-member", member: teamMember, team, user, organization }));
    },
    async afterAddTeamMember({ teamMember, team, user, organization }) {
      events.push(structuredClone({ stage: "after-add-member", member: teamMember, team, user, organization }));
    },
    async beforeRemoveTeamMember({ teamMember, team, user, organization }) {
      events.push(structuredClone({ stage: "before-remove-member", member: teamMember, team, user, organization }));
      if (user.email.startsWith("keeper@")) fail();
    },
    async afterRemoveTeamMember({ teamMember, team, user, organization }) {
      events.push(structuredClone({ stage: "after-remove-member", member: teamMember, team, user, organization }));
    },
  } });
  const ref = await reference(t, [plugin], { rateLimit: { enabled: false }, logger: { disabled: true } });
  const go = await goFixture(t, ["organization-teams"], { CONFORMANCE_ORG_TEAM_HOOKS: "1" });
  const binary = await fixtureBinary();
  const readGo = async () => {
    try {
      return (await readFile(go.databasePath + ".org-team-events", "utf8")).trim().split("\n").map(line => JSON.parse(line));
    } catch (err) {
      if (err.code === "ENOENT") return [];
      throw err;
    }
  };
  for (const [name, server] of [["reference", ref], ["Go", go]]) {
    await t.test(name, async () => {
      const read = async () => server === ref ? events : readGo();
      let seen = (await read()).length;
      const fresh = async () => { const all = await read(); const out = all.slice(seen); seen = all.length; return out; };
      const ok = res => { assert.equal(res.error, null, JSON.stringify(res.error)); return res.data; };
      const account = async who => {
        const client = instrument(server, [organizationClient({ teams: { enabled: true } })]).client;
        const user = ok(await client.signUp.email({ name: who, email: who + "@team-hooks.test", password: "local team hooks password" })).user;
        return { user, client };
      };
      const owner = await account("owner");
      const group = ok(await owner.client.organization.create({ name: "Studio", slug: "studio" }));
      const created = await fresh();
      assert.deepEqual(created.map(e => e.stage), ["before-create", "after-create"]);
      assert.equal(created[0].team.name, "Studio");
      assert.equal(created[0].team.organizationId, group.id);
      assert.equal(created[0].user.id, owner.user.id);
      assert.equal(created[0].organization.id, group.id);
      assert.equal(created[1].team.name, "studio");
      assert.ok(created[1].team.id);
      const grant = async user => {
        const body = { organizationId: group.id, userId: user.id, role: "member" };
        if (server === ref) return ref.api.addMember({ body });
        const child = spawnSync(binary, ["add-organization-member", go.databasePath], { input: JSON.stringify({ ...body, roles: ["member"] }), encoding: "utf8" });
        assert.equal(child.status, 0, child.stderr);
      };
      const design = ok(await owner.client.organization.createTeam({ name: "Design Team", organizationId: group.id }));
      assert.equal(design.name, "design-team");
      const [beforeDesign, afterDesign] = await fresh();
      assert.equal(beforeDesign.team.name, "Design Team");
      assert.equal(beforeDesign.user.id, owner.user.id);
      assert.equal(afterDesign.team.id, design.id);
      const blocked = await owner.client.organization.createTeam({ name: "blocked", organizationId: group.id });
      assert.ok(blocked.error, "a refused team was created");
      assert.deepEqual((await fresh()).map(e => e.stage), ["before-create"]);
      const teams = async () => ok(await owner.client.organization.listTeams({ query: { organizationId: group.id } }));
      assert.equal((await teams()).some(team => team.name === "blocked"), false);
      ok(await owner.client.organization.updateTeam({ teamId: design.id, data: { name: "Renamed Team" } }));
      const [beforeUpdate, afterUpdate] = await fresh();
      assert.equal(beforeUpdate.stage, "before-update");
      assert.equal(beforeUpdate.team.name, "design-team");
      assert.equal(beforeUpdate.updates.name, "Renamed Team");
      assert.equal(afterUpdate.team.name, "renamed-team");
      const writer = await account("writer");
      await grant(writer.user);
      ok(await owner.client.organization.addTeamMember({ teamId: design.id, userId: writer.user.id }));
      const [beforeAdd, afterAdd] = await fresh();
      assert.equal(beforeAdd.stage, "before-add-member");
      assert.equal(beforeAdd.member.teamId, design.id);
      assert.equal(beforeAdd.member.userId, writer.user.id);
      assert.ok(!beforeAdd.member.id, "the proposed team member already had an ID");
      assert.equal(beforeAdd.user.id, writer.user.id);
      assert.equal(beforeAdd.team.id, design.id);
      assert.ok(afterAdd.member.id);
      // Adding an existing team member again: the other runtime runs both
      // hooks again, Go runs none.
      ok(await owner.client.organization.addTeamMember({ teamId: design.id, userId: writer.user.id }));
      assert.deepEqual((await fresh()).map(e => e.stage), server === go ? [] : ["before-add-member", "after-add-member"]);
      const keeper = await account("keeper");
      await grant(keeper.user);
      ok(await owner.client.organization.addTeamMember({ teamId: design.id, userId: keeper.user.id }));
      await fresh();
      assert.ok((await owner.client.organization.removeTeamMember({ teamId: design.id, userId: keeper.user.id })).error, "a refused team member removal succeeded");
      assert.deepEqual((await fresh()).map(e => e.stage), ["before-remove-member"]);
      ok(await owner.client.organization.removeTeamMember({ teamId: design.id, userId: writer.user.id }));
      const removed = await fresh();
      assert.deepEqual(removed.map(e => e.stage), ["before-remove-member", "after-remove-member"]);
      assert.equal(removed[0].member.userId, writer.user.id);
      assert.equal(removed[0].user.id, writer.user.id);
      const kept = ok(await owner.client.organization.createTeam({ name: "protected", organizationId: group.id }));
      await fresh();
      assert.ok((await owner.client.organization.removeTeam({ teamId: kept.id, organizationId: group.id })).error, "a protected team was deleted");
      assert.deepEqual((await fresh()).map(e => e.stage), ["before-delete"]);
      ok(await owner.client.organization.removeTeam({ teamId: design.id, organizationId: group.id }));
      const deleted = await fresh();
      assert.deepEqual(deleted.map(e => e.stage), ["before-delete", "after-delete"]);
      assert.equal(deleted[0].team.id, design.id);
      assert.equal(deleted[0].user.id, owner.user.id);
      const failed = await owner.client.organization.createTeam({ name: "after-failure", organizationId: group.id });
      assert.ok(failed.error, "a failing after hook was not reported");
      assert.equal((await teams()).some(team => team.name === "after-failure"), true, "a team whose after hook failed was not kept");
    });
  }
}
