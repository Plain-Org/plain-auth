import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFile } from "node:fs/promises";
import { organization } from "better-auth/plugins";
import { organizationClient } from "better-auth/client/plugins";

// The six membership hooks see the same member, account and organization at
// both runtimes, for the creator, trusted grants, role changes and
// removals; a before hook's refusal changes nothing and an after hook's
// failure keeps the change.
export async function compareOrganizationMemberHooks(t, { reference, goFixture, instrument, fixtureBinary }) {
  const events = [];
  const refused = (user, prefix) => { if (user.email.startsWith(prefix + "@")) throw new Error("private member fixture"); };
  const plugin = organization({ organizationHooks: {
    async beforeAddMember({ member, user, organization }) {
      events.push(structuredClone({ stage: "before-add", member, user, organization }));
      refused(user, "blocked");
      if (user.email.startsWith("promote@")) return { data: { role: "admin" } };
    },
    async afterAddMember({ member, user, organization }) {
      events.push(structuredClone({ stage: "after-add", member, user, organization }));
      refused(user, "audit");
    },
    async beforeRemoveMember({ member, user, organization }) {
      events.push(structuredClone({ stage: "before-remove", member, user, organization }));
      refused(user, "keeper");
    },
    async afterRemoveMember({ member, user, organization }) {
      events.push(structuredClone({ stage: "after-remove", member, user, organization }));
    },
    async beforeUpdateMemberRole({ member, newRole, user, organization }) {
      events.push(structuredClone({ stage: "before-role", member, newRole, user, organization }));
      refused(user, "frozen");
    },
    async afterUpdateMemberRole({ member, previousRole, user, organization }) {
      events.push(structuredClone({ stage: "after-role", member, previousRole, user, organization }));
    },
  } });
  const ref = await reference(t, [plugin], { rateLimit: { enabled: false }, logger: { disabled: true } });
  const go = await goFixture(t, ["organization"], { CONFORMANCE_ORG_MEMBER_HOOKS: "1" });
  const binary = await fixtureBinary();
  const readGo = async () => {
    try {
      return (await readFile(go.databasePath + ".org-member-events", "utf8")).trim().split("\n").map(line => JSON.parse(line));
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
        const client = instrument(server, [organizationClient()]).client;
        const user = ok(await client.signUp.email({ name: who, email: who + "@member-hooks.test", password: "local member hooks password" })).user;
        return { user, client };
      };
      const owner = await account("owner");
      const group = ok(await owner.client.organization.create({ name: "Studio", slug: "studio" }));
      const created = await fresh();
      assert.deepEqual(created.map(e => e.stage), ["before-add", "after-add"]);
      for (const e of created) {
        assert.equal(e.member.userId, owner.user.id);
        assert.equal(e.member.role, "owner");
        assert.equal(e.member.organizationId, group.id);
        assert.equal(e.user.id, owner.user.id);
        assert.equal(e.organization.id, group.id);
      }
      assert.ok(created[1].member.id);
      const grant = async (user, role = "member") => {
        const body = { organizationId: group.id, userId: user.id, role };
        if (server === ref) {
          try { return { member: await ref.api.addMember({ body }) }; } catch (error) { return { error }; }
        }
        const child = spawnSync(binary, ["add-organization-member", go.databasePath], {
          input: JSON.stringify({ ...body, roles: [role] }), encoding: "utf8", env: { ...process.env, CONFORMANCE_ORG_MEMBER_HOOKS: "1" },
        });
        return child.status === 0 ? { member: JSON.parse(child.stdout) } : { error: child.stderr };
      };
      const members = async () => ok(await owner.client.organization.listMembers({ query: { organizationId: group.id } })).members;
      const writer = await account("writer");
      const granted = await grant(writer.user);
      assert.equal(granted.error, undefined, String(granted.error));
      const writerEvents = await fresh();
      assert.deepEqual(writerEvents.map(e => e.stage), ["before-add", "after-add"]);
      assert.equal(writerEvents[0].user.email, writer.user.email);
      assert.equal(writerEvents[0].member.role, "member");
      // A before hook's role replaces the requested one.
      const promote = await account("promote");
      assert.equal((await grant(promote.user)).member.role, "admin");
      assert.equal(ok(await promote.client.organization.getActiveMemberRole({ query: { organizationId: group.id } })).role, "admin");
      await fresh();
      // A refused grant stores nothing and runs no after hook.
      const blocked = await account("blocked");
      assert.ok((await grant(blocked.user)).error, "a refused grant succeeded");
      assert.deepEqual((await fresh()).map(e => e.stage), ["before-add"]);
      assert.equal((await members()).some(m => m.userId === blocked.user.id), false);
      // A failing after hook keeps the membership.
      const audit = await account("audit");
      assert.ok((await grant(audit.user)).error, "a failing after hook was not reported");
      assert.deepEqual((await fresh()).map(e => e.stage), ["before-add", "after-add"]);
      assert.equal((await members()).some(m => m.userId === audit.user.id), true, "a failed after hook removed the membership");
      // Role changes.
      const writerMember = (await members()).find(m => m.userId === writer.user.id);
      ok(await owner.client.organization.updateMemberRole({ memberId: writerMember.id, role: "admin", organizationId: group.id }));
      const [beforeRole, afterRole, ...moreRole] = await fresh();
      assert.equal(moreRole.length, 0);
      assert.equal(beforeRole.stage, "before-role");
      assert.equal(beforeRole.member.role, "member");
      assert.equal(beforeRole.newRole, "admin");
      assert.equal(beforeRole.user.id, writer.user.id);
      assert.equal(afterRole.stage, "after-role");
      assert.equal(afterRole.member.role, "admin");
      assert.equal(afterRole.previousRole, "member");
      assert.equal(afterRole.user.id, writer.user.id);
      const frozen = await account("frozen");
      await grant(frozen.user);
      await fresh();
      const frozenMember = (await members()).find(m => m.userId === frozen.user.id);
      assert.ok((await owner.client.organization.updateMemberRole({ memberId: frozenMember.id, role: "admin", organizationId: group.id })).error);
      assert.deepEqual((await fresh()).map(e => e.stage), ["before-role"]);
      assert.equal((await members()).find(m => m.userId === frozen.user.id).role, "member", "a refused role change was saved");
      // Removals.
      ok(await owner.client.organization.removeMember({ memberIdOrEmail: writerMember.id, organizationId: group.id }));
      const removal = await fresh();
      assert.deepEqual(removal.map(e => e.stage), ["before-remove", "after-remove"]);
      for (const e of removal) {
        assert.equal(e.member.id, writerMember.id);
        assert.equal(e.user.id, writer.user.id);
        assert.equal(e.organization.id, group.id);
      }
      const keeper = await account("keeper");
      await grant(keeper.user);
      await fresh();
      const keeperMember = (await members()).find(m => m.userId === keeper.user.id);
      assert.ok((await owner.client.organization.removeMember({ memberIdOrEmail: keeperMember.id, organizationId: group.id })).error);
      assert.deepEqual((await fresh()).map(e => e.stage), ["before-remove"]);
      assert.equal((await members()).some(m => m.userId === keeper.user.id), true, "a refused removal removed the member");
    });
  }
}
