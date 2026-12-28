import "../scripts/test-file-tmpdir.mjs";
/** Member and soul upgrades (`oats instance upgrade <instance> --members`): moves member
 *  capabilities, recomposes the soul body, adds/removes hookless slotless member capabilities,
 *  refuses hook-bearing or slot-filling additions/removals, and supports full `--undo`. */
import test from "node:test";
import assert from "node:assert/strict";
import { existsSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { CLI, v2Deployment, git } from "./helpers/v2-deployment.mjs";
import { briefingCore } from "./helpers/briefing-core.mjs";
import { recordLaunch } from "./helpers/recorded-tmux-server.mjs";
import { contentDigest, createReadSession, isAncestorCommit } from "../lib/remote.mjs";
import { writeLock } from "../lib/packages.mjs";
import { planUpgrade, applyUpgrade } from "../lib/instance-upgrade.mjs";

const json = (p) => JSON.parse(readFileSync(p, "utf8"));

const CORE_PACKAGE = {
  "core-package/oats-package.json": { json: { package: "acme.core", version: "1.0.0", capabilities: ["capabilities/oats.core"] } },
  "core-package/capabilities/oats.core/oats.json": { json: { capability: "oats.core", ...briefingCore()["oats.core"].manifest, description: "Fixture core: the work briefing alone" } },
  ...Object.fromEntries(Object.entries(briefingCore()["oats.core"].files).map(([rel, text]) => ["core-package/capabilities/oats.core/" + rel, text])),
};

function memberFixture(t, { capabilities = {}, soulCaps = {}, soulBody = "# Dev Soul v1\nOriginal soul body.\n" } = {}) {
  const fx = v2Deployment({
    t,
    souls: {
      dev: {
        soul: {
          work: "directory",
          capabilities: {
            "oats.core": { from: "package" },
            ...soulCaps,
          },
        },
        agents: soulBody,
      },
    },
    files: CORE_PACKAGE,
    capabilities,
  });
  fx.commit({
    "oats-workspace.yaml": {
      yaml: {
        schemaVersion: 2,
        name: "fixture",
        members: [fx.ref],
        defaults: { knowledge: "none", messaging: "none", tasks: "none" },
        packages: { "acme.core": `git:${fx.key}@main` },
      },
    },
  });
  const commit = git(fx.member, "rev-parse", "HEAD");
  writeLock(fx.dep, {
    lockfileVersion: 3,
    packages: {
      "acme.core": {
        source: `git:${fx.key}@main`,
        url: fx.ref,
        path: "core-package",
        version: "1.0.0",
        commit,
        integrity: contentDigest(join(fx.member, "core-package")),
        capabilities: ["oats.core"],
      },
    },
  });
  return { fx, initialCommit: commit };
}

test("instance upgrade --members: member capability text/skill and soul body move; without --members nothing moves", async (t) => {
  const { fx, initialCommit } = memberFixture(t, {
    capabilities: {
      "local.rules": {
        manifest: { version: "1.0.0", inject: "inject.md", skills: ["skills"] },
        files: {
          "inject.md": "Rule v1: be careful.",
          "skills/rule-skill/SKILL.md": "---\nname: rule-skill\ndescription: v1\n---\nSkill v1",
        },
      },
    },
    soulCaps: { "local.rules": { from: "here" } },
    soulBody: "# Dev Soul v1\nOriginal soul body.\n",
  });
  const { home } = await fx.spawn("dev", { name: "seat", noLaunch: true });
  const beforeModulesDigest = contentDigest(join(home, ".oats/modules"));
  const beforeSkillsDigest = contentDigest(join(home, ".agents/skills"));
  const beforeAgents = readFileSync(join(home, "AGENTS.md"), "utf8");
  assert.match(beforeAgents, /Original soul body\./);
  assert.match(beforeAgents, /Rule v1: be careful\./);

  // Update both the member capability and the soul body in the member repo.
  fx.commit({
    "capabilities/local.rules/inject.md": "Rule v2: be fast and careful.",
    "capabilities/local.rules/skills/rule-skill/SKILL.md": "---\nname: rule-skill\ndescription: v2\n---\nSkill v2",
    "souls/dev/AGENTS.md": "# Dev Soul v2\nUpdated soul body.\n",
  });
  const nextCommit = git(fx.member, "rev-parse", "HEAD");
  assert.notEqual(nextCommit, initialCommit);

  // Without --members: nothing moves, memberDrift is informational.
  const defaultPlan = await fx.inEnv(() => planUpgrade(fx.dep, fx.root, "seat", { remoteOptions: fx.remoteOptions }));
  assert.equal(defaultPlan.modules.length, 0);
  assert.equal(defaultPlan.soul, undefined);
  assert.ok(defaultPlan.memberDrift.some((m) => m.module === "local.rules" && m.status === "moved"));
  const defaultApply = await fx.inEnv(() =>
    applyUpgrade(fx.dep, fx.root, "seat", { remoteOptions: fx.remoteOptions, planRevision: defaultPlan.planRevision, idempotencyKey: "default-noop" }),
  );
  assert.equal(defaultApply.status, "complete");
  assert.equal(readFileSync(join(home, "AGENTS.md"), "utf8"), beforeAgents);
  assert.equal(json(join(home, "instance.json")).workspace.soul.commit, initialCommit);

  // With --members: plan lists moved member module and moved soul.
  const plan = await fx.inEnv(() => planUpgrade(fx.dep, fx.root, "seat", { remoteOptions: fx.remoteOptions, members: true }));
  assert.equal(plan.members, true);
  assert.equal(plan.modules.length, 1);
  assert.equal(plan.modules[0].capability, "local.rules");
  assert.equal(plan.modules[0].from.kind, "member");
  assert.equal(plan.modules[0].from.commit, initialCommit);
  assert.equal(plan.modules[0].to.kind, "member");
  assert.equal(plan.modules[0].to.commit, nextCommit);
  assert.equal(plan.modules[0].inject, true);
  assert.deepEqual(plan.modules[0].skills.changed, ["rule-skill"]);
  assert.deepEqual(plan.added, []);
  assert.deepEqual(plan.removed, []);
  assert.deepEqual(plan.soul, {
    name: "dev",
    repoKey: fx.key,
    from: { commit: initialCommit },
    to: { commit: nextCommit },
    moved: true,
  });

  // Apply with --members.
  const receipt = await fx.inEnv(() =>
    applyUpgrade(fx.dep, fx.root, "seat", { remoteOptions: fx.remoteOptions, members: true, planRevision: plan.planRevision, idempotencyKey: "move-members" }),
  );
  assert.equal(receipt.status, "complete");
  assert.equal(receipt.members, true);
  assert.equal(receipt.soul.moved, true);
  assert.equal(receipt.modules.length, 1);

  const afterAgents = readFileSync(join(home, "AGENTS.md"), "utf8");
  assert.match(afterAgents, /Updated soul body\./);
  assert.match(afterAgents, /Rule v2: be fast and careful\./);
  assert.doesNotMatch(afterAgents, /Original soul body\./);
  assert.match(readFileSync(join(home, ".agents/skills/rule-skill/SKILL.md"), "utf8"), /Skill v2/);
  const afterMeta = json(join(home, "instance.json"));
  assert.equal(afterMeta.workspace.soul.commit, nextCommit);
  assert.equal(afterMeta.modules["local.rules"].commit, nextCommit);

  // --undo restores member module, skills, and soul body.
  const undoPlan = await fx.inEnv(() => planUpgrade(fx.dep, fx.root, "seat", { remoteOptions: fx.remoteOptions, undo: true }));
  assert.equal(undoPlan.modules.length, 1);
  assert.equal(undoPlan.modules[0].capability, "local.rules");
  assert.equal(undoPlan.modules[0].to.commit, initialCommit);
  assert.equal(undoPlan.soul.moved, true);
  assert.equal(undoPlan.soul.to.commit, initialCommit);

  const undoReceipt = await fx.inEnv(() =>
    applyUpgrade(fx.dep, fx.root, "seat", { remoteOptions: fx.remoteOptions, undo: true, planRevision: undoPlan.planRevision, idempotencyKey: "undo-members" }),
  );
  assert.equal(undoReceipt.status, "complete");
  assert.equal(readFileSync(join(home, "AGENTS.md"), "utf8"), beforeAgents);
  assert.equal(contentDigest(join(home, ".oats/modules")), beforeModulesDigest);
  assert.equal(contentDigest(join(home, ".agents/skills")), beforeSkillsDigest);
  assert.equal(json(join(home, "instance.json")).workspace.soul.commit, initialCommit);
  assert.equal(json(join(home, "instance.json")).modules["local.rules"].commit, initialCommit);
});

test("instance upgrade --members: adding and removing hookless member capabilities updates skills/injects and --undo restores all", async (t) => {
  const { fx } = memberFixture(t, {
    capabilities: {
      "local.old": {
        manifest: { version: "1.0.0", inject: "inject.md", skills: ["skills"] },
        files: {
          "inject.md": "Old capability instructions.",
          "skills/old-skill/SKILL.md": "---\nname: old-skill\ndescription: old\n---\nOld skill",
        },
      },
      "local.new": {
        manifest: { version: "1.0.0", inject: "inject.md", skills: ["skills"] },
        files: {
          "inject.md": "New capability instructions.",
          "skills/new-skill/SKILL.md": "---\nname: new-skill\ndescription: new\n---\nNew skill",
        },
      },
    },
    soulCaps: { "local.old": { from: "here" } },
  });
  const { home } = await fx.spawn("dev", { name: "seat", noLaunch: true });
  const beforeModulesDigest = contentDigest(join(home, ".oats/modules"));
  const beforeSkillsDigest = contentDigest(join(home, ".agents/skills"));
  const beforeAgents = readFileSync(join(home, "AGENTS.md"), "utf8");
  assert.ok(existsSync(join(home, ".agents/skills/old-skill/SKILL.md")));
  assert.ok(!existsSync(join(home, ".agents/skills/new-skill/SKILL.md")));

  // Swap local.old -> local.new in the soul's definition.
  fx.commit({
    "souls/dev/soul.yaml": {
      yaml: {
        schemaVersion: 2,
        name: "dev",
        description: "dev fixture soul.",
        work: "directory",
        capabilities: {
          "oats.core": { from: "package" },
          "local.new": { from: "here" },
        },
      },
    },
  });

  const plan = await fx.inEnv(() => planUpgrade(fx.dep, fx.root, "seat", { remoteOptions: fx.remoteOptions, members: true }));
  assert.deepEqual(plan.added.map((a) => a.capability), ["local.new"]);
  assert.deepEqual(plan.added[0].skills, ["new-skill"]);
  assert.deepEqual(plan.removed.map((r) => r.capability), ["local.old"]);
  assert.deepEqual(plan.removed[0].skills, ["old-skill"]);

  const receipt = await fx.inEnv(() =>
    applyUpgrade(fx.dep, fx.root, "seat", { remoteOptions: fx.remoteOptions, members: true, planRevision: plan.planRevision, idempotencyKey: "swap-caps" }),
  );
  assert.equal(receipt.status, "complete");
  assert.deepEqual(receipt.added.map((a) => a.capability), ["local.new"]);
  assert.deepEqual(receipt.removed.map((r) => r.capability), ["local.old"]);

  assert.ok(!existsSync(join(home, ".oats/modules/local.old")));
  assert.ok(existsSync(join(home, ".oats/modules/local.new")));
  assert.ok(!existsSync(join(home, ".agents/skills/old-skill")));
  assert.ok(existsSync(join(home, ".agents/skills/new-skill/SKILL.md")));
  const afterAgents = readFileSync(join(home, "AGENTS.md"), "utf8");
  assert.doesNotMatch(afterAgents, /Old capability instructions\./);
  assert.match(afterAgents, /New capability instructions\./);
  const afterMeta = json(join(home, "instance.json"));
  assert.equal(Object.hasOwn(afterMeta.modules, "local.old"), false);
  assert.equal(Object.hasOwn(afterMeta.modules, "local.new"), true);

  // --undo removes local.new and restores local.old with its skill and inject.
  const undoPlan = await fx.inEnv(() => planUpgrade(fx.dep, fx.root, "seat", { remoteOptions: fx.remoteOptions, undo: true }));
  assert.deepEqual(undoPlan.added.map((a) => a.capability), ["local.old"]);
  assert.deepEqual(undoPlan.removed.map((r) => r.capability), ["local.new"]);
  const undoReceipt = await fx.inEnv(() =>
    applyUpgrade(fx.dep, fx.root, "seat", { remoteOptions: fx.remoteOptions, undo: true, planRevision: undoPlan.planRevision, idempotencyKey: "undo-swap-caps" }),
  );
  assert.equal(undoReceipt.status, "complete");
  assert.equal(contentDigest(join(home, ".oats/modules")), beforeModulesDigest);
  assert.equal(contentDigest(join(home, ".agents/skills")), beforeSkillsDigest);
  assert.equal(readFileSync(join(home, "AGENTS.md"), "utf8"), beforeAgents);
});

test("instance upgrade --members: refuses adding or removing a capability with a lifecycle hook or provider slot", async (t) => {
  // 1) Refuses adding a capability that declares a spawn hook.
  {
    const { fx } = memberFixture(t, {
      capabilities: {
        "local.hooked": {
          manifest: { version: "1.0.0", inject: "inject.md", hooks: { spawn: "spawn.mjs" } },
          files: {
            "inject.md": "Hooked.",
            "spawn.mjs": "console.log(JSON.stringify({meta:{}}));",
          },
        },
      },
    });
    await fx.spawn("dev", { name: "seat", noLaunch: true });
    fx.commit({
      "souls/dev/soul.yaml": {
        yaml: {
          schemaVersion: 2,
          name: "dev",
          description: "dev fixture soul.",
          work: "directory",
          capabilities: {
            "oats.core": { from: "package" },
            "local.hooked": { from: "here" },
          },
        },
      },
    });
    await assert.rejects(
      fx.inEnv(() => planUpgrade(fx.dep, fx.root, "seat", { remoteOptions: fx.remoteOptions, members: true })),
      (e) => e.code === "E_UPGRADE_REFUSED" && e.message.includes("local.hooked") && /new spawn/i.test(e.message),
    );
  }

  // 2) Refuses adding a capability that fills a provider slot (layer: "messaging").
  {
    const { fx } = memberFixture(t, {
      capabilities: {
        "local.slot": {
          manifest: { version: "1.0.0", layer: "messaging", inject: "inject.md" },
          files: { "inject.md": "Slot." },
        },
      },
    });
    await fx.spawn("dev", { name: "seat", noLaunch: true });
    fx.commit({
      "souls/dev/soul.yaml": {
        yaml: {
          schemaVersion: 2,
          name: "dev",
          description: "dev fixture soul.",
          work: "directory",
          capabilities: {
            "oats.core": { from: "package" },
            "local.slot": { from: "here" },
          },
        },
      },
    });
    await assert.rejects(
      fx.inEnv(() => planUpgrade(fx.dep, fx.root, "seat", { remoteOptions: fx.remoteOptions, members: true })),
      (e) => e.code === "E_UPGRADE_REFUSED" && e.message.includes("local.slot") && /new spawn/i.test(e.message),
    );
  }

  // 3) Refuses removing a capability that declares a retire hook.
  {
    const { fx } = memberFixture(t, {
      capabilities: {
        "local.retire": {
          manifest: { version: "1.0.0", inject: "inject.md", hooks: { retire: "retire.mjs" } },
          files: {
            "inject.md": "Retire hooked.",
            "retire.mjs": "console.log(JSON.stringify({meta:{}}));",
          },
        },
      },
      soulCaps: { "local.retire": { from: "here" } },
    });
    await fx.spawn("dev", { name: "seat", noLaunch: true });
    fx.commit({
      "souls/dev/soul.yaml": {
        yaml: {
          schemaVersion: 2,
          name: "dev",
          description: "dev fixture soul.",
          work: "directory",
          capabilities: {
            "oats.core": { from: "package" },
          },
        },
      },
    });
    await assert.rejects(
      fx.inEnv(() => planUpgrade(fx.dep, fx.root, "seat", { remoteOptions: fx.remoteOptions, members: true })),
      (e) => e.code === "E_UPGRADE_REFUSED" && e.message.includes("local.retire") && /new spawn/i.test(e.message),
    );
  }

  // 4) Refuses adding a capability with a worktree, soul-scaffold, or arbitrary hook event.
  for (const event of ["worktree", "soul-scaffold", "stop"]) {
    const { fx } = memberFixture(t, {
      capabilities: {
        "local.extra-hook": {
          manifest: { version: "1.0.0", inject: "inject.md", hooks: { [event]: "hook.mjs" } },
          files: { "inject.md": "Extra hook.", "hook.mjs": "console.log('{}');" },
        },
      },
    });
    await fx.spawn("dev", { name: "seat", noLaunch: true });
    fx.commit({
      "souls/dev/soul.yaml": {
        yaml: {
          schemaVersion: 2,
          name: "dev",
          description: "dev fixture soul.",
          work: "directory",
          capabilities: {
            "oats.core": { from: "package" },
            "local.extra-hook": { from: "here" },
          },
        },
      },
    });
    await assert.rejects(
      fx.inEnv(() => planUpgrade(fx.dep, fx.root, "seat", { remoteOptions: fx.remoteOptions, members: true })),
      (e) => e.code === "E_UPGRADE_REFUSED" && e.message.includes("local.extra-hook") && e.message.includes(event),
      `event ${event} must be refused`,
    );
  }

  // 5) Refuses a moved member capability that gains a worktree hook or a provider slot.
  {
    const { fx } = memberFixture(t, {
      capabilities: {
        "local.rules": {
          manifest: { version: "1.0.0", inject: "inject.md" },
          files: { "inject.md": "Rules v1" },
        },
      },
      soulCaps: { "local.rules": { from: "here" } },
    });
    await fx.spawn("dev", { name: "seat", noLaunch: true });
    fx.commit({
      "capabilities/local.rules/oats.json": { json: { capability: "local.rules", version: "2.0.0", inject: "inject.md", hooks: { worktree: "wt.mjs" } } },
      "capabilities/local.rules/wt.mjs": "console.log('{}');",
    });
    const plan = await fx.inEnv(() => planUpgrade(fx.dep, fx.root, "seat", { remoteOptions: fx.remoteOptions, members: true }));
    assert.equal(plan.modules[0].provider.decision, "refuse");
    await assert.rejects(
      fx.inEnv(() => applyUpgrade(fx.dep, fx.root, "seat", { remoteOptions: fx.remoteOptions, members: true, planRevision: plan.planRevision, idempotencyKey: "moved-hook" })),
      (e) => e.code === "E_UPGRADE_REFUSED",
    );
  }
});

test("instance upgrade --members: --plan succeeds read-only on a running home while apply and default --plan still refuse", async (t) => {
  const { fx } = memberFixture(t, {
    capabilities: {
      "local.rules": {
        manifest: { version: "1.0.0", inject: "inject.md" },
        files: { "inject.md": "Rules v1" },
      },
    },
    soulCaps: { "local.rules": { from: "here" } },
    soulBody: "# Dev v1\n",
  });
  const { home } = await fx.spawn("dev", { name: "seat", noLaunch: true });
  fx.commit({ "capabilities/local.rules/inject.md": "Rules v2" });
  recordLaunch(home, "seat", join(fx.base, "private-socket"));
  const before = contentDigest(home, { allowSymlinks: () => true });
  const runningIo = {
    exec: (bin, args) => {
      assert.equal(bin, "tmux");
      assert.ok(args.includes("list-panes"));
      return "%1\t0\tfixture-agent\t999999\t80\t24\n";
    },
  };

  // --members --plan works read-only on a running home.
  const plan = await fx.inEnv(() => planUpgrade(fx.dep, fx.root, "seat", { remoteOptions: fx.remoteOptions, members: true, io: runningIo }));
  assert.equal(plan.modules.length, 1);
  assert.equal(contentDigest(home, { allowSymlinks: () => true }), before, "running --members --plan writes no home bytes");

  // Applying with --members on a running home is still refused.
  await assert.rejects(
    fx.inEnv(() => applyUpgrade(fx.dep, fx.root, "seat", { remoteOptions: fx.remoteOptions, members: true, io: runningIo, planRevision: plan.planRevision, idempotencyKey: "running-apply" })),
    (e) => e.code === "E_SESSION_RUNNING",
  );

  // Default --plan (without --members) on a running home is still refused.
  await assert.rejects(
    fx.inEnv(() => planUpgrade(fx.dep, fx.root, "seat", { remoteOptions: fx.remoteOptions, io: runningIo })),
    (e) => e.code === "E_SESSION_RUNNING",
  );
});

test("instance upgrade --members: CLI text and --json plan and apply", async (t) => {
  const { fx } = memberFixture(t, {
    capabilities: {
      "local.rules": {
        manifest: { version: "1.0.0", inject: "inject.md" },
        files: { "inject.md": "Rules v1" },
      },
    },
    soulCaps: { "local.rules": { from: "here" } },
    soulBody: "# Dev v1\n",
  });
  const { home } = await fx.spawn("dev", { name: "seat", noLaunch: true });
  fx.commit({
    "capabilities/local.rules/inject.md": "Rules v2",
    "souls/dev/AGENTS.md": "# Dev v2\n",
  });

  const textPlan = spawnSync(process.execPath, [CLI, "instance", "upgrade", "seat", "--members", "--plan"], { cwd: fx.dep, env: fx.env, encoding: "utf8" });
  assert.equal(textPlan.status, 0, textPlan.stderr);
  assert.match(textPlan.stdout, /local\.rules \(member\):/);
  assert.match(textPlan.stdout, /soul dev:/);
  assert.match(textPlan.stdout, /--members --plan-revision/);

  const jsonPlan = spawnSync(process.execPath, [CLI, "instance", "upgrade", "seat", "--members", "--plan", "--json"], { cwd: fx.dep, env: fx.env, encoding: "utf8" });
  assert.equal(jsonPlan.status, 0, jsonPlan.stderr);
  const parsed = JSON.parse(jsonPlan.stdout);
  assert.equal(parsed.ok, true);
  assert.equal(parsed.result.members, true);
  assert.equal(parsed.result.soul.moved, true);

  const jsonApply = spawnSync(
    process.execPath,
    [CLI, "instance", "upgrade", "seat", "--members", "--plan-revision", parsed.result.planRevision, "--idempotency-key", "cli-move", "--json"],
    { cwd: fx.dep, env: fx.env, encoding: "utf8" },
  );
  assert.equal(jsonApply.status, 0, jsonApply.stderr);
  const applied = JSON.parse(jsonApply.stdout);
  assert.equal(applied.ok, true);
  assert.equal(applied.result.status, "complete");
  assert.match(readFileSync(join(home, "AGENTS.md"), "utf8"), /Rules v2/);
  assert.match(readFileSync(join(home, "AGENTS.md"), "utf8"), /# Dev v2/);
});

test("instance upgrade --members: soul-body-only move applies and undoes cleanly", async (t) => {
  const { fx, initialCommit } = memberFixture(t, {
    soulBody: "# Dev Soul v1\nBody one.\n",
  });
  const { home } = await fx.spawn("dev", { name: "seat", noLaunch: true });
  const beforeAgents = readFileSync(join(home, "AGENTS.md"), "utf8");

  fx.commit({ "souls/dev/AGENTS.md": "# Dev Soul v2\nBody two.\n" });
  const nextCommit = git(fx.member, "rev-parse", "HEAD");

  const plan = await fx.inEnv(() => planUpgrade(fx.dep, fx.root, "seat", { remoteOptions: fx.remoteOptions, members: true }));
  assert.equal(plan.modules.length, 0);
  assert.deepEqual(plan.added, []);
  assert.deepEqual(plan.removed, []);
  assert.equal(plan.soul.moved, true);
  assert.equal(plan.soul.to.commit, nextCommit);

  const receipt = await fx.inEnv(() =>
    applyUpgrade(fx.dep, fx.root, "seat", { remoteOptions: fx.remoteOptions, members: true, planRevision: plan.planRevision, idempotencyKey: "soul-only" }),
  );
  assert.equal(receipt.status, "complete");
  assert.match(readFileSync(join(home, "AGENTS.md"), "utf8"), /Body two\./);
  assert.equal(json(join(home, "instance.json")).workspace.soul.commit, nextCommit);

  const undoPlan = await fx.inEnv(() => planUpgrade(fx.dep, fx.root, "seat", { remoteOptions: fx.remoteOptions, undo: true }));
  assert.equal(undoPlan.soul.moved, true);
  assert.equal(undoPlan.soul.to.commit, initialCommit);
  await fx.inEnv(() =>
    applyUpgrade(fx.dep, fx.root, "seat", { remoteOptions: fx.remoteOptions, undo: true, planRevision: undoPlan.planRevision, idempotencyKey: "undo-soul-only" }),
  );
  assert.equal(readFileSync(join(home, "AGENTS.md"), "utf8"), beforeAgents);
  assert.equal(json(join(home, "instance.json")).workspace.soul.commit, initialCommit);
});

test("instance upgrade --members: refuses semver and same-semver ancestor downgrades with E_UPGRADE_DOWNGRADE", async (t) => {
  const { fx, initialCommit: c1 } = memberFixture(t, {
    soulBody: "# Dev\n",
  });
  const digest1 = contentDigest(join(fx.member, "core-package"));
  // Commit a second commit c2 on the same base semver (1.0.0+c2) so c1 is an ancestor of c2.
  fx.commit({ "core-package/capabilities/oats.core/injects/instance-boundary.md": "Boundary v2\n" });
  const c2 = git(fx.member, "rev-parse", "HEAD");
  const digest2 = contentDigest(join(fx.member, "core-package"));
  const lockAt = (version, commit, integrity) =>
    writeLock(fx.dep, {
      lockfileVersion: 3,
      packages: {
        "acme.core": {
          source: `git:${fx.key}@main`,
          url: fx.ref,
          path: "core-package",
          version,
          commit,
          integrity,
          capabilities: ["oats.core"],
        },
      },
    });
  // Spawn at c2 (1.0.0+c2).
  lockAt(`1.0.0+${c2.slice(0, 12)}`, c2, digest2);
  await fx.spawn("dev", { name: "seat", noLaunch: true });

  // 1) Same-semver downgrade to ancestor commit c1 must be refused with E_UPGRADE_DOWNGRADE naming oats.core.
  lockAt(`1.0.0+${c1.slice(0, 12)}`, c1, digest1);
  await assert.rejects(
    fx.inEnv(() => planUpgrade(fx.dep, fx.root, "seat", { remoteOptions: fx.remoteOptions, members: true })),
    (e) => e.code === "E_UPGRADE_DOWNGRADE" && e.message.includes("oats.core"),
  );

  // 2) Lower semver downgrade (0.9.0) must be refused with E_UPGRADE_DOWNGRADE naming oats.core.
  lockAt("0.9.0", c1, digest1);
  await assert.rejects(
    fx.inEnv(() => planUpgrade(fx.dep, fx.root, "seat", { remoteOptions: fx.remoteOptions, members: true })),
    (e) => e.code === "E_UPGRADE_DOWNGRADE" && e.message.includes("oats.core"),
  );

  // 3) Forward move to descendant commit c3 (1.0.0+c3) is allowed.
  fx.commit({ "core-package/capabilities/oats.core/injects/instance-boundary.md": "Boundary v3\n" });
  const c3 = git(fx.member, "rev-parse", "HEAD");
  const digest3 = contentDigest(join(fx.member, "core-package"));
  lockAt(`1.0.0+${c3.slice(0, 12)}`, c3, digest3);
  const forwardPlan = await fx.inEnv(() => planUpgrade(fx.dep, fx.root, "seat", { remoteOptions: fx.remoteOptions, members: true }));
  assert.equal(forwardPlan.modules.length, 1);
  assert.equal(forwardPlan.modules[0].capability, "oats.core");
  assert.equal(forwardPlan.modules[0].to.commit, c3);
});

test("instance upgrade --members: with a pin to a commit, the order in Git decides, and not the digits that the commit begins with", async (t) => {
  const { fx, initialCommit } = memberFixture(t, { soulBody: "# Dev\n" });
  // Read as a version, a commit is the number that it begins with. Nobody chooses a commit, so there are more
  // of them until a high one comes after a low one, and a low one after a high one.
  const number = ({ commit }) => Number.parseInt(commit, 10) || 0;
  const low = (at) => number(at) === 0, high = (at) => number(at) >= 2;
  const line = [{ commit: initialCommit, integrity: contentDigest(join(fx.member, "core-package")) }];
  const pair = (first, second) => {
    const from = line.findIndex(first), to = line.findIndex((at, i) => i > from && second(at));
    return from < 0 || to < 0 ? null : { older: line[from], newer: line[to] };
  };
  while (!pair(low, high) || !pair(high, low)) {
    assert.ok(line.length < 200, "no two commits in each order");
    fx.commit({ "core-package/capabilities/oats.core/injects/instance-boundary.md": `Boundary ${line.length + 1}\n` });
    line.push({ commit: git(fx.member, "rev-parse", "HEAD"), integrity: contentDigest(join(fx.member, "core-package")) });
  }
  const rising = pair(low, high), falling = pair(high, low);
  const pinned = (at) => ({ ...at, version: at.commit }), versioned = (at) => ({ ...at, version: "1.0.0" });

  const lockAt = (at) =>
    writeLock(fx.dep, {
      lockfileVersion: 3,
      packages: { "acme.core": { source: `git:${fx.key}@main`, url: fx.ref, path: "core-package", ...at, capabilities: ["oats.core"] } },
    });
  const moves = {
    "forward, to a higher number": [pinned(rising.older), pinned(rising.newer), true],
    "forward, to a lower number": [pinned(falling.older), pinned(falling.newer), true],
    "back, to a lower number": [pinned(rising.newer), pinned(rising.older), false],
    "back, to a higher number": [pinned(falling.newer), pinned(falling.older), false],
    "forward, from a version to a commit": [versioned(falling.older), pinned(falling.newer), true],
    "back, from a version to a commit": [versioned(falling.newer), pinned(falling.older), false],
    "forward, from a commit to a version": [pinned(falling.older), versioned(falling.newer), true],
    "back, from a commit to a version": [pinned(falling.newer), versioned(falling.older), false],
  };
  for (const [i, [name, [from, to, forward]]] of Object.entries(moves).entries()) {
    await t.test(name, async () => {
      lockAt(from);
      await fx.spawn("dev", { name: `seat-${i}`, noLaunch: true });
      lockAt(to);
      const planned = fx.inEnv(() => planUpgrade(fx.dep, fx.root, `seat-${i}`, { remoteOptions: fx.remoteOptions, members: true }));
      if (forward) assert.deepEqual((await planned).modules.map((m) => [m.capability, m.to.commit]), [["oats.core", to.commit]]);
      else await assert.rejects(planned, (e) => e.code === "E_UPGRADE_DOWNGRADE" && /not a descendant/.test(e.message));
    });
  }
});

test("instance upgrade --members: organisation uses running build pair over stale oats-lock.json and --plan writes nothing", async (t) => {
  const { fx } = memberFixture(t, {
    soulBody: "# Dev\n",
  });
  // Publish oats.framework at core-package and set messaging: none on dev so only oats.core is needed.
  fx.commit({
    "souls/dev/soul.yaml": { yaml: { schemaVersion: 2, name: "dev", description: "dev fixture soul.", work: "directory", messaging: "none", capabilities: { "oats.core": { from: "package" } } } },
    "core-package/oats-package.json": { json: { package: "oats.framework", version: "1.32.0", capabilities: ["capabilities/oats.core"] } },
  });
  const fwC1 = git(fx.member, "rev-parse", "HEAD");
  const fwDigest1 = contentDigest(join(fx.member, "core-package"));

  fx.commit({ "core-package/capabilities/oats.core/injects/instance-boundary.md": "Boundary c2\n" });
  const fwC2 = git(fx.member, "rev-parse", "HEAD");
  const fwDigest2 = contentDigest(join(fx.member, "core-package"));

  fx.commit({ "core-package/capabilities/oats.core/injects/instance-boundary.md": "Boundary c3\n" });
  const fwC3 = git(fx.member, "rev-parse", "HEAD");

  const repoUrl = pathToFileURL(join(fx.base, "remotes/ws.git")).href;
  const makeCatalog = (pairCommit) => ({
    packages: {
      "oats.framework": {
        url: repoUrl,
        path: "core-package",
        ref: "v1.32.0",
        pair: { version: `1.32.0+${pairCommit.slice(0, 12)}`, commit: pairCommit },
      },
    },
  });

  // Switch to an organisation directory (aweb-org.yaml), lock at fwC2, and spawn seat at fwC2.
  rmSync(join(fx.dep, "oats-local.yaml"));
  writeFileSync(join(fx.dep, "aweb-org.yaml"), `organization: proof.example\nrepositories: [${repoUrl}]\nteams:\n  admin: {}\n  main:\n    souls: [dev]\n`);
  writeLock(fx.dep, {
    lockfileVersion: 3,
    packages: {
      "oats.framework": {
        source: "catalog:oats.framework",
        url: repoUrl,
        path: "core-package",
        version: `1.32.0+${fwC2.slice(0, 12)}`,
        commit: fwC2,
        integrity: fwDigest2,
        capabilities: ["oats.core"],
      },
    },
  });
  await fx.spawn("dev", { name: "seat", team: "main", noLaunch: true });

  // Simulate an older running build overwriting oats-lock.json with older fwC1.
  writeLock(fx.dep, {
    lockfileVersion: 3,
    packages: {
      "oats.framework": {
        source: "catalog:oats.framework",
        url: repoUrl,
        path: "core-package",
        version: `1.32.0+${fwC1.slice(0, 12)}`,
        commit: fwC1,
        integrity: fwDigest1,
        capabilities: ["oats.core"],
      },
    },
  });
  const lockBefore = readFileSync(join(fx.dep, "oats-lock.json"), "utf8");

  // Running build at newer fwC3 plans moving oats.core fwC2 -> fwC3 and writes nothing to oats-lock.json.
  const plan = await fx.inEnv(() =>
    planUpgrade(fx.dep, fx.root, "seat", { remoteOptions: fx.remoteOptions, members: true, catalog: makeCatalog(fwC3) }),
  );
  assert.equal(plan.modules.length, 1);
  assert.equal(plan.modules[0].capability, "oats.core");
  assert.equal(plan.modules[0].from.commit, fwC2);
  assert.equal(plan.modules[0].to.commit, fwC3);
  assert.equal(readFileSync(join(fx.dep, "oats-lock.json"), "utf8"), lockBefore, "--plan must not modify oats-lock.json");

  // Running build at older fwC1 refuses with E_UPGRADE_DOWNGRADE naming oats.core.
  await assert.rejects(
    fx.inEnv(() =>
      planUpgrade(fx.dep, fx.root, "seat", { remoteOptions: fx.remoteOptions, members: true, catalog: makeCatalog(fwC1) }),
    ),
    (e) => e.code === "E_UPGRADE_DOWNGRADE" && e.message.includes("oats.core"),
  );
  assert.equal(readFileSync(join(fx.dep, "oats-lock.json"), "utf8"), lockBefore, "refused --plan must not modify oats-lock.json");
});

test("instance upgrade --members: shallow --depth 1 cache deepens for forward move, refuses backward, and unverifiable ancestry fails closed", async (t) => {
  const { fx, initialCommit: c1 } = memberFixture(t, { soulBody: "# Dev\n" });
  const digest1 = contentDigest(join(fx.member, "core-package"));
  fx.commit({ "core-package/capabilities/oats.core/injects/instance-boundary.md": "Boundary v2\n" });
  const c2 = git(fx.member, "rev-parse", "HEAD");
  const digest2 = contentDigest(join(fx.member, "core-package"));
  fx.commit({ "core-package/capabilities/oats.core/injects/instance-boundary.md": "Boundary v3\n" });
  const c3 = git(fx.member, "rev-parse", "HEAD");
  const digest3 = contentDigest(join(fx.member, "core-package"));

  const lockAt = (version, commit, integrity) =>
    writeLock(fx.dep, {
      lockfileVersion: 3,
      packages: {
        "acme.core": {
          source: `git:${fx.key}@main`,
          url: fx.ref,
          path: "core-package",
          version,
          commit,
          integrity,
          capabilities: ["oats.core"],
        },
      },
    });
  lockAt(`1.0.0+${c2.slice(0, 12)}`, c2, digest2);
  const { home } = await fx.spawn("dev", { name: "seat", noLaunch: true });

  // Locate the cached bare repo for fx.ref and confirm it is shallow (--depth=1).
  const cacheRoot = fx.remoteOptions.cacheDir;
  const cachedDirs = readdirSync(cacheRoot).map((d) => join(cacheRoot, d)).filter((p) => existsSync(join(p, "HEAD")));
  assert.equal(cachedDirs.length, 1, `expected 1 cached bare repo in ${cacheRoot}`);
  const cacheRepo = cachedDirs[0];
  // Ensure c2 and c3 are fetched shallowly so `shallow` exists before the ancestry check.
  git(cacheRepo, "fetch", "--depth=1", fx.ref, c1);
  git(cacheRepo, "fetch", "--depth=1", fx.ref, c2);
  git(cacheRepo, "fetch", "--depth=1", fx.ref, c3);
  assert.equal(existsSync(join(cacheRepo, "shallow")), true, "cache repo must be shallow before test");

  // 1) Offline with a shallow cache: isAncestorCommit returns null (not false).
  const offlineAns = await isAncestorCommit(fx.ref, c2, c3, { ...fx.remoteOptions, session: createReadSession({ offline: true }) });
  assert.equal(offlineAns, null, "offline shallow cache must return null (unverifiable)");

  // 2) Online shallow cache: forward move c2 -> c3 deepens and succeeds.
  lockAt(`1.0.0+${c3.slice(0, 12)}`, c3, digest3);
  const forwardPlan = await fx.inEnv(() => planUpgrade(fx.dep, fx.root, "seat", { remoteOptions: fx.remoteOptions, members: true }));
  assert.equal(forwardPlan.modules.length, 1);
  assert.equal(forwardPlan.modules[0].to.commit, c3);
  assert.equal(existsSync(join(cacheRepo, "shallow")), false, "cache repo was deepened");

  // 3) Backward move c2 -> c1 on deepened cache is refused with E_UPGRADE_DOWNGRADE.
  lockAt(`1.0.0+${c1.slice(0, 12)}`, c1, digest1);
  await assert.rejects(
    fx.inEnv(() => planUpgrade(fx.dep, fx.root, "seat", { remoteOptions: fx.remoteOptions, members: true })),
    (e) => e.code === "E_UPGRADE_DOWNGRADE" && e.message.includes("oats.core") && /not a descendant/.test(e.message),
  );

  // 4) Unverifiable ancestry (recorded commit does not exist in any repo): fails closed with "could not be verified".
  const metaPath = join(home, "instance.json");
  const meta = json(metaPath);
  meta.modules["oats.core"].commit = "deadbeef".repeat(5);
  writeFileSync(metaPath, JSON.stringify(meta, null, 2) + "\n");
  lockAt(`1.0.0+${c3.slice(0, 12)}`, c3, digest3);
  await assert.rejects(
    fx.inEnv(() => planUpgrade(fx.dep, fx.root, "seat", { remoteOptions: fx.remoteOptions, members: true })),
    (e) => e.code === "E_UPGRADE_DOWNGRADE" && e.message.includes("oats.core") && /could not be verified/.test(e.message),
  );
});

test("instance upgrade --members: a package module with no upgrade hook is kept and named, and the members still move", async (t) => {
  const hook = `console.log(JSON.stringify({}));`;
  const { fx, initialCommit: c1 } = memberFixture(t, {
    soulBody: "# Dev v1\n",
    soulCaps: { "acme.hooked": { from: "package" }, "local.rules": { from: "here" } },
    capabilities: { "local.rules": { manifest: { version: "1.0.0", inject: "inject.md" }, files: { "inject.md": "Rule v1." } } },
  });
  const lockAt = (version, commit) =>
    writeLock(fx.dep, {
      lockfileVersion: 3,
      packages: {
        "acme.core": {
          source: `git:${fx.key}@main`,
          url: fx.ref,
          path: "core-package",
          version,
          commit,
          integrity: contentDigest(join(fx.member, "core-package")),
          capabilities: ["oats.core", "acme.hooked"],
        },
      },
    });
  // The package gets a second capability with a spawn hook and no upgrade hook (as aweb.messaging has).
  fx.commit({
    "core-package/oats-package.json": { json: { package: "acme.core", version: "1.0.0", capabilities: ["capabilities/oats.core", "capabilities/acme.hooked"] } },
    "core-package/capabilities/acme.hooked/oats.json": { json: { capability: "acme.hooked", description: "Fixture: a spawn hook, no upgrade hook", inject: "inject.md", hooks: { spawn: "hook.mjs" } } },
    "core-package/capabilities/acme.hooked/inject.md": "Hooked v1.",
    "core-package/capabilities/acme.hooked/hook.mjs": hook,
  });
  const c2 = git(fx.member, "rev-parse", "HEAD");
  assert.notEqual(c1, c2);
  lockAt(`1.0.0+${c2.slice(0, 12)}`, c2);
  const spawned = await fx.spawn("dev", { name: "seat", noLaunch: true });
  // Everything moves forward: the package (both capabilities), the member capability, the soul body.
  fx.commit({
    "core-package/capabilities/acme.hooked/inject.md": "Hooked v2.",
    "core-package/capabilities/oats.core/injects/instance-boundary.md": "Boundary v2\n",
    "capabilities/local.rules/inject.md": "Rule v2.",
    "souls/dev/AGENTS.md": "# Dev v2\n",
  });
  const c3 = git(fx.member, "rev-parse", "HEAD");
  lockAt(`1.0.0+${c3.slice(0, 12)}`, c3);

  // Without --members the refusal stands: a package upgrade proper still needs the hook.
  const plain = await fx.inEnv(() => planUpgrade(fx.dep, fx.root, "seat", { remoteOptions: fx.remoteOptions }));
  assert.ok(plain.modules.some((m) => m.capability === "acme.hooked" && m.provider.decision === "refuse"), "the plain plan still refuses");

  // With --members the hookless package module is kept and named; nothing in the plan refuses.
  const plan = await fx.inEnv(() => planUpgrade(fx.dep, fx.root, "seat", { remoteOptions: fx.remoteOptions, members: true }));
  assert.equal(plan.modules.some((m) => m.capability === "acme.hooked"), false, "the kept module is not a moving module");
  assert.equal(plan.modules.some((m) => m.provider.decision === "refuse"), false, "the plan and the apply agree: nothing refuses");
  assert.ok(plan.modules.some((m) => m.capability === "oats.core"), "a package module that can adopt still moves");
  assert.ok(plan.modules.some((m) => m.capability === "local.rules"), "the member capability moves");
  const keptRow = plan.kept.find((k) => k.capability === "acme.hooked");
  assert.ok(keptRow, "the kept module is named");
  assert.equal(keptRow.needsRespawn, true);
  assert.match(keptRow.reason, /^kept at 1\.0\.0\+[0-9a-f]{12} @ [0-9a-f]{12}: acme\.hooked does not declare an upgrade hook/);
  assert.equal(keptRow.from.commit, c2);
  assert.equal(keptRow.to.commit, c3);

  // The apply goes through, moves the rule text, and leaves the kept module's files as they were.
  await fx.inEnv(() => applyUpgrade(fx.dep, fx.root, "seat", { remoteOptions: fx.remoteOptions, members: true, planRevision: plan.planRevision, idempotencyKey: "keep-hookless" }));
  const agents = readFileSync(join(spawned.home, "AGENTS.md"), "utf8");
  assert.match(agents, /Rule v2\./);
  assert.match(agents, /# Dev v2/);
  assert.match(agents, /Hooked v1\./, "the kept module keeps its old text");
  assert.doesNotMatch(agents, /Hooked v2\./);
  // A second plan is stable: the kept module is still named, and nothing else moves.
  const again = await fx.inEnv(() => planUpgrade(fx.dep, fx.root, "seat", { remoteOptions: fx.remoteOptions, members: true }));
  assert.equal(again.modules.length, 0);
  assert.ok(again.kept.some((k) => k.capability === "acme.hooked" && k.needsRespawn === true));
});
