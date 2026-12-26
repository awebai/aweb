// Current package recommendations stay tied to package-catalog.json. Dated
// design/plan records, release notes and upgrade history intentionally retain old
// versions; version floors are compatibility requirements, not release pins.
import assert from "node:assert/strict";
import { existsSync, readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { parseConfigData } from "../lib/config-data.mjs";
import { parsePackageRequest } from "../lib/packages.mjs";
import { parseRepoRef } from "../lib/remote.mjs";
import { sameRepo } from "../lib/repo-moves.mjs";

export function checkCatalogReferences(root) {
  const catalog = JSON.parse(readFileSync(join(root, "package-catalog.json"), "utf8")).packages;
  const versionRef = id => catalog[id].ref.split("/").at(-1);
  const workspace = parseConfigData(readFileSync(join(root, "oats-workspace.yaml"), "utf8")).value;
  // The framework's refs carry a tag prefix: the catalog's own (its ref up to the last "/"), and the
  // retired oats-framework/ one, so that a stale recommendation is caught rather than left unmatched.
  const frameworkRef = catalog["oats.framework"]?.ref ?? "";
  const frameworkPrefix = frameworkRef.slice(0, frameworkRef.lastIndexOf("/") + 1).replace(/[.*+?^${}()|[\]\\/]/g, "\\$&");
  const frameworkRefs = new RegExp(`\\b(?:oats-framework\\/${frameworkPrefix ? `|${frameworkPrefix}` : ""})v\\d+\\.\\d+\\.\\d+\\b`, "g");
  let examples = 0;
  for (const [id, value] of Object.entries(workspace.packages ?? {})) {
    const pin = catalog[id];
    assert.ok(pin, `workspace package missing from official catalog: ${id}`);
    const request = parsePackageRequest(id, value, { packages: catalog });
    // A version that the entry's pair has is its commit, and any other version its tag.
    assert.ok(request.at === (pin.pair?.commit ?? pin.ref) && sameRepo(parseRepoRef(request.remoteRef).key, parseRepoRef(pin.url).key), `oats-workspace.yaml: ${id} pin differs from catalog`);
    examples++;
  }
  const files = [];
  function walk(dir) {
    if (!existsSync(dir)) return;
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      if (entry.isDirectory() && !["design", "plans", "release-notes", "acceptance-runs"].includes(entry.name)) walk(join(dir, entry.name));
      else if (entry.isFile() && entry.name.endsWith(".md") && entry.name !== "upgrading.md") files.push(join(dir, entry.name));
    }
  }
  for (const dir of ["docs", "skills", "oats-package", "capabilities", "souls", "injects"]) walk(join(root, dir));
  if (existsSync(join(root, "README.md"))) files.push(join(root, "README.md"));
  for (const file of files) {
    // JSON response examples describe recorded deployments, not recommended pins.
    const text = readFileSync(file, "utf8").replace(/```json[^\n]*\n[\s\S]*?```/g, "");
    // Package map examples and explicit package-add recommendations.
    for (const match of text.matchAll(/\b(oats\.[a-z][a-z0-9.-]*)(?::\s*|\s+)(v\d+\.\d+\.\d+)\b/g)) {
      const [, id, ref] = match;
      if (!catalog[id]) continue;
      assert.equal(ref, versionRef(id), `${file}: ${id} recommended pin differs from catalog`); examples++;
    }
    for (const [ref] of text.matchAll(frameworkRefs)) {
      assert.equal(ref, catalog["oats.framework"]?.ref, `${file}: framework recommended pin differs from catalog`); examples++;
    }
    // The authoritative catalog table uses the complete ref (framework has a
    // tag prefix), rather than a bare workspace version.
    for (const [, id, ref] of text.matchAll(/^\| `(oats\.[^`]+)` \| `([^`]+)`/gm)) {
      if (!catalog[id]) continue;
      assert.equal(ref, catalog[id].ref, `${file}: ${id} release row differs from catalog`); examples++;
    }
    const guide = /operator guide for \*\*(oats\.okf) (\d+\.\d+\.\d+)\*\*/.exec(text);
    if (guide) { assert.equal(`v${guide[2]}`, versionRef(guide[1]), `${file}: operator guide version differs from catalog`); examples++; }
  }
  return { examples, files: files.length };
}
