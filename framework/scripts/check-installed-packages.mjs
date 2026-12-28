// Compares installed packages with the archives whose checksums package-lock.json holds. Run it after
// each install from that lock: `npm run check:installed`.
//
// It finds the packages itself. A package that brings a list of its own (npm-shrinkwrap.json) is
// compared, and so is each package that this list names with no checksum. For each of them it takes
// the lock's checksum, reads the archive with that checksum from npm's cache, and compares every file.
// It asks no network, and it changes nothing.
//
// It fails closed: what it cannot compare is a problem, never a pass. `--omit=dev`, for an install
// with that option, lets a development package that is not installed be absent, and nothing else.
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, lstatSync, readFileSync, readdirSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { gunzipSync } from "node:zlib";

const LIST = "npm-shrinkwrap.json";
const readJson = (file) => JSON.parse(readFileSync(file, "utf8"));
const checksumOf = (entry) => /(?:^|\s)sha512-([A-Za-z0-9+/]{86}==)(?=\s|$)/.exec(entry?.integrity ?? "")?.[1];

/** The archive with this checksum, from npm's cache. */
function archiveOf(checksum, cache) {
  const hex = Buffer.from(checksum, "base64").toString("hex");
  const file = join(cache, "_cacache/content-v2/sha512", hex.slice(0, 2), hex.slice(2, 4), hex.slice(4));
  if (!existsSync(file)) throw new Error("npm's cache holds no archive with the lock's checksum");
  const archive = readFileSync(file);
  if (createHash("sha512").update(archive).digest("base64") !== checksum) throw new Error("the archive in npm's cache does not have the lock's checksum");
  return archive;
}

/** The files of a package's archive (a gzipped tar), by their path in the package. */
function filesOfArchive(archive) {
  const tar = gunzipSync(archive), files = new Map();
  const text = (from, length) => tar.toString("utf8", from, from + length).replace(/\0.*$/s, "");
  let longPath;
  for (let at = 0; at + 512 <= tar.length && tar[at] !== 0;) {
    const type = text(at + 156, 1) || "0", size = parseInt(text(at + 124, 12), 8), body = at + 512;
    if (!Number.isInteger(size)) throw new Error("its archive has an entry that this check cannot read");
    const prefix = text(at + 257, 5) === "ustar" ? text(at + 345, 155) : "";
    const path = longPath ?? (prefix ? `${prefix}/${text(at, 100)}` : text(at, 100));
    if (type === "x") longPath = /(?:^|\n)\d+ path=([^\n]*)\n/.exec(tar.toString("utf8", body, body + size))?.[1];
    else if (type === "L") longPath = text(body, size);
    else {
      longPath = undefined;
      if (type === "0") files.set(path.split("/").slice(1).join("/"), tar.subarray(body, body + size));
      else if (type !== "5" && type !== "g") throw new Error(`its archive has an entry that this check cannot read (type ${type})`);
    }
    at = body + Math.ceil(size / 512) * 512;
  }
  if (files.size === 0) throw new Error("its archive holds no file");
  return files;
}

/** The files of an installed package. What is no regular file has no content here, so it equals nothing. */
function filesOfFolder(folder, under = "", files = new Map()) {
  for (const entry of readdirSync(join(folder, under), { withFileTypes: true })) {
    // The packages below this one are packages of their own.
    if (under === "" && entry.name === "node_modules") continue;
    const path = under ? `${under}/${entry.name}` : entry.name;
    if (entry.isDirectory()) filesOfFolder(folder, path, files);
    else files.set(path, entry.isFile() ? readFileSync(join(folder, path)) : null);
  }
  return files;
}

const isInstalled = (folder) => lstatSync(folder, { throwIfNoEntry: false })?.isDirectory() === true;

/** Throws when the package installed at `folder` is not the one that `entry` of the lock names. */
function comparePackage(folder, entry, cache) {
  if (!entry) throw new Error("package-lock.json does not hold it");
  const checksum = checksumOf(entry);
  if (!checksum) throw new Error("package-lock.json holds no sha512 checksum for it");
  if (!isInstalled(folder)) throw new Error("it is not installed");
  const expected = filesOfArchive(archiveOf(checksum, cache)), installed = filesOfFolder(folder);
  const different = [...new Set([...expected.keys(), ...installed.keys()])].sort().flatMap((path) => {
    if (!installed.has(path)) return [`${path} is missing`];
    if (!expected.has(path)) return [`${path} is not in the archive`];
    return installed.get(path)?.equals(expected.get(path)) ? [] : [`${path} differs`];
  });
  if (different.length) throw new Error(`${different.slice(0, 5).join(", ")}${different.length > 5 ? `, and ${different.length - 5} more` : ""}`);
}

/** Checks the install in `directory`: the packages that are the lock's, and a line for each problem. */
export function checkInstalledPackages({ directory, cache, omitDev = false }) {
  const lock = readJson(join(directory, "package-lock.json")).packages;
  const same = [], absent = [], problems = [];
  const check = (key) => {
    try { comparePackage(join(directory, key), lock[key], cache); same.push(key); }
    catch (error) { problems.push(`${key}: ${error.message}`); }
  };
  const owners = Object.keys(lock).filter((key) => key && (lock[key].hasShrinkwrap || existsSync(join(directory, key, LIST))));
  if (owners.length === 0) problems.push(`package-lock.json names no package that brings a list of its own (${LIST}), so there is nothing to compare`);
  for (const owner of owners) {
    const folder = join(directory, owner);
    if (omitDev && lock[owner].dev && !lstatSync(folder, { throwIfNoEntry: false })) { absent.push(owner); continue; }
    check(owner);
    if (!isInstalled(folder)) continue;
    try {
      for (const [path, entry] of Object.entries(readJson(join(folder, LIST)).packages)) {
        if (path !== "" && !checksumOf(entry)) check(`${owner}/${path}`);
      }
    } catch (error) { problems.push(`${owner}: its ${LIST} cannot be read: ${error.message}`); }
  }
  return { same, absent, problems };
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const options = process.argv.slice(2);
  if (options.some((option) => option !== "--omit=dev")) {
    console.error("usage: node scripts/check-installed-packages.mjs [--omit=dev]");
    process.exit(2);
  }
  const directory = resolve(fileURLToPath(new URL("..", import.meta.url))), omitDev = options.includes("--omit=dev");
  const cache = process.env.npm_config_cache || execFileSync("npm", ["config", "get", "cache"], { cwd: directory, encoding: "utf8" }).trim();
  const { same, absent, problems } = checkInstalledPackages({ directory, cache, omitDev });
  const name = (key) => key.split("node_modules/").at(-1);
  if (problems.length) {
    console.error(`These installed packages are not shown to be the ones of package-lock.json:\n${problems.map((problem) => `  ${problem}`).join("\n")}`);
    console.error(`The way out: in ${directory}, run \`npm ci ${omitDev ? "--omit=dev " : ""}--ignore-scripts\`, then this check again. If it stays red, do not run this install.`);
    process.exit(1);
  }
  if (same.length) console.log(`Installed packages: ${same.length} are the ones of package-lock.json (${same.map(name).join(", ")}).`);
  if (absent.length) console.log(`Installed packages: not installed, as --omit=dev asks: ${absent.map(name).join(", ")}.`);
}
