/** CLI startup's Node check. No imports or effects: bin/oats.mjs runs it before it loads any other
 *  framework module.
 *
 *  SUPPORTED_NODE is package.json's `engines.node`, the same string (test/node-version.test.mjs holds the
 *  two equal), so the range npm checks at install and the one checked here are one range. */
export const SUPPORTED_NODE = "^22.13.0 || >=23.4.0";

/** Whether a release version (`22.13.0`) is in SUPPORTED_NODE. Each alternative is `^X.Y.Z` (X.Y.Z or
 *  later within major X, X > 0) or `>=X.Y.Z`. A version that is not three numbers, such as a nightly
 *  `24.0.0-nightly…`, is in no alternative, as npm's own range check would have it. */
function inSupportedRange(found) {
  const version = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/.exec(found)?.slice(1).map(Number);
  if (!version) return false;
  const atLeast = (floor) => {
    for (let i = 0; i < 3; i++) if (version[i] !== floor[i]) return version[i] > floor[i];
    return true;
  };
  return SUPPORTED_NODE.split(" || ").some((alternative) => {
    const [, operator, floor] = /^(\^|>=)(\d+\.\d+\.\d+)$/.exec(alternative);
    const bound = floor.split(".").map(Number);
    return atLeast(bound) && (operator === ">=" || version[0] === bound[0]);
  });
}

export function nodeVersionFailure(found) {
  if (inSupportedRange(found)) return null;
  return { schemaVersion: 1, ok: false, error: {
    code: "E_NODE_UNSUPPORTED",
    message: `oats needs Node.js ${SUPPORTED_NODE}; this is Node.js ${found}`,
    details: { found, range: SUPPORTED_NODE },
  } };
}
