/** One bounded decoder for new portable documents. YAML is syntax, not an
 * object-construction language: no tags, anchors, aliases, merges or coercive keys.
 * Legacy core readers are unchanged until the explicit consumer migration. */
import { Composer, CST, Lexer, Parser, isAlias, isMap, isScalar, isSeq } from "yaml";
import { bytesIntegrity } from "./digest.mjs";
import { byteView, canonicalJson, dataLimits, decodeUtf8, lineAt, parseStrictJson } from "./canonical-json.mjs";
import { oatsError } from "./errors.mjs";

const pointerKey = (key) => key.replace(/~/g, "~0").replace(/\//g, "~1");
const SYNTAX_NODES = new Set(["scalar", "single-quoted-scalar", "double-quoted-scalar", "map-value-ind", "seq-item-ind", "flow-map-start", "flow-seq-start", "doc-mode", "doc-start"]);
function boundedYaml(source, limits) {
  const parser = new Parser();
  // Duplicate decoded keys are checked in our linear own-key traversal below,
  // not the composer's quadratic scan of every preceding mapping pair.
  const composer = new Composer({ version: "1.2", schema: "core", uniqueKeys: false, strict: true, merge: false });
  function* tokens() {
    let nodes = 0;
    for (const lexeme of new Lexer().lex(source)) {
      const type = CST.tokenType(lexeme);
      if (SYNTAX_NODES.has(type) && ++nodes > limits.maxEntries * 4 + 8) {
        throw oatsError("resource-limit", "portable YAML syntax entry limit exceeded");
      }
      yield* parser.next(lexeme);
      if (parser.stack.length > limits.maxDepth + 3) {
        throw oatsError("resource-limit", "portable YAML syntax depth limit exceeded");
      }
    }
    yield* parser.end();
  }
  let result;
  for (const document of composer.compose(tokens(), true, source.length)) {
    if (result) throw oatsError("invalid-declaration", "multiple portable YAML documents are not supported");
    result = document;
  }
  return result;
}
/** The syntax `format: "auto"` reads a document as: one that opens with `{` or `[` is strict JSON, anything
 *  else YAML. A writer that rewrites a document keeps it in the syntax this names (lib/local-edit.mjs). */
export const isJsonSource = (source) => /^[\s]*[\[{]/.test(source);
/** `keyOrder: true` (YAML only) adds `keyOrder`: for each decoded mapping's JSON pointer (the root is ""),
 *  its keys in document order. Plain object enumeration moves integer-like keys first; a reader whose
 *  data has a declared order iterates through `keyOrder` instead. Without the option the result is
 *  exactly `{value, origins, integrity}`. */
export function parseConfigData(input, { format = "auto", origin = null, limits: requested = {}, keyOrder = false } = {}) {
  const limits = dataLimits({ maxBytes: 1024 * 1024, ...requested });
  const data = typeof input === "string" ? input : byteView(input);
  const size = typeof data === "string" ? Buffer.byteLength(data, "utf8") : data.byteLength;
  if (size > limits.maxBytes) throw oatsError("resource-limit", "portable document byte limit exceeded");
  const source = decodeUtf8(input);
  canonicalJson(origin, { maxBytes: 64 * 1024, maxDepth: 16, maxEntries: 1024 });
  if (!["auto", "json", "yaml"].includes(format)) throw oatsError("invalid-declaration", "unsupported configuration syntax");
  if (typeof keyOrder !== "boolean") throw oatsError("invalid-declaration", "keyOrder must be true or false");
  const json = format === "json" || (format === "auto" && isJsonSource(source));
  if (keyOrder && json) throw oatsError("invalid-declaration", "keyOrder is available for YAML documents only");
  const order = keyOrder ? Object.create(null) : null;
  const origins = Object.create(null);
  let entries = 0;
  const mark = (pointer, depth, node) => {
    if (depth > limits.maxDepth || ++entries > limits.maxEntries) {
      throw oatsError("resource-limit", "portable document depth/entry limit exceeded");
    }
    origins[pointer] = { document: origin, pointer };
    if (node?.range) origins[pointer].span = { start: node.range[0], end: node.range[1] };
  };
  let value;
  if (json) {
    value = parseStrictJson(source, limits);
    const walk = (item, pointer, depth) => {
      mark(pointer, depth);
      if (item && typeof item === "object") {
        for (const [key, child] of Object.entries(item)) walk(child, `${pointer}/${pointerKey(key)}`, depth + 1);
      }
    };
    walk(value, "", 0);
  } else {
    let document;
    try { document = boundedYaml(source, limits); }
    catch (error) {
      if (error.code === "resource-limit" || error.code === "invalid-declaration") throw error;
      throw oatsError(error instanceof RangeError ? "resource-limit" : "invalid-declaration", "portable YAML could not be decoded");
    }
    if (document.errors.length || document.warnings.length || document.directives.yaml.version !== "1.2") {
      const issue = document.errors[0] ?? document.warnings[0];
      const offset = issue?.pos?.[0];
      const line = Number.isInteger(offset) ? lineAt(source, offset) : undefined;
      throw oatsError("invalid-declaration", `invalid portable YAML${issue ? ` (${issue.code}${line ? ` at line ${line}` : ""})` : " version"}`);
    }
    const decode = (node, pointer, depth) => {
      mark(pointer, depth, node);
      if (node === null) return null;
      if (isAlias(node) || node.anchor || node.tag) {
        throw oatsError("invalid-declaration", "YAML anchors, aliases and explicit tags are not portable data");
      }
      if (isScalar(node)) return node.value;
      if (isSeq(node)) return node.items.map((child, i) => decode(child, `${pointer}/${i}`, depth + 1));
      if (isMap(node)) {
        const result = Object.create(null);
        const keys = order ? (order[pointer] = []) : null;
        for (const pair of node.items) {
          const key = pair.key;
          if (!isScalar(key) || typeof key.value !== "string" || key.anchor || key.tag
              || (key.value === "<<" && key.type !== "QUOTE_DOUBLE" && key.type !== "QUOTE_SINGLE")) {
            throw oatsError("invalid-declaration", "portable YAML mapping keys must be literal strings without merge syntax");
          }
          if (Object.hasOwn(result, key.value)) throw oatsError("invalid-declaration", "duplicate portable YAML key");
          keys?.push(key.value);
          result[key.value] = decode(pair.value, `${pointer}/${pointerKey(key.value)}`, depth + 1);
        }
        return result;
      }
      throw oatsError("invalid-declaration", "unsupported portable YAML node");
    };
    value = decode(document.contents, "", 0);
    // Enforce Unicode-scalar/finite JSON semantics even for YAML core scalars.
    canonicalJson(value, limits);
  }
  const integrity = bytesIntegrity(Buffer.from(source, "utf8"));
  return order ? { value, origins, integrity, keyOrder: order } : { value, origins, integrity };
}
