/** The script a process this kernel starts runs to be this kernel again: the native pair's launcher when
 *  that launcher started this process (lib/framework-pair.mjs), so the child is in the pair too and an
 *  organisation's start keeps its pair-only path; bin/oats.mjs otherwise. */
import { join } from "node:path";
import { isFrameworkPair } from "./framework-pair.mjs";
import { PKG_ROOT } from "./version.mjs";

export const kernelCommand = () => (isFrameworkPair() ? join(PKG_ROOT, "aweb-framework") : join(PKG_ROOT, "bin", "oats.mjs"));
