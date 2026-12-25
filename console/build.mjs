import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { copyFileSync, cpSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

// Compile against the independently shipped host interface. Never edit the host checkout.
if (!process.argv[2]) throw Error("Usage: node console/build.mjs <host-console-workspace>");
const here = dirname(fileURLToPath(import.meta.url));
const host = realpathSync(process.argv[2]);
const app = join(host, "apps/console");
const inputs = {
  "src/pages/WorldPage.vue": "ee0969be9761b0caef4deed25c6766a41b2aaf07b3d5d1c2f044267458f4442d",
  "src/services/worldGateway.ts": "97d0113f986cc3642269de3aebe161a6ec30c3bff9ff1ece9bc593a9069b4b91",
  "src/styles/world.css": "03897d2505e11c68d9f97dbcd864b5da3d0247c1d7ebcb7108abf6c1bf512a76",
  "build-apps.mjs": "8da8f4c879f1f10e8b5b46d0247d82bfdf2dbe6b0a77407c826f404423e15621",
};
const read = name => readFileSync(join(app, name), "utf8").replaceAll("\r\n", "\n");
for (const [name, expected] of Object.entries(inputs)) {
  if (createHash("sha256").update(read(name)).digest("hex") !== expected) {
    throw Error("Unrecognized World host input: " + name);
  }
}
const temp = join(host, ".tmp");
mkdirSync(temp, { recursive: true });
if (realpathSync(temp) !== temp) throw Error("Unexpected host scratch directory");
const work = mkdtempSync(join(temp, "world-ui-"));
const output = resolve(here, "../.tmp");
try {
  const run = (...args) => execFileSync(process.execPath, args, { cwd: work, stdio: "inherit" });
  const modulePath = join(work, "dist/assets/elysium-world.js");
  cpSync(join(app, "src"), join(work, "src"), { recursive: true });
  writeFileSync(join(work, "src/pages/WorldPage.vue"), read("src/pages/WorldPage.vue"));
  copyFileSync(join(app, "build-apps.mjs"), join(work, "build-apps.mjs"));
  // Check the entire module, including the imported host components and contracts.
  run("build-apps.mjs", "world");
  const baseline = createHash("sha256").update(readFileSync(modulePath)).digest("hex");
  if (baseline !== "f640ff1c3e00e5a726a2c712e88c877f20e6d3f9f1ea8b18609de0a367e242c7") {
    throw Error("The host build does not reproduce the r1284 World module: " + baseline);
  }
  execFileSync("git", ["apply", "--no-index", join(here, "world-page.patch")], {
    cwd: work, env: { ...process.env, GIT_CEILING_DIRECTORIES: temp }, stdio: "inherit",
  });
  if (!readFileSync(join(work, "src/pages/WorldPage.vue"), "utf8").includes("<WorldPresetEditor ")) throw Error("Preset not linked");
  copyFileSync(join(here, "WorldPresetEditor.vue"), join(work, "src/components/WorldPresetEditor.vue"));
  copyFileSync(join(here, "worldPreset.ts"), join(work, "src/services/worldPreset.ts"));
  copyFileSync(join(here, "worldPreset.test.ts"), join(work, "src/services/worldPreset.test.ts"));
  copyFileSync(join(here, "worldLayout.ts"), join(work, "src/services/worldLayout.ts"));
  copyFileSync(join(here, "worldLayout.test.ts"), join(work, "src/services/worldLayout.test.ts"));
  copyFileSync(join(here, "worldSelection.ts"), join(work, "src/services/worldSelection.ts"));
  copyFileSync(join(here, "worldSelection.test.ts"), join(work, "src/services/worldSelection.test.ts"));
  writeFileSync(join(work, "tsconfig.json"), JSON.stringify({
    extends: "../../apps/console/tsconfig.json",
    include: [
      "src/pages/WorldPage.vue", "src/services/worldPreset.test.ts",
      "src/services/worldLayout.test.ts", "src/services/worldSelection.test.ts", "src/**/*.d.ts",
    ],
  }));
  run("../../node_modules/vue-tsc/bin/vue-tsc.js", "--noEmit");
  run("../../node_modules/vitest/vitest.mjs", "run", "src/services/worldPreset.test.ts",
    "src/services/worldLayout.test.ts", "src/services/worldSelection.test.ts");
  run("build-apps.mjs", "world");
  mkdirSync(output, { recursive: true });
  copyFileSync(modulePath, join(output, "elysium-world.js"));
  console.log("Built .tmp/elysium-world.js");
} finally {
  if (dirname(realpathSync(work)) === temp && realpathSync(work) === work) rmSync(work, { recursive: true });
}
