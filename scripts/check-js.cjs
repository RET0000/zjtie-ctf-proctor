// Check both the embedded ES modules and optional Node test helpers without executing them.
const { readdirSync, readFileSync } = require("node:fs");
const { join } = require("node:path");
const { spawnSync } = require("node:child_process");

function checkDir(folder, suffix, type) {
  const root = join(__dirname, "..", "exam-server-rs", folder);
  const files = readdirSync(root, { recursive: true }).filter(file => file.endsWith(suffix));
  if (!files.length) throw Error("No scripts in " + root);
  for (const file of files) {
    const result = spawnSync(process.execPath, ["--check", "--input-type=" + type], {
      input: readFileSync(join(root, file)), encoding: "utf8",
    });
    if (result.error) throw result.error;
    if (result.status !== 0) throw Error(file + "\n" + result.stderr);
  }
  console.log("Syntax OK:", files.length, type, "scripts in", folder);
}

checkDir("public/admin", ".js", "module");
checkDir("tests", ".cjs", "commonjs");
