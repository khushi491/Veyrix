import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";

// Lossless pass on every README screenshot. Quantize only when a file is
// still above the review budget. Missing optimizers are fine under the budget.
const LIMIT = 500 * 1024;
const dir = path.resolve(process.cwd(), "..", "..", "docs", "images");

function has(command) {
  return spawnSync("which", [command], { stdio: "ignore" }).status === 0;
}

function run(command, args) {
  return spawnSync(command, args, { encoding: "utf8" });
}

const names = fs
  .readdirSync(dir)
  .filter((name) => name.endsWith(".png"))
  .sort();

let failed = false;
for (const name of names) {
  const file = path.join(dir, name);
  const before = fs.statSync(file).size;
  if (has("optipng")) {
    const lossless = run("optipng", ["-o2", "-strip", "all", file]);
    if (lossless.status !== 0) {
      console.error(lossless.stderr || lossless.stdout);
      failed = true;
    }
  }
  let size = fs.statSync(file).size;
  if (size > LIMIT && has("pngquant")) {
    const temp = `${file}.quant.png`;
    const quant = run("pngquant", [
      "--quality=75-95",
      "--speed",
      "1",
      "--strip",
      "--force",
      "--skip-if-larger",
      "--output",
      temp,
      file,
    ]);
    if (quant.status === 0 && fs.existsSync(temp)) {
      fs.renameSync(temp, file);
    } else if (fs.existsSync(temp)) {
      fs.unlinkSync(temp);
    } else if (quant.status !== 98 && quant.status !== 99) {
      console.error(quant.stderr || quant.stdout);
      failed = true;
    }
    size = fs.statSync(file).size;
  }
  console.log(`${name}\t${before}\t${size}`);
  if (size > LIMIT) {
    console.error(`${name} is ${size} bytes, above ${LIMIT}. Install optipng and pngquant.`);
    failed = true;
  }
}

if (failed) process.exit(1);
