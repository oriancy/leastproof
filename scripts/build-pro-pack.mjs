#!/usr/bin/env node
/**
 * Reproducible, deterministic Pro Solo & Team ZIP packager for LeastProof.
 * Guarantees byte-for-byte identical SHA-256 across repeated builds.
 */
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  chmodSync,
  copyFileSync,
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  utimesSync,
  writeFileSync,
} from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(__dirname, "..");
const PKG = JSON.parse(readFileSync(join(ROOT, "package.json"), "utf8"));
const VERSION = PKG.version;
const FIXED_TIME = new Date("2026-12-08T12:00:00Z");
const RELEASE_DIR = join(ROOT, "release");

function sha256File(filePath) {
  return createHash("sha256").update(readFileSync(filePath)).digest("hex");
}

function collectFilesSorted(baseDir, currentDir = baseDir) {
  const entries = readdirSync(currentDir, { withFileTypes: true }).sort((a, b) =>
    a.name.localeCompare(b.name),
  );
  const files = [];
  for (const entry of entries) {
    const full = join(currentDir, entry.name);
    if (entry.isDirectory()) {
      files.push(...collectFilesSorted(baseDir, full));
    } else if (entry.isFile()) {
      files.push(relative(baseDir, full));
    }
  }
  return files;
}

function normalizeTimestamps(dirPath) {
  const entries = readdirSync(dirPath, { withFileTypes: true });
  for (const entry of entries) {
    const full = join(dirPath, entry.name);
    if (entry.isDirectory()) normalizeTimestamps(full);
    utimesSync(full, FIXED_TIME, FIXED_TIME);
  }
  utimesSync(dirPath, FIXED_TIME, FIXED_TIME);
}

function createDeterministicZip(stageDir, zipPath) {
  if (existsSync(zipPath)) rmSync(zipPath, { force: true });
  normalizeTimestamps(stageDir);
  const relFiles = collectFilesSorted(stageDir);
  execFileSync("zip", ["-X", "-q", zipPath, "-@"], {
    cwd: stageDir,
    input: `${relFiles.join("\n")}\n`,
    stdio: ["pipe", "inherit", "inherit"],
  });
}

function build() {
  const cliPath = join(ROOT, "dist", "cli.js");
  if (!existsSync(cliPath)) {
    throw new Error("dist/cli.js missing — run `npm run build:cli` first.");
  }
  mkdirSync(RELEASE_DIR, { recursive: true });

  const soloStage = join(RELEASE_DIR, ".stage-solo");
  const teamStage = join(RELEASE_DIR, ".stage-team");
  rmSync(soloStage, { recursive: true, force: true });
  rmSync(teamStage, { recursive: true, force: true });
  mkdirSync(soloStage, { recursive: true });
  mkdirSync(join(teamStage, "team-pack"), { recursive: true });

  // Solo pack
  copyFileSync(cliPath, join(soloStage, "leastproof-cli.js"));
  chmodSync(join(soloStage, "leastproof-cli.js"), 0o755);
  copyFileSync(join(ROOT, "LICENSE"), join(soloStage, "LICENSE"));
  writeFileSync(
    join(soloStage, "README.txt"),
    [
      `LeastProof Pro — Solo IAM & Terraform Auditor + CLI (v${VERSION})`,
      "============================================================",
      "Zero-dependency Node.js >= 20 CLI (36 rules: IAM001-IAM018 + TF001-TF018, 0 AWS creds, 0 upload).",
      "",
      "License keys accepted: LeastProof Pro (LSTP-*) OR Oriancy DevSecOps Quartet (ORIQ-*).",
      "",
      "Quickstart:",
      "  1. Activate your Polar.sh license key (3 machine activations, 14-day offline grace):",
      "       node leastproof-cli.js activate LSTP-XXXX-XXXX-XXXX   # or ORIQ-XXXX-XXXX-XXXX",
      "  2. Audit your AWS IAM JSON & Terraform (*.tf) repository:",
      "       node leastproof-cli.js audit ./infra --out ./leastproof-evidence",
      "  3. Export SARIF 2.1.0 for GitHub Code Scanning:",
      "       node leastproof-cli.js audit ./infra --format sarif > leastproof.sarif",
      "  4. Verify SHA-256 evidence integrity:",
      "       shasum -a 256 -c ./leastproof-evidence/MANIFEST.sha256",
      "",
      "Support: support@oriancy.com · https://leastproof.oriancy.com/",
      "",
    ].join("\n"),
    "utf8",
  );

  const soloZip = join(RELEASE_DIR, `leastproof-solo-v${VERSION}.zip`);
  createDeterministicZip(soloStage, soloZip);

  // Team pack
  copyFileSync(cliPath, join(teamStage, "leastproof-cli.js"));
  chmodSync(join(teamStage, "leastproof-cli.js"), 0o755);
  copyFileSync(join(ROOT, "LICENSE"), join(teamStage, "LICENSE"));
  for (const name of readdirSync(join(ROOT, "team-pack")).sort()) {
    copyFileSync(join(ROOT, "team-pack", name), join(teamStage, "team-pack", name));
  }
  writeFileSync(
    join(teamStage, "README.txt"),
    [
      `LeastProof Team — Org SOC 2 CC6.1 / CIS AWS Pack + CLI (v${VERSION})`,
      "===============================================================",
      "Zero-dependency Node.js >= 20 CLI (36 rules, 15 machine activations, 14-day offline grace) +",
      "5 hardened SOC 2 CC6.1 / CIS AWS v5.0 auditor templates in ./team-pack/.",
      "",
      "License keys accepted: LeastProof Team (LSTP-*) OR Oriancy DevSecOps Quartet (ORIQ-*).",
      "",
      "Quickstart:",
      "  1. Activate your Polar.sh Team license key (or set LEASTPROOF_LICENSE_KEY in CI):",
      "       node leastproof-cli.js activate LSTP-XXXX-XXXX-XXXX   # or ORIQ-XXXX-XXXX-XXXX",
      "  2. Run full repo audit + generate SARIF 2.1.0, Auditor Markdown, CSV & MANIFEST.sha256:",
      "       node leastproof-cli.js audit ./infra --out ./leastproof-evidence",
      "  3. Drop team-pack/05-leastproof-pr-gate.yml into .github/workflows/ to gate PRs.",
      "",
      "Support: support@oriancy.com · https://leastproof.oriancy.com/",
      "",
    ].join("\n"),
    "utf8",
  );

  const teamZip = join(RELEASE_DIR, `leastproof-team-v${VERSION}.zip`);
  createDeterministicZip(teamStage, teamZip);

  rmSync(soloStage, { recursive: true, force: true });
  rmSync(teamStage, { recursive: true, force: true });

  console.log(`${soloZip}  ${statSync(soloZip).size} bytes  sha256=${sha256File(soloZip)}`);
  console.log(`${teamZip}  ${statSync(teamZip).size} bytes  sha256=${sha256File(teamZip)}`);
}

build();
