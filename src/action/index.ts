import { spawnSync } from "node:child_process";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";

function getInput(name: string, fallback = ""): string {
  const envKey = `INPUT_${name.replace(/ /g, "_").toUpperCase()}`;
  const val = process.env[envKey];
  return val !== undefined && val.trim().length > 0 ? val.trim() : fallback;
}

function setOutput(name: string, value: string): void {
  const outPath = process.env.GITHUB_OUTPUT;
  if (!outPath) return;
  fs.appendFileSync(outPath, `${name}=${value}${os.EOL}`, "utf8");
}

function main(): void {
  const targetPath = getInput("path", ".");
  const failOn = getInput("fail-on", "high");
  const format = getInput("format", "json");
  const outDir = getInput("out", "");
  const sarifFile = getInput("sarif-file", "");
  const licenseKey = getInput("license-key", process.env.LEASTPROOF_LICENSE_KEY || "");

  const cliScript = path.resolve(__dirname, "cli.js");
  const env: NodeJS.ProcessEnv = { ...process.env };
  if (licenseKey) {
    env.LEASTPROOF_LICENSE_KEY = licenseKey;
  }

  // Run local JSON scan (0 network) to extract counts accurately
  const jsonRun = spawnSync(
    process.execPath,
    [cliScript, "audit", targetPath, "--format", "json", "--fail-on", "none"],
    { encoding: "utf8", env },
  );

  let findingsCount = 0;
  let score = 100;
  if (jsonRun.status === 0 && jsonRun.stdout) {
    try {
      const parsed = JSON.parse(jsonRun.stdout) as {
        report?: { findings?: unknown[]; score?: number };
        findings?: unknown[];
        score?: number;
      };
      const rep = parsed.report ?? parsed;
      findingsCount = Array.isArray(rep.findings) ? rep.findings.length : 0;
      if (typeof rep.score === "number") score = rep.score;
    } catch {
      // Ignore parse failure
    }
  }

  const effectiveFormat = sarifFile && licenseKey ? "sarif" : format;
  const args = [cliScript, "audit", targetPath, "--format", effectiveFormat, "--fail-on", failOn];
  if (outDir) {
    args.push("--out", outDir);
  }

  let exitCode = 0;
  if (sarifFile && licenseKey && !outDir) {
    const res = spawnSync(process.execPath, args, { encoding: "utf8", env });
    if (res.stdout) {
      const absSarif = path.resolve(sarifFile);
      fs.mkdirSync(path.dirname(absSarif), { recursive: true });
      fs.writeFileSync(absSarif, res.stdout, "utf8");
    }
    if (res.stderr) process.stderr.write(res.stderr);
    exitCode = res.status ?? 1;
  } else {
    const res = spawnSync(process.execPath, args, { stdio: "inherit", env });
    exitCode = res.status ?? 1;
  }

  const resolvedSarif =
    sarifFile && fs.existsSync(path.resolve(sarifFile))
      ? sarifFile
      : outDir && fs.existsSync(path.join(path.resolve(outDir), "leastproof-results.sarif"))
        ? path.join(outDir, "leastproof-results.sarif")
        : "";

  setOutput("findings-count", String(findingsCount));
  setOutput("score", String(score));
  setOutput("sarif-file", resolvedSarif);
  process.exit(exitCode);
}

main();
