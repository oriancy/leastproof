(() => {
  const LP = window.LeastProofEngine;
  if (!LP) return;

  const editor = document.getElementById("code-input");
  const filenameInput = document.getElementById("filename-input");
  const filePicker = document.getElementById("file-picker");
  const dropzone = document.getElementById("dropzone");
  const scanBtn = document.getElementById("btn-scan");
  const clearBtn = document.getElementById("btn-clear");
  const resultsSection = document.getElementById("results-section");
  const summaryEl = document.getElementById("results-summary");
  const blastEl = document.getElementById("blast-radius");
  const findingsEl = document.getElementById("findings-list");
  const patchesEl = document.getElementById("patches-container");
  const copyDiffBtn = document.getElementById("btn-copy-diff");
  const dlJsonBtn = document.getElementById("btn-download-json");
  const proStatusEl = document.getElementById("pro-license-status");
  const licenseInput = document.getElementById("license-key-input");
  const unlockBtn = document.getElementById("btn-unlock-pro");
  const proExportRow = document.getElementById("pro-export-row");
  const fileListNote = document.getElementById("loaded-files-note");
  const proPreviewEl = document.getElementById("pro-preview-shell");

  if (!editor || !scanBtn) return;

  let loadedMultiFiles = null;
  let lastReport = null;
  let proUnlocked = false;
  let activePreviewTab = "sarif";

  const PREVIEW_LINE_LIMIT = 3;
  const POLAR_SOLO_URL = "https://buy.polar.sh/polar_cl_aVvSk09UTJUH7xuHK78XNv6En7Li6XFvjGvg92V2XPQ";
  const POLAR_TEAM_URL = "https://buy.polar.sh/polar_cl_BhABroe9RZfE3dFfmO520Plj3qURLZp6IkR3v1hRPrs";
  const POLAR_QUARTET_URL = "https://buy.polar.sh/polar_cl_xiP6MgTNEa7FvtiUf53Vh8FB3UvMM1QYjR0mH0VbT6Y?discount_code=FOUNDING";

  function slicePreviewLines(fullText, maxLines) {
    const allLines = String(fullText || "").split("\n");
    const visible = allLines.slice(0, maxLines);
    const hiddenLines = Math.max(0, allLines.length - visible.length);
    return {
      previewText: visible.join("\n"),
      totalLines: allLines.length,
      hiddenLines,
    };
  }

  function renderPatchesSection(report) {
    if (!patchesEl) return;
    if (report.patches.length === 0) {
      patchesEl.innerHTML = `<p class="status-note">No remediation diff needed — configuration meets all 36 deterministic checks.</p>`;
      if (copyDiffBtn) copyDiffBtn.disabled = true;
      return;
    }

    if (copyDiffBtn) copyDiffBtn.disabled = false;
    if (proUnlocked) {
      patchesEl.innerHTML = report.patches
        .map((p) => `<pre class="code-block">${escHtml(p.diff)}</pre>`)
        .join("");
      return;
    }

    const fullDiff = report.patches.map((p) => p.diff).join("\n");
    const sliced = slicePreviewLines(fullDiff, PREVIEW_LINE_LIMIT);
    patchesEl.innerHTML = "";
    const pre = document.createElement("pre");
    pre.className = "code-block";
    pre.setAttribute("data-testid", "diff-preview-code");
    pre.textContent = sliced.previewText;
    patchesEl.appendChild(pre);

    if (sliced.hiddenLines > 0) {
      const gate = document.createElement("div");
      gate.className = "pro-gate-box";
      gate.setAttribute("data-testid", "diff-export-gate");

      const meta = document.createElement("div");
      meta.className = "pro-gate-meta";
      const span = document.createElement("span");
      const badge = document.createElement("span");
      badge.className = "pro-gate-badge";
      badge.textContent = "Pro Auto-Fix Diff";
      span.appendChild(badge);
      span.appendChild(
        document.createTextNode(
          `Showing first ${PREVIEW_LINE_LIMIT} of ${sliced.totalLines} least-privilege diff lines (${report.patches.length} patch(es)). +${sliced.hiddenLines} lines locked in browser preview.`
        )
      );
      meta.appendChild(span);
      gate.appendChild(meta);

      const actions = document.createElement("div");
      actions.className = "pro-gate-actions";
      const soloLink = document.createElement("a");
      soloLink.className = "btn btn-primary btn-inline";
      soloLink.href = POLAR_SOLO_URL;
      soloLink.rel = "noopener";
      soloLink.textContent = "Unlock Full Diff & CLI — $49";
      const teamLink = document.createElement("a");
      teamLink.className = "btn btn-inline";
      teamLink.href = POLAR_TEAM_URL;
      teamLink.rel = "noopener";
      teamLink.textContent = "Pro Team (10 seats) — $99";
      actions.appendChild(soloLink);
      actions.appendChild(teamLink);
      gate.appendChild(actions);

      patchesEl.appendChild(gate);
    }
  }

  function escHtml(s) {
    return String(s ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function downloadBlob(filename, content, mime) {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  function renderReport(report) {
    lastReport = report;
    resultsSection.hidden = false;

    const gradeColor =
      report.grade === "A"
        ? "var(--green)"
        : report.grade === "B" || report.grade === "C"
          ? "var(--amber)"
          : "var(--crimson)";

    summaryEl.innerHTML = [
      `<div class="metric-box"><div class="metric-label">Posture Score</div><div class="metric-value" style="color:${gradeColor}">${report.score}/100 (${report.grade})</div></div>`,
      `<div class="metric-box"><div class="metric-label">Critical</div><div class="metric-value" style="color:var(--crimson)">${report.counts.CRITICAL}</div></div>`,
      `<div class="metric-box"><div class="metric-label">High</div><div class="metric-value" style="color:var(--amber)">${report.counts.HIGH}</div></div>`,
      `<div class="metric-box"><div class="metric-label">Medium / Low</div><div class="metric-value">${report.counts.MEDIUM} / ${report.counts.LOW}</div></div>`,
    ].join("");

    blastEl.innerHTML = [
      `<span class="trust-pill">Escalation Paths: <strong>${report.blastRadius.escalationPaths}</strong></span>`,
      `<span class="trust-pill">Wildcard Admin: <strong>${report.blastRadius.wildcardAdminHits}</strong></span>`,
      `<span class="trust-pill">Public Exposures: <strong>${report.blastRadius.publicExposures}</strong></span>`,
      `<span class="trust-pill">Crypto / Logging Gaps: <strong>${report.blastRadius.encryptionOrLoggingGaps}</strong></span>`,
      `<span class="trust-pill">Files Scanned: <strong>${report.filesScanned}</strong> · Rules: <strong>${report.rulesEvaluated}</strong></span>`,
      `<div style="flex-basis:100%;display:flex;flex-wrap:wrap;align-items:center;gap:10px;margin-top:10px;"><button type="button" class="btn btn-sm" id="lp-copy-pr-badge">Copy README Badge &amp; PR Security Summary</button><span id="lp-copy-pr-status" class="status-note" aria-live="polite"></span></div>`,
    ].join("");

    const lpCopyBtn = document.getElementById("lp-copy-pr-badge");
    const lpCopyStatus = document.getElementById("lp-copy-pr-status");
    if (lpCopyBtn) {
      lpCopyBtn.addEventListener("click", async () => {
        const badgeColor = report.counts.CRITICAL === 0 && report.counts.HIGH === 0 ? "16a34a" : "d97706";
        const badgeMsg = report.counts.CRITICAL === 0 ? "CIS%20AWS%20v5" : `${report.counts.CRITICAL}%20critical`;
        const topFinding = report.findings[0]
          ? `${report.findings[0].ruleId} — ${report.findings[0].title}`
          : "0 issues detected across 36 AWS IAM & Terraform rules";
        const md = [
          `[![LeastProof IAM](https://img.shields.io/badge/LeastProof-${badgeMsg}-${badgeColor})](https://leastproof.oriancy.com?utm_source=github&utm_medium=readme_badge)`,
          "",
          `### LeastProof AWS IAM & Terraform Audit — Score ${report.score}/100 (Grade ${report.grade})`,
          "| Severity | Count | Key Finding |",
          "| --- | ---: | --- |",
          `| Critical | ${report.counts.CRITICAL} | ${report.counts.CRITICAL > 0 ? topFinding : "No wildcard admin or escalation path detected"} |`,
          `| High | ${report.counts.HIGH} | ${report.counts.HIGH > 0 && report.counts.CRITICAL === 0 ? topFinding : "—"} |`,
          `| Medium / Low | ${report.counts.MEDIUM + report.counts.LOW} | ${report.filesScanned} file(s) · ${report.rulesEvaluated} rules evaluated locally |`,
          "",
          "*Audited 100% locally (0 bytes uploaded, 0 AWS credentials) with [LeastProof](https://leastproof.oriancy.com?utm_source=pr_comment) · [All 36 Rules (`IAM001–TF018`)](https://leastproof.oriancy.com/rules.html)*",
        ].join("\n");
        try {
          await navigator.clipboard.writeText(md);
          if (lpCopyStatus) lpCopyStatus.textContent = "Copied README badge & PR Security Summary Markdown to clipboard.";
        } catch {
          if (lpCopyStatus) lpCopyStatus.textContent = "Clipboard unavailable — check browser clipboard permissions.";
        }
      });
    }

    if (report.findings.length === 0) {
      findingsEl.innerHTML = `<div class="card-alt"><span class="sev-badge sev-PASS">PASS · 0 FINDINGS</span><p style="margin:8px 0 0">Zero issues detected across all 36 AWS IAM &amp; Terraform rules (SOC 2 CC6.1 / CIS AWS v5.0 / ISO 27001 A.5.15–A.8.24).</p></div>`;
    } else {
      findingsEl.innerHTML = report.findings
        .map((f) => {
          const tags = [
            ...f.compliance.soc2.map((c) => `SOC 2 ${c}`),
            ...f.compliance.cisAws,
            ...f.compliance.iso27001.map((c) => `ISO ${c}`),
          ]
            .map((t) => `<span class="tag">${escHtml(t)}</span>`)
            .join("");

          return `<div class="finding-item sev-border-${escHtml(f.severity)}">
            <div class="finding-head">
              <span class="sev-badge sev-${escHtml(f.severity)}">${escHtml(f.severity)}</span>
              <span class="finding-rule">${escHtml(f.ruleId)}</span>
              <span class="finding-loc">${escHtml(f.file)}:${f.line}${f.resource ? ` · ${escHtml(f.resource)}` : ""}</span>
            </div>
            <p class="finding-msg"><strong>${escHtml(f.title)}</strong> — ${escHtml(f.message)}</p>
            <p class="finding-fix"><strong>Remediation:</strong> ${escHtml(f.remediation)}</p>
            <div class="tag-row">${tags}</div>
          </div>`;
        })
        .join("");
    }

    renderPatchesSection(report);

    updateProButtons();
    renderProPreview(report);
  }

  function renderProPreview(report) {
    if (!proPreviewEl || !report) return;
    proPreviewEl.hidden = false;

    const fullSarifStr = LP.toSarif210(report);
    const fullMd = LP.toAuditorMarkdown(report);
    const manifestObj = LP.createSha256Manifest({
      "leastproof-report.json": LP.toSignedAuditJson(report),
      "leastproof-results.sarif": fullSarifStr,
      "leastproof-auditor-dossier.md": fullMd,
      "leastproof-findings.csv": LP.toSafeCsv(report),
    });

    const fullContent =
      activePreviewTab === "sarif"
        ? fullSarifStr
        : activePreviewTab === "dossier"
          ? fullMd
          : manifestObj.text;
    const sliced = proUnlocked
      ? { previewText: fullContent, totalLines: fullContent.split("\n").length, hiddenLines: 0 }
      : slicePreviewLines(fullContent, PREVIEW_LINE_LIMIT);

    proPreviewEl.innerHTML = "";

    const head = document.createElement("div");
    head.className = "pro-preview-head";
    const titleWrap = document.createElement("div");
    const h3 = document.createElement("h3");
    h3.textContent = proUnlocked
      ? "Preview Pro Output — Full Exports Unlocked"
      : "Preview Pro Output (First 3 Lines) — Generated Live from Your Scan";
    const sub = document.createElement("p");
    sub.className = "pro-preview-sub";
    const criticalHigh = (report.counts?.CRITICAL || 0) + (report.counts?.HIGH || 0);
    sub.textContent =
      criticalHigh > 0
        ? `${criticalHigh} critical/high finding(s) detected — LeastProof Pro CLI exports full SARIF 2.1.0, SOC 2 CC6.1 / CIS AWS v5.0 dossier & SHA-256 manifest ($49 one-time).`
        : "Browser diagnostics above stay 100% free and instant. Full SARIF 2.1.0 exports, SOC 2 CC6.1 / CIS AWS v5.0 Markdown dossiers, and SHA-256 manifests are unlocked with LeastProof Pro.";
    titleWrap.appendChild(h3);
    titleWrap.appendChild(sub);
    head.appendChild(titleWrap);
    proPreviewEl.appendChild(head);

    const tabs = document.createElement("div");
    tabs.className = "pro-preview-tabs";
    tabs.setAttribute("role", "tablist");
    const tabDefs = [
      { id: "sarif", label: "SARIF 2.1.0 (GitHub Code Scanning)" },
      { id: "dossier", label: "SOC 2 CC6.1 / CIS v5.0 Dossier (.md)" },
      { id: "manifest", label: "MANIFEST.sha256 (Tamper-Evident Seal)" },
    ];
    for (const td of tabDefs) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "pro-tab-btn" + (activePreviewTab === td.id ? " is-active" : "");
      btn.setAttribute("role", "tab");
      btn.setAttribute("aria-selected", activePreviewTab === td.id ? "true" : "false");
      btn.setAttribute("data-pro-tab", td.id);
      btn.textContent = td.label;
      btn.addEventListener("click", () => {
        activePreviewTab = td.id;
        renderProPreview(lastReport);
      });
      tabs.appendChild(btn);
    }
    proPreviewEl.appendChild(tabs);

    const pre = document.createElement("pre");
    pre.className = "pro-preview-code";
    pre.setAttribute("data-testid", "pro-preview-code");
    pre.textContent = sliced.previewText;
    proPreviewEl.appendChild(pre);

    const gateBox = document.createElement("div");
    gateBox.className = "pro-gate-box";
    gateBox.setAttribute("data-testid", "pro-export-gate");

    const gateMeta = document.createElement("div");
    gateMeta.className = "pro-gate-meta";
    const gateSummary = document.createElement("span");
    const gateBadge = document.createElement("span");
    gateBadge.className = "pro-gate-badge";
    gateBadge.textContent = proUnlocked ? "Pro Unlocked" : "Pro Export";
    gateSummary.appendChild(gateBadge);

    const tabLabel =
      activePreviewTab === "sarif"
        ? "SARIF 2.1.0"
        : activePreviewTab === "dossier"
          ? "SOC 2 CC6.1 / CIS v5.0 Dossier"
          : "MANIFEST.sha256";
    const summaryCopy = proUnlocked
      ? `Showing all ${sliced.totalLines} ${tabLabel} lines (${report.findings.length} findings). Use the Pro Export buttons below to download.`
      : `Showing first ${PREVIEW_LINE_LIMIT} of ${sliced.totalLines} ${tabLabel} lines (${report.findings.length} findings). +${sliced.hiddenLines} lines locked in browser preview.`;
    gateSummary.appendChild(document.createTextNode(summaryCopy));
    gateMeta.appendChild(gateSummary);
    gateBox.appendChild(gateMeta);

    const actions = document.createElement("div");
    actions.className = "pro-gate-actions";

    const soloA = document.createElement("a");
    soloA.className = "btn btn-primary btn-inline";
    soloA.href = POLAR_SOLO_URL;
    soloA.rel = "noopener";
    soloA.setAttribute("data-cta", "scanner-unlock-pro-49");
    soloA.textContent = "Unlock Full SARIF & Dossier — $49";

    const teamA = document.createElement("a");
    teamA.className = "btn btn-inline";
    teamA.href = POLAR_TEAM_URL;
    teamA.rel = "noopener";
    teamA.setAttribute("data-cta", "scanner-unlock-pro-99");
    teamA.textContent = "Pro Team (10 seats) — $99";

    const quartetA = document.createElement("a");
    quartetA.className = "btn btn-inline";
    quartetA.href = POLAR_QUARTET_URL;
    quartetA.rel = "noopener";
    quartetA.textContent = "All 4 DevSecOps Tools — $111.20 Founding (reg. $139)";

    actions.appendChild(soloA);
    actions.appendChild(teamA);
    actions.appendChild(quartetA);
    gateBox.appendChild(actions);

    const guarantee = document.createElement("p");
    guarantee.className = "pro-gate-guarantee";
    guarantee.textContent =
      "One-time payment via Polar.sh (no subscription) · Instant MoR VAT invoice · 14-day money-back guarantee · Includes offline CLI, GitHub Action & pre-commit hook.";
    gateBox.appendChild(guarantee);
    proPreviewEl.appendChild(gateBox);
  }

  function runAudit() {
    if (loadedMultiFiles && loadedMultiFiles.length > 0) {
      renderReport(LP.auditFiles(loadedMultiFiles));
      return;
    }
    const text = editor.value || "";
    const fname = (filenameInput && filenameInput.value.trim()) || "policy.tf";
    if (!text.trim()) {
      resultsSection.hidden = true;
      return;
    }
    renderReport(LP.auditContent(text, fname));
  }

  function loadExample(exampleId) {
    const ex = LP.EXAMPLES.find((e) => e.id === exampleId);
    if (!ex) return;
    loadedMultiFiles = null;
    if (fileListNote) fileListNote.textContent = "";
    editor.value = ex.content;
    if (filenameInput) filenameInput.value = ex.filename;
    runAudit();
  }

  function loadSnippet(snippetId, filenameOverride) {
    const tpl = document.getElementById(snippetId);
    if (!tpl) return;
    loadedMultiFiles = null;
    if (fileListNote) fileListNote.textContent = "";
    editor.value = (tpl.content ? tpl.content.textContent : tpl.textContent || "").trim();
    const fname = filenameOverride || tpl.getAttribute("data-filename") || "policy.tf";
    if (filenameInput) filenameInput.value = fname;
    runAudit();
  }

  document.querySelectorAll("[data-example]").forEach((btn) => {
    btn.addEventListener("click", () => loadExample(btn.getAttribute("data-example")));
  });

  document.querySelectorAll("[data-snippet]").forEach((btn) => {
    btn.addEventListener("click", () =>
      loadSnippet(btn.getAttribute("data-snippet"), btn.getAttribute("data-filename")),
    );
  });

  scanBtn.addEventListener("click", runAudit);

  if (clearBtn) {
    clearBtn.addEventListener("click", () => {
      loadedMultiFiles = null;
      editor.value = "";
      if (fileListNote) fileListNote.textContent = "";
      resultsSection.hidden = true;
    });
  }

  editor.addEventListener("input", () => {
    loadedMultiFiles = null;
    if (fileListNote) fileListNote.textContent = "";
  });

  async function ingestFileList(fileList) {
    const files = Array.from(fileList || []);
    if (files.length === 0) return;
    const loaded = [];
    for (const f of files) {
      const content = await f.text();
      loaded.push({ name: f.name, content });
    }
    if (loaded.length === 1) {
      loadedMultiFiles = null;
      editor.value = loaded[0].content;
      if (filenameInput) filenameInput.value = loaded[0].name;
      if (fileListNote) fileListNote.textContent = `Loaded 1 local file: ${loaded[0].name} (0 bytes uploaded)`;
    } else {
      loadedMultiFiles = loaded;
      editor.value = loaded.map((x) => `# === ${x.name} ===\n${x.content}`).join("\n\n");
      if (filenameInput) filenameInput.value = `${loaded.length} files`;
      if (fileListNote) {
        fileListNote.textContent = `Loaded ${loaded.length} local files (${loaded.map((x) => x.name).join(", ")}) — 0 bytes uploaded`;
      }
    }
    runAudit();
  }

  if (filePicker) {
    filePicker.addEventListener("change", (ev) => ingestFileList(ev.target.files));
  }

  if (dropzone) {
    dropzone.addEventListener("dragover", (ev) => {
      ev.preventDefault();
      dropzone.classList.add("drag-over");
    });
    dropzone.addEventListener("dragleave", () => dropzone.classList.remove("drag-over"));
    dropzone.addEventListener("drop", (ev) => {
      ev.preventDefault();
      dropzone.classList.remove("drag-over");
      ingestFileList(ev.dataTransfer.files);
    });
  }

  if (dlJsonBtn) {
    dlJsonBtn.addEventListener("click", () => {
      if (!lastReport) return;
      downloadBlob("leastproof-audit-summary.json", LP.toSignedAuditJson(lastReport), "application/json");
    });
  }

  if (copyDiffBtn) {
    copyDiffBtn.addEventListener("click", async () => {
      if (!lastReport || lastReport.patches.length === 0) return;
      if (!proUnlocked) {
        copyDiffBtn.textContent = "Full Patch Locked — Unlock Pro ($49)";
        setTimeout(() => {
          copyDiffBtn.textContent = "Copy Remediation Patch (.diff)";
        }, 2000);
        if (proPreviewEl && typeof proPreviewEl.scrollIntoView === "function") {
          proPreviewEl.scrollIntoView({ behavior: "smooth", block: "nearest" });
        }
        return;
      }
      const fullDiff = lastReport.patches.map((p) => p.diff).join("\n");
      try {
        await navigator.clipboard.writeText(fullDiff);
        copyDiffBtn.textContent = "Copied Patch Diff";
        setTimeout(() => {
          copyDiffBtn.textContent = "Copy Remediation Patch (.diff)";
        }, 1800);
      } catch {
        downloadBlob("leastproof-remediation.diff", fullDiff, "text/plain");
      }
    });
  }

  function updateProButtons() {
    if (!proExportRow) return;
    proExportRow.querySelectorAll("button").forEach((b) => {
      b.disabled = !proUnlocked || !lastReport;
    });
  }

  if (unlockBtn && licenseInput && proStatusEl) {
    unlockBtn.addEventListener("click", async () => {
      const key = licenseInput.value.trim();
      if (!LP.isValidKeyFormat(key)) {
        proStatusEl.textContent = "Enter a valid Polar.sh license key starting with LSTP-.";
        return;
      }
      proStatusEl.textContent = "Validating license key with Polar.sh...";
      try {
        const res = await LP.validatePolarLicense(key);
        if (res.valid) {
          proUnlocked = true;
          proStatusEl.textContent = "Pro / Team license active. Full diff, SARIF 2.1.0, Auditor Markdown, CSV & SHA-256 Manifest unlocked locally.";
          updateProButtons();
          if (lastReport) {
            renderPatchesSection(lastReport);
            renderProPreview(lastReport);
          }
        } else {
          proUnlocked = false;
          proStatusEl.textContent = `License check failed: ${res.reason || "invalid key"}`;
          updateProButtons();
        }
      } catch {
        proStatusEl.textContent = "Network error while contacting api.polar.sh. Scanning remains 100% offline.";
      }
    });
  }

  const dlSarif = document.getElementById("btn-dl-sarif");
  const dlMd = document.getElementById("btn-dl-md");
  const dlCsv = document.getElementById("btn-dl-csv");
  const dlManifest = document.getElementById("btn-dl-manifest");

  if (dlSarif) {
    dlSarif.addEventListener("click", () => {
      if (!proUnlocked || !lastReport) return;
      downloadBlob("leastproof-results.sarif", LP.toSarif210(lastReport), "application/sarif+json");
    });
  }
  if (dlMd) {
    dlMd.addEventListener("click", () => {
      if (!proUnlocked || !lastReport) return;
      downloadBlob("leastproof-auditor-dossier.md", LP.toAuditorMarkdown(lastReport), "text/markdown");
    });
  }
  if (dlCsv) {
    dlCsv.addEventListener("click", () => {
      if (!proUnlocked || !lastReport) return;
      downloadBlob("leastproof-findings.csv", LP.toSafeCsv(lastReport), "text/csv");
    });
  }
  if (dlManifest) {
    dlManifest.addEventListener("click", () => {
      if (!proUnlocked || !lastReport) return;
      const manifest = LP.createSha256Manifest({
        "leastproof-report.json": LP.toSignedAuditJson(lastReport),
        "leastproof-results.sarif": LP.toSarif210(lastReport),
        "leastproof-auditor-dossier.md": LP.toAuditorMarkdown(lastReport),
        "leastproof-findings.csv": LP.toSafeCsv(lastReport),
      });
      downloadBlob("MANIFEST.sha256", manifest.text, "text/plain");
    });
  }

  // Dynamic local checklist enrichment for waitlist.js v2 (0 bytes uploaded)
  window.OriancyUnlockProviders = window.OriancyUnlockProviders || {};
  window.OriancyUnlockProviders.leastproof = ({ email, defaultPack }) => {
    const base = defaultPack.buildMarkdown();
    if (!lastReport) {
      return `${base}\n\n---\nPrepared locally for: ${email}\n`;
    }
    const rules = Array.from(new Set((lastReport.findings || []).map((f) => `${f.ruleId} (${f.title})`))).slice(0, 10);
    const summaryBlock = [
      "## Your Local Browser Scan Snapshot (0 Bytes Uploaded)",
      `- **Score**: ${lastReport.score}/100 (Grade ${lastReport.grade})`,
      `- **Findings**: ${lastReport.counts.CRITICAL} critical, ${lastReport.counts.HIGH} high, ${lastReport.counts.MEDIUM} medium, ${lastReport.counts.LOW} low`,
      rules.length > 0 ? `- **Triggered Rules**: ${rules.join(", ")}` : "- **Triggered Rules**: None (PASS)",
      "",
    ].join("\n");
    return `${summaryBlock}${base}\n\n---\nPrepared locally for: ${email}\n`;
  };

  // Load initial example/snippet so first-time visitors see real output immediately with 0 network calls
  const initialSnippet = document.body && document.body.getAttribute("data-initial-snippet");
  const defaultExample = document.body && document.body.getAttribute("data-default-example");
  if (initialSnippet) {
    loadSnippet(initialSnippet);
  } else if (editor.value && editor.value.trim()) {
    runAudit();
  } else {
    loadExample(defaultExample || "terraform-vulnerable");
  }
})();
