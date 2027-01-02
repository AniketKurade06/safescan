(function () {
  "use strict";

  const CATEGORY_ORDER = [
    "headers",
    "tls",
    "cookies",
    "cors_exposure",
    "frontend",
  ];

  const CATEGORY_LABELS = {
    headers: "HTTP Security Headers",
    tls: "HTTPS & TLS Hygiene",
    cookies: "Cookie Security Flags",
    cors_exposure: "CORS & Exposure",
    frontend: "Frontend / Passive Content",
  };

  const form = document.getElementById("scan-form");
  const urlInput = document.getElementById("url-input");
  const scanButton = document.getElementById("scan-button");
  const exposureOptions = document.getElementById("exposure-options");
  const exposureCheckbox = document.getElementById("exposure-checkbox");
  const authorizedCheckbox = document.getElementById("authorized-checkbox");

  const statusBanner = document.getElementById("status-banner");
  const errorBanner = document.getElementById("error-banner");
  const resultsEl = document.getElementById("results");

  const overallScoreEl = document.getElementById("overall-score");
  const ratingBadgeEl = document.getElementById("rating-badge");
  const scanMetaEl = document.getElementById("scan-meta");
  const incompleteBanner = document.getElementById("incomplete-banner");
  const capBanner = document.getElementById("cap-banner");

  const categoriesList = document.getElementById("categories-list");
  const findingsSection = document.getElementById("findings-section");
  const findingsCountEl = document.getElementById("findings-count");
  const findingsList = document.getElementById("findings-list");

  const passedDetails = document.getElementById("passed-details");
  const passedSummary = document.getElementById("passed-summary");
  const passedList = document.getElementById("passed-list");
  const skippedDetails = document.getElementById("skipped-details");
  const skippedSummary = document.getElementById("skipped-summary");
  const skippedList = document.getElementById("skipped-list");
  const notTestedDetails = document.getElementById("not-tested-details");
  const notTestedSummary = document.getElementById("not-tested-summary");
  const notTestedList = document.getElementById("not-tested-list");
  const infoDetails = document.getElementById("info-details");
  const infoSummary = document.getElementById("info-summary");
  const infoList = document.getElementById("info-list");

  const downloadJsonBtn = document.getElementById("download-json");
  const downloadMdBtn = document.getElementById("download-md");

  let latestReport = null;
  let allowExposureChecks = false;

  async function loadClientConfig() {
    try {
      const resp = await fetch("/api/config");
      if (!resp.ok) return;
      const cfg = await resp.json();
      allowExposureChecks = Boolean(cfg && cfg.allow_exposure_checks);
      if (allowExposureChecks && exposureOptions) {
        exposureOptions.classList.remove("hidden");
      }
    } catch (_err) {
      // Keep exposure checks hidden by default if config cannot be loaded.
    }
  }

  loadClientConfig();

  function clearElement(el) {
    while (el.firstChild) {
      el.removeChild(el.firstChild);
    }
  }

  function makeEl(tag, className, text) {
    const el = document.createElement(tag);
    if (className) el.className = className;
    if (text !== undefined && text !== null) el.textContent = String(text);
    return el;
  }

  function showError(message) {
    errorBanner.textContent = "Error: " + message;
    errorBanner.classList.remove("hidden");
  }

  function hideError() {
    errorBanner.textContent = "";
    errorBanner.classList.add("hidden");
  }

  function showStatus(message) {
    statusBanner.textContent = message;
    statusBanner.classList.remove("hidden");
  }

  function hideStatus() {
    statusBanner.textContent = "";
    statusBanner.classList.add("hidden");
  }

  function ratingClass(rating) {
    switch (String(rating || "").toLowerCase()) {
      case "strong":
        return "strong";
      case "moderate":
        return "moderate";
      case "weak":
        return "weak";
      case "critical":
        return "critical";
      default:
        return "not-rated";
    }
  }

  function escapeMarkdown(value) {
    return String(value ?? "")
      .replace(/\\/g, "\\\\")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/([`*_[\]()#|])/g, "\\$1")
      .replace(/\r?\n/g, " ");
  }

  function safeCodeFence(content) {
    const raw = String(content ?? "");
    const maxRun = (raw.match(/`+/g) || []).reduce(
      (max, run) => Math.max(max, run.length),
      2
    );
    const fence = "`".repeat(maxRun + 1);
    return fence + "text\n" + raw + "\n" + fence;
  }

  function buildMarkdownReport(data) {
    const lines = [];
    lines.push("# SafeScan Report");
    lines.push("");
    if (data.redirected && data.entered_url && data.final_url) {
      lines.push("- **Entered URL:** " + escapeMarkdown(data.entered_url));
      lines.push("- **Final URL:** " + escapeMarkdown(data.final_url));
    } else {
      lines.push("- **Target:** " + escapeMarkdown(data.final_url || data.target));
    }
    lines.push("- **Scanned at:** " + escapeMarkdown(data.scanned_at));
    const scoreText =
      data.overall_score === null || data.overall_score === undefined
        ? "Not rated"
        : String(data.overall_score.toFixed(1)) + " / 10";
    lines.push("- **Overall Score:** " + escapeMarkdown(scoreText));
    lines.push("- **Rating:** " + escapeMarkdown(data.rating));
    if (data.incomplete) {
      lines.push("- **Status:** Incomplete (one or more checks were not tested)");
    }
    if (data.score_capped && data.cap_reason) {
      lines.push("- **Score Capped:** " + escapeMarkdown(data.cap_reason));
    }
    lines.push("");
    lines.push("## Category Breakdown");
    lines.push("");
    for (const [key, cat] of Object.entries(data.categories || {})) {
      const label = CATEGORY_LABELS[key] || key;
      const flag = cat.is_low ? " (Low)" : "";
      lines.push(
        "- **" +
          escapeMarkdown(label) +
          ":** " +
          escapeMarkdown(cat.score + " / " + cat.max + flag)
      );
      for (const finding of cat.findings || []) {
        if (finding.status === "failed") {
          const ev = finding.evidence
            ? " — Evidence: " + escapeMarkdown(finding.evidence)
            : "";
          lines.push("  - Failed: " + escapeMarkdown(finding.title) + ev);
        }
      }
    }

    if (Array.isArray(data.remediations) && data.remediations.length > 0) {
      lines.push("");
      lines.push("## Remediation Snippets");
      for (const rem of data.remediations) {
        lines.push("");
        lines.push("### " + escapeMarkdown(rem.issue));
        lines.push(escapeMarkdown(rem.impact));
        if (rem.owasp_ref) {
          lines.push("- Reference: " + escapeMarkdown(rem.owasp_ref));
        }
        lines.push("");
        lines.push(safeCodeFence(rem.fix_snippet));
      }
    }

    lines.push("");
    lines.push("## Passive Scan Disclaimer");
    lines.push(
      "SafeScan performs passive, non-intrusive external configuration checks only. It does not guarantee detection of deep server-side vulnerabilities such as SQLi, RCE, or IDOR."
    );
    lines.push("");
    return lines.join("\n");
  }

  function triggerDownload(filename, content, mimeType) {
    const blob = new Blob([content], { type: mimeType });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  }

  function formatScore(value) {
    const num = Number(value);
    if (!Number.isFinite(num)) return String(value ?? "0");
    return Number.isInteger(num) ? String(num) : num.toFixed(1).replace(/\.0$/, "");
  }

  function renderCompactItem(categoryLabel, finding) {
    const li = makeEl("li", "compact-item");
    li.appendChild(
      makeEl("div", "finding-title", categoryLabel + " — " + finding.title)
    );
    if (finding.evidence) {
      li.appendChild(
        makeEl("div", "finding-evidence", "Evidence: " + finding.evidence)
      );
    }
    if (finding.owasp_ref) {
      li.appendChild(makeEl("div", "finding-meta", finding.owasp_ref));
    }
    return li;
  }

  function renderSnippetBlock(fixSnippet) {
    const wrap = makeEl("div", "snippet-block");
    const header = makeEl("div", "snippet-header");
    header.appendChild(makeEl("span", "snippet-label", "Fix snippet"));

    const copyBtn = makeEl("button", "secondary copy-btn", "Copy");
    copyBtn.type = "button";
    copyBtn.addEventListener("click", function () {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(fixSnippet || "").then(function () {
          copyBtn.textContent = "Copied";
          setTimeout(function () {
            copyBtn.textContent = "Copy";
          }, 1500);
        });
      }
    });
    header.appendChild(copyBtn);
    wrap.appendChild(header);
    wrap.appendChild(makeEl("pre", "snippet-pre", fixSnippet));
    return wrap;
  }

  function renderUnifiedFindingCard(categoryLabel, finding, remediation) {
    const card = makeEl("article", "finding-card");
    const top = makeEl("div", "finding-card-top");
    const heading = makeEl("div", "finding-card-heading");

    const statusLine = makeEl("div", "finding-status-line");
    statusLine.appendChild(makeEl("span", "status-label", "Failed"));
    statusLine.appendChild(makeEl("span", "", categoryLabel));
    heading.appendChild(statusLine);
    heading.appendChild(makeEl("div", "finding-title", finding.title));
    top.appendChild(heading);

    const deduction = Number(finding.deduction || 0);
    if (deduction > 0) {
      top.appendChild(
        makeEl("span", "deduction-tag", "-" + deduction.toFixed(1) + " pts")
      );
    }
    card.appendChild(top);

    const body = makeEl("div", "finding-body");
    if (finding.evidence) {
      body.appendChild(
        makeEl("div", "finding-evidence", "Evidence: " + finding.evidence)
      );
    }

    const impactText = remediation && remediation.impact ? remediation.impact : "";
    if (impactText) {
      body.appendChild(makeEl("p", "finding-impact", "Impact: " + impactText));
    }

    const owaspRef =
      finding.owasp_ref || (remediation && remediation.owasp_ref) || "";
    if (owaspRef) {
      body.appendChild(makeEl("div", "finding-meta", owaspRef));
    }

    if (remediation && remediation.fix_snippet) {
      body.appendChild(renderSnippetBlock(remediation.fix_snippet));
    }

    card.appendChild(body);
    return card;
  }

  function toggleDetailsSection(detailsEl, summaryEl, label, count) {
    summaryEl.textContent = label + " (" + count + ")";
    if (count > 0) {
      detailsEl.classList.remove("hidden");
    } else {
      detailsEl.classList.add("hidden");
    }
  }

  function renderReport(data) {
    latestReport = data;
    resultsEl.classList.remove("hidden");

    if (data.overall_score === null || data.overall_score === undefined) {
      overallScoreEl.textContent = "Not rated";
    } else {
      overallScoreEl.textContent = data.overall_score.toFixed(1) + " / 10";
    }

    ratingBadgeEl.textContent = data.rating || "Not rated";
    ratingBadgeEl.className = "badge " + ratingClass(data.rating);
    if (data.redirected && data.entered_url && data.final_url) {
      scanMetaEl.textContent =
        "Entered: " +
        data.entered_url +
        "  →  Final: " +
        data.final_url +
        "  ·  Scanned: " +
        data.scanned_at;
    } else {
      scanMetaEl.textContent =
        "Target: " + (data.final_url || data.target) + "  ·  Scanned: " + data.scanned_at;
    }

    if (data.incomplete) {
      incompleteBanner.classList.remove("hidden");
    } else {
      incompleteBanner.classList.add("hidden");
    }

    if (data.score_capped && data.cap_reason) {
      capBanner.textContent = "Score capped at 3.4 (Critical): " + data.cap_reason;
      capBanner.classList.remove("hidden");
    } else {
      capBanner.classList.add("hidden");
    }

    // Index remediations by issue title so each finding is shown only once
    const remediations = Array.isArray(data.remediations) ? data.remediations : [];
    const remediationByIssue = new Map();
    for (const rem of remediations) {
      if (rem && rem.issue && !remediationByIssue.has(rem.issue)) {
        remediationByIssue.set(rem.issue, rem);
      }
    }

    // Category bars: name, bar, and score only (plus explicit Low text tag)
    clearElement(categoriesList);
    const allFailed = [];
    const matchedIssues = new Set();

    for (const catKey of CATEGORY_ORDER) {
      const cat = (data.categories || {})[catKey];
      if (!cat) continue;
      const label = CATEGORY_LABELS[catKey] || catKey;

      const card = makeEl(
        "div",
        cat.is_low ? "category-bar-row low" : "category-bar-row"
      );
      card.appendChild(makeEl("div", "category-bar-name", label));

      const track = makeEl("div", "category-bar-track");
      track.setAttribute("role", "progressbar");
      track.setAttribute("aria-label", label);
      track.setAttribute("aria-valuemin", "0");
      track.setAttribute("aria-valuemax", String(cat.max));
      track.setAttribute("aria-valuenow", String(cat.score));
      const pct = cat.max > 0 ? Math.max(0, Math.min(100, (cat.score / cat.max) * 100)) : 0;
      const fill = makeEl("div", "category-bar-fill");
      fill.style.width = pct.toFixed(1) + "%";
      track.appendChild(fill);
      card.appendChild(track);

      const scoreEl = makeEl("div", "category-bar-score");
      if (cat.is_low) {
        scoreEl.appendChild(makeEl("span", "low-tag", "Low"));
      }
      scoreEl.appendChild(
        makeEl("span", "", formatScore(cat.score) + " / " + formatScore(cat.max))
      );
      card.appendChild(scoreEl);
      categoriesList.appendChild(card);

      const failedFindings = (cat.findings || []).filter(function (f) {
        return f.status === "failed";
      });
      for (const finding of failedFindings) {
        allFailed.push({
          categoryLabel: label,
          finding: finding,
          remediation: remediationByIssue.get(finding.title) || null,
        });
        matchedIssues.add(finding.title);
      }
    }

    // Order failed findings by points lost (descending)
    allFailed.sort(function (a, b) {
      return Number(b.finding.deduction || 0) - Number(a.finding.deduction || 0);
    });

    // Render unified findings list (hidden if zero items)
    clearElement(findingsList);
    for (const entry of allFailed) {
      findingsList.appendChild(
        renderUnifiedFindingCard(
          entry.categoryLabel,
          entry.finding,
          entry.remediation
        )
      );
    }

    // Any unmatched remediation items (safety fallback so nothing is dropped)
    let extraCount = 0;
    for (const rem of remediations) {
      if (rem && rem.issue && !matchedIssues.has(rem.issue)) {
        const card = makeEl("article", "finding-card");
        const top = makeEl("div", "finding-card-top");
        const heading = makeEl("div", "finding-card-heading");
        const statusLine = makeEl("div", "finding-status-line");
        statusLine.appendChild(makeEl("span", "status-label", "Failed"));
        heading.appendChild(statusLine);
        heading.appendChild(makeEl("div", "finding-title", rem.issue));
        top.appendChild(heading);
        card.appendChild(top);

        const body = makeEl("div", "finding-body");
        if (rem.impact) {
          body.appendChild(makeEl("p", "finding-impact", "Impact: " + rem.impact));
        }
        if (rem.owasp_ref) {
          body.appendChild(makeEl("div", "finding-meta", rem.owasp_ref));
        }
        if (rem.fix_snippet) {
          body.appendChild(renderSnippetBlock(rem.fix_snippet));
        }
        card.appendChild(body);
        findingsList.appendChild(card);
        extraCount += 1;
      }
    }

    const totalFindings = allFailed.length + extraCount;
    if (totalFindings > 0) {
      findingsCountEl.textContent =
        totalFindings === 1 ? "1 item · sorted by points lost" : totalFindings + " items · sorted by points lost";
      findingsSection.classList.remove("hidden");
    } else {
      findingsCountEl.textContent = "";
      findingsSection.classList.add("hidden");
    }

    // Collapsible sections: Passed, Skipped, Not Tested, Informational (hide when zero)
    clearElement(passedList);
    clearElement(skippedList);
    clearElement(notTestedList);
    clearElement(infoList);

    let passedCount = 0;
    let skippedCount = 0;
    let notTestedCount = 0;
    let infoCount = 0;

    for (const [catKey, cat] of Object.entries(data.categories || {})) {
      const label = CATEGORY_LABELS[catKey] || catKey;
      for (const finding of cat.findings || []) {
        if (finding.status === "passed") {
          passedList.appendChild(renderCompactItem(label, finding));
          passedCount += 1;
        } else if (finding.status === "skipped") {
          skippedList.appendChild(renderCompactItem(label, finding));
          skippedCount += 1;
        } else if (finding.status === "not_tested") {
          notTestedList.appendChild(renderCompactItem(label, finding));
          notTestedCount += 1;
        } else if (finding.status === "info") {
          infoList.appendChild(renderCompactItem(label, finding));
          infoCount += 1;
        }
      }
    }

    toggleDetailsSection(passedDetails, passedSummary, "Passed checks", passedCount);
    toggleDetailsSection(skippedDetails, skippedSummary, "Skipped checks", skippedCount);
    toggleDetailsSection(notTestedDetails, notTestedSummary, "Not tested checks", notTestedCount);
    toggleDetailsSection(infoDetails, infoSummary, "Informational notes", infoCount);
  }

  exposureCheckbox.addEventListener("change", function () {
    if (exposureCheckbox.checked) {
      authorizedCheckbox.disabled = false;
    } else {
      authorizedCheckbox.checked = false;
      authorizedCheckbox.disabled = true;
    }
  });

  downloadJsonBtn.addEventListener("click", function () {
    if (!latestReport) return;
    triggerDownload(
      "safescan-report.json",
      JSON.stringify(latestReport, null, 2),
      "application/json"
    );
  });

  downloadMdBtn.addEventListener("click", function () {
    if (!latestReport) return;
    triggerDownload(
      "safescan-report.md",
      buildMarkdownReport(latestReport),
      "text/markdown;charset=utf-8"
    );
  });

  form.addEventListener("submit", async function (event) {
    event.preventDefault();
    hideError();

    const url = urlInput.value.trim();
    if (!url) {
      showError("Please enter a valid public URL");
      return;
    }
    if (exposureCheckbox.checked && !authorizedCheckbox.checked) {
      showError(
        "Please confirm you are authorised to test this site before running exposure checks"
      );
      return;
    }

    scanButton.disabled = true;
    showStatus("Scanning target passively (up to 10 seconds)");
    resultsEl.classList.add("hidden");

    try {
      const response = await fetch("/api/scan", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          url: url,
          include_exposure_checks: allowExposureChecks && exposureCheckbox.checked,
          authorized: allowExposureChecks && authorizedCheckbox.checked,
        }),
      });

      const body = await response.json().catch(function () {
        return null;
      });

      if (!response.ok) {
        if (response.status === 429) {
          const retryAfter = response.headers.get("Retry-After");
          showError(
            "Rate limit exceeded. " +
              (retryAfter
                ? "Please wait " + retryAfter + " seconds and try again."
                : "Please try again shortly.")
          );
          return;
        }
        const detail =
          (body && (body.detail || body.error)) ||
          "Scan failed with HTTP " + response.status;
        showError(detail);
        return;
      }

      renderReport(body);
    } catch (_err) {
      showError("Could not reach the SafeScan server. Please try again.");
    } finally {
      hideStatus();
      scanButton.disabled = false;
    }
  });
})();
