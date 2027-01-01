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

  const lowSection = document.getElementById("low-section");
  const lowList = document.getElementById("low-list");
  const categoriesList = document.getElementById("categories-list");
  const remediationsSection = document.getElementById("remediations-section");
  const remediationsList = document.getElementById("remediations-list");

  const passedSummary = document.getElementById("passed-summary");
  const passedList = document.getElementById("passed-list");
  const skippedSummary = document.getElementById("skipped-summary");
  const skippedList = document.getElementById("skipped-list");
  const notTestedSummary = document.getElementById("not-tested-summary");
  const notTestedList = document.getElementById("not-tested-list");
  const infoDetails = document.getElementById("info-details");
  const infoSummary = document.getElementById("info-summary");
  const infoList = document.getElementById("info-list");

  const downloadJsonBtn = document.getElementById("download-json");
  const downloadMdBtn = document.getElementById("download-md");

  let latestReport = null;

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
    errorBanner.textContent = message;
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

  function renderFindingItem(categoryLabel, finding) {
    const li = makeEl("li", "finding-item");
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
        "  ->  Final: " +
        data.final_url +
        "  |  Scanned: " +
        data.scanned_at;
    } else {
      scanMetaEl.textContent =
        "Target: " + (data.final_url || data.target) + "  |  Scanned: " + data.scanned_at;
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

    // Low security aspects sorted worst-first (always show section)
    clearElement(lowList);
    lowSection.classList.remove("hidden");
    const lowKeys = Array.isArray(data.low_security_aspects)
      ? data.low_security_aspects
      : [];
    if (lowKeys.length > 0) {
      for (const catKey of lowKeys) {
        const cat = (data.categories || {})[catKey];
        if (!cat) continue;
        const card = makeEl("div", "category-card low");
        const top = makeEl("div", "category-top");
        top.appendChild(
          makeEl("span", "category-name", CATEGORY_LABELS[catKey] || catKey)
        );
        top.appendChild(
          makeEl("span", "score-pill low", cat.score + " / " + cat.max + " — Low")
        );
        card.appendChild(top);

        const list = makeEl("ul", "finding-list");
        for (const finding of cat.findings || []) {
          if (finding.status === "failed") {
            list.appendChild(
              renderFindingItem(CATEGORY_LABELS[catKey] || catKey, finding)
            );
          }
        }
        card.appendChild(list);
        lowList.appendChild(card);
      }
    } else {
      lowList.appendChild(
        makeEl(
          "p",
          "empty-note",
          "No low-scoring categories — every category scored 60% or higher."
        )
      );
    }

    // All 5 categories breakdown
    clearElement(categoriesList);
    for (const catKey of CATEGORY_ORDER) {
      const cat = (data.categories || {})[catKey];
      if (!cat) continue;
      const card = makeEl(
        "div",
        cat.is_low ? "category-summary-card low" : "category-summary-card"
      );
      card.appendChild(
        makeEl("div", "category-name", CATEGORY_LABELS[catKey] || catKey)
      );
      const pillText = cat.is_low
        ? cat.score + " / " + cat.max + " — Low"
        : cat.score + " / " + cat.max;
      card.appendChild(
        makeEl("span", cat.is_low ? "score-pill low" : "score-pill", pillText)
      );
      const pct = cat.max > 0 ? Math.round((cat.score / cat.max) * 100) : 0;
      const meta = [];
      if (Array.isArray(cat.not_tested) && cat.not_tested.length > 0) {
        meta.push(cat.not_tested.length + " not tested");
      }
      if (Array.isArray(cat.issues) && cat.issues.length > 0) {
        meta.push(cat.issues.length + " issue(s)");
      }
      const suffix = meta.length > 0 ? " · " + meta.join(", ") : "";
      card.appendChild(makeEl("div", "finding-meta", pct + "%" + suffix));

      const failedFindings = (cat.findings || []).filter(function (f) {
        return f.status === "failed";
      });
      if (failedFindings.length > 0) {
        const list = makeEl("ul", "finding-list");
        for (const finding of failedFindings) {
          list.appendChild(
            renderFindingItem(CATEGORY_LABELS[catKey] || catKey, finding)
          );
        }
        card.appendChild(list);
      }
      categoriesList.appendChild(card);
    }

    // Remediations with copy buttons
    clearElement(remediationsList);
    const remediations = Array.isArray(data.remediations) ? data.remediations : [];
    if (remediations.length > 0) {
      remediationsSection.classList.remove("hidden");
      for (const rem of remediations) {
        const card = makeEl("div", "remediation-card");
        const header = makeEl("div", "remediation-header");
        header.appendChild(makeEl("div", "finding-title", rem.issue));

        const copyBtn = makeEl("button", "secondary", "Copy");
        copyBtn.type = "button";
        copyBtn.addEventListener("click", function () {
          if (navigator.clipboard && navigator.clipboard.writeText) {
            navigator.clipboard.writeText(rem.fix_snippet || "").then(function () {
              copyBtn.textContent = "Copied";
              setTimeout(function () {
                copyBtn.textContent = "Copy";
              }, 1500);
            });
          }
        });
        header.appendChild(copyBtn);
        card.appendChild(header);
        card.appendChild(makeEl("div", "finding-meta", rem.impact));
        if (rem.owasp_ref) {
          card.appendChild(makeEl("div", "finding-meta", rem.owasp_ref));
        }
        card.appendChild(makeEl("pre", "snippet-pre", rem.fix_snippet));
        remediationsList.appendChild(card);
      }
    } else {
      remediationsSection.classList.add("hidden");
    }

    // Collapsible sections: Passed, Skipped, Not Tested, Informational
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
          passedList.appendChild(renderFindingItem(label, finding));
          passedCount += 1;
        } else if (finding.status === "skipped") {
          skippedList.appendChild(renderFindingItem(label, finding));
          skippedCount += 1;
        } else if (finding.status === "not_tested") {
          notTestedList.appendChild(renderFindingItem(label, finding));
          notTestedCount += 1;
        } else if (finding.status === "info") {
          infoList.appendChild(renderFindingItem(label, finding));
          infoCount += 1;
        }
      }
    }

    passedSummary.textContent = "Passed Checks (" + passedCount + ")";
    skippedSummary.textContent = "Skipped Checks (" + skippedCount + ")";
    notTestedSummary.textContent = "Not Tested Checks (" + notTestedCount + ")";
    infoSummary.textContent = "Informational Notes (" + infoCount + ")";
    if (infoCount > 0) {
      infoDetails.classList.remove("hidden");
    } else {
      infoDetails.classList.add("hidden");
    }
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
      showError("Please enter a valid public URL.");
      return;
    }
    if (exposureCheckbox.checked && !authorizedCheckbox.checked) {
      showError(
        "Please confirm you are authorised to test this site before running exposure checks."
      );
      return;
    }

    scanButton.disabled = true;
    showStatus("Scanning target passively (up to 10 seconds)...");
    resultsEl.classList.add("hidden");

    try {
      const response = await fetch("/api/scan", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          url: url,
          include_exposure_checks: exposureCheckbox.checked,
          authorized: authorizedCheckbox.checked,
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
