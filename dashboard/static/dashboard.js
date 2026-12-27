(function () {
  const runs = window.__RUNS__ || [];
  let activeFilter = "ALL";

  const DECISION_LABEL = {
    BLOCK: "Blocked",
    QUARANTINE: "Quarantined",
    AUTO_REMEDIATE: "Auto-remediated",
    ACCEPT_WARN: "Accepted (warning)",
    ACCEPT_CLEAN: "Accepted (clean)",
  };

  function fmtTime(iso) {
    const d = new Date(iso);
    return isNaN(d) ? iso : d.toLocaleString();
  }

  function renderStats() {
    const counts = { BLOCK: 0, QUARANTINE: 0, AUTO_REMEDIATE: 0, ACCEPT_WARN: 0, ACCEPT_CLEAN: 0 };
    runs.forEach((r) => { counts[r.decision] = (counts[r.decision] || 0) + 1; });

    const tiles = [
      { label: "Total runs", value: runs.length },
      { label: "Blocked", value: counts.BLOCK, cls: "badge-BLOCK" },
      { label: "Quarantined", value: counts.QUARANTINE, cls: "badge-QUARANTINE" },
      { label: "Auto-remediated", value: counts.AUTO_REMEDIATE, cls: "badge-AUTO_REMEDIATE" },
      { label: "Accepted", value: counts.ACCEPT_WARN + counts.ACCEPT_CLEAN, cls: "badge-ACCEPT_CLEAN" },
    ];

    document.getElementById("stats").innerHTML = tiles
      .map(
        (t) => `<div class="stat-tile"><div class="value">${t.value}</div><div class="label">${t.label}</div></div>`
      )
      .join("");
  }

  function renderFilters() {
    const options = ["ALL", "BLOCK", "QUARANTINE", "AUTO_REMEDIATE", "ACCEPT_WARN", "ACCEPT_CLEAN"];
    document.getElementById("filters").innerHTML = options
      .map(
        (o) =>
          `<button class="filter-btn ${o === activeFilter ? "active" : ""}" data-filter="${o}">${
            o === "ALL" ? "All" : DECISION_LABEL[o]
          }</button>`
      )
      .join("");

    document.querySelectorAll(".filter-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        activeFilter = btn.dataset.filter;
        renderFilters();
        renderTable();
      });
    });
  }

  function renderTable() {
    const tbody = document.getElementById("runs-tbody");
    const filtered = activeFilter === "ALL" ? runs : runs.filter((r) => r.decision === activeFilter);

    document.getElementById("empty-state").hidden = runs.length > 0;
    document.getElementById("runs-table-wrap").hidden = runs.length === 0;

    tbody.innerHTML = filtered
      .map((r, i) => {
        const total = r.finding_counts ? r.finding_counts.total : 0;
        return `
        <tr class="run-row" data-index="${runs.indexOf(r)}">
          <td>${fmtTime(r.timestamp)}</td>
          <td><code>${r.branch}</code></td>
          <td><code>${r.short_commit}</code></td>
          <td><span class="badge badge-${r.decision}">${DECISION_LABEL[r.decision] || r.decision}</span></td>
          <td>${r.final_score}</td>
          <td>${total}</td>
          <td>›</td>
        </tr>`;
      })
      .join("");

    tbody.querySelectorAll(".run-row").forEach((row) => {
      row.addEventListener("click", () => renderDetail(runs[parseInt(row.dataset.index, 10)]));
    });
  }

  function renderDetail(run) {
    const panel = document.getElementById("detail-panel");
    panel.hidden = false;

    const findingsRows = (run.findings || [])
      .map(
        (f) => `
        <tr>
          <td><span class="sev-pill sev-${f.severity}"></span>${f.severity}</td>
          <td><code>${f.tool}</code></td>
          <td>${f.category}</td>
          <td>${f.title}</td>
          <td><code>${f.file || f.package || "-"}${f.line ? ":" + f.line : ""}</code></td>
          <td>${f.fixed_version ? "→ " + f.fixed_version : "-"}</td>
        </tr>`
      )
      .join("");

    const remediation = (run.remediation_plan || [])
      .map((p) => `<li><code>${p.package}</code> → <code>${p.fixed_version}</code> (${p.rule_id})</li>`)
      .join("");

    panel.innerHTML = `
      <button class="close-btn" id="close-detail">Close ✕</button>
      <h2>Run <code>${run.short_commit}</code> on <code>${run.branch}</code>
        <span class="badge badge-${run.decision}">${DECISION_LABEL[run.decision] || run.decision}</span>
      </h2>
      <div class="score-row">
        <div class="score-box"><div class="num">${run.final_score}</div><div class="lbl">Final score</div></div>
        <div class="score-box"><div class="num">${run.rule_score}</div><div class="lbl">Rule score</div></div>
        <div class="score-box"><div class="num">${run.ml_probability}</div><div class="lbl">ML probability</div></div>
        <div class="score-box"><div class="num">${(run.findings || []).length}</div><div class="lbl">Findings</div></div>
      </div>

      <h3>Why this decision</h3>
      <ul class="rationale-list">${(run.rationale || []).map((r) => `<li>${r}</li>`).join("")}</ul>

      ${
        remediation
          ? `<h3>Auto-remediation plan</h3><ul class="rationale-list">${remediation}</ul>`
          : ""
      }

      ${
        run.run_url
          ? `<p><a class="ext-link" href="${run.run_url}" target="_blank" rel="noopener">
              ${run.decision === "QUARANTINE" ? "Review & approve this build in GitHub →" : "View this run in GitHub Actions →"}
            </a></p>`
          : ""
      }

      <h3>Findings (${(run.findings || []).length})</h3>
      <table class="findings-table">
        <thead><tr><th>Severity</th><th>Tool</th><th>Category</th><th>Title</th><th>Location</th><th>Fix</th></tr></thead>
        <tbody>${findingsRows || '<tr><td colspan="6">No findings.</td></tr>'}</tbody>
      </table>
    `;

    document.getElementById("close-detail").addEventListener("click", () => {
      panel.hidden = true;
    });
    panel.scrollIntoView({ behavior: "smooth" });
  }

  function renderRepoPill() {
    if (runs.length) {
      document.getElementById("repo-pill").textContent = runs[0].repository || "";
    }
  }

  function initThemeToggle() {
    const btn = document.getElementById("theme-toggle");

    function paint() {
      const theme = document.documentElement.getAttribute("data-theme") || "dark";
      btn.textContent = theme === "light" ? "\u263E" : "\u2600";
      btn.setAttribute("aria-label", theme === "light" ? "Switch to dark theme" : "Switch to light theme");
    }

    btn.addEventListener("click", () => {
      const current = document.documentElement.getAttribute("data-theme") || "dark";
      const next = current === "light" ? "dark" : "light";
      document.documentElement.setAttribute("data-theme", next);
      localStorage.setItem("sendev-theme", next);
      paint();
    });

    paint();
  }

  renderStats();
  renderFilters();
  renderTable();
  renderRepoPill();
  initThemeToggle();
})();
