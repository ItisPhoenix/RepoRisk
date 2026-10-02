"use strict";
const $ = id => document.getElementById(id);
const csrf = document.querySelector('meta[name="csrf-token"]').content;
const terminal = new Set(["completed", "completed_with_warnings", "failed", "cancelled", "interrupted"]);
function node(tag, text, cls) { const el = document.createElement(tag); if (text !== undefined) el.textContent = text; if (cls) el.className = cls; return el; }
function link(text, href, cls) { const el = node("a", text, cls); el.href = href; return el; }
function badge(value) { return node("span", value.replaceAll("_", " "), "badge " + value.toLowerCase()); }
function error(el, message) { el.textContent = message; el.hidden = !message; }
function replaceRows(tbody, rows) {
  if (tbody.innerHTML === rows.map(row=>row.outerHTML).join('')) return;
  const focused = tbody.contains(document.activeElement) ? document.activeElement.closest('a[href]')?.getAttribute('href') : null;
  tbody.replaceChildren(...rows);
  if (focused) Array.from(tbody.querySelectorAll('a[href]')).find(a => a.getAttribute('href') === focused)?.focus({preventScroll:true});
}
async function api(path, method = "GET", body) {
  const response = await fetch(path, { method, headers: {"Content-Type": "application/json", "X-CSRF-Token": csrf}, ...(body ? {body: JSON.stringify(body)} : {}) });
  const data = await response.json();
  if (!response.ok) {
    const labels = {repository_url:"Repository",revision:"Revision",subdirectory:"Subdirectory",provider:"AI provider"};
    const validation = Array.isArray(data.detail) ? data.detail.slice(0,4).map(e => `${labels[e.loc?.at(-1)] || 'Input'}: ${String(e.msg || 'Invalid value').replace(/^Value error, /,'').slice(0,350)}`).join(' ') : '';
    throw new Error(typeof data.detail === "string" ? data.detail : validation || "Request validation failed. Check the repository and revision fields.");
  }
  return data;
}
function historyRows(rows) {
  const tbody = $("history-rows"); if (!tbody) return;
  const query = ($("history-search")?.value || '').toLowerCase(), outcome = $("history-outcome")?.value || '';
  const filtered = rows.filter(r => (!query || [r.repository,r.commit,r.provider].join(' ').toLowerCase().includes(query)) && (!outcome || (outcome === 'completed' ? r.status.startsWith('completed') : outcome === 'active' ? !terminal.has(r.status) : r.status === outcome)));
  const rendered = [];
  for (const r of filtered) {
    const tr = node("tr"); const first = node("td"); first.append(link(r.repository, "/scans/" + r.id, "row-title"), node("br"), node("code", (r.commit || "Unresolved").slice(0, 12)));
    const state = node("td"); state.append(badge(r.status));
    tr.append(first, state, node("td", r.package_count), node("td", r.provider), node("td", new Date(r.created_at).toLocaleString())); rendered.push(tr);
  }
  replaceRows(tbody, rendered);
  if ($("history-empty")) { $("history-empty").hidden = filtered.length > 0; $("history-empty").textContent = rows.length ? 'No investigations match these filters. Clear the search or choose another outcome.' : 'No investigations yet. Run your first scan to see real findings and evidence here.'; }
  if ($("history-count")) $("history-count").textContent = `${filtered.length} of ${rows.length} saved investigations`;
}
async function initHome() {
  const form = $("scan-form"); if (!form) return;
  const submit = form.querySelector('button[type="submit"]'); submit.disabled = true;
  let providers = [];
  try {
    providers = await api("/api/providers");
    const selected = $("provider").dataset.default;
    for (const option of $("provider").options) {
      const p = providers.find(p => p.id === option.value);
      option.disabled = !p?.configured;
      if (option.value === selected && p?.configured) option.selected = true;
    }
    if ($( "provider").selectedOptions[0]?.disabled) $("provider").value = providers.find(p => p.configured)?.id || "ollama";
    function info() {
      const p = providers.find(p => p.id === $("provider").value);
      $("provider-info").textContent = p ? `${p.model || "Model not configured"} · ${p.detail}` : "Provider not configured";
    }
    $("provider").addEventListener("change", info); info();
  } catch (exc) { $("provider-info").textContent = exc.message; }
  submit.disabled = !providers.some(p=>p.configured);
  form.addEventListener("submit", async e => {
    e.preventDefault(); error($("form-error"), ""); const button = form.querySelector('button[type="submit"]'); button.disabled = true;
    try {
      const data = Object.fromEntries(new FormData(form));
      const p = providers.find(p => p.id === data.provider);
      if (!p?.configured) throw new Error("Configure the selected provider in .env and restart RepoRisk.");
      const r = await api("/api/scans", "POST", data); location.href = "/scans/" + r.id;
    } catch (exc) { error($("form-error"), exc.message); button.disabled = false; }
  });
  let history = [];
  for (const id of ['history-search','history-outcome']) $(id)?.addEventListener('input',()=>historyRows(history));
  async function refresh() { try { history = await api("/api/scans"); historyRows(history); for (const id of ['history-search','history-outcome']) if ($(id)) $(id).disabled = false; } catch (_) {} setTimeout(refresh, 5000); } refresh();
}
function claimBlock(title, claims) {
  const section = node("section"); section.append(node("h3", title));
  const list = node("ul");
  for (const c of claims) { const li = node("li", c.text); li.append(node("br"), node("small", "Evidence: " + c.evidence_ids.join(", "))); list.append(li); }
  if (!claims.length) section.append(node("p", "No further supported statement supplied.", "muted")); else section.append(list);
  return section;
}
function renderBrief(f) {
  const box = $("brief-content"); box.replaceChildren();
  box.append(badge(f.brief_status));
  const b = f.brief;
  if (!b) { box.append(node("p", f.brief_error || (f.brief_status === "pending" ? "No AI brief generated yet. Published evidence is available on the left." : "Waiting for generation…"), "muted")); }
  else {
    box.append(node("p", b.explanation.text), node("small", "Evidence: " + b.explanation.evidence_ids.join(", ")));
    box.append(claimBlock("Published potential impact", b.impact), claimBlock("Prerequisites to verify", b.prerequisites), claimBlock("Remediation considerations", b.remediation));
    box.append(node("h3", "Suggested application-review questions")); const list = node("ul"); for (const q of b.review_questions) list.append(node("li", q)); box.append(list);
    box.append(node("p", `${b.provider} · ${b.model} · prompt ${b.prompt_version}`, "help"), node("p", b.evidence_context_note, "help"));
  }
  const button = $("generate-brief"); button.disabled = ["queued", "generating"].includes(f.brief_status); button.textContent = b ? "Regenerate brief" : f.brief_status === "unavailable" ? "Retry brief" : "Generate brief";
}
function initScan() {
  const page = $("scan-page"); if (!page) return;
  const id = page.dataset.scanId; let report = null, currentPage = 0;
  const rows = $("finding-rows");
  const controls = node("div", undefined, "actions"); const prev = node("button", "Previous"), next = node("button", "Next"), counter = node("span", "", "help"); controls.append(prev, next, counter); rows.closest(".table-wrap").after(controls);
  prev.disabled = next.disabled = true;
  const severityButtons = Array.from(document.querySelectorAll('.severity-choice'));
  for (const button of severityButtons) button.onclick = () => { $("severity").value = $("severity").value === button.dataset.severity ? '' : button.dataset.severity; currentPage = 0; renderRows(); };
  function renderRows() {
    if (!report) return;
    const search = $("search").value.toLowerCase(), sev = $("severity").value, eco = $("ecosystem").value, bs = $("brief-filter").value;
    for (const button of severityButtons) { const count = report.findings.filter(f=>f.severity===button.dataset.severity).length; button.textContent = `${button.dataset.severity} ${count}`; button.setAttribute('aria-pressed',String(sev===button.dataset.severity)); button.disabled = count===0; }
    const all = report.findings.filter(f => (!sev || f.severity === sev) && (!eco || f.ecosystem === eco) && (!bs || f.brief_status === bs) && [f.package, f.version, ...f.advisory_ids, ...f.sources].join(" ").toLowerCase().includes(search));
    currentPage = Math.min(currentPage, Math.max(0, Math.ceil(all.length / 50) - 1));
    const rendered = [];
    for (const f of all.slice(currentPage * 50, currentPage * 50 + 50)) {
      const tr = node("tr"), dep = node("td"), sevCell = node("td"), bCell = node("td");
      dep.append(link(f.package, `/scans/${id}/findings/${f.id}`, "row-title"), node("br"), node("small", f.advisory_ids.join(", ")));
      sevCell.append(badge(f.severity)); bCell.append(badge(f.brief_status));
      tr.append(dep, node("td", f.version), sevCell, node("td", f.sources.join(", ")), bCell); rendered.push(tr);
    }
    replaceRows(rows, rendered);
    $("findings-empty").hidden = all.length > 0;
    $("findings-empty").textContent = report.findings.length ? "No findings match these filters." : terminal.has(report.status) ? (report.package_count > 0 ? "No matched findings recorded for the scanned dependency scope." : "No package evidence available. Check the outcome above; this is not a clean scan result.") : "Waiting for verified scanner results…";
    counter.textContent = `${all.length} findings · page ${currentPage + 1} of ${Math.max(1, Math.ceil(all.length / 50))}`; prev.disabled = currentPage === 0; next.disabled = (currentPage + 1) * 50 >= all.length;
  }
  prev.onclick = () => { currentPage--; renderRows(); }; next.onclick = () => { currentPage++; renderRows(); };
  for (const filter of ["search", "severity", "ecosystem", "brief-filter"]) $(filter).addEventListener("input", () => { currentPage = 0; renderRows(); });
  async function refresh() {
    try {
      report = await api("/api/scans/" + id);
      const status = $("scan-status"); status.textContent = report.status.replaceAll("_", " "); status.className = "badge " + report.status;
      $("count-packages").textContent = report.package_count; $("count-vulnerable").textContent = report.vulnerable_package_count; $("count-findings").textContent = report.findings.length; $("count-briefs").textContent = report.findings.filter(f => f.brief_status === "ready").length;
      $("progress-stages").replaceChildren(); for (const stage of ["queued", "resolving", "fetching", "scanning", "analyzing"]) $("progress-stages").append(node("span", stage, "step" + (stage === report.status ? " current" : "")));
      if (terminal.has(report.status)) $("progress-stages").append(node("span", report.status.replaceAll('_',' '), "step current " + report.status));
      $("commit-link").replaceChildren(report.commit ? link(report.commit, report.repository_url + "/tree/" + report.commit) : node("span", "Not resolved yet"));
      $("scope-detail").textContent = report.subdirectory || "Repository dependency files"; $("scanner-version").textContent = report.scanner_version || "Not run yet"; $("model-name").textContent = `${report.provider} / ${report.model || "Not selected yet"}`;
      error($("scan-error"), report.error || ""); $("scan-warnings").replaceChildren(...report.warnings.map(w => node("p", w, "warning")));
      $("coverage-panel").hidden = report.warnings.length === 0; $("coverage-summary").textContent = `Coverage & AI warnings (${report.warnings.length})`;
      $("cancel-scan").disabled = terminal.has(report.status) && !report.findings.some(f => ["queued", "generating"].includes(f.brief_status));
      $("retry-scan").disabled = !terminal.has(report.status);
      const dist = $("severity-distribution"); dist.replaceChildren(); for (const severity of ["Critical", "High", "Medium", "Low", "Unknown"]) { const count = report.findings.filter(f => f.severity === severity).length; if (count) { const bar = node("span", "", severity.toLowerCase()); bar.style.flexGrow = count; bar.title = `${severity}: ${count}`; dist.append(bar); } }
      $("file-evidence").replaceChildren(); for (const f of report.files) { const p = node("p"); p.append(link(f.repository_path, f.url), node("br"), node("code", "SHA-256 " + f.sha256)); $("file-evidence").append(p); }
      renderRows();
      if (!terminal.has(report.status) || report.findings.some(f => ["queued", "generating"].includes(f.brief_status))) setTimeout(refresh, 2000);
    } catch (exc) { error($("scan-error"), exc.message); setTimeout(refresh, 4000); }
  }
  $("cancel-scan").onclick = async () => { try { await api(`/api/scans/${id}/cancel`, "POST"); refresh(); } catch (exc) { error($("scan-error"), exc.message); } };
  $("retry-scan").onclick = async () => { try { const r = await api(`/api/scans/${id}/retry`, "POST"); location.href = "/scans/" + r.id; } catch (exc) { error($("scan-error"), exc.message); } };
  refresh();
}
function initFinding() {
  const page = $("finding-page"); if (!page) return; const id = page.dataset.scanId, findingId = page.dataset.findingId;
  async function refresh() { try { const r = await api("/api/scans/" + id), f = r.findings.find(f => f.id === findingId); if (!f) throw new Error("Finding unavailable"); renderBrief(f); if (["queued", "generating"].includes(f.brief_status)) setTimeout(refresh, 2000); } catch (exc) { error($("brief-action-error"), exc.message); } }
  $("generate-brief").onclick = async () => { error($("brief-action-error"), ""); $("generate-brief").disabled = true; try { await api(`/api/scans/${id}/findings/${findingId}/brief`, "POST"); refresh(); } catch (exc) { error($("brief-action-error"), exc.message); $("generate-brief").disabled = false; } };
  refresh();
}
initHome(); initScan(); initFinding();

