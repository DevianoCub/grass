const state = {
  report: null,
  modules: [],
  profiles: [],
  audit: [],
  scans: [],
  selectedFinding: null,
  pollTimer: null,
};

const $ = (s) => document.querySelector(s);
const $$ = (s) => Array.from(document.querySelectorAll(s));

function esc(s) {
  return String(s ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

function toast(msg) {
  const t = $('#toast');
  t.textContent = msg;
  t.classList.remove('hidden');
  setTimeout(() => t.classList.add('hidden'), 2500);
}

function setRunningUi(running, status = null) {
  const btn = $('#run-scan');
  btn.disabled = running;
  if (running && status) {
    const mod = status.current_module ? `: ${status.current_module}` : '';
    btn.textContent = `Running ${status.completed_modules}/${status.total_modules}${mod}`;
    $('#api-status').textContent = `online (running ${status.completed_modules}/${status.total_modules})`;
  } else {
    btn.textContent = 'Run scan';
    $('#api-status').textContent = 'online';
  }
  $('#api-status').style.color = 'var(--ok)';
}

async function pollStatus() {
  try {
    const s = await api('/api/scans/status');
    setRunningUi(!!s.running, s);
    if (!s.running) {
      stopPolling();
      await Promise.all([loadLatest(), loadAudit(), loadHistory()]);
    }
  } catch (_) {}
}

function startPolling() {
  if (state.pollTimer) return;
  state.pollTimer = setInterval(pollStatus, 2000);
}

function stopPolling() {
  if (state.pollTimer) {
    clearInterval(state.pollTimer);
    state.pollTimer = null;
  }
}

async function api(path, opts = {}) {
  const res = await fetch(path, {
    headers: { 'Content-Type': 'application/json', ...(opts.headers || {}) },
    ...opts,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || res.statusText);
  return data;
}

function setView(name) {
  $$('.nav-item').forEach(b => b.classList.toggle('active', b.dataset.view === name));
  $$('.view').forEach(v => v.classList.add('hidden'));
  $(`#view-${name}`).classList.remove('hidden');
  const titles = {
    dashboard: ['Dashboard', 'Overview of the latest scan'],
    findings: ['Findings', 'Inspect and filter security findings'],
    modules: ['Modules', 'Discovered module contracts'],
    audit: ['Audit Log', 'Recent module executions'],
  };
  $('#view-title').textContent = titles[name][0];
  $('#view-subtitle').textContent = titles[name][1];
}

function sevBadge(sev) {
  const s = String(sev || 'info').toLowerCase();
  return `<span class="badge sev-${esc(s)}">${esc(s)}</span>`;
}

function statusClass(status) {
  return `status-${String(status || '').toLowerCase()}`;
}

function fmtTs(ts) {
  if (!ts) return '-';
  const n = Number(ts);
  if (!Number.isFinite(n)) return esc(ts);
  return new Date(n).toLocaleString();
}

function renderSummary() {
  const report = state.report;
  const cards = $('#summary-cards');
  if (!report) {
    cards.innerHTML = `
      <div class="card"><div class="label">Status</div><div class="value">No data</div><div class="detail">Run a scan to generate a report</div></div>`;
    $('#report-meta').textContent = 'No report loaded';
    $('#modules-results-table tbody').innerHTML = '';
    return;
  }
  const s = report.summary || {};
  $('#report-meta').textContent = `Profile: ${report.profile} | Target: ${report.target_role || '-'} | Modules: ${s.total_modules ?? 0}`;
  const items = [
    ['Total modules', s.total_modules ?? 0, 'Discovered in scan'],
    ['OK', s.ok ?? 0, 'Completed without errors'],
    ['Warnings', s.warning ?? 0, 'Recoverable issues'],
    ['Incomplete', s.incomplete ?? 0, 'Partial checks (permissions/tools)'],
    ['Errors', s.error ?? 0, 'Execution failures'],
    ['Findings', s.findings_total ?? 0, 'Audit findings'],
  ];
  cards.innerHTML = items.map(([label, value, detail]) => `
    <div class="card"><div class="label">${esc(label)}</div><div class="value">${esc(value)}</div><div class="detail">${esc(detail)}</div></div>
  `).join('');

  const tbody = $('#modules-results-table tbody');
  tbody.innerHTML = (report.modules || []).map(m => `
    <tr>
      <td class="${statusClass(m.status)}">${esc(m.status)}${m.incomplete ? ' <span class="pill pill-warn">incomplete</span>' : ''}</td>
      <td class="mono">${esc(m.module_id)}</td>
      <td>${esc(m.module_version)}</td>
      <td>${esc(m.duration_ms)} ms</td>
      <td>${esc((m.findings||[]).length)}</td>
      <td>${esc((m.errors||[]).length)}</td>
    </tr>
  `).join('');
}

function allFindings() {
  const report = state.report;
  if (!report) return [];
  const out = [];
  for (const m of report.modules || []) {
    for (const f of m.findings || []) {
      out.push({ module: m.module_id, finding: f });
    }
  }
  return out;
}

function renderFindings() {
  const q = $('#finding-search').value.trim().toLowerCase();
  const sev = $('#severity-filter').value.toLowerCase();
  const rows = allFindings().filter(({ module, finding }) => {
    if (sev && String(finding.severity).toLowerCase() !== sev) return false;
    if (!q) return true;
    const hay = [module, finding.id, finding.title, finding.recommendation, JSON.stringify(finding.evidence || {})].join(' ').toLowerCase();
    return hay.includes(q);
  });
  const tbody = $('#findings-table tbody');
  tbody.innerHTML = rows.map(({ module, finding }, idx) => {
    const actionable = !!(finding.remediation && finding.remediation.supported);
    return `
    <tr data-idx="${idx}" class="finding-row">
      <td>${sevBadge(finding.severity)}${actionable ? ' <span class="pill pill-warn">fixable</span>' : ''}</td>
      <td class="mono">${esc(module)}</td>
      <td class="mono">${esc(finding.id)}</td>
      <td>${esc(finding.title)}</td>
      <td class="mono">${esc(JSON.stringify(finding.evidence || {}))}</td>
      <td>${esc(finding.recommendation || '')}</td>
    </tr>`;
  }).join('') || `<tr><td colspan="6" class="muted">No findings match the current filter.</td></tr>`;

  tbody.querySelectorAll('.finding-row').forEach((tr, i) => {
    tr.addEventListener('click', () => {
      state.selectedFinding = rows[i];
      $('#finding-details').textContent = JSON.stringify(rows[i], null, 2);
    });
  });
  if (!rows.length) $('#finding-details').textContent = 'No findings match the current filter.';
}

function renderModules() {
  $('#modules-meta').textContent = `${state.modules.length} modules discovered`;
  $('#modules-table tbody').innerHTML = state.modules.map(m => `
    <tr>
      <td class="mono">${esc(m.id)}</td>
      <td>${esc(m.name)}</td>
      <td>${esc(m.version)}</td>
      <td>${esc(m.type)}</td>
      <td>${esc(m.privileges?.mode || (m.privileges?.required ? 'privileged' : 'unprivileged'))}</td>
      <td class="mono">${esc(m.entrypoint)}</td>
    </tr>
  `).join('') || `<tr><td colspan="6" class="muted">No modules found.</td></tr>`;
}

function renderAudit() {
  $('#audit-table tbody').innerHTML = state.audit.slice().reverse().map(e => `
    <tr>
      <td class="mono">${esc(fmtTs(e.ts_ms))}</td>
      <td>${esc(e.profile || '-')}</td>
      <td class="mono">${esc(e.module_id)}</td>
      <td class="${statusClass(e.status)}">${esc(e.status)}</td>
      <td>${esc(e.duration_ms)} ms</td>
      <td>${esc(e.findings)}</td>
      <td>${esc(e.errors)}</td>
    </tr>
  `).join('') || `<tr><td colspan="7" class="muted">No audit events.</td></tr>`;
}

async function loadProfiles() {
  const data = await api('/api/profiles');
  state.profiles = data.profiles || [];
  const sel = $('#profile-select');
  sel.innerHTML = state.profiles.map(p => `<option value="${esc(p.name)}">${esc(p.name)}</option>`).join('')
    || '<option value="desktop-baseline">desktop-baseline</option>';
}

async function loadModules() {
  const data = await api('/api/modules');
  state.modules = data.modules || [];
  renderModules();
}

async function loadLatest() {
  const data = await api('/api/scans/latest');
  state.report = data.report;
  renderSummary();
  renderFindings();
}

async function loadAudit() {
  const data = await api('/api/audit-log?limit=200');
  state.audit = data.events || [];
  renderAudit();
}

async function loadHistory() {
  const data = await api('/api/scans');
  state.scans = data.scans || [];
  const sel = $('#history-select');
  const current = sel.value || 'latest';
  sel.innerHTML = '<option value="latest">latest</option>' + state.scans.map(s => {
    const label = `${s.id} — ${s.profile || '?'} (${s.summary?.findings_total ?? 0} findings)`;
    return `<option value="${esc(s.id)}">${esc(label)}</option>`;
  }).join('');

  const errEl = $('#module-errors');
  if (errEl) {
    const lines = [];
    (report.modules || []).forEach(m => {
      (m.errors || []).forEach(e => lines.push(`[${m.module_id}] ${e.code}: ${e.message}${e.path ? ' ('+e.path+')' : ''}${m.incomplete ? ' [incomplete]' : ''}`));
    });
    errEl.textContent = lines.length ? lines.join('\n') : 'No module errors.';
  }
  if ([...sel.options].some(o => o.value === current)) sel.value = current;

  const oldSel = $('#diff-old');
  const newSel = $('#diff-new');
  if (oldSel && newSel) {
    const opts = state.scans.map(s => `<option value="${esc(s.id)}">${esc(s.id)} — ${esc(s.profile || '?')}</option>`).join('');
    const o = oldSel.value; const n = newSel.value;
    oldSel.innerHTML = '<option value="">old...</option>' + opts;
    newSel.innerHTML = '<option value="">new...</option>' + opts;
    if ([...oldSel.options].some(x => x.value === o)) oldSel.value = o;
    if ([...newSel.options].some(x => x.value === n)) newSel.value = n;
    if (!newSel.value && state.scans[0]) newSel.value = state.scans[0].id;
    if (!oldSel.value && state.scans[1]) oldSel.value = state.scans[1].id;
  }
}

async function runScan() {
  setRunningUi(true);
  startPolling();
  try {
    const profile = $('#profile-select').value;
    const data = await api('/api/scans', { method: 'POST', body: JSON.stringify({ profile }) });
    if (data.running) {
      toast('Scan already running');
      return;
    }
    state.report = data.report;
    renderSummary();
    renderFindings();
    await Promise.all([loadAudit(), loadHistory()]);
    if (data.id) $('#history-select').value = data.id;
    toast('Scan completed');
  } catch (e) {
    toast(`Scan failed: ${e.message}`);
  } finally {
    stopPolling();
    setRunningUi(false);
  }
}

async function loadSelectedScan() {
  const id = $('#history-select').value;
  if (!id || id === 'latest') {
    await loadLatest();
    return;
  }
  const data = await api(`/api/scans/${encodeURIComponent(id)}`);
  state.report = data.report;
  renderSummary();
  renderFindings();
}

function currentScanId() {
  const sel = document.querySelector('#history-select');
  const id = sel ? sel.value : 'latest';
  return (!id || id === 'latest') ? null : id;
}

async function loadPlan() {
  const out = document.querySelector('#fix-output');
  if (out) out.textContent = 'Loading plan...';
  try {
    const id = currentScanId();
    const q = id ? ('?id=' + encodeURIComponent(id)) : '';
    const data = await api('/api/plan' + q);
    const p = data.plan;
    if (!p) { out.textContent = data.error || 'No plan'; return; }
    const lines = [];
    lines.push('Fix plan for scan ' + p.scan_id + ' (' + p.profile + ')');
    lines.push('Findings: ' + p.total_findings + ' | Actionable: ' + p.actionable);
    (p.items || []).forEach((it, i) => {
      lines.push('');
      lines.push((i+1) + '. [' + it.severity + '] ' + it.module_id + ' ' + it.finding_id + ' - ' + it.title);
      lines.push('   supported=' + it.supported + ' kind=' + it.kind + ' requires_root=' + it.requires_root);
      if (it.dry_run) lines.push('   dry_run: ' + it.dry_run);
      if (it.apply) lines.push('   apply: ' + it.apply);
      if (it.risk) lines.push('   risk: ' + it.risk);
    });
    out.textContent = lines.join('\n');
  } catch (e) { out.textContent = 'Plan failed: ' + e.message; }
}

async function runFix(apply) {
  const out = document.querySelector('#fix-output');
  const onlyRaw = document.querySelector('#fix-only')?.value || '';
  const only = onlyRaw.split(',').map(s => s.trim()).filter(Boolean);
  const verify = !!document.querySelector('#fix-verify')?.checked;
  if (apply) {
    // preview plan for confirmation
    let preview = 'Apply selected remediations? This may change the system.';
    try {
      const id = currentScanId();
      const q = id ? ('?id=' + encodeURIComponent(id)) : '';
      const planData = await api('/api/plan' + q);
      const items = (planData.plan?.items || []).filter(it => it.supported && it.apply);
      const filtered = only.length ? items.filter(it => {
        const k1 = (it.finding_id||'').toLowerCase();
        const k2 = ((it.module_id||'')+':' + (it.finding_id||'')).toLowerCase();
        const k3 = (it.module_id||'').toLowerCase();
        return only.some(o => { o=o.toLowerCase(); return o===k1||o===k2||o===k3; });
      }) : items;
      const cmds = filtered.slice(0,5).map(it => '- ' + it.module_id + ':' + it.finding_id + ' => ' + it.apply);
      preview = 'Apply ' + filtered.length + ' supported action(s)?\n\n' + (cmds.join('\n') || '(no supported apply commands for selection)') + (filtered.length>5 ? '\n...':'') + '\n\nDry-run is recommended first.';
    } catch (_) {}
    const ok = window.confirm(preview);
    if (!ok) return;
  }
  if (out) out.textContent = apply ? 'Applying fixes...' : 'Running dry-run...';
  try {
    const body = { id: currentScanId(), only, apply, yes: apply, verify };
    const data = await api('/api/fix', { method: 'POST', body: JSON.stringify(body) });
    if (data.error) { out.textContent = data.error; return; }
    const r = data.fix;
    const lines = [];
    lines.push('Fix report (' + r.mode + ', scan=' + r.scan_id + ')');
    lines.push('Summary: total=' + r.summary.total + ' attempted=' + r.summary.attempted + ' succeeded=' + r.summary.succeeded + ' failed=' + r.summary.failed + ' skipped=' + r.summary.skipped);
    (r.results || []).forEach(x => {
      lines.push('');
      lines.push('[' + x.status + '] ' + x.module_id + ' ' + x.finding_id + ' - ' + x.title);
      if (x.command) lines.push('  cmd: ' + x.command);
      if (x.message) lines.push('  note: ' + x.message);
      if (x.exit_code !== null && x.exit_code !== undefined) lines.push('  exit: ' + x.exit_code);
      if (x.output) lines.push('  output: ' + x.output);
    });
    if (data.verify_diff) {
      const d = data.verify_diff;
      lines.push('', '=== Post-fix verification ===');
      lines.push('Diff: ' + d.old_scan_id + ' -> ' + d.new_scan_id);
      lines.push('Summary: new=' + d.summary.new + ' resolved=' + d.summary.resolved + ' changed=' + d.summary.changed + ' unchanged=' + d.summary.unchanged);
      (d.resolved_findings||[]).forEach(f => lines.push('  - ['+f.severity+'] '+f.module_id+' '+f.id+': '+f.title));
      (d.new_findings||[]).forEach(f => lines.push('  + ['+f.severity+'] '+f.module_id+' '+f.id+': '+f.title));
    }
    out.textContent = lines.join('\n');
    if (data.verified_report) { await loadHistory(); await loadLatest(); }
  } catch (e) { out.textContent = 'Fix failed: ' + e.message; }
}

async function runDiff() {
  const oldId = document.querySelector('#diff-old')?.value;
  const newId = document.querySelector('#diff-new')?.value;
  const out = document.querySelector('#diff-output');
  if (!oldId || !newId) { if (out) out.textContent = 'Select old and new scan IDs.'; return; }
  if (oldId === newId) { if (out) out.textContent = 'Old and new scan IDs are the same.'; return; }
  if (out) out.textContent = 'Comparing...';
  try {
    const data = await api('/api/diff?old=' + encodeURIComponent(oldId) + '&new=' + encodeURIComponent(newId));
    const d = data.diff;
    if (!d) { out.textContent = data.error || 'Diff failed'; return; }
    const lines = [];
    lines.push('Diff: ' + d.old_scan_id + ' -> ' + d.new_scan_id);
    lines.push('Summary: new=' + d.summary.new + ' resolved=' + d.summary.resolved + ' changed=' + d.summary.changed + ' unchanged=' + d.summary.unchanged);
    if (d.new_findings?.length) { lines.push('', 'New findings:'); d.new_findings.forEach(f => lines.push('  + [' + f.severity + '] ' + f.module_id + ' ' + f.id + ': ' + f.title)); }
    if (d.resolved_findings?.length) { lines.push('', 'Resolved findings:'); d.resolved_findings.forEach(f => lines.push('  - [' + f.severity + '] ' + f.module_id + ' ' + f.id + ': ' + f.title)); }
    if (d.changed_findings?.length) { lines.push('', 'Changed findings:'); d.changed_findings.forEach(f => lines.push('  * ' + f.module_id + ' ' + f.id + ': ' + f.title + ' (' + f.old_severity + ' -> ' + f.new_severity + ')')); }
    if (!d.new_findings?.length && !d.resolved_findings?.length && !d.changed_findings?.length) lines.push('', 'No changes.');
    out.textContent = lines.join('\n');
  } catch (e) {
    if (out) out.textContent = 'Diff failed: ' + e.message;
  }
}

async function init() {
  $$('.nav-item').forEach(b => b.addEventListener('click', () => setView(b.dataset.view)));
  $('#run-scan').addEventListener('click', runScan);
  $('#export-json').addEventListener('click', () => {
    const sel = $('#history-select');
    const id = sel ? sel.value : 'latest';
    const url = (!id || id === 'latest') ? '/api/scans/latest' : ('/api/scans/' + encodeURIComponent(id));
    window.open(url, '_blank');
  });
  $('#export-html').addEventListener('click', () => {
    const sel = $('#history-select');
    const id = sel ? sel.value : 'latest';
    const url = (!id || id === 'latest') ? '/api/scans/latest/html' : ('/api/scans/' + encodeURIComponent(id) + '/html');
    window.open(url, '_blank');
  });
  $('#finding-search').addEventListener('input', renderFindings);
  $('#severity-filter').addEventListener('change', renderFindings);
  $('#history-select').addEventListener('change', () => loadSelectedScan().catch(e => toast(e.message)));
  const diffBtn = $('#run-diff');
  if (diffBtn) diffBtn.addEventListener('click', runDiff);
  const planBtn = $('#btn-plan'); if (planBtn) planBtn.addEventListener('click', () => loadPlan().catch(e=>toast(e.message)));
  const dryBtn = $('#btn-dryrun'); if (dryBtn) dryBtn.addEventListener('click', () => runFix(false).catch(e=>toast(e.message)));
  const applyBtn = $('#btn-apply'); if (applyBtn) applyBtn.addEventListener('click', () => runFix(true).catch(e=>toast(e.message)));
  const useFindingBtn = $('#btn-use-finding');
  if (useFindingBtn) useFindingBtn.addEventListener('click', () => {
    const sel = state.selectedFinding;
    if (!sel) { toast('Select a finding first'); return; }
    const v = sel.module + ':' + (sel.finding?.id || '');
    const input = $('#fix-only');
    if (input) input.value = v;
    setView('dashboard');
    toast('Fix filter set: ' + v);
  });

  try {
    await api('/api/health');
    const s = await api('/api/scans/status');
    setRunningUi(!!s.running, s);
    if (s.running) startPolling();
  } catch {
    $('#api-status').textContent = 'offline';
    $('#api-status').style.color = 'var(--err)';
  }

  await Promise.all([loadProfiles(), loadModules(), loadLatest(), loadAudit(), loadHistory()]);
  renderSummary();
  renderFindings();
}

init().catch(e => toast(e.message));
