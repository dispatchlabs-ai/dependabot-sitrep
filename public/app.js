/* Browser client for the local Node server. Credentials remain managed by gh. */
import { normalizeOwnerScope, scopeRepositories } from './owner-scope.js';
import { compareFindingPriority, findingCounts, knownCount, openFindings, severities, sourceCounts, sources } from './security-findings.js';

(() => {
  'use strict';
  const $ = selector => document.querySelector(selector);
  const $$ = selector => [...document.querySelectorAll(selector)];
  const esc = value => String(value ?? '').replace(/[&<>"']/g, char => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[char]));
  const icon = (name, cls = '') => `<svg class="${cls}" aria-hidden="true"><use href="#i-${name}"/></svg>`;
  const defaults = { org: 'all', source: 'all', query: '', status: 'all', severity: 'all', hasAlerts: 'all', archived: 'all', sort: 'priority', sortDirection: 'desc', attention: false, canEnable: false };
  const state = { view: 'repositories', sidebarCollapsed: false, filters: { ...defaults }, snapshot: null, connected: false, scanning: false, activeRepo: null, pendingEnable: null, pendingTarget: 'alerts', enabling: false, requesting: false, error: null };
  const mobileQuery = window.matchMedia('(max-width: 700px)');
  let mobileNavigationOpen = false;
  let repositories = [], csrfToken, snapshotKey = '', ownerKey = '', rowsKey = '', drawerKey = '', pollTimer, toastTimer, loading = false, savedOwnerScope = null, scopeAccount = '';
  try {
    const saved = JSON.parse(localStorage.getItem('sitrep-preferences') || 'null');
    if (['repositories', 'coverage'].includes(saved?.view)) state.view = saved.view;
    state.sidebarCollapsed = saved?.sidebarCollapsed === true;
    savedOwnerScope = saved?.ownerScope;
  } catch { /* Storage is optional. */ }
  const total = (repo, source = 'dependabot') => sourceCounts(repo, source)?.total ?? null;
  const pendingCodeql = repo => ['queued', 'scanning'].includes(repo.codeql.state);
  const codeqlCaption = repo => total(repo, 'codeql') !== null ? `${total(repo, 'codeql')} open` : pendingCodeql(repo) ? 'Pending' : 'Unavailable';
  const status = repo => repo.enabled === true ? 'enabled' : repo.enabled === false ? 'disabled' : 'unknown';
  const eligible = repo => Boolean(repo?.canEnable && repo.admin && !repo.archived && repo.enabled === false && state.connected && !state.scanning && !state.enabling && !state.requesting);
  const eligibleSecurity = repo => Boolean(repo?.admin && !repo.archived && repo.enabled === true && repo.securityUpdatesEnabled !== true && state.connected && !state.scanning && !state.enabling && !state.requesting);
  const eligibleTarget = repo => state.pendingTarget === 'security-updates' ? eligibleSecurity(repo) : eligible(repo);
  const securityStatus = repo => repo.securityUpdatesEnabled === true ? (repo.securityUpdatesPaused === true ? 'Paused' : repo.securityUpdatesPaused === false ? 'Enabled' : 'Enabled · pause status unknown') : repo.securityUpdatesEnabled === false ? 'Disabled' : 'Unknown';
  const needsAttention = repo => !repo.archived && (repo.enabled !== true || !repo.countsReadable || total(repo) > 0 || total(repo, 'codeql') > 0 || (repo.admin && repo.securityUpdatesEnabled !== true) || repo.securityUpdatesPaused === true);
  const login = () => state.snapshot?.session.login;
  const owners = () => [...new Set(repositories.map(repo => repo.owner))].sort((a, b) => a.localeCompare(b));
  const organizations = () => [...new Set(repositories.filter(repo => repo.ownerType === 'Organization').map(repo => repo.owner))];
  const time = value => value && Number.isFinite(Date.parse(value)) ? new Date(value).toLocaleString([], { month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit' }) : 'Not yet checked';
  const languageClass = value => String(value || '').toLowerCase().replace(/[^a-z0-9-]/g, '');
  function link(url, host, label, cls = 'advisory-link') {
    try { const parsed = new URL(url); if (parsed.protocol === 'https:' && parsed.hostname === host && !parsed.username && !parsed.password && !parsed.port) return `<a class="${cls}" href="${esc(parsed.href)}" target="_blank" rel="noopener noreferrer">${esc(label)} ${icon('external')}</a>`; } catch { /* Missing links stay absent. */ }
    return '';
  }
  function ownerScope() {
    return scopeRepositories(repositories, state.filters.org, login());
  }
  function scopeLabel() {
    const scope = state.filters.org;
    if (!Array.isArray(scope)) return ({ all: 'All owners', organizations: 'All organizations', personal: 'Personal repositories' })[scope];
    if (!scope.length) return 'No owners selected';
    if (scope.length === 1) return scope[0];
    return `${scope.length} ${scope.every(owner => organizations().includes(owner)) ? 'organizations' : 'owners'} selected`;
  }
  function closeOwnerPicker() {
    $('#owner-picker').open = false;
    $('#owner-picker summary').focus();
  }
  function searchOwners() {
    const query = $('#owner-search').value.trim().toLowerCase();
    $$('.owner-option').forEach(option => { option.hidden = !option.querySelector('input').dataset.owner.toLowerCase().includes(query); });
    $$('.owner-option-group').forEach(group => { group.hidden = ![...group.querySelectorAll('.owner-option')].some(option => !option.hidden); });
    $('#owner-no-matches').hidden = $$('.owner-option').some(option => !option.hidden);
  }
  function summarize(repos) {
    return { total: repos.length, enabled: repos.filter(repo => repo.enabled === true).length, disabled: repos.filter(repo => repo.enabled === false).length, unknown: repos.filter(repo => repo.enabled === null).length, restricted: repos.filter(repo => repo.enabled === null || (repo.enabled === true && !repo.countsReadable)).length, attention: repos.filter(needsAttention).length };
  }
  function filterRepos() {
    const f = state.filters;
    return ownerScope().map(repo => ({ repo, findings: findingCounts([repo], f.source) })).filter(({ repo, findings }) => {
      const count = knownCount(findings);
      return `${repo.fullName} ${repo.language || ''}`.toLowerCase().includes(f.query.toLowerCase().trim())
        && (f.status === 'all' || status(repo) === f.status) && (f.severity === 'all' || findings.counts[f.severity] > 0)
        && (f.hasAlerts === 'all' || (f.hasAlerts === 'yes' ? count > 0 : f.hasAlerts === 'no' ? count === 0 : findings.partial))
        && (f.archived === 'all' || (f.archived === 'archived' ? repo.archived : !repo.archived)) && (!f.attention || needsAttention(repo)) && (!f.canEnable || repo.canEnable || (repo.admin && !repo.archived && repo.enabled === true && repo.securityUpdatesEnabled !== true));
    }).sort(({ repo: a, findings: aFindings }, { repo: b, findings: bFindings }) => {
      const byName = a.fullName.localeCompare(b.fullName);
      const direction = f.sortDirection === 'asc' ? 1 : -1;
      if (f.sort === 'name') return direction * byName;
      if (f.sort === 'priority') return compareFindingPriority(aFindings, bFindings, direction) || byName;
      let left, right;
      if (f.sort === 'language') {
        left = a.language || null; right = b.language || null;
      } else if (f.sort === 'status') {
        const order = { enabled: 0, disabled: 1 };
        left = order[status(a)] ?? null; right = order[status(b)] ?? null;
      } else {
        const key = f.sort === 'alerts' ? 'total' : f.sort;
        left = knownCount(aFindings, key);
        right = knownCount(bFindings, key);
      }
      // Missing values stay last in both directions; a successful zero remains sortable.
      if (left === null || right === null) return left === right ? byName : left === null ? 1 : -1;
      const difference = typeof left === 'string' ? left.localeCompare(right) : left - right;
      return direction * difference || byName;
    });
  }
  function badge(repo) { const value = status(repo); return `<span class="status-badge ${value}"><span class="status-dot"></span>${value[0].toUpperCase() + value.slice(1)}</span>`; }
  function coverageBar(stats) { return `<div class="coverage-track" role="img" aria-label="${stats.enabled} enabled, ${stats.disabled} disabled, ${stats.unknown} unknown, of ${stats.total} repositories">${['enabled', 'disabled', 'unknown'].map(value => stats[value] ? `<span class="coverage-segment ${value}" data-weight="${stats[value]}"></span>` : '').join('')}</div>`; }
  function renderMetrics() {
    const repos = ownerScope();
    const stats = summarize(repos), findings = findingCounts(repos);
    const scopeNote = state.filters.org === 'all' ? `${organizations().length} organizations · ${repositories.filter(repo => repo.owner === login()).length} personal repos` : scopeLabel();
    const unrated = findings.counts.total - severities.reduce((sum, severity) => sum + findings.counts[severity], 0);
    const sourceTotals = Object.entries(sources).map(([source, label]) => `<span>${icon(source === 'codeql' ? 'code' : 'package')}${label} <strong>${findings.totals[source] ?? '—'}</strong></span>`).join('');
    $('#metrics-grid').innerHTML = `
      <article class="metric-card" data-od-id="metric-repositories"><div class="metric-label">Visible repositories${icon('repo')}</div><div class="metric-value">${stats.total.toString().padStart(2, '0')}</div><div class="metric-note">${esc(scopeNote)}</div></article>
      <article class="metric-card findings-metric" data-od-id="metric-open-alerts"><div class="metric-label">Open security findings ${findings.partial ? '<span class="metric-tag" title="Some repositories are missing data from one or both sources">PARTIAL</span>' : icon('shield')}</div><div class="metric-inline"><div class="metric-value">${knownCount(findings) ?? '—'}</div><span class="metric-side-note">${findings.partial ? 'from available reads' : 'in review scope'}</span></div><div class="metric-source-totals">${sourceTotals}</div><div class="severity-legend">${severities.map(severity => `<span class="severity-item"><span class="severity-dot ${severity}"></span><strong>${knownCount(findings, severity) ?? '—'}</strong><span>${severity === 'medium' ? 'Med' : severity[0].toUpperCase() + severity.slice(1)}</span></span>`).join('')}${unrated ? `<span class="severity-item"><strong>${unrated}</strong> Unrated</span>` : ''}</div></article>
      <article class="metric-card" data-od-id="metric-coverage"><div class="metric-label">Dependabot coverage${icon('shield')}</div><div class="metric-inline"><div class="metric-value">${stats.enabled}<span class="metric-denominator">/ ${stats.total}</span></div><span class="metric-side-note">repositories</span></div>${coverageBar(stats)}<div class="metric-note">${stats.disabled} disabled · ${stats.unknown} unknown</div></article>
      <article class="metric-card attention-metric" data-od-id="metric-attention"><div class="metric-label">Needs attention${icon('alert')}</div><div class="metric-value">${stats.attention.toString().padStart(2, '0')}<span class="metric-unit">repos</span></div><button class="metric-link" id="show-attention">Review active repositories ${icon('arrow')}</button></article>`;
    const warnings = state.snapshot?.warnings || [];
    $('#access-notice').hidden = stats.restricted === 0 && !warnings.length;
    $('#access-notice-copy').textContent = [stats.restricted ? `${stats.restricted} of ${stats.total} repositories in this scope have unknown settings or unreadable alert counts. Missing counts are excluded from totals.` : '', ...warnings].filter(Boolean).join(' ');
  }
  function rowMarkup({ repo, findings }) {
    const dependabotCount = total(repo);
    const cells = severities.map(severity => {
      const count = knownCount(findings, severity);
      const label = count === null ? `${severity} count unavailable` : `${count} known ${severity} findings`;
      return { severity, count, label };
    });
    const mobileCounts = !findings.readable ? '<span class="counts-unavailable">Finding counts unavailable</span>' : cells.map(({ severity, count, label }) => `<span aria-label="${label}"><span class="severity-dot ${severity}"></span><b>${count ?? '—'}</b><span class="sr-only"> ${severity} findings</span></span>`).join('');
    const action = eligible(repo) ? `<button class="row-action enable-action" data-enable="${esc(repo.id)}">${icon('shield')}Enable</button>` : eligibleSecurity(repo) ? `<button class="row-action enable-action" data-enable-security="${esc(repo.id)}">${icon('shield')}Enable security PRs</button>` : `<button class="row-action icon-button" data-open="${esc(repo.id)}" aria-label="View ${esc(repo.name)} details">${icon('chevron')}</button>`;
    return `<tr class="repo-row ${repo.archived ? 'archived-row' : ''}" data-repo="${esc(repo.id)}"><td class="repository-cell"><div class="repo-cell">${icon(repo.archived ? 'package' : 'repo')}<div class="repo-name"><button class="repo-open" data-open="${esc(repo.id)}"><span class="owner">${esc(repo.owner)}</span><strong>${esc(repo.name)}</strong></button><div class="repo-meta">${repo.private ? icon('lock') : ''}<span>${repo.private ? 'Private' : 'Public'}</span>${repo.archived ? '<span class="archived-label">Archived</span>' : ''}</div></div></div><div class="mobile-counts">${mobileCounts}</div></td><td class="language-cell"><span class="language-dot lang-${languageClass(repo.language)}"></span>${esc(repo.language || '—')}</td><td class="status-cell"><div class="row-source">${icon('package')}<span>Dependabot</span>${badge(repo)}${dependabotCount !== null ? `<span>${dependabotCount} open</span>` : ''}</div><div class="row-source">${icon('code')}<span>CodeQL</span><span class="codeql-status${total(repo, 'codeql') > 0 ? ' has-findings' : ''}">${codeqlCaption(repo)}</span></div><span class="status-caption">Security PRs: ${securityStatus(repo)}</span></td>${cells.map(({severity, count, label}) => `<td class="counts-cell"><span class="severity-count ${count === null ? 'unavailable' : count ? severity : 'zero'}" aria-label="${label}">${count ?? '—'}</span></td>`).join('')}<td class="actions-cell">${action}</td></tr>`;
  }
  function renderRows() {
    const repos = filterRepos(), key = JSON.stringify([repos, state.scanning, state.enabling, state.requesting]);
    if (key !== rowsKey) {
      const focused = document.activeElement?.closest('#repo-rows button');
      const focusAction = focused?.dataset.open ? ['open', focused.dataset.open] : focused?.dataset.enable ? ['enable', focused.dataset.enable] : focused?.dataset.enableSecurity ? ['enableSecurity', focused.dataset.enableSecurity] : null;
      $('#repo-rows').innerHTML = repos.map(rowMarkup).join('');
      if (focusAction) [...$('#repo-rows').querySelectorAll('button')].find(button => button.dataset[focusAction[0]] === focusAction[1])?.focus({ preventScroll: true });
      rowsKey = key;
    }
    $('#no-results').hidden = repos.length !== 0; $('.repo-table').hidden = repos.length === 0;
    $('#no-results h3').textContent = !repositories.length && state.scanning ? 'Discovering your repositories…' : !repositories.length ? 'No repositories returned.' : 'No repositories match.';
    $('#no-results p').textContent = !repositories.length ? 'Repository visibility depends on your active GitHub CLI credentials, organization access, and SSO authorization.' : 'Try a different search or clear your filters.';
    $('#section-count').textContent = repos.length;
    $('#result-summary').textContent = `Showing ${repos.length} of ${ownerScope().length} repositories in ${state.filters.org === 'all' ? 'all owners' : 'this owner scope'} · ${repositories.length} discovered overall`;
    const f = state.filters, labels = { org: scopeLabel(), query: `Search: ${f.query}`, status: `Dependabot: ${f.status}`, severity: `Severity: ${f.severity}`, hasAlerts: f.hasAlerts === 'yes' ? 'Has open findings' : f.hasAlerts === 'no' ? 'Verified zero findings' : 'Incomplete counts', archived: f.archived === 'active' ? 'Active only' : 'Archived only', attention: 'Needs attention', canEnable: 'Can enable' };
    const keys = Object.keys(f).filter(k => !['sort', 'sortDirection', 'source'].includes(k) && f[k] !== defaults[k]);
    $('#active-filters').hidden = !keys.length;
    $('#active-filters').innerHTML = keys.map(k => `<button class="filter-chip" data-clear="${k}" aria-label="Remove ${esc(labels[k])} filter">${esc(labels[k])}${icon('close')}</button>`).join('') + (keys.length ? '<button class="text-button" data-action="clear-filters">Clear all</button>' : '');
    const extra = ['severity', 'hasAlerts', 'archived', 'attention', 'canEnable'].filter(k => f[k] !== defaults[k]).length;
    $('#extra-filter-count').hidden = !extra; $('#extra-filter-count').textContent = extra;
  }
  function renderOwners() {
    const selected = Array.isArray(state.filters.org) ? state.filters.org : [];
    const availableOwners = [...new Set([...owners(), ...selected])].sort((a, b) => a.localeCompare(b));
    const key = JSON.stringify([availableOwners, repositories.map(repo => [repo.owner, repo.ownerType]), login()]);
    if (key === ownerKey) return; ownerKey = key;
    const count = owner => repositories.filter(repo => repo.owner === owner).length;
    const orgs = organizations();
    const groups = [
      ['Organizations', availableOwners.filter(owner => orgs.includes(owner))],
      ['Personal repositories', availableOwners.filter(owner => owner === login())],
      ['Other owners', availableOwners.filter(owner => !orgs.includes(owner) && owner !== login())],
    ];
    const focusedOwner = document.activeElement?.dataset.owner;
    $('#owner-options').innerHTML = groups.filter(([, items]) => items.length).map(([label, items]) => `<div class="owner-option-group"><p class="owner-group-label">${label}</p>${items.map(owner => `<label class="owner-option"><input type="checkbox" data-owner="${esc(owner)}"><span class="owner-option-name">${esc(owner)}</span><span class="owner-option-count">${count(owner)}</span></label>`).join('')}</div>`).join('');
    if (focusedOwner) $$('#owner-options input').find(input => input.dataset.owner === focusedOwner)?.focus({ preventScroll: true });
    searchOwners();
    $('#owner-navigation').innerHTML = `<span class="section-label">OWNERS <span>${owners().length}</span></span><button class="nav-item org-item" data-org="all">${icon('org')}<span>All owners</span><span class="nav-count">${repositories.length}</span></button>${owners().filter(owner => owner !== login()).map(owner => `<button class="nav-item org-item" data-org="${esc(owner)}"><span class="org-avatar">${esc(owner[0].toUpperCase())}</span><span>${esc(owner)}</span><span class="nav-count">${count(owner)}</span></button>`).join('')}<div class="personal-divider"></div><button class="nav-item org-item" data-org="personal">${icon('user')}<span>Personal repositories</span><span class="nav-count">${count(login())}</span></button>`;
    $('#nav-repo-count').textContent = repositories.length;
  }
  function renderCoverage() {
    const groups = [...new Set(ownerScope().map(repo => repo.owner))].sort((a, b) => a.localeCompare(b));
    $('#coverage-view').innerHTML = `<div class="section-heading"><div><h2>Dependabot coverage by owner</h2></div><span class="table-hint">Within the selected owner scope</span></div><div class="coverage-list">${groups.map(owner => {
      const stats = summarize(repositories.filter(repo => repo.owner === owner));
      return `<article class="coverage-row"><div class="coverage-org"><span class="org-avatar">${esc(owner[0].toUpperCase())}</span><div><strong>${esc(owner)}</strong><small>${stats.total} repositories${owner === login() ? ' · personal' : ''}</small></div></div><div class="coverage-bar">${coverageBar(stats)}</div><div class="coverage-numbers"><strong>${stats.enabled}<span> / ${stats.total}</span></strong><button class="text-button" data-owner-review="${esc(owner)}">Review ${icon('arrow')}</button></div></article>`;
    }).join('')}</div><div class="coverage-legend"><span><i></i>Enabled</span><span class="disabled"><i></i>Disabled</span><span class="unknown"><i></i>Unknown</span></div><div class="coverage-explainer"><div><h3>Alert permissions</h3><p>Repository settings confirm whether alerts are enabled. Reading alert details requires separate permission. Unavailable settings remain unknown; missing alert counts are excluded from totals.</p></div><div><h3>Repository access</h3><p>Organization SSO and token restrictions can limit visible repositories. Archived repositories remain in coverage totals.</p></div></div>`;
  }
  function syncControls() {
    const ids = { query: ['repo-search'], status: ['status-filter', 'mobile-status-filter'], severity: ['severity-filter'], hasAlerts: ['alerts-filter'], archived: ['archive-filter'], sort: ['sort-filter'], sortDirection: ['sort-direction'] };
    $$('[data-source]').forEach(button => button.setAttribute('aria-pressed', String(button.dataset.source === state.filters.source)));
    $('#finding-source-note').textContent = state.filters.source === 'all' ? 'Counts and severity filters include both sources.' : `Counts and severity filters show ${sources[state.filters.source]} only.`;
    Object.entries(ids).forEach(([key, items]) => items.forEach(id => { if ($(`#${id}`).value !== state.filters[key]) $(`#${id}`).value = state.filters[key]; }));
    $('#attention-filter').checked = state.filters.attention; $('#can-enable-filter').checked = state.filters.canEnable;
    const selected = new Set(ownerScope().map(repo => repo.owner));
    if (Array.isArray(state.filters.org)) state.filters.org.forEach(owner => selected.add(owner));
    $$('#owner-options input').forEach(input => { input.checked = selected.has(input.dataset.owner); });
    $('#owner-picker-label').textContent = scopeLabel();
    $('#owner-picker summary').setAttribute('aria-label', `Choose organizations to review: ${scopeLabel()}`);
    $('#owner-picker summary').title = Array.isArray(state.filters.org) ? state.filters.org.join(', ') || 'No owners selected' : scopeLabel();
    $('#scope-summary').textContent = `${ownerScope().length} of ${repositories.length} repositories in review`;
    $('#owner-selection-summary').textContent = `${selected.size} owners selected`;
    $$('.org-item').forEach(item => {
      const scope = state.filters.org;
      const active = Array.isArray(scope) ? (item.dataset.org === 'personal' ? selected.has(login()) : selected.has(item.dataset.org)) : item.dataset.org === scope;
      item.classList.toggle('active', active); item.setAttribute('aria-pressed', String(active));
    });
    $$('[data-sort]').forEach(button => {
      const active = button.dataset.sort === state.filters.sort;
      if (active) button.closest('th').setAttribute('aria-sort', state.filters.sortDirection === 'asc' ? 'ascending' : 'descending');
      else button.closest('th').removeAttribute('aria-sort');
      button.querySelector('.sort-indicator').textContent = active ? state.filters.sortDirection === 'asc' ? '↑' : '↓' : '↕';
      const nextDirection = active ? state.filters.sortDirection === 'asc' ? 'descending' : 'ascending' : ['name', 'language', 'status'].includes(button.dataset.sort) ? 'ascending' : 'descending';
      const label = button.dataset.sort === 'alerts' ? 'open finding count' : button.textContent.replace(/[↑↓↕]/g, '').trim();
      button.title = `Sort by ${label}, ${nextDirection}`;
    });
  }
  function renderStatus() {
    const scan = state.snapshot?.scan, error = state.error || (['paused', 'error'].includes(scan?.status) ? scan.error : null);
    $('#operation-notice').hidden = !error; $('#operation-message').textContent = error ? `${error}${scan?.retryAt ? ` Try again after ${time(scan.retryAt)}.` : ''}` : '';
    $('#scan-notice').hidden = !state.scanning;
    $('#scan-message').textContent = ({ authentication: 'Checking GitHub CLI authentication…', repositories: 'Discovering repositories across owners…', enablement: 'Checking Dependabot enablement…', alerts: 'Reading Dependabot and CodeQL alerts…' })[scan?.phase] || 'Starting scan…';
    $('#scan-count').textContent = scan?.total ? `${scan.processed} / ${scan.total}` : 'Discovering…'; $('#scan-fill').style.width = scan?.total ? `${Math.round(scan.processed / scan.total * 100)}%` : '6%';
    $('#scan-time').textContent = scan?.completedAt ? `${state.snapshot?.demo ? 'Demo · ' : ''}${scan.status === 'complete' ? 'Last scan' : 'Scan stopped'} ${time(scan.completedAt)}` : 'No completed scan';
    $('#refresh-button').disabled = state.scanning || state.enabling || state.requesting || (scan?.status === 'paused' && Date.parse(scan.retryAt) > Date.now());
    $('#refresh-button').classList.toggle('is-scanning', state.scanning); $('#refresh-button span').textContent = state.scanning ? 'Scanning…' : state.requesting ? 'Starting…' : 'Refresh repos';
    $('#refresh-button').setAttribute('aria-label', state.scanning ? 'Repository scan in progress' : 'Refresh repositories');
    $('#reconnect-button').disabled = state.requesting || state.scanning || !csrfToken; $('#reconnect-button').innerHTML = `${icon('refresh', state.scanning ? 'spinning' : '')}${state.scanning ? 'Checking connection…' : 'Check connection'}`;
    $('#login-state h2').textContent = loading && !state.snapshot ? 'Connecting…' : 'Connect your GitHub CLI.';
    $('#login-error').textContent = scan?.phase === 'authentication' && scan.error ? scan.error : ''; $('#login-error').hidden = !$('#login-error').textContent;
  }
  function render() {
    const titles = { repositories: 'Repositories', coverage: 'Coverage' };
    $('#page-title').textContent = titles[state.view]; $('#breadcrumb-current').textContent = titles[state.view];
    $('#page-intro').textContent = state.view === 'coverage' ? 'Dependabot enablement across the repositories you can see.' : 'Dependency alerts and code findings in one view.';
    document.title = `${titles[state.view]} · Dependabot Sitrep`;
    $$('[data-view]').forEach(button => { if (!button.classList.contains('nav-item')) return; button.classList.toggle('active', button.dataset.view === state.view); if (button.dataset.view === state.view) button.setAttribute('aria-current', 'page'); else button.removeAttribute('aria-current'); });
    $('#login-state').hidden = state.connected; $('#connected-content').hidden = !state.connected; $('#refresh-button').hidden = !state.connected; $('#scan-time').hidden = !state.connected;
    $('#identity-button .identity-copy strong').textContent = login() || 'GitHub CLI'; $('#identity-button .identity-avatar').textContent = login() ? login().slice(0, 2).toUpperCase() : 'GH';
    $('#identity-status').textContent = state.snapshot?.demo ? 'Demo session' : state.connected ? 'Connected via gh' : 'Authentication required';
    $('[data-od-id="sample-data-badge"]').hidden = !state.snapshot?.demo; $('[data-od-id="dashboard-footer"]').hidden = !state.snapshot?.demo; $('#footer-version').textContent = state.snapshot?.demo ? 'Fictional demo data · changes are simulated' : '';
    $('#coverage-view').hidden = state.view !== 'coverage'; $('#repo-section').hidden = state.view === 'coverage';
    renderOwners(); renderMetrics(); renderRows(); renderCoverage(); syncControls(); renderStatus();
    $$('[data-weight]').forEach(segment => { segment.style.flexGrow = segment.dataset.weight; });
    if ($('#repo-drawer').open) { const repo = repositories.find(item => item.id === state.activeRepo); if (repo) renderDrawer(repo); else $('#repo-drawer').close(); }
    if ($('#enable-modal').open && $('#confirm-enable')) $('#confirm-enable').disabled = !$('#enable-ack')?.checked || !eligibleTarget(repositories.find(item => item.id === state.pendingEnable));
    savePreferences();
  }
  function savePreferences() {
    if (scopeAccount) savedOwnerScope = { account: scopeAccount, value: state.filters.org };
    try { localStorage.setItem('sitrep-preferences', JSON.stringify({ view: state.view, sidebarCollapsed: state.sidebarCollapsed, ownerScope: savedOwnerScope })); } catch { /* Storage is optional. */ }
  }
  function syncSidebar() {
    const mobile = mobileQuery.matches;
    const open = mobile ? mobileNavigationOpen : !state.sidebarCollapsed;
    $('.app-shell').classList.toggle('sidebar-collapsed', !mobile && state.sidebarCollapsed);
    $('#sidebar').classList.toggle('open', mobile && open);
    $('#sidebar').inert = !open;
    $('#sidebar-scrim').hidden = !mobile || !open;
    document.body.classList.toggle('nav-open', mobile && open);
    $('.workspace').inert = mobile && open;
    $('#menu-button').setAttribute('aria-expanded', String(open));
    $('#menu-button').setAttribute('aria-label', open ? 'Hide sidebar' : 'Show sidebar');
  }
  function closeNavigation() {
    const wasOpen = mobileNavigationOpen;
    mobileNavigationOpen = false;
    syncSidebar();
    if (wasOpen) $('#menu-button').focus();
  }
  function toggleNavigation() {
    if (mobileQuery.matches) mobileNavigationOpen = !mobileNavigationOpen;
    else state.sidebarCollapsed = !state.sidebarCollapsed;
    syncSidebar();
    savePreferences();
    if (mobileQuery.matches && mobileNavigationOpen) $('#sidebar .nav-item').focus();
  }
  function setView(view) { state.view = view; closeNavigation(); render(); }
  function showToast(message) { clearTimeout(toastTimer); $('#toast').innerHTML = `${icon('info')}<span>${esc(message)}</span>`; $('#toast').hidden = false; toastTimer = setTimeout(() => { $('#toast').hidden = true; }, 6500); }
  function alertCard(alert) {
    const severity = severities.includes(alert.severity) ? alert.severity : 'unknown';
    const codeql = alert.source === 'codeql';
    const location = alert.path ? `${alert.path}${Number.isSafeInteger(alert.line) && alert.line > 0 ? `:${alert.line}` : ''}` : 'Not provided';
    const fields = codeql
      ? `<div><dt>Location</dt><dd><code>${esc(location)}</code></dd></div><div><dt>Rule</dt><dd><code>${esc(alert.ruleId || 'Not provided')}</code></dd></div>`
      : `<div><dt>Vulnerable range</dt><dd><code>${esc(alert.vulnerableRange || 'Not provided')}</code></dd></div><div><dt>Fixed in</dt><dd><code>${esc(alert.patchedVersion || 'No patched version listed')}</code></dd></div><div class="full-width"><dt>Manifest</dt><dd><code>${esc(alert.manifest || 'Not provided')}</code></dd></div>`;
    return `<article class="alert-card"><div class="alert-heading"><span class="finding-source ${alert.source}">${icon(codeql ? 'code' : 'package')}${sources[alert.source]}</span><span class="severity-badge ${severity}">${severity === 'unknown' ? 'Unrated' : severity}</span></div><h3>${esc(alert.summary)}</h3>${codeql ? '' : `<p class="finding-package"><code>${esc(alert.package)}</code> · ${esc(alert.ecosystem)}</p>`}<dl class="alert-fields">${fields}</dl>${link(alert.url, state.snapshot.session.host, `View ${sources[alert.source]} alert #${alert.number}`)} ${link(alert.advisoryUrl, 'github.com', 'View advisory')}</article>`;
  }
  function drawerSources(repo) {
    const dependabotCount = total(repo);
    const pending = ['queued', 'scanning'].includes(repo.scanState);
    const dependabotHelp = dependabotCount !== null ? `Checked ${time(repo.checkedAt)}` : repo.enabled === false ? 'Enable alerts to check for vulnerable dependencies.' : pending ? 'Waiting for alert results.' : repo.error || 'Dependabot alert details could not be read.';
    const codeqlHelp = total(repo, 'codeql') !== null ? `Checked ${time(repo.codeql.checkedAt)}` : pendingCodeql(repo) ? 'Waiting for CodeQL results.' : repo.codeql.error;
    return `<div class="drawer-sources" aria-label="Security sources" role="group"><section><h3>${icon('package')}Dependabot ${badge(repo)}</h3><strong>${dependabotCount !== null ? `${dependabotCount} open` : repo.enabled === false ? 'Not checked' : pending ? 'Pending' : 'Unavailable'}</strong><p>${esc(dependabotHelp)}</p>${eligible(repo) ? `<button class="btn btn-secondary btn-small" data-enable="${esc(repo.id)}">Enable alerts</button>` : ''}</section><section><h3>${icon('code')}CodeQL</h3><strong>${codeqlCaption(repo)}</strong><p>${repo.defaultBranch ? `Branch: <code>${esc(repo.defaultBranch)}</code>` : 'Default branch'}</p><p>${esc(codeqlHelp)}</p></section></div>`;
  }
  function renderDrawer(repo) {
    const key = JSON.stringify([repo, state.scanning, state.enabling, state.requesting, state.snapshot.demo]); if (key === drawerKey) return; drawerKey = key;
    const scroll = $('#repo-drawer .drawer-body')?.scrollTop || 0, restoreCloseFocus = document.activeElement?.dataset.close === 'repo-drawer';
    const findings = openFindings(repo);
    const partial = total(repo) === null || total(repo, 'codeql') === null;
    const contents = findings.length ? `<section aria-labelledby="findings-title"><div class="findings-heading"><h3 id="findings-title">Open findings <span class="result-count">${findings.length}</span></h3><span>${partial ? 'Available only · ' : ''}Highest severity first</span></div>${findings.map(alertCard).join('')}</section>`
      : `<div class="empty-state"><div class="empty-icon">${icon(partial ? 'info' : 'shield')}</div><h3>${partial ? 'No findings to display' : 'No open findings returned'}</h3><p>${partial ? 'One or both sources could not be checked yet. Missing counts do not mean zero findings.' : 'Both alert sources were read successfully.'}</p></div>`;
    $('#repo-drawer').innerHTML = `<header class="drawer-head"><div class="drawer-kicker">REPOSITORY SECURITY ${state.snapshot.demo ? '<span class="sample-badge">Demo</span>' : ''}</div><button class="icon-button drawer-close" data-close="repo-drawer" aria-label="Close repository details">${icon('close')}</button><div class="drawer-owner">${esc(repo.owner)} /</div><h2 class="drawer-title" id="drawer-title">${esc(repo.name)}</h2><div class="drawer-meta"><span class="language-dot lang-${languageClass(repo.language)}"></span>${esc(repo.language || 'No language detected')}<span>·</span>${repo.private ? 'Private' : 'Public'}<span>·</span>${esc(repo.permission.toLowerCase())} access${repo.archived ? '<span class="archived-label">Archived</span>' : ''}</div></header><div class="drawer-body">${drawerSources(repo)}${contents}${securitySection(repo)}</div><footer class="drawer-footer"><span>Dependabot + CodeQL</span>${link(repo.url, state.snapshot.session.host, 'Open repository', 'btn btn-secondary btn-small')}</footer>`;
    $('#repo-drawer .drawer-body').scrollTop = scroll; if (restoreCloseFocus) $('#repo-drawer [data-close]').focus({ preventScroll: true });
  }
  function openRepo(id) { const repo = repositories.find(item => item.id === id); if (!repo) return; state.activeRepo = id; drawerKey = ''; renderDrawer(repo); if (!$('#repo-drawer').open) $('#repo-drawer').showModal(); $('#repo-drawer [data-close]').focus(); }
  function securitySection(repo) {
    const help = repo.archived ? 'Unarchive this repository in GitHub before changing its settings.' : repo.enabled !== true ? 'Enable Dependabot alerts first.' : !repo.admin ? 'Repository administrator access is required to read or change this setting.' : repo.securityUpdatesPaused ? 'GitHub has paused security updates. Review Dependabot in the repository to resume updates.' : 'Dependabot can open pull requests to fix vulnerable dependencies.';
    return `<section class="security-settings"><h3>Dependabot security PRs</h3><p><strong>${securityStatus(repo)}</strong> · ${help}</p>${repo.securityUpdatesError ? `<p class="permission-note">${esc(repo.securityUpdatesError)}</p>` : ''}${eligibleSecurity(repo) ? `<button class="btn btn-primary" data-enable-security="${esc(repo.id)}">Enable security PRs</button>` : ''}</section>`;
  }
  function openEnable(id, target = 'alerts') {
    state.pendingTarget = target;
    const repo = repositories.find(item => item.id === id); if (!eligibleTarget(repo)) { showToast('Enabling requires administrator access on an active, disabled repository after the scan completes.'); return; }
    state.pendingEnable = id;
    const security = target === 'security-updates', label = security ? 'security PRs' : 'alerts';
    $('#enable-modal').innerHTML = `<header class="modal-head"><h2 id="enable-title">Enable Dependabot ${label}?</h2><button class="icon-button" data-close="enable-modal" aria-label="Cancel enabling ${label}">${icon('close')}</button></header><div class="modal-body"><span class="eyebrow">ONE REPOSITORY${state.snapshot.demo ? ' · DEMO CHANGE' : ''}</span><p>Enable ${label} for this repository using your active GitHub CLI account:</p><div class="confirm-repo">${icon('repo')}<strong>${esc(repo.fullName)}</strong></div><ul class="scope-list">${security ? `<li>${icon('check')}<span>Enable <strong>Dependabot security updates</strong> to open PRs for vulnerable dependencies when fixes are available.</span></li><li>${icon('info')}<span>Scheduled version updates are configured separately with dependabot.yml.</span></li>` : `<li>${icon('check')}<span>Enable the <strong>dependency graph</strong> to identify dependencies.</span></li><li>${icon('check')}<span>Enable <strong>Dependabot alerts</strong> for vulnerable dependencies.</span></li>`}</ul><label class="checkbox-line"><input type="checkbox" id="enable-ack"><span>Enable ${security ? 'Dependabot security PRs' : 'dependency graph and Dependabot alerts'} for <strong>${esc(repo.fullName)}</strong>.</span></label>${state.snapshot.demo ? '<p class="sample-confirm-note">Demo mode: this action is simulated locally.</p>' : ''}<p id="enable-error" class="form-error" role="alert" hidden></p></div><footer class="modal-footer"><button class="btn btn-secondary" data-close="enable-modal">Cancel</button><button class="btn btn-primary" id="confirm-enable" disabled>${state.snapshot.demo ? 'Enable in demo' : `Enable ${label}`}</button></footer>`;
    $('#enable-modal').showModal(); $('#enable-modal [data-close]').focus();
  }
  async function confirmEnable() {
    const repo = repositories.find(item => item.id === state.pendingEnable); if (!eligibleTarget(repo) || !$('#enable-ack')?.checked) return;
    const security = state.pendingTarget === 'security-updates', label = security ? 'Security PRs' : 'Alerts';
    state.enabling = true; $('#confirm-enable').disabled = true; $('#confirm-enable').textContent = 'Enabling…'; $('#enable-modal').querySelectorAll('[data-close]').forEach(button => { button.disabled = true; });
    try { applySnapshot(await api(`/api/repositories/${encodeURIComponent(repo.id)}/${security ? 'enable-security-updates' : 'enable'}`, { confirm: repo.fullName })); $('#enable-modal').close(); state.pendingEnable = null; showToast(`${state.snapshot.demo ? 'Demo: ' : ''}${label} enabled for ${repo.fullName}.${security && repositories.find(item => item.id === repo.id)?.securityUpdatesPaused ? ' GitHub reports that updates are paused.' : ''}`); }
    catch (error) { $('#enable-error').textContent = `${error.message}${error.retryAt ? ` Try again after ${time(error.retryAt)}.` : ''}`; $('#enable-error').hidden = false; await loadState(); }
    finally { state.enabling = false; $('#enable-modal').querySelectorAll('[data-close]').forEach(button => { button.disabled = false; }); if ($('#confirm-enable')) $('#confirm-enable').textContent = state.snapshot?.demo ? 'Enable in demo' : `Enable ${label.toLowerCase()}`; render(); }
  }
  async function api(path, body) {
    let response;
    try { response = await fetch(path, body === undefined ? { cache: 'no-store' } : { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Sitrep-Token': csrfToken }, body: JSON.stringify(body) }); }
    catch { throw new Error('The local server could not be reached. Check the terminal running Sitrep and retry.'); }
    let result; try { result = await response.json(); } catch { throw new Error('The local server returned an unreadable response. Refresh to reconnect.'); }
    if (!response.ok) throw Object.assign(new Error(result.error || 'The request could not be completed.'), { kind: result.kind, retryAt: result.retryAt }); return result;
  }
  function applySnapshot(snapshot) {
    if (snapshot.csrfToken) csrfToken = snapshot.csrfToken;
    const nextKey = JSON.stringify(snapshot, (key, value) => key === 'csrfToken' ? undefined : value);
    if (nextKey === snapshotKey && !state.error) { renderStatus(); return; }
    const account = snapshot.session.login ? JSON.stringify([snapshot.demo, snapshot.session.host, snapshot.session.login]) : '';
    if (account !== scopeAccount) {
      state.filters.org = account && savedOwnerScope?.account === account ? normalizeOwnerScope(savedOwnerScope.value) : 'all';
      scopeAccount = account;
    }
    snapshotKey = nextKey; state.snapshot = snapshot; state.connected = Boolean(snapshot.session.connected); state.scanning = snapshot.scan.status === 'running'; state.error = null;
    repositories = snapshot.repositories.map(repo => ({ ...repo, enabled: repo.alertsEnabled, admin: repo.permission === 'ADMIN', countsReadable: repo.counts !== null && repo.scanState === 'complete' })); render();
  }
  function schedulePoll() { clearTimeout(pollTimer); pollTimer = setTimeout(async () => { await loadState(); schedulePoll(); }, state.scanning || state.enabling ? 1000 : 5000); }
  async function loadState() { if (loading) return; loading = true; try { applySnapshot(await api('/api/state')); } catch (error) { state.error = error.message; render(); } finally { loading = false; } }
  async function refresh() {
    if (state.scanning || state.enabling || state.requesting) return; state.requesting = true; state.error = null; render();
    try { if (!csrfToken) await loadState(); if (!csrfToken) throw new Error('Refresh the page to reconnect to the local server.'); applySnapshot(await api('/api/scan', {})); }
    catch (error) { state.error = `${error.message}${error.retryAt ? ` Try again after ${time(error.retryAt)}.` : ''}`; }
    finally { state.requesting = false; render(); schedulePoll(); }
  }
  function accessHelp() {
    const limited = ownerScope().filter(repo => repo.enabled === null || (repo.enabled === true && !repo.countsReadable));
    $('#connection-modal').innerHTML = `<header class="modal-head"><h2 id="connection-title">Repository visibility and alert access</h2><button class="icon-button" data-close="connection-modal" aria-label="Close access information">${icon('close')}</button></header><div class="modal-body"><p>The active GitHub CLI credentials may see a repository without permission to read its Dependabot or CodeQL alerts. The repositories below have unavailable Dependabot settings or counts. CodeQL access is shown separately in each repository’s details.</p>${limited.slice(0, 8).map(repo => `<div class="connection-row"><strong>${esc(repo.fullName)}</strong><span>${repo.enabled === null ? 'Settings unknown' : 'Alert counts unavailable'}</span></div>`).join('')}${limited.length > 8 ? `<p>And ${limited.length - 8} other repositories in this scope.</p>` : ''}<p class="permission-note">A 403 or 404 does not establish that alerts are disabled. Missing counts are never treated as zero.</p></div><footer class="modal-footer"><button class="btn btn-primary" data-close="connection-modal">Got it</button></footer>`; $('#connection-modal').showModal();
  }
  function showConnection() {
    const session = state.snapshot?.session || {};
    $('#connection-modal').innerHTML = `<header class="modal-head"><h2 id="connection-title">Your GitHub CLI session</h2><button class="icon-button" data-close="connection-modal" aria-label="Close session details">${icon('close')}</button></header><div class="modal-body"><p>${state.snapshot?.demo ? 'This demo uses fictional repositories and simulates changes locally.' : 'Sitrep uses GitHub CLI on your machine. Your GitHub token stays with gh.'}</p><div class="connection-row"><span>Active account</span><strong>${esc(session.login || 'Not connected')}</strong></div><div class="connection-row"><span>GitHub host</span><strong>${esc(session.host || 'github.com')}</strong></div><div class="connection-row"><span>Repositories discovered</span><strong>${repositories.length}</strong></div><p class="permission-note">To sign in or change accounts, use your terminal, then refresh the repository scan.</p><div class="terminal-block"><code>gh auth login</code></div><div class="terminal-block"><code>gh auth status</code></div></div><footer class="modal-footer"><button class="btn btn-primary" data-close="connection-modal">Done</button></footer>`; $('#connection-modal').showModal();
  }
  document.addEventListener('click', async event => {
    const target = event.target.closest('button, a, [data-repo]'); if (!target || target.disabled) return;
    if (target.dataset.sort) {
      const sort = target.dataset.sort;
      state.filters.sortDirection = state.filters.sort === sort ? state.filters.sortDirection === 'asc' ? 'desc' : 'asc' : ['name', 'language', 'status'].includes(sort) ? 'asc' : 'desc';
      state.filters.sort = sort;
      render();
    }
    else if (target.dataset.source) { state.filters.source = target.dataset.source; render(); }
    else if (target.dataset.view) { event.preventDefault(); setView(target.dataset.view); }
    else if (target.dataset.org) { state.filters.org = ['all', 'personal'].includes(target.dataset.org) ? target.dataset.org : [target.dataset.org]; state.view = 'repositories'; closeNavigation(); render(); }
    else if (target.dataset.open) openRepo(target.dataset.open);
    else if (target.dataset.enable) openEnable(target.dataset.enable);
    else if (target.dataset.enableSecurity) openEnable(target.dataset.enableSecurity, 'security-updates');
    else if (target.dataset.close) $(`#${target.dataset.close}`).close();
    else if (target.dataset.clear) { state.filters[target.dataset.clear] = defaults[target.dataset.clear]; render(); }
    else if (target.dataset.ownerReview) { state.filters = { ...defaults, org: [target.dataset.ownerReview] }; setView('repositories'); }
    else if (target.dataset.action === 'clear-filters') { state.filters = { ...defaults }; render(); }
    else if (target.dataset.action === 'access-help' || target.id === 'review-access') accessHelp();
    else if (target.dataset.action === 'close-navigation') closeNavigation();
    else if (target.dataset.copy) { try { await navigator.clipboard.writeText(target.dataset.copy); showToast('Command copied. Run it in your terminal.'); } catch { showToast('Run gh auth login in your terminal.'); } }
    else if (target.id === 'refresh-button' || target.id === 'reconnect-button') await refresh();
    else if (target.id === 'retry-button') { await loadState(); schedulePoll(); }
    else if (target.id === 'show-attention') { state.filters = { ...defaults, org: state.filters.org, attention: true }; setView('repositories'); }
    else if (target.id === 'identity-button') showConnection();
    else if (target.id === 'confirm-enable') await confirmEnable();
    else if (target.id === 'menu-button') toggleNavigation();
    else if (target.id === 'more-filters') { const open = $('#filter-panel').hidden; $('#filter-panel').hidden = !open; target.setAttribute('aria-expanded', String(open)); }
    else if (target.dataset.ownerScope) { state.filters.org = target.dataset.ownerScope === 'none' ? [] : target.dataset.ownerScope; render(); }
    else if (target.id === 'owner-picker-done') closeOwnerPicker();
    else if (target.dataset.repo) openRepo(target.dataset.repo);
  });
  document.addEventListener('change', event => {
    const map = { 'status-filter': 'status', 'mobile-status-filter': 'status', 'severity-filter': 'severity', 'alerts-filter': 'hasAlerts', 'archive-filter': 'archived', 'sort-filter': 'sort', 'sort-direction': 'sortDirection' };
    if (map[event.target.id]) {
      state.filters[map[event.target.id]] = event.target.value;
      if (event.target.id === 'sort-filter') state.filters.sortDirection = ['name', 'language', 'status'].includes(event.target.value) ? 'asc' : 'desc';
      render();
    }
    if (event.target.id === 'attention-filter') { state.filters.attention = event.target.checked; render(); }
    if (event.target.id === 'can-enable-filter') { state.filters.canEnable = event.target.checked; render(); }
    if (event.target.dataset.owner) {
      const selected = new Set(Array.isArray(state.filters.org) ? state.filters.org : ownerScope().map(repo => repo.owner));
      if (event.target.checked) selected.add(event.target.dataset.owner); else selected.delete(event.target.dataset.owner);
      state.filters.org = [...selected]; render();
    }
    if (event.target.id === 'enable-ack') $('#confirm-enable').disabled = !event.target.checked || !eligibleTarget(repositories.find(repo => repo.id === state.pendingEnable));
  });
  $('#repo-search').addEventListener('input', event => { state.filters.query = event.target.value; renderRows(); }); $('#sidebar-scrim').addEventListener('click', closeNavigation);
  $('#owner-search').addEventListener('input', searchOwners);
  document.addEventListener('click', event => { if (!$('#owner-picker').contains(event.target)) $('#owner-picker').open = false; });
  document.addEventListener('keydown', event => {
    if (event.key === 'Escape' && $('#owner-picker').open) { event.preventDefault(); closeOwnerPicker(); return; }
    if (event.key === 'Escape' && !$$('dialog').some(dialog => dialog.open)) closeNavigation();
    if (event.key === '/' && !['INPUT', 'SELECT', 'TEXTAREA'].includes(document.activeElement.tagName) && !$$('dialog').some(dialog => dialog.open) && state.connected && state.view !== 'coverage') { event.preventDefault(); $('#owner-picker').open = false; $('#repo-search').focus(); }
    if (event.key === 'Tab' && $('#sidebar').classList.contains('open') && window.matchMedia('(max-width: 700px)').matches) { const focusable = [...$('#sidebar').querySelectorAll('a,button')]; if (event.shiftKey && document.activeElement === focusable[0]) { event.preventDefault(); focusable.at(-1).focus(); } if (!event.shiftKey && document.activeElement === focusable.at(-1)) { event.preventDefault(); focusable[0].focus(); } }
  });
  $$('dialog').forEach(dialog => {
    dialog.addEventListener('cancel', event => { if (dialog.id === 'enable-modal' && state.enabling) event.preventDefault(); });
    dialog.addEventListener('click', event => { if (event.target !== dialog || (dialog.id === 'enable-modal' && state.enabling)) return; const rect = dialog.getBoundingClientRect(); if (event.clientX < rect.left || event.clientX > rect.right || event.clientY < rect.top || event.clientY > rect.bottom) dialog.close(); });
  });
  mobileQuery.addEventListener('change', closeNavigation); syncSidebar(); render();
  (async () => { await loadState(); if (state.connected && state.snapshot?.scan.status === 'idle' && !state.snapshot.demo) await refresh(); schedulePoll(); })();
})();
