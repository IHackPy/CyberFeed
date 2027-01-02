(() => {
  'use strict';

  const DATA_URL = 'public/data/brain-map.json';
  const REPORTS_INDEX_URL = 'public/data/reports/index.json';
  const THEME_STORAGE_KEY = 'cyberfeed-theme';
  const SHODAN_WORKER_STORAGE_KEY = 'cyberfeed-shodan-worker-url';
  const STACK_STORAGE_KEY = 'cyberfeed-my-stack';
  const DEFAULT_SHODAN_WORKER_URL = 'https://cyberfeed-shodan-proxy.ihackpy.workers.dev';

  const STACK_PRESETS = [
    'SAP', 'Oracle', 'VMware', 'Veeam', 'F5 BIG-IP', 'Fortinet',
    'Palo Alto', 'Ivanti', 'Cisco', 'Microsoft', 'Citrix', 'Zyxel',
    'GitLab', 'Kubernetes', 'Argo CD', 'Next.js', 'Drupal', 'WordPress',
    'Ollama', 'Redis', 'PostgreSQL', 'Apache', 'Nginx'
  ];

  const DEFAULT_WATCHED_PORTS = [
    { port: '11434', label: 'Ollama AI API', query: 'port:11434' },
    { port: '3389', label: 'RDP Remote Desktop', query: 'port:3389' },
    { port: '6379', label: 'Redis Cache', query: 'port:6379' },
    { port: '445', label: 'SMB File Share', query: 'port:445' },
    { port: '22', label: 'OpenSSH / SSH', query: 'port:22' },
    { port: '443', label: 'HTTPS / TLS', query: 'port:443' },
    { port: '8080', label: 'Web Proxy / Admin', query: 'port:8080' },
    { port: '27017', label: 'MongoDB', query: 'port:27017' }
  ];

  const DOMAIN_COLORS = {
    dark: {
      'root': '#38bdf8',
      'domain-vuln': '#f43f5e',
      'domain-ai': '#a855f7',
      'domain-cloud': '#06b6d4',
      'domain-grc': '#14b8a6',
      'domain-endpoint': '#f97316',
      'domain-threat': '#ec4899'
    },
    light: {
      'root': '#0284c7',
      'domain-vuln': '#e11d48',
      'domain-ai': '#7c3aed',
      'domain-cloud': '#0891b2',
      'domain-grc': '#0d9488',
      'domain-endpoint': '#ea580c',
      'domain-threat': '#db2777'
    }
  };

  const SEVERITY_COLORS = {
    dark: {
      Critical: '#f43f5e',
      High: '#f97316',
      Medium: '#eab308',
      Info: '#38bdf8'
    },
    light: {
      Critical: '#e11d48',
      High: '#ea580c',
      Medium: '#ca8a04',
      Info: '#0284c7'
    }
  };

  // Angles in radians for balanced 16:9 radial brain map
  const DOMAIN_RADIAL_ANGLES = {
    'domain-vuln': 0,                  // Right
    'domain-cloud': Math.PI / 3,       // Bottom-Right
    'domain-threat': (2 * Math.PI) / 3,// Bottom-Left
    'domain-endpoint': Math.PI,        // Left
    'domain-grc': (-2 * Math.PI) / 3,  // Top-Left
    'domain-ai': -Math.PI / 3          // Top-Right
  };

  const LEFT_WING_DOMAINS = new Set(['domain-endpoint', 'domain-cloud', 'domain-grc']);
  const RIGHT_WING_DOMAINS = new Set(['domain-vuln', 'domain-ai', 'domain-threat']);

  const state = {
    raw: null,
    cy: null,
    theme: 'dark',            // 'dark' | 'light'
    viewMode: 'radial',       // 'radial' | 'tree' | 'graph'
    entityMode: 'focused',    // 'focused' | 'all'
    severityFilter: 'All',
    dateFilter: '30d',
    domainFilter: 'all',
    searchQuery: '',
    onlyPriority: false,
    onlyKev: false,
    onlyStack: false,
    myStack: [],
    collapsedDomains: new Set(),
    collapsedIssues: new Set(),
    selectedNodeId: null,
    expMode: 'domain',
    reportsList: [],
    activeReport: null,
    activeReportMarkdown: '',
    exposureCache: new Map(),
    reportTextCache: new Map()
  };

  const dom = {
    cyContainer: document.getElementById('cy'),
    topbar: document.querySelector('.topbar'),
    orbitalBackdrop: document.getElementById('orbital-backdrop'),
    syncMeta: document.getElementById('sync-meta'),
    btnMobileTheme: document.getElementById('btn-mobile-theme'),
    mobileThemeIconSun: document.getElementById('mobile-theme-icon-sun'),
    mobileThemeIconMoon: document.getElementById('mobile-theme-icon-moon'),
    btnMobileFilters: document.getElementById('btn-mobile-filters'),
    mobileFiltersBadge: document.getElementById('mobile-filters-badge'),
    searchInput: document.getElementById('search-input'),
    clearSearch: document.getElementById('clear-search'),
    severityFilters: document.getElementById('severity-filters'),
    dateFilter: document.getElementById('date-filter'),
    domainQuickbar: document.getElementById('domain-quickbar'),
    btnRadialView: document.getElementById('btn-radial-view'),
    btnTreeView: document.getElementById('btn-tree-view'),
    btnGraphView: document.getElementById('btn-graph-view'),
    btnThemeToggle: document.getElementById('btn-theme-toggle'),
    themeIconSun: document.getElementById('theme-icon-sun'),
    themeIconMoon: document.getElementById('theme-icon-moon'),
    themeToggleLabel: document.getElementById('theme-toggle-label'),
    btnZoomIn: document.getElementById('btn-zoom-in'),
    btnZoomOut: document.getElementById('btn-zoom-out'),
    btnFit: document.getElementById('btn-fit'),
    btnToggleEntities: document.getElementById('btn-toggle-entities'),
    btnExpandAll: document.getElementById('btn-expand-all'),
    btnCollapseDomains: document.getElementById('btn-collapse-domains'),
    toggleLegend: document.getElementById('toggle-legend'),
    legendBody: document.getElementById('legend-body'),
    emptyState: document.getElementById('empty-state'),
    resetFiltersBtn: document.getElementById('reset-filters-btn'),

    statCritical: document.getElementById('stat-critical'),
    statHigh: document.getElementById('stat-high'),
    statKev: document.getElementById('stat-kev'),
    statIssues: document.getElementById('stat-issues'),
    statEntities: document.getElementById('stat-entities'),
    kpiStackChip: document.getElementById('kpi-stack-chip'),
    statStack: document.getElementById('stat-stack'),
    btnTriagePriority: document.getElementById('btn-triage-priority'),
    btnTriageKev: document.getElementById('btn-triage-kev'),
    btnTriageStack: document.getElementById('btn-triage-stack'),
    triageStackCount: document.getElementById('triage-stack-count'),
    btnOpenStack: document.getElementById('btn-open-stack'),
    stackPillCount: document.getElementById('stack-pill-count'),
    stackModal: document.getElementById('stack-modal'),
    stackModalBackdrop: document.getElementById('stack-modal-backdrop'),
    btnCloseStack: document.getElementById('btn-close-stack'),
    btnCloseStackFooter: document.getElementById('btn-close-stack-footer'),
    stackAddForm: document.getElementById('stack-add-form'),
    stackCustomInput: document.getElementById('stack-custom-input'),
    stackPresets: document.getElementById('stack-presets'),
    stackSavedCount: document.getElementById('stack-saved-count'),
    btnClearStack: document.getElementById('btn-clear-stack'),
    stackActiveChips: document.getElementById('stack-active-chips'),
    stackMatchSummary: document.getElementById('stack-match-summary'),
    stackMatchList: document.getElementById('stack-match-list'),
    btnStackToggleFilter: document.getElementById('btn-stack-toggle-filter'),

    drawer: document.getElementById('detail-drawer'),
    closeDrawer: document.getElementById('close-drawer'),
    drawerBadges: document.getElementById('drawer-badges'),
    drawerTitle: document.getElementById('drawer-title'),
    drawerMetaRow: document.getElementById('drawer-meta-row'),
    drawerActionsBar: document.getElementById('drawer-actions-bar'),
    sectionCvss: document.getElementById('section-cvss'),
    drawerCvss: document.getElementById('drawer-cvss'),
    sectionExposure: document.getElementById('section-exposure'),
    drawerExposure: document.getElementById('drawer-exposure'),
    drawerSummary: document.getElementById('drawer-summary'),
    sectionCves: document.getElementById('section-cves'),
    drawerCves: document.getElementById('drawer-cves'),
    sectionTech: document.getElementById('section-tech'),
    drawerTech: document.getElementById('drawer-tech'),
    sectionTtps: document.getElementById('section-ttps'),
    drawerTtps: document.getElementById('drawer-ttps'),
    sectionControls: document.getElementById('section-controls'),
    drawerControls: document.getElementById('drawer-controls'),
    sectionRemediation: document.getElementById('section-remediation'),
    drawerRemediation: document.getElementById('drawer-remediation'),
    sectionRelated: document.getElementById('section-related'),
    drawerRelated: document.getElementById('drawer-related'),
    sectionSources: document.getElementById('section-sources'),
    drawerSources: document.getElementById('drawer-sources'),
    drawerSourceLink: document.getElementById('drawer-source-link'),
    btnOpenScopeGuard: document.getElementById('btn-open-scopeguard'),
    btnCloseScopeGuard: document.getElementById('btn-close-scopeguard'),
    sgModal: document.getElementById('scopeguard-modal'),
    sgModalBackdrop: document.getElementById('sg-modal-backdrop'),
    btnFocusAiDomain: document.getElementById('btn-focus-ai-domain'),
    btnOpenCrxVet: document.getElementById('btn-open-crxvet'),
    btnCloseCrxVet: document.getElementById('btn-close-crxvet'),
    crxModal: document.getElementById('crxvet-modal'),
    crxModalBackdrop: document.getElementById('crx-modal-backdrop'),
    btnFocusEndpointDomain: document.getElementById('btn-focus-endpoint-domain'),
    btnOpenExposure: document.getElementById('btn-open-exposure'),
    btnCloseExposure: document.getElementById('btn-close-exposure'),
    btnCloseExposureFooter: document.getElementById('btn-close-exposure-footer'),
    expModal: document.getElementById('exposure-modal'),
    expModalBackdrop: document.getElementById('exp-modal-backdrop'),
    expModeTabs: document.getElementById('exp-mode-tabs'),
    expSearchForm: document.getElementById('exp-search-form'),
    expQueryInput: document.getElementById('exp-query-input'),
    expCountryInput: document.getElementById('exp-country-input'),
    expPresets: document.getElementById('exp-presets'),
    expProxyDot: document.getElementById('exp-proxy-dot'),
    expProxyStatusText: document.getElementById('exp-proxy-status-text'),
    btnToggleProxyConfig: document.getElementById('btn-toggle-proxy-config'),
    expProxyConfig: document.getElementById('exp-proxy-config'),
    expWorkerUrlInput: document.getElementById('exp-worker-url-input'),
    btnSaveWorkerUrl: document.getElementById('btn-save-worker-url'),
    btnClearWorkerUrl: document.getElementById('btn-clear-worker-url'),
    expProxyTestMsg: document.getElementById('exp-proxy-test-msg'),
    expResults: document.getElementById('exp-results'),
    expWatchlistGrid: document.getElementById('exp-watchlist-grid'),
    expWatchlistMeta: document.getElementById('exp-watchlist-meta'),
    expShodanExternalLink: document.getElementById('exp-shodan-external-link'),
    btnOpenReports: document.getElementById('btn-open-reports'),
    btnCloseReports: document.getElementById('btn-close-reports'),
    btnCloseReportsFooter: document.getElementById('btn-close-reports-footer'),
    reportsModal: document.getElementById('reports-modal'),
    repModalBackdrop: document.getElementById('rep-modal-backdrop'),
    repSearchInput: document.getElementById('rep-search-input'),
    repList: document.getElementById('rep-list'),
    repReaderBody: document.getElementById('rep-reader-body'),
    btnRepFocusNode: document.getElementById('btn-rep-focus-node'),
    btnRepCheckExposure: document.getElementById('btn-rep-check-exposure'),
    btnRepDownload: document.getElementById('btn-rep-download'),
    btnRepCopyLink: document.getElementById('btn-rep-copy-link'),
    btnRepShareLinkedin: document.getElementById('btn-rep-share-linkedin'),
    btnRepShareX: document.getElementById('btn-rep-share-x'),
    btnRepNativeShare: document.getElementById('btn-rep-native-share'),
    repCopyFeedback: document.getElementById('rep-copy-feedback')
  };

  let fcoseLoadPromise = null;

  function loadExternalScript(src) {
    return new Promise((resolve, reject) => {
      const s = document.createElement('script');
      s.src = src;
      s.async = false;
      s.onload = () => resolve();
      s.onerror = () => reject(new Error(`Failed to load ${src}`));
      document.head.appendChild(s);
    });
  }

  function ensureFcoseLoaded() {
    if (hasLayout('fcose')) return Promise.resolve(true);
    if (fcoseLoadPromise) return fcoseLoadPromise;
    fcoseLoadPromise = (async () => {
      try {
        await loadExternalScript('https://cdn.jsdelivr.net/npm/layout-base@2.0.1/layout-base.js');
        await loadExternalScript('https://cdn.jsdelivr.net/npm/cose-base@2.2.0/cose-base.js');
        await loadExternalScript('https://cdn.jsdelivr.net/npm/cytoscape-fcose@2.2.0/cytoscape-fcose.min.js');
        registerCytoscapePlugins();
        return hasLayout('fcose');
      } catch (err) {
        console.warn('Lazy fcose load failed; falling back to built-in cose layout.', err);
        return false;
      }
    })();
    return fcoseLoadPromise;
  }

  function registerCytoscapePlugins() {
    if (typeof cytoscape === 'undefined') return;
    if (typeof cytoscapeFcose !== 'undefined') {
      try { cytoscape.use(cytoscapeFcose); } catch (_) { /* already registered */ }
    }
  }

  function hasLayout(name) {
    try {
      return Boolean(cytoscape && cytoscape('layout', name));
    } catch (_) {
      return false;
    }
  }

  function formatTimestamp(iso) {
    if (!iso) return 'Unknown';
    const dt = new Date(iso);
    if (Number.isNaN(dt.getTime())) return iso;
    return dt.toISOString().replace('T', ' ').slice(0, 16) + ' UTC';
  }

  function populateDateOptions(meta) {
    const dates = Array.isArray(meta?.available_dates) ? meta.available_dates : [];
    const existing = new Set(['30d', '24h', '7d']);
    for (const d of dates) {
      if (existing.has(d)) continue;
      const opt = document.createElement('option');
      opt.value = d;
      opt.textContent = `Date: ${d}`;
      dom.dateFilter.appendChild(opt);
    }
  }

  function getReferenceDate() {
    const gen = state.raw?.meta?.generated_at;
    if (gen) {
      const dt = new Date(gen);
      if (!Number.isNaN(dt.getTime())) return dt;
    }
    return new Date();
  }

  function matchesDateFilter(node) {
    if (node.node_type === 'root' || node.node_type === 'domain') return true;
    const filter = state.dateFilter;
    if (filter === '30d') return true;

    const ref = getReferenceDate();
    const nodeDateStr = node.published_at || (node.date ? `${node.date}T00:00:00Z` : null);
    if (!nodeDateStr) return true;

    if (/^\d{4}-\d{2}-\d{2}$/.test(filter)) {
      return node.date === filter || (node.published_at && node.published_at.startsWith(filter));
    }

    const nodeTime = new Date(nodeDateStr).getTime();
    if (Number.isNaN(nodeTime)) return true;
    const diffMs = ref.getTime() - nodeTime;

    if (filter === '24h') {
      return diffMs <= 36 * 60 * 60 * 1000 && diffMs >= -24 * 60 * 60 * 1000;
    }
    if (filter === '7d') {
      return diffMs <= 7 * 24 * 60 * 60 * 1000 && diffMs >= -24 * 60 * 60 * 1000;
    }
    return true;
  }

  function matchesSearch(node, query) {
    if (!query) return true;
    const q = query.toLowerCase();
    const isEntity = ['vendor', 'ttp', 'control'].includes(node.node_type);
    const haystackParts = [
      node.label,
      node.summary,
      node.domain_label,
      node.source_name,
      node.remediation,
      ...(isEntity ? [] : (node.cve_ids || [])),
      ...(isEntity ? [] : (node.affected_tech || [])),
      ...(node.mitre_ttps || []),
      ...(node.controls || []).map(c =>
        typeof c === 'string' ? c : `${c.framework || ''} ${c.id || ''} ${c.title || ''}`
      )
    ];
    return haystackParts.filter(Boolean).join(' ').toLowerCase().includes(q);
  }

  function matchesSeverity(node) {
    if (state.severityFilter === 'All') return true;
    return (node.severity || 'Info').toLowerCase() === state.severityFilter.toLowerCase();
  }

  function loadMyStack() {
    try {
      const raw = localStorage.getItem(STACK_STORAGE_KEY);
      if (!raw) return [];
      const parsed = JSON.parse(raw);
      if (!Array.isArray(parsed)) return [];
      return parsed
        .map(s => String(s || '').trim())
        .filter(Boolean)
        .slice(0, 40);
    } catch (_) {
      return [];
    }
  }

  function saveMyStack(items) {
    state.myStack = items;
    try {
      localStorage.setItem(STACK_STORAGE_KEY, JSON.stringify(items));
    } catch (_) { /* ignore storage errors */ }
  }

  function getPriorityScore(node) {
    if (!node || node.node_type !== 'issue') return 0;
    if (typeof node.priority_score === 'number') return node.priority_score;
    let score = typeof node.cvss_score === 'number'
      ? node.cvss_score * 4.5
      : ({ Critical: 38, High: 28, Medium: 18, Info: 8 }[node.severity || 'Info'] ?? 10);
    if (node.cisa_kev) score += 25;
    if (String(node.ransomware_use || '').toLowerCase() === 'known') score += 12;
    if (typeof node.epss_score === 'number') score += node.epss_score * 15;
    if (node.has_poc || (Array.isArray(node.poc_refs) && node.poc_refs.length > 0)) score += 5;
    const expTotal = node.shodan_exposure?.total;
    if (typeof expTotal === 'number' && expTotal > 0) score += expTotal >= 1000 ? 5 : 2;
    return Math.min(100, Math.max(0, Math.round(score)));
  }

  function getLinkedVendorsText(node) {
    if (!state.raw || !node) return '';
    const allNodes = state.raw.nodes || [];
    const nodeById = new Map(allNodes.map(n => [n.id, n]));
    const names = [];
    for (const e of state.raw.edges || []) {
      if (e.source === node.id && e.relation === 'affects_vendor') {
        const v = nodeById.get(e.target);
        if (v?.label) names.push(v.label);
      }
    }
    return names.join(' ');
  }

  function escapeRegExp(str) {
    return str.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  }

  function matchesMyStack(node, linkedVendorsText = '') {
    if (!node || node.node_type !== 'issue' || state.myStack.length === 0) return false;
    const haystack = [
      node.label,
      node.summary,
      ...(node.affected_tech || []),
      ...(node.cve_ids || []),
      ...(node._keywords || []),
      linkedVendorsText
    ]
      .filter(Boolean)
      .join(' ');
    return state.myStack.some(term => {
      const needle = term.trim();
      if (needle.length < 2) return false;
      const boundaryRe = new RegExp(`(?:^|[^a-z0-9])${escapeRegExp(needle)}(?:$|[^a-z0-9])`, 'i');
      return boundaryRe.test(haystack);
    });
  }

  function matchesTriageFilters(node, isStackMatch) {
    if (node.node_type !== 'issue') return true;
    if (state.onlyPriority && getPriorityScore(node) < 70) return false;
    if (state.onlyKev && !node.cisa_kev && String(node.ransomware_use || '').toLowerCase() !== 'known') return false;
    if (state.onlyStack && !isStackMatch) return false;
    return true;
  }

  function computeFilteredData() {
    const allNodes = state.raw?.nodes || [];
    const allEdges = state.raw?.edges || [];
    const nodeById = new Map(allNodes.map(n => [n.id, n]));

    const vendorLabelsByIssue = new Map();
    for (const e of allEdges) {
      if (e.relation === 'affects_vendor') {
        const v = nodeById.get(e.target);
        if (v?.label) {
          const prev = vendorLabelsByIssue.get(e.source) || '';
          vendorLabelsByIssue.set(e.source, prev ? `${prev} ${v.label}` : v.label);
        }
      }
    }

    const query = state.searchQuery.trim();
    const hasActiveFilter =
      state.severityFilter !== 'All' ||
      state.dateFilter !== '30d' ||
      state.domainFilter !== 'all' ||
      state.onlyPriority ||
      state.onlyKev ||
      state.onlyStack ||
      query.length > 0;

    // Step 1: Filter issue nodes + direct entity search matches
    const matchingIssues = new Set();
    const matchingDirectEntities = new Set();
    const domainIssueCounts = new Map();
    const stackMatchedIds = new Set();
    let archiveStackMatchCount = 0;

    for (const node of allNodes) {
      if (node.node_type === 'issue') {
        const isStackMatch = matchesMyStack(node, vendorLabelsByIssue.get(node.id) || '');
        if (isStackMatch) stackMatchedIds.add(node.id);
        if (state.domainFilter !== 'all' && node.domain !== state.domainFilter) continue;
        if (!matchesDateFilter(node)) continue;
        if (!matchesSeverity(node)) continue;
        if (isStackMatch) archiveStackMatchCount += 1;
        if (!matchesTriageFilters(node, isStackMatch)) continue;
        if (!matchesSearch(node, query)) continue;

        domainIssueCounts.set(node.domain, (domainIssueCounts.get(node.domain) || 0) + 1);
        if (!state.collapsedDomains.has(node.domain)) {
          matchingIssues.add(node.id);
        }
      } else if (['vendor', 'ttp', 'control'].includes(node.node_type)) {
        if (query && matchesSearch(node, query) && matchesSeverity(node)) {
          matchingDirectEntities.add(node.id);
        }
      }
    }

    if (matchingDirectEntities.size > 0) {
      for (const edge of allEdges) {
        if (matchingDirectEntities.has(edge.target)) {
          const src = nodeById.get(edge.source);
          if (src && src.node_type === 'issue') {
            const isStackMatch = stackMatchedIds.has(src.id);
            if (
              (state.domainFilter === 'all' || src.domain === state.domainFilter) &&
              matchesDateFilter(src) &&
              matchesSeverity(src) &&
              matchesTriageFilters(src, isStackMatch) &&
              !state.collapsedDomains.has(src.domain)
            ) {
              matchingIssues.add(src.id);
              domainIssueCounts.set(src.domain, (domainIssueCounts.get(src.domain) || 0) + 1);
            }
          }
        }
      }
    }

    // Step 2: Determine visible entity satellites
    // In 'all' mode (or Knowledge Graph mode), show all entities linked to visible issues.
    // In 'focused' mode, show entities linked to the selected issue, or directly matched by search.
    const showAllEntities = state.entityMode === 'all' || state.viewMode === 'graph';
    const visibleEntityIds = new Set(matchingDirectEntities);

    for (const edge of allEdges) {
      const src = nodeById.get(edge.source);
      const tgt = nodeById.get(edge.target);
      if (!src || !tgt) continue;

      if (
        src.node_type === 'issue' &&
        matchingIssues.has(src.id) &&
        !state.collapsedIssues.has(src.id) &&
        ['vendor', 'ttp', 'control'].includes(tgt.node_type)
      ) {
        if (showAllEntities || state.selectedNodeId === src.id || state.selectedNodeId === tgt.id) {
          visibleEntityIds.add(tgt.id);
        }
      }
    }

    // Step 3: Visible structural nodes + Defense tools (ScopeGuard)
    const visibleIds = new Set(['root']);
    for (const node of allNodes) {
      if (node.node_type === 'domain') {
        if (state.domainFilter === 'all' || state.domainFilter === node.id) {
          visibleIds.add(node.id);
        }
      } else if (node.node_type === 'tool') {
        const domainVisible = state.domainFilter === 'all' || state.domainFilter === node.domain;
        const domainOpen = !state.collapsedDomains.has(node.domain);
        const queryMatch = !query || matchesSearch(node, query);
        const sevMatch = matchesSeverity(node);
        if (domainVisible && domainOpen && queryMatch && sevMatch) {
          visibleIds.add(node.id);
        }
      }
    }
    for (const id of matchingIssues) visibleIds.add(id);
    for (const id of visibleEntityIds) visibleIds.add(id);

    const visibleNodes = [];
    for (const id of visibleIds) {
      const n = nodeById.get(id);
      if (n) visibleNodes.push(n);
    }

    const visibleEdges = [];
    for (const edge of allEdges) {
      if (!visibleIds.has(edge.source) || !visibleIds.has(edge.target)) continue;
      if (state.viewMode !== 'graph' && edge.relation === 'related_to') continue;
      visibleEdges.push(edge);
    }

    return {
      visibleNodes,
      visibleEdges,
      domainIssueCounts,
      matchingIssues,
      visibleEntityIds,
      hasActiveFilter,
      stackMatchedIds,
      archiveStackMatchCount
    };
  }

  function sortIssuesForLayout(issues) {
    const sevWeight = { Critical: 0, High: 1, Medium: 2, Info: 3 };
    return [...issues].sort((a, b) => {
      const sw = (sevWeight[a.severity] ?? 9) - (sevWeight[b.severity] ?? 9);
      if (sw !== 0) return sw;
      const pw = getPriorityScore(b) - getPriorityScore(a);
      if (pw !== 0) return pw;
      return (b.published_at || b.date || '').localeCompare(a.published_at || a.date || '');
    });
  }

  function isCompactScreen() {
    return window.innerWidth <= 980;
  }

  function isPortraitCanvas() {
    const w = dom.cyContainer?.clientWidth || window.innerWidth;
    const h = dom.cyContainer?.clientHeight || window.innerHeight;
    return w < h * 0.95;
  }

  function getFitPadding() {
    return isCompactScreen() ? 20 : 46;
  }

  function computeRadialLayout(visibleNodes, visibleEdges) {
    const positions = new Map();
    const labelMeta = new Map();
    const portrait = isPortraitCanvas();

    positions.set('root', { x: 0, y: 0 });
    labelMeta.set('root', { halign: 'center', valign: 'center' });

    const domainNodes = visibleNodes.filter(n => n.node_type === 'domain');
    const issueNodes = visibleNodes.filter(n => n.node_type === 'issue');
    const entityNodes = visibleNodes.filter(n => ['vendor', 'ttp', 'control'].includes(n.node_type));
    const toolNodes = visibleNodes.filter(n => n.node_type === 'tool');

    const issuesByDomain = new Map();
    for (const d of domainNodes) issuesByDomain.set(d.id, []);
    for (const issue of issueNodes) {
      if (!issuesByDomain.has(issue.domain)) issuesByDomain.set(issue.domain, []);
      issuesByDomain.get(issue.domain).push(issue);
    }

    const isSingleDomain = state.domainFilter !== 'all' && domainNodes.length === 1;
    const domainRadiusX = isSingleDomain ? (portrait ? 150 : 220) : (portrait ? 215 : 320);
    const domainRadiusY = portrait ? 250 : 195;

    for (const d of domainNodes) {
      const angle = isSingleDomain ? 0 : (DOMAIN_RADIAL_ANGLES[d.id] ?? 0);
      const dx = isSingleDomain ? -domainRadiusX : Math.cos(angle) * domainRadiusX;
      const dy = isSingleDomain ? 0 : Math.sin(angle) * domainRadiusY;
      positions.set(d.id, { x: dx, y: dy });
      labelMeta.set(d.id, { halign: 'center', valign: 'center' });

      const dIssues = sortIssuesForLayout(issuesByDomain.get(d.id) || []);
      const ringCaps = isSingleDomain ? [8, 11, 14, 17] : [4, 6, 8, 10, 12];
      let issueCursor = 0;
      let ringIdx = 0;

      while (issueCursor < dIssues.length) {
        const cap = ringCaps[Math.min(ringIdx, ringCaps.length - 1)];
        const slice = dIssues.slice(issueCursor, issueCursor + cap);
        const countInThisRing = slice.length;
        const sectorSpan = isSingleDomain ? Math.PI * 0.92 : Math.min(0.84, 0.68 + ringIdx * 0.04);

        slice.forEach((issue, posInRing) => {
          const frac = countInThisRing === 1 ? 0 : (posInRing / (countInThisRing - 1)) - 0.5;
          const stagger = ringIdx % 2 === 1 && countInThisRing > 1 ? (sectorSpan / (countInThisRing * 2.4)) : 0;
          const issueAngle = angle + frac * sectorSpan + stagger;

          const baseRx = isSingleDomain ? (portrait ? 255 : 360) : (portrait ? 415 : 620);
          const stepRx = isSingleDomain ? (portrait ? 165 : 240) : (portrait ? 165 : 240);
          const baseRy = isSingleDomain ? (portrait ? 260 : 260) : (portrait ? 485 : 385);
          const stepRy = isSingleDomain ? (portrait ? 155 : 160) : (portrait ? 190 : 160);
          const rx = baseRx + ringIdx * stepRx;
          const ry = baseRy + ringIdx * stepRy;
          const originX = isSingleDomain ? (portrait ? -70 : -120) : 0;
          const ix = originX + Math.cos(issueAngle) * rx;
          const iy = Math.sin(issueAngle) * ry;

          positions.set(issue.id, { x: ix, y: iy });
          const cosA = Math.cos(issueAngle);
          const sinA = Math.sin(issueAngle);
          let halign = 'center';
          let valign = 'bottom';
          if (Math.abs(cosA) > 0.12) {
            halign = cosA >= 0 ? 'right' : 'left';
            valign = 'center';
          } else {
            halign = 'center';
            valign = sinA >= 0 ? 'bottom' : 'top';
          }
          labelMeta.set(issue.id, { halign, valign, angle: issueAngle });
        });

        issueCursor += countInThisRing;
        ringIdx += 1;
      }
    }

    // Place defense tool nodes (ScopeGuard, CRXVet) as mid-ring shield anchors under their domain
    for (const tool of toolNodes) {
      const dAngle = isSingleDomain ? 0 : (DOMAIN_RADIAL_ANGLES[tool.domain] ?? -Math.PI / 3);
      const offsetAngle = tool.id === 'tool-crxvet' ? -0.34 : 0.34;
      const tAngle = dAngle + offsetAngle;
      const toolRx = portrait ? 305 : 440;
      const toolRy = portrait ? 340 : 265;
      const originX = isSingleDomain ? (portrait ? -70 : -120) : 0;
      const tx = originX + Math.cos(tAngle) * toolRx;
      const ty = Math.sin(tAngle) * toolRy;
      positions.set(tool.id, { x: tx, y: ty });
      labelMeta.set(tool.id, { halign: 'center', valign: 'center' });
    }

    // Place entity satellites radiating outward from their first visible parent issue
    const entitiesByParent = new Map();
    const placedEntities = new Set();
    for (const edge of visibleEdges) {
      if (!positions.has(edge.source)) continue;
      const targetNode = entityNodes.find(e => e.id === edge.target);
      if (!targetNode || placedEntities.has(targetNode.id)) continue;
      placedEntities.add(targetNode.id);
      if (!entitiesByParent.has(edge.source)) entitiesByParent.set(edge.source, []);
      entitiesByParent.get(edge.source).push(targetNode);
    }

    for (const [parentId, children] of entitiesByParent.entries()) {
      const pPos = positions.get(parentId);
      const baseAngle = labelMeta.get(parentId)?.angle ?? Math.atan2(pPos.y, pPos.x);
      children.forEach((child, idx) => {
        const frac = children.length === 1 ? 0 : (idx / (children.length - 1)) - 0.5;
        const cAngle = baseAngle + frac * 0.65;
        const cx = pPos.x + Math.cos(cAngle) * 145;
        const cy = pPos.y + Math.sin(cAngle) * 115;
        positions.set(child.id, { x: cx, y: cy });
        labelMeta.set(child.id, {
          halign: Math.cos(cAngle) >= 0 ? 'right' : 'left',
          valign: 'center'
        });
      });
    }

    return { positions, labelMeta };
  }

  function computeBilateralTreeLayout(visibleNodes, visibleEdges) {
    const positions = new Map();
    const labelMeta = new Map();

    positions.set('root', { x: 0, y: 0 });
    labelMeta.set('root', { halign: 'center', valign: 'center' });

    const domainNodes = visibleNodes.filter(n => n.node_type === 'domain');
    const issueNodes = visibleNodes.filter(n => n.node_type === 'issue');
    const entityNodes = visibleNodes.filter(n => ['vendor', 'ttp', 'control'].includes(n.node_type));
    const toolNodes = visibleNodes.filter(n => n.node_type === 'tool');

    const issuesByDomain = new Map();
    for (const d of domainNodes) issuesByDomain.set(d.id, []);
    for (const issue of issueNodes) {
      if (!issuesByDomain.has(issue.domain)) issuesByDomain.set(issue.domain, []);
      issuesByDomain.get(issue.domain).push(issue);
    }

    const layoutWing = (wingDomains, dir) => {
      // Compute vertical slot height for each domain based on its issue count
      const domainHeights = wingDomains.map(d => {
        const count = (issuesByDomain.get(d.id) || []).length;
        const rows = Math.max(1, Math.ceil(count / 2));
        return Math.max(150, rows * 78);
      });
      const totalHeight = domainHeights.reduce((a, b) => a + b, 0) + Math.max(0, wingDomains.length - 1) * 68;
      let cursorY = -totalHeight / 2;

      wingDomains.forEach((d, dIdx) => {
        const blockH = domainHeights[dIdx];
        const centerY = cursorY + blockH / 2;
        cursorY += blockH + 68;

        positions.set(d.id, { x: dir * 320, y: centerY });
        labelMeta.set(d.id, { halign: 'center', valign: 'center' });

        const dIssues = sortIssuesForLayout(issuesByDomain.get(d.id) || []);
        const cols = dIssues.length > 6 ? 2 : 1;
        const rows = Math.ceil(dIssues.length / cols);
        const rowGap = 62;
        const startY = centerY - ((rows - 1) * rowGap) / 2;

        dIssues.forEach((issue, i) => {
          const col = cols === 1 ? 0 : Math.floor(i / rows);
          const row = cols === 1 ? i : (i % rows);
          const ix = dir * (660 + col * 290);
          const iy = startY + row * rowGap;
          positions.set(issue.id, { x: ix, y: iy });
          labelMeta.set(issue.id, {
            halign: dir > 0 ? 'right' : 'left',
            valign: 'center'
          });
        });
      });
    };

    const leftDomains = domainNodes.filter(d => LEFT_WING_DOMAINS.has(d.id));
    const rightDomains = domainNodes.filter(d => RIGHT_WING_DOMAINS.has(d.id));
    const otherDomains = domainNodes.filter(d => !LEFT_WING_DOMAINS.has(d.id) && !RIGHT_WING_DOMAINS.has(d.id));

    layoutWing(leftDomains, -1);
    layoutWing([...rightDomains, ...otherDomains], 1);

    for (const tool of toolNodes) {
      const dPos = positions.get(tool.domain);
      if (!dPos) continue;
      const dir = dPos.x >= 0 ? 1 : -1;
      positions.set(tool.id, { x: dPos.x + dir * 20, y: dPos.y - 62 });
      labelMeta.set(tool.id, { halign: 'center', valign: 'center' });
    }

    // Place attached entities further outward on their wing
    const placedEntities = new Set();
    const entitiesByParent = new Map();
    for (const edge of visibleEdges) {
      if (!positions.has(edge.source)) continue;
      const targetNode = entityNodes.find(e => e.id === edge.target);
      if (!targetNode || placedEntities.has(targetNode.id)) continue;
      placedEntities.add(targetNode.id);
      if (!entitiesByParent.has(edge.source)) entitiesByParent.set(edge.source, []);
      entitiesByParent.get(edge.source).push(targetNode);
    }

    for (const [parentId, children] of entitiesByParent.entries()) {
      const pPos = positions.get(parentId);
      const dir = pPos.x >= 0 ? 1 : -1;
      children.forEach((child, idx) => {
        const offsetY = (idx - (children.length - 1) / 2) * 38;
        positions.set(child.id, { x: pPos.x + dir * 230, y: pPos.y + offsetY });
        labelMeta.set(child.id, { halign: dir > 0 ? 'right' : 'left', valign: 'center' });
      });
    }

    return { positions, labelMeta };
  }

  function buildShortLabel(node, domainIssueCounts) {
    if (node.node_type === 'root') return 'Cybersecurity\nLandscape';
    if (node.node_type === 'domain') {
      const count = domainIssueCounts.get(node.id) || 0;
      return `${node.label} (${count})`;
    }
    if (node.node_type === 'tool') {
      if (node.id === 'tool-scopeguard') return 'ScopeGuard • MCP Auditor';
      if (node.id === 'tool-crxvet') return 'CRXVet • Extension Auditor';
      return node.label;
    }
    const maxLen = 30;
    if (node.label.length <= maxLen) return node.label;
    return node.label.slice(0, maxLen - 1) + '…';
  }

  function getNodeColor(node) {
    if (state.theme === 'light') {
      if (node.node_type === 'root') return '#e0f2fe';
      if (node.node_type === 'domain') return '#ffffff';
      if (node.node_type === 'tool') return '#ecfdf5';
      if (node.node_type === 'vendor') return '#f3e8ff';
      if (node.node_type === 'ttp') return '#fce7f3';
      if (node.node_type === 'control') return '#ccfbf1';

      switch (node.severity) {
        case 'Critical': return '#ffe4e6';
        case 'High': return '#ffedd5';
        case 'Medium': return '#fef3c7';
        default: return '#e0f2fe';
      }
    }

    if (node.node_type === 'root') return '#0c233c';
    if (node.node_type === 'domain') return '#131f38';
    if (node.node_type === 'tool') return '#092e29';
    if (node.node_type === 'vendor') return '#2e1647';
    if (node.node_type === 'ttp') return '#42142f';
    if (node.node_type === 'control') return '#102f32';

    switch (node.severity) {
      case 'Critical': return '#4c1125';
      case 'High': return '#47210d';
      case 'Medium': return '#3a2f09';
      default: return '#0d2942';
    }
  }

  function getNodeBorder(node) {
    const domPalette = DOMAIN_COLORS[state.theme];
    const sevPalette = SEVERITY_COLORS[state.theme];
    if (node.node_type === 'root') return domPalette.root;
    if (node.node_type === 'domain') return domPalette[node.id] || '#6366f1';
    if (node.node_type === 'tool') return state.theme === 'light' ? '#059669' : '#34d399';
    if (node.node_type === 'vendor') return state.theme === 'light' ? '#7c3aed' : '#a855f7';
    if (node.node_type === 'ttp') return state.theme === 'light' ? '#db2777' : '#ec4899';
    if (node.node_type === 'control') return state.theme === 'light' ? '#0d9488' : '#14b8a6';
    return sevPalette[node.severity] || sevPalette.Info;
  }

  function getCytoscapeStyles() {
    const isGraph = state.viewMode === 'graph';
    const isLight = state.theme === 'light';
    const labelColor = isLight ? '#0f172a' : '#e2e8f0';
    const labelBg = isLight ? '#f1f5f9' : '#070b14';
    const rootText = isLight ? '#0c4a6e' : '#f8fafc';
    const domainText = isLight ? '#0f172a' : '#f1f5f9';
    const edgeBase = isLight ? 'rgba(71, 85, 105, 0.34)' : 'rgba(148, 163, 184, 0.25)';
    const edgeArrow = isLight ? 'rgba(71, 85, 105, 0.5)' : 'rgba(148, 163, 184, 0.38)';
    const edgeDomain = isLight ? 'rgba(2, 132, 199, 0.48)' : 'rgba(56, 189, 248, 0.42)';
    const edgeIssue = isLight ? 'rgba(71, 85, 105, 0.34)' : 'rgba(148, 163, 184, 0.28)';
    const accent = isLight ? '#0284c7' : '#38bdf8';

    return [
      {
        selector: 'node',
        style: {
          'label': 'data(displayLabel)',
          'color': labelColor,
          'font-family': 'Inter, sans-serif',
          'font-size': '11px',
          'font-weight': isLight ? '600' : '500',
          'text-valign': isGraph ? 'bottom' : 'data(labelValign)',
          'text-halign': isGraph ? 'center' : 'data(labelHalign)',
          'text-margin-x': 'data(marginX)',
          'text-margin-y': 'data(marginY)',
          'text-wrap': 'wrap',
          'text-max-width': '165px',
          'text-background-color': labelBg,
          'text-background-opacity': 0.88,
          'text-background-padding': '3px',
          'text-background-shape': 'roundrectangle',
          'background-color': 'data(color)',
          'border-width': 2,
          'border-color': 'data(borderColor)',
          'width': 20,
          'height': 20,
          'transition-property': 'opacity, border-width',
          'transition-duration': '0.18s'
        }
      },
      {
        selector: 'node[node_type="root"]',
        style: {
          'width': 160,
          'height': 62,
          'font-size': '13px',
          'font-weight': '700',
          'border-width': 3,
          'shape': 'round-rectangle',
          'text-valign': 'center',
          'text-halign': 'center',
          'text-margin-x': 0,
          'text-margin-y': 0,
          'text-background-opacity': 0,
          'color': rootText,
          'shadow-blur': isLight ? 14 : 22,
          'shadow-color': accent,
          'shadow-opacity': isLight ? 0.2 : 0.35
        }
      },
      {
        selector: 'node[node_type="domain"]',
        style: {
          'width': 210,
          'height': 40,
          'font-size': '11.5px',
          'font-weight': '700',
          'border-width': 2.2,
          'shape': 'round-rectangle',
          'text-valign': 'center',
          'text-halign': 'center',
          'text-margin-x': 0,
          'text-margin-y': 0,
          'text-max-width': '195px',
          'text-background-opacity': 0,
          'color': domainText
        }
      },
      {
        selector: 'node[node_type="issue"]',
        style: {
          'shape': 'ellipse',
          'width': 18,
          'height': 18
        }
      },
      {
        selector: 'node[node_type="issue"][severity="Critical"]',
        style: {
          'width': 24,
          'height': 24,
          'border-width': 2.8
        }
      },
      {
        selector: 'node[node_type="issue"][?cisa_kev]',
        style: {
          'border-color': isLight ? '#e11d48' : '#fb7185',
          'border-width': 3.5
        }
      },
      {
        selector: 'node[node_type="issue"][?stackMatch]',
        style: {
          'border-color': isLight ? '#059669' : '#34d399',
          'border-width': 4,
          'width': 25,
          'height': 25
        }
      },
      {
        selector: 'node[node_type="vendor"]',
        style: {
          'shape': 'round-octagon',
          'width': 18,
          'height': 18,
          'font-size': '10px',
          'color': isLight ? '#6b21a8' : '#d8b4fe'
        }
      },
      {
        selector: 'node[node_type="ttp"]',
        style: {
          'shape': 'diamond',
          'width': 18,
          'height': 18,
          'font-size': '10px',
          'color': isLight ? '#9d174d' : '#f9a8d4'
        }
      },
      {
        selector: 'node[node_type="control"]',
        style: {
          'shape': 'round-rectangle',
          'width': 18,
          'height': 18,
          'font-size': '10px',
          'color': isLight ? '#115e59' : '#99f6e4'
        }
      },
      {
        selector: 'node[node_type="tool"]',
        style: {
          'shape': 'round-rectangle',
          'width': 176,
          'height': 32,
          'font-size': '11px',
          'font-weight': '700',
          'border-width': 2.2,
          'text-valign': 'center',
          'text-halign': 'center',
          'text-margin-x': 0,
          'text-margin-y': 0,
          'text-max-width': '165px',
          'text-background-opacity': 0,
          'color': isLight ? '#065f46' : '#a7f3d0',
          'shadow-blur': 14,
          'shadow-color': isLight ? '#059669' : '#34d399',
          'shadow-opacity': isLight ? 0.2 : 0.32
        }
      },
      {
        selector: 'edge[relation="provides_tool"]',
        style: {
          'width': 2,
          'line-style': 'dashed',
          'line-color': isLight ? 'rgba(5, 150, 105, 0.65)' : 'rgba(52, 211, 153, 0.55)'
        }
      },
      {
        selector: 'edge',
        style: {
          'width': 1.4,
          'line-color': edgeBase,
          'target-arrow-color': edgeArrow,
          'target-arrow-shape': isGraph ? 'triangle' : 'none',
          'arrow-scale': 0.75,
          'curve-style': 'bezier'
        }
      },
      {
        selector: 'edge[relation="has_domain"]',
        style: {
          'width': 2.2,
          'line-color': edgeDomain
        }
      },
      {
        selector: 'edge[relation="reports_issue"]',
        style: {
          'width': 1.5,
          'line-color': edgeIssue
        }
      },
      {
        selector: 'edge[relation="related_to"]',
        style: {
          'line-style': 'dashed',
          'line-color': isLight ? 'rgba(225, 29, 72, 0.52)' : 'rgba(244, 63, 94, 0.52)',
          'target-arrow-color': isLight ? 'rgba(225, 29, 72, 0.75)' : 'rgba(244, 63, 94, 0.72)',
          'label': 'data(label)',
          'font-size': '9px',
          'color': isLight ? '#be123c' : '#fda4af',
          'text-rotation': 'autorotate',
          'text-background-color': labelBg,
          'text-background-opacity': 0.88,
          'text-background-padding': '2px'
        }
      },
      {
        selector: 'edge[relation="mitigated_by"]',
        style: {
          'line-color': isLight ? 'rgba(13, 148, 136, 0.55)' : 'rgba(20, 184, 166, 0.45)',
          'target-arrow-color': isLight ? 'rgba(13, 148, 136, 0.8)' : 'rgba(20, 184, 166, 0.7)'
        }
      },
      {
        selector: 'edge[relation="uses_ttp"]',
        style: {
          'line-color': isLight ? 'rgba(219, 39, 119, 0.55)' : 'rgba(236, 72, 153, 0.45)',
          'target-arrow-color': isLight ? 'rgba(219, 39, 119, 0.8)' : 'rgba(236, 72, 153, 0.7)'
        }
      },
      {
        selector: 'edge[relation="affects_vendor"]',
        style: {
          'line-color': isLight ? 'rgba(124, 58, 237, 0.55)' : 'rgba(168, 85, 247, 0.45)',
          'target-arrow-color': isLight ? 'rgba(124, 58, 237, 0.8)' : 'rgba(168, 85, 247, 0.7)'
        }
      },
      {
        selector: '.dimmed',
        style: {
          'opacity': isLight ? 0.2 : 0.14
        }
      },
      {
        selector: 'node.highlighted',
        style: {
          'opacity': 1,
          'border-width': 3.5,
          'z-index': 99
        }
      },
      {
        selector: 'edge.highlighted',
        style: {
          'opacity': 1,
          'width': 2.6,
          'line-color': accent,
          'target-arrow-color': accent,
          'z-index': 98
        }
      },
      {
        selector: 'node:selected',
        style: {
          'border-color': isLight ? '#0f172a' : '#ffffff',
          'border-width': 3.5
        }
      }
    ];
  }

  function buildCytoscapeElements(visibleNodes, visibleEdges, domainIssueCounts, stackMatchedIds = new Set()) {
    let layoutData = { positions: new Map(), labelMeta: new Map() };
    if (state.viewMode === 'radial') {
      layoutData = computeRadialLayout(visibleNodes, visibleEdges);
    } else if (state.viewMode === 'tree') {
      layoutData = computeBilateralTreeLayout(visibleNodes, visibleEdges);
    }

    const cyNodes = visibleNodes.map(n => {
      const meta = layoutData.labelMeta.get(n.id) || { halign: 'center', valign: 'bottom' };
      const marginX = meta.halign === 'right' ? 8 : meta.halign === 'left' ? -8 : 0;
      const marginY = meta.valign === 'bottom' ? 6 : meta.valign === 'top' ? -6 : 0;
      const item = {
        data: {
          ...n,
          stackMatch: stackMatchedIds.has(n.id),
          color: getNodeColor(n),
          borderColor: getNodeBorder(n),
          displayLabel: buildShortLabel(n, domainIssueCounts),
          labelHalign: meta.halign,
          labelValign: meta.valign,
          marginX,
          marginY
        }
      };
      if (layoutData.positions.has(n.id)) {
        item.position = layoutData.positions.get(n.id);
      }
      return item;
    });

    const cyEdges = visibleEdges.map(e => ({
      data: {
        id: e.id,
        source: e.source,
        target: e.target,
        relation: e.relation,
        label: e.label || e.relation
      }
    }));

    return {
      elements: [...cyNodes, ...cyEdges],
      positions: layoutData.positions
    };
  }

  function getLayoutConfig(positions) {
    const pad = getFitPadding();
    if (state.viewMode === 'radial' || state.viewMode === 'tree') {
      return {
        name: 'preset',
        positions: (node) => positions.get(node.id()),
        fit: true,
        padding: pad,
        animate: false
      };
    }

    if (hasLayout('fcose')) {
      return {
        name: 'fcose',
        quality: 'default',
        randomize: true,
        animate: true,
        animationDuration: 420,
        idealEdgeLength: 115,
        nodeRepulsion: 7500,
        gravity: 0.3,
        fit: true,
        padding: pad
      };
    }
    return {
      name: 'cose',
      animate: true,
      animationDuration: 420,
      nodeRepulsion: 8500,
      idealEdgeLength: 110,
      fit: true,
      padding: pad
    };
  }

  function updateKPIStats(matchingIssues, visibleEntityIds, archiveStackMatchCount = 0) {
    const allNodes = new Map((state.raw?.nodes || []).map(n => [n.id, n]));
    let critical = 0;
    let high = 0;
    let kev = 0;

    for (const id of matchingIssues) {
      const n = allNodes.get(id);
      if (!n) continue;
      if (n.severity === 'Critical') critical += 1;
      if (n.severity === 'High') high += 1;
      if (n.cisa_kev) kev += 1;
    }

    dom.statCritical.textContent = String(critical);
    dom.statHigh.textContent = String(high);
    dom.statKev.textContent = String(kev);
    dom.statIssues.textContent = String(matchingIssues.size);
    dom.statEntities.textContent = String(visibleEntityIds.size);

    const hasStack = state.myStack.length > 0;
    if (dom.kpiStackChip && dom.statStack) {
      dom.kpiStackChip.classList.toggle('hidden', !hasStack);
      dom.statStack.textContent = String(archiveStackMatchCount);
    }
    if (dom.stackPillCount) {
      dom.stackPillCount.textContent = hasStack ? `${archiveStackMatchCount} hits` : 'Watchlist';
    }
    if (dom.triageStackCount) {
      dom.triageStackCount.textContent = hasStack ? `(${archiveStackMatchCount})` : '';
    }
    if (dom.btnTriagePriority) dom.btnTriagePriority.classList.toggle('active', state.onlyPriority);
    if (dom.btnTriageKev) dom.btnTriageKev.classList.toggle('active', state.onlyKev);
    if (dom.btnTriageStack) dom.btnTriageStack.classList.toggle('active', state.onlyStack);
  }

  function updateEntityButtonLabel() {
    const showAll = state.entityMode === 'all' || state.viewMode === 'graph';
    dom.btnToggleEntities.textContent = showAll ? 'Entities: All' : 'Entities: Focused';
    dom.btnToggleEntities.classList.toggle('active', showAll);
  }

  function renderGraph(options = {}) {
    if (!state.raw || typeof cytoscape === 'undefined') return;
    const preserveViewport = Boolean(options.preserveViewport && state.cy);
    const prevZoom = preserveViewport ? state.cy.zoom() : null;
    const prevPan = preserveViewport ? state.cy.pan() : null;

    const {
      visibleNodes,
      visibleEdges,
      domainIssueCounts,
      matchingIssues,
      visibleEntityIds,
      hasActiveFilter,
      stackMatchedIds,
      archiveStackMatchCount
    } = computeFilteredData();

    updateKPIStats(matchingIssues, visibleEntityIds, archiveStackMatchCount);
    updateEntityButtonLabel();

    dom.orbitalBackdrop.classList.toggle('hidden-rings', state.viewMode !== 'radial');
    dom.orbitalBackdrop.setAttribute('preserveAspectRatio', isPortraitCanvas() ? 'xMidYMid meet' : 'xMidYMid slice');

    const showEmpty = hasActiveFilter && matchingIssues.size === 0 && visibleEntityIds.size === 0;
    dom.emptyState.classList.toggle('hidden', !showEmpty);

    const { elements, positions } = buildCytoscapeElements(visibleNodes, visibleEdges, domainIssueCounts, stackMatchedIds);

    if (state.cy) {
      state.cy.destroy();
    }

    const layoutCfg = getLayoutConfig(positions);
    if (preserveViewport && layoutCfg.name === 'preset') {
      layoutCfg.fit = false;
    }

    state.cy = cytoscape({
      container: dom.cyContainer,
      elements,
      style: getCytoscapeStyles(),
      layout: layoutCfg,
      minZoom: isCompactScreen() ? 0.14 : 0.18,
      maxZoom: 2.8,
      wheelSensitivity: 0.25
    });

    if (preserveViewport && prevZoom !== null && prevPan !== null) {
      state.cy.zoom(prevZoom);
      state.cy.pan(prevPan);
    }

    state.cy.on('tap', 'node', (evt) => {
      const node = evt.target;
      selectNode(node.id());
    });

    state.cy.on('dbltap', 'node', (evt) => {
      const data = evt.target.data();
      if (data.node_type === 'domain') {
        toggleDomainCollapse(data.id);
      } else if (data.node_type === 'issue') {
        toggleIssueCollapse(data.id);
      }
    });

    state.cy.on('tap', (evt) => {
      if (evt.target === state.cy) {
        clearHighlight();
        closeDrawer();
      }
    });

    if (state.selectedNodeId && state.cy.getElementById(state.selectedNodeId).length > 0) {
      highlightNeighborhood(state.selectedNodeId);
    }
  }

  function toggleDomainCollapse(domainId) {
    if (state.collapsedDomains.has(domainId)) {
      state.collapsedDomains.delete(domainId);
    } else {
      state.collapsedDomains.add(domainId);
    }
    renderGraph();
  }

  function toggleIssueCollapse(issueId) {
    if (state.collapsedIssues.has(issueId)) {
      state.collapsedIssues.delete(issueId);
    } else {
      state.collapsedIssues.add(issueId);
    }
    renderGraph({ preserveViewport: true });
  }

  function highlightNeighborhood(nodeId) {
    if (!state.cy) return;
    const target = state.cy.getElementById(nodeId);
    if (!target || target.length === 0) return;

    state.cy.elements().removeClass('highlighted dimmed');
    const neighborhood = target.closedNeighborhood();
    state.cy.elements().not(neighborhood).addClass('dimmed');
    neighborhood.addClass('highlighted');
  }

  function clearHighlight() {
    const hadSelection = Boolean(state.selectedNodeId);
    state.selectedNodeId = null;
    if (state.entityMode === 'focused' && state.viewMode !== 'graph' && hadSelection) {
      renderGraph({ preserveViewport: true });
      return;
    }
    if (!state.cy) return;
    state.cy.elements().removeClass('highlighted dimmed');
  }

  function selectNode(nodeId) {
    const nodeData = (state.raw?.nodes || []).find(n => n.id === nodeId);
    if (!nodeData) return;

    const changed = state.selectedNodeId !== nodeId;
    state.selectedNodeId = nodeId;

    // In focused entity mode, re-render smoothly so the selected issue's linked entities bloom around it
    if (changed && state.entityMode === 'focused' && state.viewMode !== 'graph' && nodeData.node_type === 'issue') {
      renderGraph({ preserveViewport: true });
    } else {
      highlightNeighborhood(nodeId);
    }

    openDrawer(nodeData);
  }

  function createEl(tag, className, text) {
    const el = document.createElement(tag);
    if (className) el.className = className;
    if (text !== undefined && text !== null) el.textContent = text;
    return el;
  }

  function sanitizeHttpUrl(rawUrl) {
    if (!rawUrl) return '';
    try {
      const parsed = new URL(String(rawUrl).trim(), window.location.origin);
      if (parsed.protocol === 'https:' || parsed.protocol === 'http:') {
        return parsed.href;
      }
    } catch (_) { /* invalid URL */ }
    return '';
  }

  function safeSeverityClass(sev) {
    const norm = String(sev || 'info').trim().toLowerCase();
    return ['critical', 'high', 'medium', 'info'].includes(norm) ? norm : 'info';
  }

  function isSafeReportFilePath(filePath) {
    return typeof filePath === 'string' && /^public\/data\/reports\/[A-Za-z0-9._-]+\.md$/.test(filePath) && !filePath.includes('..');
  }

  function buildPatchTicketText(node) {
    const priority = getPriorityScore(node);
    const cves = (node.cve_ids || []).join(', ') || 'None assigned';
    const tech = (node.affected_tech || []).join(', ') || 'See advisory';
    const cvss = typeof node.cvss_score === 'number' ? `${node.cvss_score.toFixed(1)} (${node.cvss_vector || 'N/A'})` : 'N/A';
    const epss = typeof node.epss_score === 'number'
      ? `${(node.epss_score * 100).toFixed(1)}%${typeof node.epss_percentile === 'number' ? ` (Top ${Math.max(0.1, 100 - node.epss_percentile).toFixed(1)}%)` : ''}`
      : 'N/A';
    const kevParts = [node.cisa_kev ? 'Yes (Actively Exploited)' : 'No'];
    if (node.kev_due_date) kevParts.push(`Due: ${node.kev_due_date}`);
    if (node.ransomware_use && node.ransomware_use !== 'Unknown') kevParts.push(`Ransomware: ${node.ransomware_use}`);
    const controls = (node.controls || []).map(c => typeof c === 'string' ? c : `${c.framework || ''} ${c.id || ''}`.trim()).filter(Boolean).join('; ') || 'N/A';
    const shodanTotal = node.shodan_exposure?.total ? `${formatExposureCount(node.shodan_exposure.total)} global exposed hosts (${node.shodan_exposure.query || ''})` : 'Not mapped';

    return [
      `## [Security Triage] ${node.label}`,
      `- **Domain:** ${node.domain_label || 'N/A'}`,
      `- **Severity / Composite Priority:** ${node.severity || 'Info'} | Priority ${priority}/100`,
      `- **CVE(s):** ${cves}`,
      `- **CVSS:** ${cvss}`,
      `- **EPSS (30d Exploit Probability):** ${epss}`,
      `- **CISA KEV:** ${kevParts.join(' • ')}`,
      `- **Public PoC Observed:** ${node.has_poc ? 'Yes' : 'No listed PoC'}`,
      `- **Affected Tech / Vendors:** ${tech}`,
      `- **Global Exposure (Shodan):** ${shodanTotal}`,
      `- **Mapped Controls:** ${controls}`,
      ``,
      `### Summary`,
      `${node.summary || 'No summary provided.'}`,
      ``,
      `### Recommended Remediation`,
      `${node.remediation || 'Review vendor advisory and apply available security patches.'}`,
      ``,
      `### Reference`,
      `${node.source_url || 'https://ihackpy.github.io/CyberFeed/'}`
    ].join('\n');
  }

  function openDrawer(node) {
    dom.drawerBadges.innerHTML = '';
    const typeLabels = {
      root: 'CENTRAL ROOT',
      domain: 'CORE DOMAIN',
      issue: 'THREAT ADVISORY',
      vendor: 'AFFECTED VENDOR',
      ttp: 'MITRE ATT&CK TTP',
      control: 'GRC CONTROL',
      tool: 'CYBERFEED SUITE TOOL'
    };
    dom.drawerBadges.appendChild(createEl('span', 'badge badge-type', typeLabels[node.node_type] || node.node_type));

    const sev = node.severity || 'Info';
    dom.drawerBadges.appendChild(createEl('span', `badge badge-sev-${safeSeverityClass(sev)}`, sev));

    if (node.cisa_kev) {
      dom.drawerBadges.appendChild(createEl('span', 'badge badge-kev', 'CISA KEV'));
    }
    if (String(node.ransomware_use || '').toLowerCase() === 'known') {
      dom.drawerBadges.appendChild(createEl('span', 'badge badge-ransom', 'RANSOMWARE KNOWN'));
    }
    if (node.has_poc) {
      dom.drawerBadges.appendChild(createEl('span', 'badge badge-poc', 'PUBLIC POC'));
    }
    if (node.node_type === 'issue') {
      const pScore = getPriorityScore(node);
      dom.drawerBadges.appendChild(createEl('span', `badge badge-priority${pScore >= 70 ? ' high' : ''}`, `PRIORITY ${pScore}/100`));
      if (matchesMyStack(node, getLinkedVendorsText(node))) {
        dom.drawerBadges.appendChild(createEl('span', 'badge badge-stack', 'MY STACK'));
      }
    }

    dom.drawerTitle.textContent = node.label;

    dom.drawerMetaRow.innerHTML = '';
    if (node.domain_label) {
      dom.drawerMetaRow.appendChild(createEl('span', null, `Domain: ${node.domain_label}`));
    }
    if (node.date) {
      dom.drawerMetaRow.appendChild(createEl('span', null, `Date: ${node.date}`));
    }
    if (node.source_name) {
      dom.drawerMetaRow.appendChild(createEl('span', null, `Source: ${node.source_name}`));
    }

    dom.drawerActionsBar.innerHTML = '';
    if (node.node_type === 'issue') {
      const copyTicketBtn = createEl('button', 'drawer-action-btn', 'Copy Patch Ticket');
      copyTicketBtn.type = 'button';
      copyTicketBtn.addEventListener('click', async () => {
        const ticketText = buildPatchTicketText(node);
        try {
          await navigator.clipboard.writeText(ticketText);
          copyTicketBtn.textContent = 'Copied Ticket!';
          setTimeout(() => {
            copyTicketBtn.textContent = 'Copy Patch Ticket';
          }, 1800);
        } catch (_) {
          copyTicketBtn.textContent = 'Clipboard blocked';
        }
      });
      dom.drawerActionsBar.appendChild(copyTicketBtn);
    }
    if (node.node_type === 'domain') {
      const isCollapsed = state.collapsedDomains.has(node.id);
      const btn = createEl('button', 'drawer-action-btn', isCollapsed ? 'Expand Domain Branch' : 'Collapse Domain Branch');
      btn.type = 'button';
      btn.addEventListener('click', () => {
        toggleDomainCollapse(node.id);
        openDrawer(node);
      });
      dom.drawerActionsBar.appendChild(btn);

      const isolateBtn = createEl('button', 'drawer-action-btn', state.domainFilter === node.id ? 'Show All 6 Domains' : 'Focus Only This Domain');
      isolateBtn.type = 'button';
      isolateBtn.addEventListener('click', () => {
        state.domainFilter = state.domainFilter === node.id ? 'all' : node.id;
        dom.domainQuickbar.querySelectorAll('.domain-chip').forEach(c => {
          c.classList.toggle('active', c.dataset.domain === state.domainFilter);
        });
        renderGraph();
        openDrawer(node);
      });
      dom.drawerActionsBar.appendChild(isolateBtn);
    }

    const isAiRelated =
      node.id === 'tool-scopeguard' ||
      node.id === 'domain-ai' ||
      /\b(mcp|agent|agentic|prompt injection|tool|plugin|rag|llm)\b/i.test(
        `${node.label} ${node.summary || ''} ${(node.affected_tech || []).join(' ')}`
      );

    if (isAiRelated) {
      const sgCard = createEl('div', 'sg-drawer-cta');
      const head = createEl('div', 'sg-drawer-cta-head');
      head.appendChild(createEl('span', null, 'ScopeGuard by CyberFeed'));
      head.appendChild(createEl('span', 'badge badge-type', 'ZERO-TRUST AUDITOR'));
      sgCard.appendChild(head);
      sgCard.appendChild(
        createEl(
          'p',
          null,
          node.id === 'tool-scopeguard'
            ? 'Audit mcp.json, AI Agent manifests, and OpenAPI tool specs 100% client-side with zero telemetry.'
            : 'Check if your own mcp.json or AI agent manifest is exposed to this threat class — 100% client-side.'
        )
      );
      const sgLink = createEl('a', 'sg-drawer-cta-link', 'Audit MCP / Agent Config in ScopeGuard ↗');
      sgLink.href = 'https://ihackpy.github.io/ScopeGuard/';
      sgLink.target = '_blank';
      sgLink.rel = 'noopener noreferrer';
      sgCard.appendChild(sgLink);
      dom.drawerActionsBar.appendChild(sgCard);
    }

    const isBrowserEndpointRelated =
      node.id === 'tool-crxvet' ||
      node.id === 'domain-endpoint' ||
      /\b(browser|extension|chrome|firefox|edge|crx|cookie|xss|webview)\b/i.test(
        `${node.label} ${node.summary || ''} ${(node.affected_tech || []).join(' ')}`
      );

    if (isBrowserEndpointRelated) {
      const crxCard = createEl('div', 'sg-drawer-cta');
      const head = createEl('div', 'sg-drawer-cta-head');
      head.appendChild(createEl('span', null, 'CyberFeed CRXVet'));
      head.appendChild(createEl('span', 'badge badge-type', 'EXTENSION AUDITOR'));
      crxCard.appendChild(head);
      crxCard.appendChild(
        createEl(
          'p',
          null,
          node.id === 'tool-crxvet'
            ? 'Unpack .crx / .zip extensions in browser memory, audit permissions & OSV.dev CVEs, and catch privacy contradictions.'
            : 'Vet browser extensions for risky permissions, bundled JS CVEs, and privacy contradictions — 100% client-side.'
        )
      );
      const crxLink = createEl('a', 'sg-drawer-cta-link', 'Audit Browser Extension in CRXVet ↗');
      crxLink.href = 'https://ihackpy.github.io/CyberFeedCRXVet/';
      crxLink.target = '_blank';
      crxLink.rel = 'noopener noreferrer';
      crxCard.appendChild(crxLink);
      dom.drawerActionsBar.appendChild(crxCard);
    }

    // CVSS, EPSS & Priority Telemetry Card
    dom.drawerCvss.innerHTML = '';
    dom.sectionCvss.classList.remove('hidden');
    if (typeof node.cvss_score === 'number') {
      const score = node.cvss_score;
      const pct = Math.min(100, Math.max(0, (score / 10) * 100));
      const barColor = score >= 9 ? '#f43f5e' : score >= 7 ? '#f97316' : score >= 4 ? '#eab308' : '#38bdf8';

      const top = createEl('div', 'cvss-top');
      const scoreEl = createEl('span', 'cvss-score-num', `${score.toFixed(1)} / 10.0`);
      scoreEl.style.color = barColor;
      top.appendChild(scoreEl);
      top.appendChild(createEl('span', 'badge badge-type', score >= 9 ? 'CRITICAL CVSS' : score >= 7 ? 'HIGH CVSS' : 'MODERATE CVSS'));
      dom.drawerCvss.appendChild(top);

      const track = createEl('div', 'cvss-bar-track');
      const fill = createEl('div', 'cvss-bar-fill');
      fill.style.width = `${pct}%`;
      fill.style.background = barColor;
      track.appendChild(fill);
      dom.drawerCvss.appendChild(track);

      if (node.cvss_vector) {
        dom.drawerCvss.appendChild(createEl('div', 'cvss-vector', node.cvss_vector));
      }
    } else {
      dom.drawerCvss.appendChild(createEl('div', 'cvss-vector', 'CVSS: N/A (Advisory / Policy / Entity Node)'));
    }

    if (node.node_type === 'issue') {
      const telemetryGrid = createEl('div', 'telemetry-mini-grid');
      const prioScore = getPriorityScore(node);
      const prioPill = createEl('div', 'telemetry-mini-box');
      prioPill.appendChild(createEl('span', 'telemetry-mini-label', 'Priority Score'));
      prioPill.appendChild(createEl('strong', 'telemetry-mini-val', `${prioScore} / 100`));
      telemetryGrid.appendChild(prioPill);

      const epssPill = createEl('div', 'telemetry-mini-box');
      epssPill.appendChild(createEl('span', 'telemetry-mini-label', 'EPSS (30d Exploit)'));
      const epssVal = typeof node.epss_score === 'number'
        ? `${(node.epss_score * 100).toFixed(1)}%${typeof node.epss_percentile === 'number' ? ` • P${node.epss_percentile.toFixed(0)}` : ''}`
        : 'Pending / N/A';
      epssPill.appendChild(createEl('strong', 'telemetry-mini-val', epssVal));
      telemetryGrid.appendChild(epssPill);

      if (node.cisa_kev || node.kev_due_date || (node.ransomware_use && node.ransomware_use !== 'Unknown')) {
        const kevPill = createEl('div', 'telemetry-mini-box');
        kevPill.appendChild(createEl('span', 'telemetry-mini-label', 'KEV / Ransomware'));
        const kevText = [
          node.kev_due_date ? `Due ${node.kev_due_date}` : (node.cisa_kev ? 'Active KEV' : ''),
          node.ransomware_use && node.ransomware_use !== 'Unknown' ? `Ransomware: ${node.ransomware_use}` : ''
        ].filter(Boolean).join(' • ');
        kevPill.appendChild(createEl('strong', 'telemetry-mini-val', kevText || 'Active KEV'));
        telemetryGrid.appendChild(kevPill);
      }

      dom.drawerCvss.appendChild(telemetryGrid);

      const pocRefs = Array.isArray(node.poc_refs) ? node.poc_refs : [];
      if (pocRefs.length > 0) {
        const pocWrap = createEl('div', 'chip-list');
        for (const rawPocUrl of pocRefs) {
          const safePoc = sanitizeHttpUrl(rawPocUrl);
          if (!safePoc) continue;
          const a = createEl('a', 'chip mono cve-link', 'Public Exploit / PoC Ref ↗');
          a.href = safePoc;
          a.target = '_blank';
          a.rel = 'noopener noreferrer';
          pocWrap.appendChild(a);
        }
        if (pocWrap.childElementCount > 0) {
          dom.drawerCvss.appendChild(pocWrap);
        }
      }
    }

    renderDrawerExposure(node);

    dom.drawerSummary.textContent = node.summary || 'No summary provided.';

    const cves = node.cve_ids || [];
    dom.drawerCves.innerHTML = '';
    dom.sectionCves.classList.toggle('hidden', cves.length === 0);
    for (const cve of cves) {
      const a = createEl('a', 'chip mono cve-link', cve);
      a.href = `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(cve)}`;
      a.target = '_blank';
      a.rel = 'noopener noreferrer';
      dom.drawerCves.appendChild(a);
    }

    const tech = node.affected_tech || [];
    dom.drawerTech.innerHTML = '';
    dom.sectionTech.classList.toggle('hidden', tech.length === 0);
    for (const t of tech) {
      dom.drawerTech.appendChild(createEl('span', 'chip', t));
    }

    const ttps = node.mitre_ttps || [];
    dom.drawerTtps.innerHTML = '';
    dom.sectionTtps.classList.toggle('hidden', ttps.length === 0);
    for (const ttp of ttps) {
      dom.drawerTtps.appendChild(createEl('span', 'chip mono ttp-chip', ttp));
    }

    const controls = node.controls || [];
    dom.drawerControls.innerHTML = '';
    dom.sectionControls.classList.toggle('hidden', controls.length === 0);
    for (const ctrl of controls) {
      const item = createEl('div', 'control-item');
      if (typeof ctrl === 'string') {
        item.appendChild(createEl('div', 'control-item-top', ctrl));
      } else {
        item.appendChild(createEl('div', 'control-item-top', `${ctrl.framework || 'Control'} • ${ctrl.id || ''}`));
        if (ctrl.title) {
          item.appendChild(createEl('div', 'control-item-title', ctrl.title));
        }
      }
      dom.drawerControls.appendChild(item);
    }

    dom.sectionRemediation.classList.toggle('hidden', !node.remediation);
    dom.drawerRemediation.textContent = node.remediation || '';

    const nodeById = new Map((state.raw?.nodes || []).map(n => [n.id, n]));
    const relatedIds = new Set();
    for (const e of state.raw?.edges || []) {
      if (e.source === node.id && nodeById.has(e.target)) relatedIds.add(e.target);
      if (e.target === node.id && nodeById.has(e.source)) relatedIds.add(e.source);
    }

    dom.drawerRelated.innerHTML = '';
    dom.sectionRelated.classList.toggle('hidden', relatedIds.size === 0);
    for (const relId of relatedIds) {
      const relNode = nodeById.get(relId);
      if (!relNode) continue;
      const btn = createEl('button', 'related-node-btn', relNode.label);
      btn.type = 'button';
      btn.addEventListener('click', () => {
        if (state.cy && state.cy.getElementById(relId).length === 0) {
          state.collapsedDomains.delete(relNode.domain);
          state.entityMode = 'all';
          renderGraph();
        }
        selectNode(relId);
        if (state.cy) {
          const cyNode = state.cy.getElementById(relId);
          if (cyNode.length > 0) {
            state.cy.animate({ center: { eles: cyNode }, duration: 280 });
          }
        }
      });
      dom.drawerRelated.appendChild(btn);
    }

    const extraSources = Array.isArray(node.additional_sources) ? node.additional_sources : [];
    if (dom.drawerSources && dom.sectionSources) {
      dom.drawerSources.innerHTML = '';
      let validExtraCount = 0;
      for (const src of extraSources) {
        const safeUrl = sanitizeHttpUrl(src?.url);
        if (!src || !safeUrl) continue;
        validExtraCount += 1;
        const a = createEl('a', 'related-node-btn', `${src.name || 'Source'} ↗`);
        a.href = safeUrl;
        a.target = '_blank';
        a.rel = 'noopener noreferrer';
        a.style.textDecoration = 'none';
        if (src.title) a.title = src.title;
        dom.drawerSources.appendChild(a);
      }
      dom.sectionSources.classList.toggle('hidden', validExtraCount === 0);
    }

    const safePrimaryUrl = sanitizeHttpUrl(node.source_url);
    if (safePrimaryUrl) {
      dom.drawerSourceLink.href = safePrimaryUrl;
      if (node.id === 'tool-scopeguard') {
        dom.drawerSourceLink.textContent = 'Launch ScopeGuard Auditor ↗';
      } else if (node.id === 'tool-crxvet') {
        dom.drawerSourceLink.textContent = 'Launch CRXVet Auditor ↗';
      } else {
        dom.drawerSourceLink.textContent = 'Open Primary Source Advisory ↗';
      }
      dom.drawerSourceLink.classList.remove('hidden');
    } else {
      dom.drawerSourceLink.classList.add('hidden');
    }

    dom.drawer.classList.remove('closed');
    dom.drawer.setAttribute('aria-hidden', 'false');

    if (!isCompactScreen()) {
      setTimeout(() => {
        if (!state.cy) return;
        state.cy.resize();
        const cyNode = state.cy.getElementById(node.id);
        if (cyNode && cyNode.length > 0) {
          state.cy.animate({ center: { eles: cyNode.closedNeighborhood() }, duration: 220 });
        }
      }, 220);
    }
  }

  function getShodanWorkerUrl() {
    let raw = DEFAULT_SHODAN_WORKER_URL;
    try {
      const saved = localStorage.getItem(SHODAN_WORKER_STORAGE_KEY);
      if (saved && saved.trim()) raw = saved.trim();
    } catch (_) { /* ignore storage errors */ }
    if (!raw) return '';
    try {
      const parsed = new URL(raw);
      if (parsed.protocol === 'https:' || /^https?:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/i.test(raw)) {
        return raw.replace(/\/+$/, '');
      }
    } catch (_) { /* invalid URL */ }
    return '';
  }

  function formatExposureCount(num) {
    return Number(num || 0).toLocaleString();
  }

  function renderDrawerExposure(node) {
    if (!dom.sectionExposure || !dom.drawerExposure) return;
    dom.drawerExposure.innerHTML = '';

    const exp = node.shodan_exposure;
    const isInspectable = Boolean(exp) || node.node_type === 'vendor' || node.node_type === 'issue';
    dom.sectionExposure.classList.toggle('hidden', !isInspectable);
    if (!isInspectable) return;

    if (exp && typeof exp.total === 'number') {
      const countRow = createEl('div', 'exposure-count-row');
      countRow.appendChild(createEl('span', 'exposure-count-num', `${formatExposureCount(exp.total)} hosts`));
      countRow.appendChild(createEl('span', 'exposure-submeta', `Query: ${exp.query || 'N/A'}`));
      dom.drawerExposure.appendChild(countRow);

      const miniGrid = createEl('div', 'exposure-mini-grid');
      for (const c of (exp.countries || []).slice(0, 4)) {
        miniGrid.appendChild(createEl('span', 'chip mono', `${c.name}: ${formatExposureCount(c.count)}`));
      }
      for (const p of (exp.ports || []).slice(0, 3)) {
        miniGrid.appendChild(createEl('span', 'chip mono', `:${p.name}`));
      }
      if (miniGrid.childElementCount > 0) {
        dom.drawerExposure.appendChild(miniGrid);
      }
      dom.drawerExposure.appendChild(
        createEl('div', 'exposure-submeta', `Aggregate Shodan count (0 host IPs exposed)`)
      );
    } else {
      dom.drawerExposure.appendChild(
        createEl(
          'div',
          'exposure-submeta',
          'Look up live Organization, Port, or Product exposure for this technology in Exposure Explorer.'
        )
      );
    }

    const cleanTerm = (node.label || '').replace(/^(Vendor|Tech):\s*/i, '').trim();
    const fallbackTerm = (node.affected_tech && node.affected_tech[0]) || cleanTerm;
    const presetQuery = exp?.query || (fallbackTerm ? `product:"${fallbackTerm.replace(/["\\]/g, '')}"` : '');

    const actionBtn = createEl('button', 'drawer-action-btn', 'Inspect Exposure in Explorer');
    actionBtn.type = 'button';
    actionBtn.addEventListener('click', () => {
      openExposureModal('query', presetQuery);
    });
    dom.drawerExposure.appendChild(actionBtn);
  }

  function updateProxyStatusUI() {
    if (!dom.expProxyDot || !dom.expProxyStatusText) return;
    const workerUrl = getShodanWorkerUrl();
    dom.expProxyDot.classList.toggle('connected', Boolean(workerUrl));
    if (workerUrl) {
      dom.expProxyStatusText.textContent = 'Live Exposure Engine active • In-page Domain, Org, Port & IP lookups ready';
      if (dom.expWorkerUrlInput) dom.expWorkerUrlInput.value = workerUrl;
    } else {
      dom.expProxyStatusText.textContent = 'IP Address & Watchlist active • Domain, Org & Port queries open directly in Shodan';
    }
  }

  function setExposureMode(mode) {
    state.expMode = ['domain', 'org', 'port', 'ip', 'query'].includes(mode) ? mode : 'domain';
    if (dom.expModeTabs) {
      dom.expModeTabs.querySelectorAll('.exp-tab').forEach(tab => {
        const active = tab.dataset.mode === state.expMode;
        tab.classList.toggle('active', active);
        tab.setAttribute('aria-selected', String(active));
      });
    }
    const placeholders = {
      domain: 'e.g., example.com, mozilla.org, cloudflare.com...',
      org: 'e.g., Cloudflare, Microsoft, OVH...',
      port: 'e.g., 11434 (Ollama), 3389 (RDP), 6379 (Redis)...',
      ip: 'e.g., 1.1.1.1 or 8.8.8.8...',
      query: 'e.g., product:"OpenSSH" or http.title:"FortiGate"'
    };
    if (dom.expQueryInput) {
      dom.expQueryInput.placeholder = placeholders[state.expMode];
    }
    if (dom.expCountryInput) {
      dom.expCountryInput.classList.toggle('hidden', state.expMode === 'ip');
    }
  }

  function buildShodanSearchQuery(mode, rawValue, countryRaw) {
    const val = (rawValue || '').trim();
    const country = (countryRaw || '').trim().toUpperCase().replace(/[^A-Z]/g, '');
    if (!val) return '';

    let q = '';
    if (mode === 'domain') {
      const cleanDomain = val
        .replace(/^hostname:/i, '')
        .replace(/^https?:\/\//i, '')
        .split('/')[0]
        .replace(/["\\\s]/g, '')
        .toLowerCase();
      if (!cleanDomain || !cleanDomain.includes('.')) return '';
      q = `hostname:${cleanDomain}`;
    } else if (mode === 'org') {
      const cleanOrg = val.replace(/^org:/i, '').replace(/["\\]/g, '').trim();
      q = /\s/.test(cleanOrg) ? `org:"${cleanOrg}"` : `org:${cleanOrg}`;
    } else if (mode === 'port') {
      const digits = val.replace(/\D/g, '');
      if (!digits) return '';
      q = `port:${digits}`;
    } else if (mode === 'ip') {
      return val;
    } else {
      q = val;
    }

    if (country && country.length === 2 && !/\bcountry:/i.test(q)) {
      q += ` country:${country}`;
    }
    return q;
  }

  function guessDomainFromOrg(rawVal) {
    const clean = (rawVal || '').replace(/^org:/i, '').replace(/["']/g, '').trim().toLowerCase();
    if (/^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(clean)) return clean;
    const stripped = clean
      .replace(/\b(inc|incorporated|llc|ltd|limited|corp|corporation|co|gmbh|kg|plc|sa|sarl|bv|ag)\b\.?/g, ' ')
      .replace(/[^a-z0-9]+/g, '')
      .trim();
    return stripped.length >= 2 ? `${stripped}.com` : '';
  }

  function findCorrelatedBrainMapNodes(terms) {
    const stopwords = new Set(['server', 'client', 'cloud', 'system', 'systems', 'service', 'software', 'http', 'https', 'port']);
    const cleanTerms = [];
    for (const raw of terms || []) {
      const str = String(raw || '').trim();
      if (!str || /^\d+$/.test(str)) continue;
      if (/^cpe:/i.test(str)) {
        const parts = str.replace(/^cpe:(?:2\.3:)?[aho]:/i, '').split(':').slice(0, 2);
        for (const p of parts) {
          const cleanP = p.replace(/[_-]+/g, ' ').trim().toLowerCase();
          if (cleanP.length >= 3 && !stopwords.has(cleanP)) cleanTerms.push(cleanP);
        }
        continue;
      }
      const stripped = str
        .replace(/\b(?:org|product|http\.title|country|port|net|asn):/gi, ' ')
        .replace(/["'()]/g, ' ')
        .trim()
        .toLowerCase();
      if (stripped.length >= 3 && !/^\d+$/.test(stripped)) cleanTerms.push(stripped);
      for (const token of stripped.split(/\s+/)) {
        if (token.length >= 4 && !/^\d+$/.test(token) && !stopwords.has(token)) {
          cleanTerms.push(token);
        }
      }
    }
    const uniqueTerms = [...new Set(cleanTerms)];
    if (!uniqueTerms.length) return [];

    const nodes = (state.raw?.nodes || []).filter(n => n.node_type === 'issue' || n.node_type === 'vendor');
    const matches = [];
    for (const node of nodes) {
      const haystack = `${node.id} ${node.label} ${node.summary || ''} ${(node.cve_ids || []).join(' ')} ${(node.affected_tech || []).join(' ')}`.toLowerCase();
      if (uniqueTerms.some(term => haystack.includes(term))) {
        matches.push(node);
      }
      if (matches.length >= 8) break;
    }
    return matches;
  }

  const CRITICAL_INTERNAL_PORTS = {
    23: 'Telnet',
    161: 'SNMP',
    445: 'SMB',
    3306: 'MySQL',
    5432: 'PostgreSQL',
    6379: 'Redis',
    9200: 'Elasticsearch',
    11434: 'Ollama AI',
    27017: 'MongoDB'
  };

  const SENSITIVE_ADMIN_PORTS = {
    22: 'SSH',
    3389: 'RDP',
    5900: 'VNC',
    8443: 'Admin/VPN HTTPS',
    10443: 'SSL VPN',
    9443: 'Mgmt HTTPS',
    4443: 'Admin HTTPS',
    2082: 'cPanel',
    2087: 'WHM',
    8080: 'Alt Web/Proxy'
  };

  const EXPECTED_WEB_PORTS = {
    53: 'DNS',
    80: 'HTTP',
    443: 'HTTPS'
  };

  function renderAttackSurfaceAssessment(container, { portNumbers, productNames, cves = [], correlatedMatches = [], total = 0 }) {
    const critPorts = [];
    const adminPorts = [];
    const webPorts = [];
    for (const p of portNumbers || []) {
      const num = Number(p);
      if (CRITICAL_INTERNAL_PORTS[num]) critPorts.push(`${num} (${CRITICAL_INTERNAL_PORTS[num]})`);
      else if (SENSITIVE_ADMIN_PORTS[num]) adminPorts.push(`${num} (${SENSITIVE_ADMIN_PORTS[num]})`);
      else if (EXPECTED_WEB_PORTS[num]) webPorts.push(`${num} (${EXPECTED_WEB_PORTS[num]})`);
    }

    const kevOrCrit = correlatedMatches.filter(n => n.cisa_kev || n.severity === 'Critical');
    const sensitiveProds = (productNames || []).filter(p =>
      /(forti|big-?ip|exchange|citrix|ivanti|ollama|iis|apache|nginx|openssh|kubernetes|vmware|pulse|sonicwall)/i.test(p)
    );

    let levelClass = 'risk-low';
    let levelLabel = 'LOW / PUBLIC EDGE';
    if (critPorts.length > 0 || cves.length >= 3) {
      levelClass = 'risk-critical';
      levelLabel = 'CRITICAL EXPOSURE';
    } else if (adminPorts.length > 0 || kevOrCrit.length > 0) {
      levelClass = 'risk-high';
      levelLabel = 'ELEVATED ATTACK SURFACE';
    } else if (webPorts.length > 0 || total > 0) {
      levelClass = 'risk-moderate';
      levelLabel = 'WEB PERIMETER REVIEW';
    }

    const card = createEl('div', 'exp-risk-card');
    const head = createEl('div', 'exp-risk-header');
    head.appendChild(createEl('h4', null, 'Attack Surface & Team Action Assessment'));
    head.appendChild(createEl('span', `exp-risk-badge ${levelClass}`, levelLabel));
    card.appendChild(head);

    const list = createEl('div', 'exp-risk-list');
    const addItem = (sevClass, title, body) => {
      const row = createEl('div', `exp-risk-item ${sevClass}`);
      row.appendChild(createEl('strong', null, title));
      row.appendChild(createEl('span', null, body));
      list.appendChild(row);
    };

    if (critPorts.length > 0) {
      addItem(
        'sev-critical',
        `Should NOT Be Open to Web: ${critPorts.join(', ')}`,
        'Internal databases, file shares, SNMP, or AI inference APIs are directly reachable on the public internet. Restrict behind VPN/VPC or IP allowlists unless strictly required.'
      );
    }

    if (adminPorts.length > 0) {
      addItem(
        'sev-high',
        `Sensitive Admin / Remote Access Exposed: ${adminPorts.join(', ')}`,
        'Remote management consoles and VPN/SSH/RDP ports expand brute-force and exploit blast radius. Verify MFA, Zero-Trust access, and restrict management interfaces to trusted IPs.'
      );
    }

    if (webPorts.length > 0) {
      const prodNote = sensitiveProds.length
        ? ` Detected edge software (${sensitiveProds.slice(0, 4).join(', ')}) should be audited for emergency patches and WAF coverage.`
        : ' Standard public web/DNS traffic—confirm TLS hygiene, WAF rules, and that retired subdomains are decommissioned.';
      addItem('sev-info', `Public Web-Facing Ports: ${webPorts.join(', ')}`, prodNote.trim());
    }

    if (cves.length > 0 || kevOrCrit.length > 0) {
      const cveText = cves.length
        ? `${cves.length} known CVE(s) detected on this host (${cves.slice(0, 4).join(', ')})`
        : `${kevOrCrit.length} Critical/CISA KEV Brain Map advisories match technologies seen here`;
      addItem(
        'sev-critical',
        'Vulnerability & Patch Priority Signal',
        `${cveText}. Review correlated Brain Map nodes below for CVSS telemetry, MITRE TTPs, and NIST/ISO remediation steps.`
      );
    }

    if (list.childElementCount === 0) {
      addItem(
        'sev-info',
        total > 0 ? 'Publicly Reachable Footprint Detected' : 'No Public Services Found for This Filter',
        total > 0
          ? 'Review detected ports and software banners in Shodan to confirm only intentional public services remain exposed.'
          : 'Try Domain lookup (hostname:company.com) if assets are hosted behind AWS, Azure, or Cloudflare.'
      );
    }

    card.appendChild(list);
    container.appendChild(card);
  }

  function renderCorrelatedNodesCard(container, terms) {
    const matches = findCorrelatedBrainMapNodes(terms);
    const card = createEl('div', 'exp-facet-card');
    card.appendChild(createEl('h4', null, `Correlated Brain Map Intelligence (${matches.length})`));

    if (matches.length === 0) {
      card.appendChild(createEl('span', 'exposure-submeta', 'No matching advisories in the current 30-day archive.'));
      container.appendChild(card);
      return matches;
    }

    const list = createEl('div', 'exp-chip-row');
    for (const node of matches) {
      const btn = createEl('button', 'exp-facet-btn', node.label.length > 46 ? `${node.label.slice(0, 44)}...` : node.label);
      btn.type = 'button';
      btn.addEventListener('click', () => {
        closeExposureModal();
        if (state.cy && state.cy.getElementById(node.id).length === 0) {
          state.domainFilter = 'all';
          state.collapsedDomains.delete(node.domain);
          state.entityMode = 'all';
          renderGraph();
        }
        selectNode(node.id);
      });
      list.appendChild(btn);
    }
    card.appendChild(list);
    container.appendChild(card);
    return matches;
  }

  function renderWatchlistGrid() {
    if (!dom.expWatchlistGrid) return;
    dom.expWatchlistGrid.innerHTML = '';

    const snapshot = state.raw?.meta?.shodan_snapshot;
    const snapshotMap = new Map((snapshot?.ports || []).map(p => [String(p.port), p]));

    if (dom.expWatchlistMeta) {
      dom.expWatchlistMeta.textContent = snapshot?.updated_at
        ? `Updated ${formatTimestamp(snapshot.updated_at)} • Click any port to inspect`
        : 'Click any port to inspect exposure & matching threats';
    }

    for (const item of DEFAULT_WATCHED_PORTS) {
      const live = snapshotMap.get(item.port);
      const card = createEl('button', 'exp-port-card');
      card.type = 'button';
      card.appendChild(createEl('span', 'exp-port-num', `Port ${item.port}`));
      card.appendChild(createEl('span', 'exp-port-label', live?.label || item.label));
      card.appendChild(
        createEl(
          'span',
          'exp-port-count',
          live && typeof live.total === 'number' ? `${formatExposureCount(live.total)} hosts` : 'Check live / Shodan'
        )
      );
      card.addEventListener('click', () => {
        setExposureMode('port');
        if (dom.expQueryInput) dom.expQueryInput.value = item.port;
        runExposureLookup();
      });
      dom.expWatchlistGrid.appendChild(card);
    }
  }

  function renderFacetCard(parent, title, buckets, onClickPivot) {
    if (!Array.isArray(buckets) || buckets.length === 0) return;
    const card = createEl('div', 'exp-facet-card');
    card.appendChild(createEl('h4', null, title));
    const row = createEl('div', 'exp-chip-row');
    for (const b of buckets.slice(0, 8)) {
      const val = b.value ?? b.name;
      const cnt = b.count;
      if (val === undefined || val === null) continue;
      const btn = createEl('button', 'exp-facet-btn');
      btn.type = 'button';
      btn.appendChild(document.createTextNode(String(val)));
      if (typeof cnt === 'number') {
        btn.appendChild(createEl('span', 'exp-facet-cnt', formatExposureCount(cnt)));
      }
      if (onClickPivot) {
        btn.addEventListener('click', () => onClickPivot(String(val)));
      }
      row.appendChild(btn);
    }
    card.appendChild(row);
    parent.appendChild(card);
  }

  async function runExposureLookup() {
    if (!dom.expResults || !dom.expQueryInput) return;
    const rawVal = dom.expQueryInput.value.trim();
    if (!rawVal) {
      dom.expResults.classList.remove('hidden');
      dom.expResults.innerHTML = '';
      dom.expResults.appendChild(createEl('p', 'exposure-submeta', 'Enter an Organization, Port, IPv4 address, or Shodan query to inspect exposure.'));
      return;
    }

    const mode = state.expMode;
    dom.expResults.classList.remove('hidden');
    dom.expResults.innerHTML = '';
    dom.expResults.appendChild(createEl('p', 'exposure-submeta', 'Querying exposure telemetry...'));

    // Mode 1: Free keyless IPv4 lookup via Shodan InternetDB
    if (mode === 'ip') {
      const ipMatch = rawVal.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
      const validIp = ipMatch && ipMatch.slice(1).every(oct => Number(oct) >= 0 && Number(oct) <= 255);
      if (!validIp) {
        dom.expResults.innerHTML = '';
        dom.expResults.appendChild(createEl('p', 'exposure-submeta', 'Please enter a valid IPv4 address (for example: 1.1.1.1).'));
        return;
      }

      if (dom.expShodanExternalLink) {
        dom.expShodanExternalLink.href = `https://www.shodan.io/host/${encodeURIComponent(rawVal)}`;
      }

      try {
        const cacheKey = `ip:${rawVal}`;
        let data = state.exposureCache.get(cacheKey);
        if (!data) {
          const resp = await fetch(`https://internetdb.shodan.io/${encodeURIComponent(rawVal)}`);
          if (resp.status === 404) {
            state.exposureCache.set(cacheKey, { notFound: true });
            data = { notFound: true };
          } else if (!resp.ok) {
            throw new Error(`InternetDB HTTP ${resp.status}`);
          } else {
            data = await resp.json();
            state.exposureCache.set(cacheKey, data);
          }
        }
        dom.expResults.innerHTML = '';
        if (data.notFound) {
          dom.expResults.appendChild(createEl('div', 'exp-result-total', '0 indexed ports'));
          dom.expResults.appendChild(createEl('p', 'exposure-submeta', `No open ports or vulnerabilities currently recorded for ${rawVal} in Shodan InternetDB.`));
          return;
        }
        const ports = data.ports || [];
        const vulns = data.vulns || [];
        const cpes = data.cpes || [];
        const hostnames = data.hostnames || [];
        const tags = data.tags || [];

        const hero = createEl('div', 'exp-result-hero');
        const heroLeft = createEl('div');
        heroLeft.appendChild(createEl('div', 'exp-result-total', `${ports.length} Open Ports • ${vulns.length} CVEs`));
        heroLeft.appendChild(createEl('div', 'exp-result-query', `IPv4: ${data.ip || rawVal}${hostnames.length ? ` • ${hostnames.slice(0, 2).join(', ')}` : ''}`));
        hero.appendChild(heroLeft);
        if (tags.length) {
          const tagWrap = createEl('div', 'exp-chip-row');
          for (const t of tags) tagWrap.appendChild(createEl('span', 'badge badge-type', t));
          hero.appendChild(tagWrap);
        }
        dom.expResults.appendChild(hero);

        const grid = createEl('div', 'exp-facets-grid');
        renderFacetCard(
          grid,
          'Open Ports (Click to check global count)',
          ports.map(p => ({ value: p })),
          (portVal) => {
            setExposureMode('port');
            dom.expQueryInput.value = portVal;
            runExposureLookup();
          }
        );

        const cveCard = createEl('div', 'exp-facet-card');
        cveCard.appendChild(createEl('h4', null, `Known CVEs (${vulns.length})`));
        const cveRow = createEl('div', 'exp-chip-row');
        if (vulns.length === 0) {
          cveRow.appendChild(createEl('span', 'exposure-submeta', 'None reported by InternetDB.'));
        } else {
          for (const cve of vulns.slice(0, 14)) {
            const a = createEl('a', 'chip mono cve-link', cve);
            a.href = `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(cve)}`;
            a.target = '_blank';
            a.rel = 'noopener noreferrer';
            cveRow.appendChild(a);
          }
        }
        cveCard.appendChild(cveRow);
        grid.appendChild(cveCard);

        if (cpes.length) {
          renderFacetCard(grid, 'Detected Software CPEs', cpes.slice(0, 8).map(c => ({ value: c })), null);
        }
        const cpeProducts = cpes
          .map(c => String(c).replace(/^cpe:(?:2\.3:)?[aho]:/i, '').split(':')[1] || '')
          .filter(Boolean);
        const ipMatches = findCorrelatedBrainMapNodes([...vulns, ...cpes]);
        renderAttackSurfaceAssessment(dom.expResults, {
          portNumbers: ports,
          productNames: cpeProducts,
          cves: vulns,
          correlatedMatches: ipMatches,
          total: ports.length
        });
        dom.expResults.appendChild(grid);

        renderCorrelatedNodesCard(dom.expResults, [...vulns, ...cpes]);
      } catch (err) {
        dom.expResults.innerHTML = '';
        dom.expResults.appendChild(createEl('p', 'exposure-submeta', `Failed to query Shodan InternetDB: ${err.message}`));
      }
      return;
    }

    // Mode 2: Domain / Organization / Port / Custom Query via Worker Proxy (0 credits) + Pre-indexed Fallback
    const query = buildShodanSearchQuery(mode, rawVal, dom.expCountryInput?.value);
    if (!query) {
      dom.expResults.innerHTML = '';
      dom.expResults.appendChild(
        createEl(
          'p',
          'exposure-submeta',
          mode === 'domain'
            ? 'Enter a valid domain name (for example: example.com).'
            : 'Enter a valid organization name, numeric port, or Shodan filter query.'
        )
      );
      return;
    }

    if (dom.expShodanExternalLink) {
      dom.expShodanExternalLink.href = `https://www.shodan.io/search?query=${encodeURIComponent(query)}`;
    }

    const workerUrl = getShodanWorkerUrl();
    const snapshotPort = mode === 'port'
      ? (state.raw?.meta?.shodan_snapshot?.ports || []).find(p => String(p.port) === rawVal.replace(/\D/g, ''))
      : null;

    if (!workerUrl) {
      dom.expResults.innerHTML = '';
      const hero = createEl('div', 'exp-result-hero');
      const heroLeft = createEl('div');
      if (snapshotPort) {
        heroLeft.appendChild(createEl('div', 'exp-result-total', `${formatExposureCount(snapshotPort.total)} exposed hosts (Daily Snapshot)`));
      } else {
        heroLeft.appendChild(createEl('div', 'exp-result-total', 'Ready to Inspect on Shodan'));
      }
      heroLeft.appendChild(createEl('div', 'exp-result-query', `Shodan Query: ${query}`));
      hero.appendChild(heroLeft);
      const extBtn = createEl('a', 'sg-primary-btn', 'Open Live Results in Shodan ↗');
      extBtn.href = `https://www.shodan.io/search?query=${encodeURIComponent(query)}`;
      extBtn.target = '_blank';
      extBtn.rel = 'noopener noreferrer';
      hero.appendChild(extBtn);
      dom.expResults.appendChild(hero);

      if (snapshotPort) {
        const grid = createEl('div', 'exp-facets-grid');
        renderFacetCard(grid, 'Top Organizations (Snapshot)', snapshotPort.orgs || [], (orgName) => {
          setExposureMode('org');
          dom.expQueryInput.value = orgName;
          runExposureLookup();
        });
        renderFacetCard(grid, 'Top Countries (Snapshot)', snapshotPort.countries || [], null);
        dom.expResults.appendChild(grid);
      } else {
        dom.expResults.appendChild(
          createEl(
            'p',
            'exposure-submeta',
            'Matching Brain Map advisories are shown below. Click "Open Live Results in Shodan ↗" to view exposed hosts directly on Shodan.'
          )
        );
      }

      const pivotTerms = [rawVal, snapshotPort?.label, mode === 'port' ? `port ${rawVal}` : ''].filter(Boolean);
      renderCorrelatedNodesCard(dom.expResults, pivotTerms);
      return;
    }

    try {
      const cacheKey = `worker:${query}`;
      let data = state.exposureCache.get(cacheKey);
      const fromMemCache = Boolean(data);
      if (!data) {
        const resp = await fetch(`${workerUrl}/count?q=${encodeURIComponent(query)}&facets=org:8,port:8,country:8,product:8`);
        data = await resp.json();
        if (!resp.ok) {
          throw new Error(data.error || `Worker HTTP ${resp.status}`);
        }
        state.exposureCache.set(cacheKey, data);
      }

      dom.expResults.innerHTML = '';
      const hero = createEl('div', 'exp-result-hero');
      const heroLeft = createEl('div');
      heroLeft.appendChild(createEl('div', 'exp-result-total', `${formatExposureCount(data.total)} exposed hosts`));
      heroLeft.appendChild(createEl('div', 'exp-result-query', `Query: ${data.query || query} • Aggregate count (${fromMemCache ? 'Cached Instant' : '0 Shodan credits'})`));
      hero.appendChild(heroLeft);

      const extBtn = createEl('a', 'sg-secondary-btn', 'Inspect Hosts on Shodan ↗');
      extBtn.href = `https://www.shodan.io/search?query=${encodeURIComponent(query)}`;
      extBtn.target = '_blank';
      extBtn.rel = 'noopener noreferrer';
      hero.appendChild(extBtn);
      dom.expResults.appendChild(hero);

      if (mode === 'org' && Number(data.total || 0) < 15) {
        const suggestedDomain = guessDomainFromOrg(rawVal);
        if (suggestedDomain) {
          const tip = createEl('div', 'exp-domain-tip');
          tip.appendChild(
            createEl(
              'span',
              null,
              `Only ${formatExposureCount(data.total)} WHOIS-owned IP(s) matched org:"${rawVal}". Cloud-hosted web apps (AWS/Azure/Cloudflare) appear under Domain lookup.`
            )
          );
          const tipBtn = createEl('button', 'sg-primary-btn', `Check Domain: ${suggestedDomain}`);
          tipBtn.type = 'button';
          tipBtn.addEventListener('click', () => {
            setExposureMode('domain');
            dom.expQueryInput.value = suggestedDomain;
            runExposureLookup();
          });
          tip.appendChild(tipBtn);
          dom.expResults.appendChild(tip);
        }
      }

      const facets = data.facets || {};
      const facetTerms = [
        rawVal,
        ...(facets.product || []).slice(0, 4).map(p => p.value),
        ...(facets.org || []).slice(0, 2).map(o => o.value)
      ];
      const correlatedMatches = findCorrelatedBrainMapNodes(facetTerms);

      renderAttackSurfaceAssessment(dom.expResults, {
        portNumbers: (facets.port || []).map(p => p.value),
        productNames: (facets.product || []).map(p => p.value),
        correlatedMatches,
        total: Number(data.total || 0)
      });

      const grid = createEl('div', 'exp-facets-grid');
      renderFacetCard(grid, 'Top Organizations / ASNs', facets.org || [], (orgName) => {
        setExposureMode('org');
        dom.expQueryInput.value = orgName;
        runExposureLookup();
      });
      renderFacetCard(grid, 'Top Open Ports', facets.port || [], (portVal) => {
        setExposureMode('port');
        dom.expQueryInput.value = portVal;
        runExposureLookup();
      });
      renderFacetCard(grid, 'Top Countries', facets.country || [], (cVal) => {
        if (dom.expCountryInput) dom.expCountryInput.value = cVal;
        runExposureLookup();
      });
      renderFacetCard(grid, 'Top Detected Products', facets.product || [], (prodVal) => {
        setExposureMode('query');
        dom.expQueryInput.value = `product:"${prodVal.replace(/["\\]/g, '')}"`;
        runExposureLookup();
      });
      if (grid.childElementCount > 0) {
        dom.expResults.appendChild(grid);
      }

      renderCorrelatedNodesCard(dom.expResults, facetTerms);
    } catch (err) {
      dom.expResults.innerHTML = '';
      dom.expResults.appendChild(createEl('p', 'exposure-submeta', `Shodan Worker lookup error: ${err.message}`));
    }
  }

  function openExposureModal(presetMode = null, presetValue = '') {
    if (!dom.expModal) return;
    updateProxyStatusUI();
    renderWatchlistGrid();
    if (presetMode) {
      setExposureMode(presetMode);
    }
    if (presetValue && dom.expQueryInput) {
      dom.expQueryInput.value = presetValue;
      runExposureLookup();
    }
    dom.expModal.classList.remove('hidden');
  }

  function closeExposureModal() {
    if (dom.expModal) dom.expModal.classList.add('hidden');
  }

  function appendInlineMarkdown(parent, text) {
    const tokenRe = /(\*\*[^*]+\*\*|`[^`]+`|\[[^\]]+\]\(https?:\/\/[^\s)]+\)|https?:\/\/[^\s<>"')]+|\*[^*\n]+\*)/g;
    let cursor = 0;
    let match;
    while ((match = tokenRe.exec(text)) !== null) {
      if (match.index > cursor) {
        parent.appendChild(document.createTextNode(text.slice(cursor, match.index)));
      }
      const token = match[0];
      if (token.startsWith('**') && token.endsWith('**')) {
        const strong = document.createElement('strong');
        appendInlineMarkdown(strong, token.slice(2, -2));
        parent.appendChild(strong);
      } else if (token.startsWith('*') && token.endsWith('*') && token.length > 2) {
        const em = document.createElement('em');
        appendInlineMarkdown(em, token.slice(1, -1));
        parent.appendChild(em);
      } else if (token.startsWith('`') && token.endsWith('`')) {
        const code = document.createElement('code');
        code.textContent = token.slice(1, -1);
        parent.appendChild(code);
      } else if (token.startsWith('[')) {
        const m = token.match(/^\[([^\]]+)\]\((https?:\/\/[^\s)]+)\)$/);
        const safeHref = m ? sanitizeHttpUrl(m[2]) : '';
        if (m && safeHref) {
          const a = document.createElement('a');
          a.textContent = m[1];
          a.href = safeHref;
          a.target = '_blank';
          a.rel = 'noopener noreferrer';
          parent.appendChild(a);
        } else {
          parent.appendChild(document.createTextNode(token));
        }
      } else {
        const safeHref = sanitizeHttpUrl(token);
        if (safeHref) {
          const a = document.createElement('a');
          a.textContent = token;
          a.href = safeHref;
          a.target = '_blank';
          a.rel = 'noopener noreferrer';
          parent.appendChild(a);
        } else {
          parent.appendChild(document.createTextNode(token));
        }
      }
      cursor = match.index + token.length;
    }
    if (cursor < text.length) {
      parent.appendChild(document.createTextNode(text.slice(cursor)));
    }
  }

  function renderMarkdownSafe(markdown, container) {
    container.innerHTML = '';
    const lines = String(markdown || '').replace(/\r\n/g, '\n').split('\n');
    let i = 0;

    const splitTableRow = (rowLine) =>
      rowLine.trim().replace(/^\|/, '').replace(/\|$/, '').split('|').map(c => c.trim());

    while (i < lines.length) {
      const line = lines[i];
      const trimmed = line.trim();

      if (!trimmed) {
        i += 1;
        continue;
      }

      if (/^---+$/.test(trimmed)) {
        container.appendChild(document.createElement('hr'));
        i += 1;
        continue;
      }

      const hMatch = trimmed.match(/^(#{1,3})\s+(.+)$/);
      if (hMatch) {
        const tag = `h${hMatch[1].length}`;
        const hEl = document.createElement(tag);
        appendInlineMarkdown(hEl, hMatch[2]);
        container.appendChild(hEl);
        i += 1;
        continue;
      }

      if (trimmed.startsWith('>')) {
        const bq = document.createElement('blockquote');
        const quoteLines = [];
        while (i < lines.length && lines[i].trim().startsWith('>')) {
          quoteLines.push(lines[i].trim().replace(/^>\s?/, ''));
          i += 1;
        }
        appendInlineMarkdown(bq, quoteLines.join(' '));
        container.appendChild(bq);
        continue;
      }

      if (trimmed.startsWith('|') && i + 1 < lines.length && /^\|?[\s:|-]+\|/.test(lines[i + 1].trim())) {
        const wrap = createEl('div', 'rep-table-wrap');
        const table = createEl('table', 'rep-table');
        const thead = document.createElement('thead');
        const headRow = document.createElement('tr');
        for (const hCell of splitTableRow(trimmed)) {
          const th = document.createElement('th');
          appendInlineMarkdown(th, hCell);
          headRow.appendChild(th);
        }
        thead.appendChild(headRow);
        table.appendChild(thead);

        i += 2;
        const tbody = document.createElement('tbody');
        while (i < lines.length && lines[i].trim().startsWith('|')) {
          const tr = document.createElement('tr');
          for (const cell of splitTableRow(lines[i])) {
            const td = document.createElement('td');
            appendInlineMarkdown(td, cell);
            tr.appendChild(td);
          }
          tbody.appendChild(tr);
          i += 1;
        }
        table.appendChild(tbody);
        wrap.appendChild(table);
        container.appendChild(wrap);
        continue;
      }

      if (/^[-*]\s+/.test(trimmed)) {
        const ul = document.createElement('ul');
        while (i < lines.length && /^[-*]\s+/.test(lines[i].trim())) {
          const li = document.createElement('li');
          appendInlineMarkdown(li, lines[i].trim().replace(/^[-*]\s+/, ''));
          ul.appendChild(li);
          i += 1;
        }
        container.appendChild(ul);
        continue;
      }

      if (/^\d+\.\s+/.test(trimmed)) {
        const ol = document.createElement('ol');
        while (i < lines.length && /^\d+\.\s+/.test(lines[i].trim())) {
          const li = document.createElement('li');
          appendInlineMarkdown(li, lines[i].trim().replace(/^\d+\.\s+/, ''));
          ol.appendChild(li);
          i += 1;
        }
        container.appendChild(ol);
        continue;
      }

      const paraLines = [];
      while (
        i < lines.length &&
        lines[i].trim() &&
        !/^(#{1,3}\s+|---|>|\||[-*]\s+|\d+\.\s+)/.test(lines[i].trim())
      ) {
        paraLines.push(lines[i].trim());
        i += 1;
      }
      const p = document.createElement('p');
      appendInlineMarkdown(p, paraLines.join(' '));
      container.appendChild(p);
    }
  }

  function getCanonicalReportUrl(reportId) {
    const isLocal = /^(localhost|127\.0\.0\.1)$/i.test(window.location.hostname);
    const base = isLocal
      ? 'https://ihackpy.github.io/CyberFeed/'
      : `${window.location.origin}${window.location.pathname}`;
    const url = new URL(base);
    if (reportId) url.searchParams.set('report', reportId);
    return url.toString();
  }

  function updateReportActionsState(report) {
    if (dom.btnRepFocusNode) {
      const hasNode = Boolean(report?.brain_map_node_id && (state.raw?.nodes || []).some(n => n.id === report.brain_map_node_id));
      dom.btnRepFocusNode.classList.toggle('hidden', !hasNode);
    }
    if (dom.btnRepCheckExposure) {
      dom.btnRepCheckExposure.classList.toggle('hidden', !report?.exposure_query);
    }
    if (dom.btnRepDownload) {
      dom.btnRepDownload.classList.toggle('hidden', !state.activeReportMarkdown);
    }
    if (report) {
      const shareUrl = getCanonicalReportUrl(report.id);
      const shareText = `${report.title} — CyberFeed Threat Intelligence Advisory`;

      if (dom.btnRepCopyLink) {
        dom.btnRepCopyLink.classList.remove('hidden');
      }
      if (dom.btnRepShareLinkedin) {
        const liHref = sanitizeHttpUrl(`https://www.linkedin.com/sharing/share-offsite/?url=${encodeURIComponent(shareUrl)}`);
        if (liHref) dom.btnRepShareLinkedin.href = liHref;
        dom.btnRepShareLinkedin.classList.toggle('hidden', !liHref);
      }
      if (dom.btnRepShareX) {
        const xHref = sanitizeHttpUrl(
          `https://twitter.com/intent/tweet?text=${encodeURIComponent(shareText)}&url=${encodeURIComponent(shareUrl)}`
        );
        if (xHref) dom.btnRepShareX.href = xHref;
        dom.btnRepShareX.classList.toggle('hidden', !xHref);
      }
      if (dom.btnRepNativeShare) {
        dom.btnRepNativeShare.classList.toggle('hidden', typeof navigator.share !== 'function');
      }
      if (dom.repCopyFeedback) {
        dom.repCopyFeedback.classList.add('hidden');
      }
    }
  }

  function renderReportsList(filterQuery = '') {
    if (!dom.repList) return;
    dom.repList.innerHTML = '';
    const q = filterQuery.trim().toLowerCase();
    const filtered = (state.reportsList || []).filter(r => {
      if (!q) return true;
      const hay = `${r.id} ${r.title} ${r.summary || ''} ${(r.cve_ids || []).join(' ')} ${(r.tags || []).join(' ')}`.toLowerCase();
      return hay.includes(q);
    });

    if (filtered.length === 0) {
      dom.repList.appendChild(createEl('p', 'exposure-submeta', 'No matching reports found.'));
      return;
    }

    for (const rep of filtered) {
      const btn = createEl('button', `rep-list-item${state.activeReport?.id === rep.id ? ' active' : ''}`);
      btn.type = 'button';

      const meta = createEl('div', 'rep-item-meta');
      meta.appendChild(createEl('span', null, `${rep.id} • ${rep.date}`));
      meta.appendChild(createEl('span', `badge badge-sev-${safeSeverityClass(rep.severity)}`, rep.severity || 'Info'));
      btn.appendChild(meta);

      btn.appendChild(createEl('div', 'rep-item-title', rep.title));
      if (rep.summary) {
        btn.appendChild(createEl('div', 'rep-item-summary', rep.summary));
      }

      if ((rep.tags || []).length) {
        const tagRow = createEl('div', 'rep-item-tags');
        for (const t of rep.tags.slice(0, 4)) {
          tagRow.appendChild(createEl('span', 'chip mono', t));
        }
        btn.appendChild(tagRow);
      }

      btn.addEventListener('click', () => selectReport(rep.id));
      dom.repList.appendChild(btn);
    }
  }

  async function selectReport(reportId, { syncUrl = true } = {}) {
    const cleanId = typeof reportId === 'string' && /^[A-Za-z0-9._-]{1,64}$/.test(reportId.trim()) ? reportId.trim() : '';
    const rep = (cleanId ? (state.reportsList || []).find(r => r.id === cleanId) : null) || state.reportsList[0];
    if (!rep || !dom.repReaderBody) return;

    state.activeReport = rep;
    state.activeReportMarkdown = '';
    renderReportsList(dom.repSearchInput?.value || '');
    dom.repReaderBody.innerHTML = '';
    dom.repReaderBody.appendChild(createEl('p', 'exposure-submeta', `Loading advisory ${rep.id}...`));

    if (syncUrl && window.history?.replaceState) {
      try {
        const nextUrl = new URL(window.location.href);
        nextUrl.searchParams.set('report', rep.id);
        window.history.replaceState({}, '', nextUrl.toString());
      } catch (_) { /* ignore */ }
    }

    if (!isSafeReportFilePath(rep.markdown_file)) {
      dom.repReaderBody.innerHTML = '';
      dom.repReaderBody.appendChild(createEl('p', 'exposure-submeta', 'Invalid report path rejected by security check.'));
      updateReportActionsState(rep);
      return;
    }

    try {
      let md = state.reportTextCache.get(rep.id);
      if (!md) {
        const resp = await fetch(rep.markdown_file, { cache: 'no-cache' });
        if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
        md = await resp.text();
        state.reportTextCache.set(rep.id, md);
      }
      state.activeReportMarkdown = md;
      renderMarkdownSafe(md, dom.repReaderBody);
      dom.repReaderBody.scrollTop = 0;
    } catch (err) {
      dom.repReaderBody.innerHTML = '';
      dom.repReaderBody.appendChild(createEl('p', 'exposure-submeta', `Failed to load report content: ${err.message}`));
    }
    updateReportActionsState(rep);
  }

  async function ensureReportsLoaded() {
    if (state.reportsList.length > 0) return state.reportsList;
    try {
      const resp = await fetch(REPORTS_INDEX_URL, { cache: 'no-cache' });
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      const data = await resp.json();
      state.reportsList = Array.isArray(data.reports) ? data.reports : [];
    } catch (err) {
      console.error('Failed to load reports index:', err);
      state.reportsList = [];
    }
    return state.reportsList;
  }

  async function openReportsModal(requestedReportId = null) {
    if (!dom.reportsModal) return;
    dom.reportsModal.classList.remove('hidden');

    const cleanId = typeof requestedReportId === 'string' && /^[A-Za-z0-9._-]{1,64}$/.test(requestedReportId.trim())
      ? requestedReportId.trim()
      : '';
    if (cleanId && !state.reportTextCache.has(cleanId)) {
      const specPath = `public/data/reports/${cleanId}.md`;
      if (isSafeReportFilePath(specPath)) {
        // Speculatively fetch both index.json and <id>.md in parallel to remove the serial waterfall
        const [_, specMd] = await Promise.all([
          ensureReportsLoaded(),
          fetch(specPath, { cache: 'no-cache' }).then(r => (r.ok ? r.text() : '')).catch(() => '')
        ]);
        if (specMd) state.reportTextCache.set(cleanId, specMd);
      } else {
        await ensureReportsLoaded();
      }
    } else {
      await ensureReportsLoaded();
    }

    if (state.reportsList.length === 0) {
      if (dom.repList) {
        dom.repList.innerHTML = '';
        dom.repList.appendChild(createEl('p', 'exposure-submeta', 'No weekly reports published yet.'));
      }
      return;
    }
    const targetId = cleanId || state.activeReport?.id || state.reportsList[0].id;
    await selectReport(targetId, { syncUrl: Boolean(requestedReportId) });
  }

  function closeReportsModal() {
    if (dom.reportsModal) dom.reportsModal.classList.add('hidden');
    if (window.history?.replaceState) {
      try {
        const url = new URL(window.location.href);
        if (url.searchParams.has('report')) {
          url.searchParams.delete('report');
          window.history.replaceState({}, '', url.toString());
        }
      } catch (_) { /* ignore */ }
    }
  }

  function closeDrawer() {
    const wasOpen = !dom.drawer.classList.contains('closed');
    dom.drawer.classList.add('closed');
    dom.drawer.setAttribute('aria-hidden', 'true');
    if (wasOpen && !isCompactScreen()) {
      setTimeout(() => {
        if (!state.cy) return;
        state.cy.resize();
        state.cy.animate({ fit: { padding: getFitPadding() }, duration: 200 });
      }, 220);
    }
  }

  async function setViewMode(mode) {
    state.viewMode = mode;
    dom.btnRadialView.classList.toggle('active', mode === 'radial');
    dom.btnTreeView.classList.toggle('active', mode === 'tree');
    dom.btnGraphView.classList.toggle('active', mode === 'graph');
    if (mode === 'graph' && !hasLayout('fcose')) {
      await ensureFcoseLoaded();
    }
    renderGraph();
  }

  function renderStackModal() {
    if (!dom.stackModal) return;
    if (dom.stackSavedCount) dom.stackSavedCount.textContent = String(state.myStack.length);
    if (dom.btnClearStack) dom.btnClearStack.classList.toggle('hidden', state.myStack.length === 0);

    if (dom.stackPresets) {
      dom.stackPresets.innerHTML = '';
      const activeSet = new Set(state.myStack.map(s => s.toLowerCase()));
      for (const preset of STACK_PRESETS) {
        const isAdded = activeSet.has(preset.toLowerCase());
        const btn = createEl('button', `exp-preset-chip${isAdded ? ' active' : ''}`, preset);
        btn.type = 'button';
        btn.addEventListener('click', () => {
          const next = isAdded
            ? state.myStack.filter(s => s.toLowerCase() !== preset.toLowerCase())
            : [...state.myStack, preset];
          saveMyStack(next);
          if (next.length === 0) state.onlyStack = false;
          renderStackModal();
          renderGraph();
        });
        dom.stackPresets.appendChild(btn);
      }
    }

    if (dom.stackActiveChips) {
      dom.stackActiveChips.innerHTML = '';
      if (state.myStack.length === 0) {
        dom.stackActiveChips.appendChild(createEl('span', 'exposure-submeta', 'No technologies pinned yet. Pick presets above or add custom keywords.'));
      } else {
        for (const term of state.myStack) {
          const chip = createEl('button', 'chip stack-chip-removable', `${term} ×`);
          chip.type = 'button';
          chip.title = `Remove ${term}`;
          chip.addEventListener('click', () => {
            const next = state.myStack.filter(s => s !== term);
            saveMyStack(next);
            if (next.length === 0) state.onlyStack = false;
            renderStackModal();
            renderGraph();
          });
          dom.stackActiveChips.appendChild(chip);
        }
      }
    }

    if (dom.btnStackToggleFilter) {
      dom.btnStackToggleFilter.textContent = state.onlyStack ? 'Showing Only My Stack (Click to Show All)' : 'Filter Brain Map to My Stack';
      dom.btnStackToggleFilter.disabled = state.myStack.length === 0;
    }

    if (dom.stackMatchList && dom.stackMatchSummary) {
      dom.stackMatchList.innerHTML = '';
      const allIssues = (state.raw?.nodes || []).filter(n => n.node_type === 'issue');
      const matched = allIssues
        .filter(n => matchesMyStack(n, getLinkedVendorsText(n)))
        .sort((a, b) => getPriorityScore(b) - getPriorityScore(a));
      dom.stackMatchSummary.textContent = `${matched.length} matching advisories in 30-day archive`;

      if (state.myStack.length === 0) {
        dom.stackMatchList.appendChild(createEl('p', 'exposure-submeta', 'Pin at least one vendor or technology to preview personalized corporate threat hits.'));
      } else if (matched.length === 0) {
        dom.stackMatchList.appendChild(createEl('p', 'exposure-submeta', 'No advisories match your pinned technologies in the current 30-day archive.'));
      } else {
        for (const n of matched.slice(0, 14)) {
          const card = createEl('button', 'stack-match-card');
          card.type = 'button';
          const top = createEl('div', 'stack-match-top');
          top.appendChild(createEl('span', `badge badge-sev-${safeSeverityClass(n.severity)}`, n.severity || 'Info'));
          top.appendChild(createEl('span', 'badge badge-priority', `P${getPriorityScore(n)}`));
          if (n.cisa_kev) top.appendChild(createEl('span', 'badge badge-kev', 'KEV'));
          if (typeof n.epss_score === 'number') {
            top.appendChild(createEl('span', 'chip mono', `EPSS ${(n.epss_score * 100).toFixed(1)}%`));
          }
          top.appendChild(createEl('span', 'exposure-submeta', n.date || ''));
          card.appendChild(top);
          card.appendChild(createEl('div', 'stack-match-title', n.label));
          card.addEventListener('click', () => {
            closeStackModal();
            state.collapsedDomains.delete(n.domain);
            renderGraph();
            selectNode(n.id);
          });
          dom.stackMatchList.appendChild(card);
        }
      }
    }
  }

  function openStackModal() {
    if (!dom.stackModal) return;
    renderStackModal();
    dom.stackModal.classList.remove('hidden');
  }

  function closeStackModal() {
    if (dom.stackModal) dom.stackModal.classList.add('hidden');
  }

  function resetAllFilters() {
    state.severityFilter = 'All';
    state.dateFilter = '30d';
    state.domainFilter = 'all';
    state.onlyPriority = false;
    state.onlyKev = false;
    state.onlyStack = false;
    state.searchQuery = '';
    state.collapsedDomains.clear();
    state.collapsedIssues.clear();
    state.entityMode = 'focused';
    state.selectedNodeId = null;

    dom.searchInput.value = '';
    dom.clearSearch.classList.add('hidden');
    dom.dateFilter.value = '30d';

    dom.severityFilters.querySelectorAll('.pill').forEach(p => {
      p.classList.toggle('active', p.dataset.severity === 'All');
    });
    dom.domainQuickbar.querySelectorAll('.domain-chip').forEach(c => {
      c.classList.toggle('active', c.dataset.domain === 'all');
    });
    updateMobileFiltersBadge();
    closeDrawer();
    renderGraph();
  }

  function updateMobileFiltersBadge() {
    if (!dom.mobileFiltersBadge) return;
    const hasFilter =
      state.severityFilter !== 'All' ||
      state.dateFilter !== '30d' ||
      state.onlyPriority ||
      state.onlyKev ||
      state.onlyStack;
    dom.mobileFiltersBadge.classList.toggle('hidden', !hasFilter);
  }

  function applyTheme(theme, { reRender = false } = {}) {
    state.theme = theme === 'light' ? 'light' : 'dark';
    document.documentElement.dataset.theme = state.theme;

    const isLight = state.theme === 'light';
    if (dom.themeIconSun && dom.themeIconMoon && dom.themeToggleLabel && dom.btnThemeToggle) {
      dom.themeIconSun.classList.toggle('hidden', !isLight);
      dom.themeIconMoon.classList.toggle('hidden', isLight);
      dom.themeToggleLabel.textContent = isLight ? 'Light' : 'Dark';
      dom.btnThemeToggle.setAttribute('aria-label', isLight ? 'Switch to dark mode' : 'Switch to light mode');
    }
    if (dom.mobileThemeIconSun && dom.mobileThemeIconMoon && dom.btnMobileTheme) {
      dom.mobileThemeIconSun.classList.toggle('hidden', !isLight);
      dom.mobileThemeIconMoon.classList.toggle('hidden', isLight);
      dom.btnMobileTheme.setAttribute('aria-label', isLight ? 'Switch to dark mode' : 'Switch to light mode');
    }

    try {
      localStorage.setItem(THEME_STORAGE_KEY, state.theme);
    } catch (_) { /* ignore storage errors */ }

    if (reRender && state.cy) {
      renderGraph({ preserveViewport: true });
    }
  }

  function loadInitialTheme() {
    try {
      const saved = localStorage.getItem(THEME_STORAGE_KEY);
      if (saved === 'light' || saved === 'dark') {
        return saved;
      }
    } catch (_) { /* ignore storage errors */ }
    return 'dark';
  }

  function bindEvents() {
    const toggleTheme = () => {
      applyTheme(state.theme === 'dark' ? 'light' : 'dark', { reRender: true });
    };

    if (dom.btnThemeToggle) {
      dom.btnThemeToggle.addEventListener('click', toggleTheme);
    }
    if (dom.btnMobileTheme) {
      dom.btnMobileTheme.addEventListener('click', toggleTheme);
    }
    if (dom.btnMobileFilters && dom.topbar) {
      dom.btnMobileFilters.addEventListener('click', () => {
        const isOpen = dom.topbar.classList.toggle('mobile-filters-open');
        dom.btnMobileFilters.classList.toggle('active', isOpen);
        dom.btnMobileFilters.setAttribute('aria-expanded', String(isOpen));
        if (state.cy) {
          setTimeout(() => state.cy.resize(), 60);
        }
      });
    }

    dom.btnRadialView.addEventListener('click', () => setViewMode('radial'));
    dom.btnTreeView.addEventListener('click', () => setViewMode('tree'));
    dom.btnGraphView.addEventListener('click', () => setViewMode('graph'));

    dom.severityFilters.addEventListener('click', (e) => {
      const btn = e.target.closest('.pill');
      if (!btn) return;
      state.severityFilter = btn.dataset.severity;
      dom.severityFilters.querySelectorAll('.pill').forEach(p => p.classList.toggle('active', p === btn));
      updateMobileFiltersBadge();
      renderGraph();
    });

    dom.dateFilter.addEventListener('change', (e) => {
      state.dateFilter = e.target.value;
      updateMobileFiltersBadge();
      renderGraph();
    });

    dom.domainQuickbar.addEventListener('click', (e) => {
      const chip = e.target.closest('.domain-chip');
      if (!chip) return;
      state.domainFilter = chip.dataset.domain;
      dom.domainQuickbar.querySelectorAll('.domain-chip').forEach(c => c.classList.toggle('active', c === chip));
      renderGraph();
    });

    let searchTimer = null;
    dom.searchInput.addEventListener('input', (e) => {
      state.searchQuery = e.target.value;
      dom.clearSearch.classList.toggle('hidden', state.searchQuery.length === 0);
      clearTimeout(searchTimer);
      searchTimer = setTimeout(renderGraph, 160);
    });

    dom.clearSearch.addEventListener('click', () => {
      state.searchQuery = '';
      dom.searchInput.value = '';
      dom.clearSearch.classList.add('hidden');
      renderGraph();
    });

    dom.btnZoomIn.addEventListener('click', () => {
      if (!state.cy) return;
      state.cy.zoom({
        level: state.cy.zoom() * 1.22,
        renderedPosition: { x: dom.cyContainer.clientWidth / 2, y: dom.cyContainer.clientHeight / 2 }
      });
    });

    dom.btnZoomOut.addEventListener('click', () => {
      if (!state.cy) return;
      state.cy.zoom({
        level: state.cy.zoom() * 0.82,
        renderedPosition: { x: dom.cyContainer.clientWidth / 2, y: dom.cyContainer.clientHeight / 2 }
      });
    });

    dom.btnFit.addEventListener('click', () => {
      if (!state.cy) return;
      state.cy.fit(undefined, getFitPadding());
    });

    dom.btnToggleEntities.addEventListener('click', () => {
      state.entityMode = state.entityMode === 'all' ? 'focused' : 'all';
      renderGraph();
    });

    dom.btnExpandAll.addEventListener('click', () => {
      state.collapsedDomains.clear();
      state.collapsedIssues.clear();
      state.entityMode = 'all';
      renderGraph();
    });

    dom.btnCollapseDomains.addEventListener('click', () => {
      for (const n of state.raw?.nodes || []) {
        if (n.node_type === 'domain') state.collapsedDomains.add(n.id);
      }
      state.entityMode = 'focused';
      renderGraph();
    });

    dom.toggleLegend.addEventListener('click', () => {
      const hidden = dom.legendBody.classList.toggle('hidden');
      dom.toggleLegend.textContent = hidden ? '+' : '−';
    });

    dom.closeDrawer.addEventListener('click', () => {
      clearHighlight();
      closeDrawer();
    });

    dom.resetFiltersBtn.addEventListener('click', resetAllFilters);

    const openScopeGuardModal = () => {
      if (dom.sgModal) dom.sgModal.classList.remove('hidden');
    };
    const closeScopeGuardModal = () => {
      if (dom.sgModal) dom.sgModal.classList.add('hidden');
    };
    const openCrxVetModal = () => {
      if (dom.crxModal) dom.crxModal.classList.remove('hidden');
    };
    const closeCrxVetModal = () => {
      if (dom.crxModal) dom.crxModal.classList.add('hidden');
    };

    if (dom.btnOpenScopeGuard) dom.btnOpenScopeGuard.addEventListener('click', openScopeGuardModal);
    if (dom.btnCloseScopeGuard) dom.btnCloseScopeGuard.addEventListener('click', closeScopeGuardModal);
    if (dom.sgModalBackdrop) dom.sgModalBackdrop.addEventListener('click', closeScopeGuardModal);
    if (dom.btnFocusAiDomain) {
      dom.btnFocusAiDomain.addEventListener('click', () => {
        closeScopeGuardModal();
        state.domainFilter = 'domain-ai';
        state.collapsedDomains.delete('domain-ai');
        dom.domainQuickbar.querySelectorAll('.domain-chip').forEach(c => {
          c.classList.toggle('active', c.dataset.domain === 'domain-ai');
        });
        renderGraph();
        selectNode('tool-scopeguard');
      });
    }

    if (dom.btnOpenCrxVet) dom.btnOpenCrxVet.addEventListener('click', openCrxVetModal);
    if (dom.btnCloseCrxVet) dom.btnCloseCrxVet.addEventListener('click', closeCrxVetModal);
    if (dom.crxModalBackdrop) dom.crxModalBackdrop.addEventListener('click', closeCrxVetModal);
    if (dom.btnFocusEndpointDomain) {
      dom.btnFocusEndpointDomain.addEventListener('click', () => {
        closeCrxVetModal();
        state.domainFilter = 'domain-endpoint';
        state.collapsedDomains.delete('domain-endpoint');
        dom.domainQuickbar.querySelectorAll('.domain-chip').forEach(c => {
          c.classList.toggle('active', c.dataset.domain === 'domain-endpoint');
        });
        renderGraph();
        selectNode('tool-crxvet');
      });
    }

    if (dom.btnOpenExposure) dom.btnOpenExposure.addEventListener('click', () => openExposureModal());
    if (dom.btnCloseExposure) dom.btnCloseExposure.addEventListener('click', closeExposureModal);
    if (dom.btnCloseExposureFooter) dom.btnCloseExposureFooter.addEventListener('click', closeExposureModal);
    if (dom.expModalBackdrop) dom.expModalBackdrop.addEventListener('click', closeExposureModal);

    if (dom.btnOpenReports) dom.btnOpenReports.addEventListener('click', () => openReportsModal());
    if (dom.btnCloseReports) dom.btnCloseReports.addEventListener('click', closeReportsModal);
    if (dom.btnCloseReportsFooter) dom.btnCloseReportsFooter.addEventListener('click', closeReportsModal);
    if (dom.repModalBackdrop) dom.repModalBackdrop.addEventListener('click', closeReportsModal);

    if (dom.repSearchInput) {
      dom.repSearchInput.addEventListener('input', (e) => {
        renderReportsList(e.target.value);
      });
    }

    if (dom.btnRepFocusNode) {
      dom.btnRepFocusNode.addEventListener('click', () => {
        const nodeId = state.activeReport?.brain_map_node_id;
        if (!nodeId) return;
        const nodeObj = (state.raw?.nodes || []).find(n => n.id === nodeId);
        closeReportsModal();
        if (nodeObj) {
          if (state.cy && state.cy.getElementById(nodeId).length === 0) {
            state.severityFilter = 'All';
            state.dateFilter = '30d';
            state.domainFilter = 'all';
            state.searchQuery = '';
            dom.searchInput.value = '';
            dom.dateFilter.value = '30d';
            dom.severityFilters.querySelectorAll('.pill').forEach(p => p.classList.toggle('active', p.dataset.severity === 'All'));
            dom.domainQuickbar.querySelectorAll('.domain-chip').forEach(c => c.classList.toggle('active', c.dataset.domain === 'all'));
            state.collapsedDomains.delete(nodeObj.domain);
            renderGraph();
          }
          selectNode(nodeId);
        }
      });
    }

    if (dom.btnRepCheckExposure) {
      dom.btnRepCheckExposure.addEventListener('click', () => {
        const rep = state.activeReport;
        if (!rep?.exposure_query) return;
        closeReportsModal();
        openExposureModal(rep.exposure_mode || 'query', rep.exposure_query);
      });
    }

    if (dom.btnTriagePriority) {
      dom.btnTriagePriority.addEventListener('click', () => {
        state.onlyPriority = !state.onlyPriority;
        updateMobileFiltersBadge();
        renderGraph();
      });
    }
    if (dom.btnTriageKev) {
      dom.btnTriageKev.addEventListener('click', () => {
        state.onlyKev = !state.onlyKev;
        updateMobileFiltersBadge();
        renderGraph();
      });
    }
    if (dom.btnTriageStack) {
      dom.btnTriageStack.addEventListener('click', () => {
        if (state.myStack.length === 0) {
          openStackModal();
          return;
        }
        state.onlyStack = !state.onlyStack;
        updateMobileFiltersBadge();
        renderGraph();
      });
    }
    if (dom.kpiStackChip) {
      dom.kpiStackChip.style.cursor = 'pointer';
      dom.kpiStackChip.title = 'Click to toggle Only My Stack filter';
      dom.kpiStackChip.addEventListener('click', () => {
        state.onlyStack = !state.onlyStack;
        updateMobileFiltersBadge();
        renderGraph();
      });
    }

    if (dom.btnOpenStack) dom.btnOpenStack.addEventListener('click', openStackModal);
    if (dom.btnCloseStack) dom.btnCloseStack.addEventListener('click', closeStackModal);
    if (dom.btnCloseStackFooter) dom.btnCloseStackFooter.addEventListener('click', closeStackModal);
    if (dom.stackModalBackdrop) dom.stackModalBackdrop.addEventListener('click', closeStackModal);

    if (dom.stackAddForm && dom.stackCustomInput) {
      dom.stackAddForm.addEventListener('submit', (e) => {
        e.preventDefault();
        const terms = dom.stackCustomInput.value
          .split(',')
          .map(s => s.trim())
          .filter(s => s.length >= 2);
        if (terms.length === 0) return;
        const existingLower = new Set(state.myStack.map(s => s.toLowerCase()));
        const next = [...state.myStack];
        for (const t of terms) {
          if (!existingLower.has(t.toLowerCase())) {
            next.push(t);
            existingLower.add(t.toLowerCase());
          }
        }
        dom.stackCustomInput.value = '';
        saveMyStack(next.slice(0, 40));
        renderStackModal();
        renderGraph();
      });
    }
    if (dom.btnClearStack) {
      dom.btnClearStack.addEventListener('click', () => {
        saveMyStack([]);
        state.onlyStack = false;
        updateMobileFiltersBadge();
        renderStackModal();
        renderGraph();
      });
    }
    if (dom.btnStackToggleFilter) {
      dom.btnStackToggleFilter.addEventListener('click', () => {
        if (state.myStack.length === 0) return;
        state.onlyStack = !state.onlyStack;
        updateMobileFiltersBadge();
        closeStackModal();
        renderGraph();
      });
    }

    if (dom.btnRepDownload) {
      dom.btnRepDownload.addEventListener('click', () => {
        if (!state.activeReport || !state.activeReportMarkdown) return;
        const blob = new Blob([state.activeReportMarkdown], { type: 'text/markdown;charset=utf-8' });
        const blobUrl = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = blobUrl;
        a.download = `${state.activeReport.id}.md`;
        document.body.appendChild(a);
        a.click();
        a.remove();
        setTimeout(() => URL.revokeObjectURL(blobUrl), 1000);
      });
    }

    let copyTimer = null;
    if (dom.btnRepCopyLink) {
      dom.btnRepCopyLink.addEventListener('click', async () => {
        if (!state.activeReport) return;
        const shareUrl = getCanonicalReportUrl(state.activeReport.id);
        try {
          await navigator.clipboard.writeText(shareUrl);
          if (dom.repCopyFeedback) {
            dom.repCopyFeedback.textContent = 'Copied!';
            dom.repCopyFeedback.classList.remove('hidden');
            clearTimeout(copyTimer);
            copyTimer = setTimeout(() => dom.repCopyFeedback.classList.add('hidden'), 2000);
          }
        } catch (_) {
          if (dom.repCopyFeedback) {
            dom.repCopyFeedback.textContent = shareUrl;
            dom.repCopyFeedback.classList.remove('hidden');
          }
        }
      });
    }

    if (dom.btnRepNativeShare) {
      dom.btnRepNativeShare.addEventListener('click', async () => {
        if (!state.activeReport || typeof navigator.share !== 'function') return;
        const shareUrl = getCanonicalReportUrl(state.activeReport.id);
        try {
          await navigator.share({
            title: state.activeReport.title,
            text: state.activeReport.summary || state.activeReport.title,
            url: shareUrl
          });
        } catch (_) { /* user cancelled share */ }
      });
    }

    if (dom.expModeTabs) {
      dom.expModeTabs.addEventListener('click', (e) => {
        const tab = e.target.closest('.exp-tab');
        if (!tab) return;
        setExposureMode(tab.dataset.mode);
      });
    }

    if (dom.expSearchForm) {
      dom.expSearchForm.addEventListener('submit', (e) => {
        e.preventDefault();
        runExposureLookup();
      });
    }

    if (dom.expPresets) {
      dom.expPresets.addEventListener('click', (e) => {
        const chip = e.target.closest('.exp-preset-chip');
        if (!chip) return;
        openExposureModal(chip.dataset.mode, chip.dataset.value);
      });
    }

    if (dom.btnToggleProxyConfig && dom.expProxyConfig) {
      dom.btnToggleProxyConfig.addEventListener('click', () => {
        dom.expProxyConfig.classList.toggle('hidden');
      });
    }

    if (dom.btnSaveWorkerUrl && dom.expWorkerUrlInput) {
      dom.btnSaveWorkerUrl.addEventListener('click', async () => {
        const raw = dom.expWorkerUrlInput.value.trim().replace(/\/+$/, '');
        if (!raw) {
          if (dom.expProxyTestMsg) dom.expProxyTestMsg.textContent = 'Enter your Cloudflare Worker URL first.';
          return;
        }
        try {
          new URL(raw);
        } catch (_) {
          if (dom.expProxyTestMsg) dom.expProxyTestMsg.textContent = 'Invalid URL format (must start with https://).';
          return;
        }
        try {
          localStorage.setItem(SHODAN_WORKER_STORAGE_KEY, raw);
        } catch (_) { /* ignore */ }
        updateProxyStatusUI();
        if (dom.expProxyTestMsg) dom.expProxyTestMsg.textContent = 'Testing /health endpoint...';
        try {
          const resp = await fetch(`${raw}/health`);
          const data = await resp.json();
          if (resp.ok && data.ok) {
            dom.expProxyTestMsg.textContent = data.configured
              ? 'Connected! SHODAN_API_KEY secret is active on your Worker.'
              : 'Worker reachable, but SHODAN_API_KEY secret is missing in Cloudflare.';
          } else {
            dom.expProxyTestMsg.textContent = `Worker returned HTTP ${resp.status}.`;
          }
        } catch (err) {
          dom.expProxyTestMsg.textContent = `Health check failed: ${err.message}`;
        }
      });
    }

    if (dom.btnClearWorkerUrl) {
      dom.btnClearWorkerUrl.addEventListener('click', () => {
        try {
          localStorage.removeItem(SHODAN_WORKER_STORAGE_KEY);
        } catch (_) { /* ignore */ }
        if (dom.expWorkerUrlInput) dom.expWorkerUrlInput.value = '';
        if (dom.expProxyTestMsg) dom.expProxyTestMsg.textContent = 'Saved Worker URL cleared.';
        updateProxyStatusUI();
      });
    }

    document.addEventListener('keydown', (e) => {
      const activeTag = document.activeElement?.tagName;
      if (e.key === '/' && activeTag !== 'INPUT' && activeTag !== 'TEXTAREA' && activeTag !== 'SELECT') {
        e.preventDefault();
        dom.searchInput.focus();
      } else if (e.key === 'Escape') {
        closeScopeGuardModal();
        closeCrxVetModal();
        closeExposureModal();
        closeReportsModal();
        closeStackModal();
        clearHighlight();
        closeDrawer();
      }
    });

    let resizeTimer = null;
    let lastPortrait = isPortraitCanvas();
    window.addEventListener('resize', () => {
      clearTimeout(resizeTimer);
      resizeTimer = setTimeout(() => {
        if (!state.cy) return;
        const nowPortrait = isPortraitCanvas();
        if (nowPortrait !== lastPortrait && state.viewMode === 'radial') {
          lastPortrait = nowPortrait;
          renderGraph();
        } else {
          state.cy.resize();
        }
      }, 220);
    });
  }

  async function init() {
    applyTheme(loadInitialTheme());
    state.myStack = loadMyStack();
    registerCytoscapePlugins();
    bindEvents();

    const urlParams = new URLSearchParams(window.location.search);
    const deepReportId = urlParams.get('report');
    const reportPromise = deepReportId ? openReportsModal(deepReportId) : null;

    try {
      const response = await fetch(DATA_URL, { cache: 'no-cache' });
      if (!response.ok) {
        throw new Error(`HTTP ${response.status} loading ${DATA_URL}`);
      }
      state.raw = await response.json();
      populateDateOptions(state.raw.meta);

      const genAt = formatTimestamp(state.raw.meta?.generated_at);
      const windowDays = state.raw.meta?.archive_window_days || 30;
      dom.syncMeta.textContent = `Last Sync: ${genAt} • ${windowDays}-Day Rolling Archive`;

      renderGraph();
      if (state.activeReport) {
        updateReportActionsState(state.activeReport);
      }
      if (reportPromise) {
        await reportPromise;
      }
    } catch (err) {
      console.error('Failed to load brain map data:', err);
      dom.syncMeta.textContent = 'Error loading public/data/brain-map.json';
      dom.emptyState.classList.remove('hidden');
      dom.emptyState.querySelector('p').textContent =
        `Unable to load ${DATA_URL}. If viewing locally, serve over HTTP (e.g., python -m http.server 8080) or deploy via GitHub Pages.`;
    }
  }

  init();
})();
