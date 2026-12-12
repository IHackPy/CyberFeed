(() => {
  'use strict';

  const DATA_URL = 'public/data/brain-map.json';
  const THEME_STORAGE_KEY = 'cyberfeed-theme';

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
    collapsedDomains: new Set(),
    collapsedIssues: new Set(),
    selectedNodeId: null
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

    drawer: document.getElementById('detail-drawer'),
    closeDrawer: document.getElementById('close-drawer'),
    drawerBadges: document.getElementById('drawer-badges'),
    drawerTitle: document.getElementById('drawer-title'),
    drawerMetaRow: document.getElementById('drawer-meta-row'),
    drawerActionsBar: document.getElementById('drawer-actions-bar'),
    sectionCvss: document.getElementById('section-cvss'),
    drawerCvss: document.getElementById('drawer-cvss'),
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
    btnFocusEndpointDomain: document.getElementById('btn-focus-endpoint-domain')
  };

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

  function computeFilteredData() {
    const allNodes = state.raw?.nodes || [];
    const allEdges = state.raw?.edges || [];
    const nodeById = new Map(allNodes.map(n => [n.id, n]));

    const query = state.searchQuery.trim();
    const hasActiveFilter =
      state.severityFilter !== 'All' ||
      state.dateFilter !== '30d' ||
      state.domainFilter !== 'all' ||
      query.length > 0;

    // Step 1: Filter issue nodes + direct entity search matches
    const matchingIssues = new Set();
    const matchingDirectEntities = new Set();
    const domainIssueCounts = new Map();

    for (const node of allNodes) {
      if (node.node_type === 'issue') {
        if (state.domainFilter !== 'all' && node.domain !== state.domainFilter) continue;
        if (!matchesDateFilter(node)) continue;
        if (!matchesSeverity(node)) continue;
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
          if (
            src &&
            src.node_type === 'issue' &&
            (state.domainFilter === 'all' || src.domain === state.domainFilter) &&
            matchesDateFilter(src) &&
            matchesSeverity(src) &&
            !state.collapsedDomains.has(src.domain)
          ) {
            matchingIssues.add(src.id);
            domainIssueCounts.set(src.domain, (domainIssueCounts.get(src.domain) || 0) + 1);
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
      hasActiveFilter
    };
  }

  function sortIssuesForLayout(issues) {
    const sevWeight = { Critical: 0, High: 1, Medium: 2, Info: 3 };
    return [...issues].sort((a, b) => {
      const sw = (sevWeight[a.severity] ?? 9) - (sevWeight[b.severity] ?? 9);
      if (sw !== 0) return sw;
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

  function buildCytoscapeElements(visibleNodes, visibleEdges, domainIssueCounts) {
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

  function updateKPIStats(matchingIssues, visibleEntityIds) {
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
      hasActiveFilter
    } = computeFilteredData();

    updateKPIStats(matchingIssues, visibleEntityIds);
    updateEntityButtonLabel();

    dom.orbitalBackdrop.classList.toggle('hidden-rings', state.viewMode !== 'radial');
    dom.orbitalBackdrop.setAttribute('preserveAspectRatio', isPortraitCanvas() ? 'xMidYMid meet' : 'xMidYMid slice');

    const showEmpty = hasActiveFilter && matchingIssues.size === 0 && visibleEntityIds.size === 0;
    dom.emptyState.classList.toggle('hidden', !showEmpty);

    const { elements, positions } = buildCytoscapeElements(visibleNodes, visibleEdges, domainIssueCounts);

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
    dom.drawerBadges.appendChild(createEl('span', `badge badge-sev-${sev.toLowerCase()}`, sev));

    if (node.cisa_kev) {
      dom.drawerBadges.appendChild(createEl('span', 'badge badge-kev', 'CISA KEV'));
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

    // CVSS Score Card
    dom.drawerCvss.innerHTML = '';
    if (typeof node.cvss_score === 'number') {
      dom.sectionCvss.classList.remove('hidden');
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
      dom.sectionCvss.classList.remove('hidden');
      dom.drawerCvss.appendChild(createEl('div', 'cvss-vector', 'N/A — Advisory / Policy / Entity Node (No numeric CVSS score assigned)'));
    }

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
      dom.sectionSources.classList.toggle('hidden', extraSources.length === 0);
      for (const src of extraSources) {
        if (!src || !src.url) continue;
        const a = createEl('a', 'related-node-btn', `${src.name || 'Source'} ↗`);
        a.href = src.url;
        a.target = '_blank';
        a.rel = 'noopener noreferrer';
        a.style.textDecoration = 'none';
        if (src.title) a.title = src.title;
        dom.drawerSources.appendChild(a);
      }
    }

    if (node.source_url) {
      dom.drawerSourceLink.href = node.source_url;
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

  function setViewMode(mode) {
    state.viewMode = mode;
    dom.btnRadialView.classList.toggle('active', mode === 'radial');
    dom.btnTreeView.classList.toggle('active', mode === 'tree');
    dom.btnGraphView.classList.toggle('active', mode === 'graph');
    renderGraph();
  }

  function resetAllFilters() {
    state.severityFilter = 'All';
    state.dateFilter = '30d';
    state.domainFilter = 'all';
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
    const hasFilter = state.severityFilter !== 'All' || state.dateFilter !== '30d';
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

    document.addEventListener('keydown', (e) => {
      if (e.key === '/' && document.activeElement !== dom.searchInput) {
        e.preventDefault();
        dom.searchInput.focus();
      } else if (e.key === 'Escape') {
        closeScopeGuardModal();
        closeCrxVetModal();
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
    registerCytoscapePlugins();
    bindEvents();

    try {
      const response = await fetch(DATA_URL, { cache: 'no-store' });
      if (!response.ok) {
        throw new Error(`HTTP ${response.status} loading ${DATA_URL}`);
      }
      state.raw = await response.json();
      populateDateOptions(state.raw.meta);

      const genAt = formatTimestamp(state.raw.meta?.generated_at);
      const windowDays = state.raw.meta?.archive_window_days || 30;
      dom.syncMeta.textContent = `Last Sync: ${genAt} • ${windowDays}-Day Rolling Archive`;

      renderGraph();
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
