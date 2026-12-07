(() => {
  'use strict';

  const DATA_URL = 'public/data/brain-map.json';

  const DOMAIN_COLORS = {
    'root': '#38bdf8',
    'domain-vuln': '#f43f5e',
    'domain-ai': '#a855f7',
    'domain-cloud': '#06b6d4',
    'domain-grc': '#14b8a6',
    'domain-endpoint': '#f97316',
    'domain-threat': '#ec4899'
  };

  const SEVERITY_COLORS = {
    Critical: '#f43f5e',
    High: '#f97316',
    Medium: '#eab308',
    Info: '#38bdf8'
  };

  const state = {
    raw: null,
    cy: null,
    viewMode: 'tree', // 'tree' | 'graph'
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
    syncMeta: document.getElementById('sync-meta'),
    searchInput: document.getElementById('search-input'),
    clearSearch: document.getElementById('clear-search'),
    severityFilters: document.getElementById('severity-filters'),
    dateFilter: document.getElementById('date-filter'),
    domainQuickbar: document.getElementById('domain-quickbar'),
    btnTreeView: document.getElementById('btn-tree-view'),
    btnGraphView: document.getElementById('btn-graph-view'),
    btnZoomIn: document.getElementById('btn-zoom-in'),
    btnZoomOut: document.getElementById('btn-zoom-out'),
    btnFit: document.getElementById('btn-fit'),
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
    drawerSourceLink: document.getElementById('drawer-source-link')
  };

  function registerCytoscapePlugins() {
    if (typeof cytoscape === 'undefined') return;
    if (typeof cytoscapeDagre !== 'undefined') {
      try { cytoscape.use(cytoscapeDagre); } catch (_) { /* already registered */ }
    }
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
    const haystackParts = [
      node.label,
      node.summary,
      node.domain_label,
      node.source_name,
      node.remediation,
      ...(node.cve_ids || []),
      ...(node.affected_tech || []),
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

  function computeFilteredElements() {
    const allNodes = state.raw?.nodes || [];
    const allEdges = state.raw?.edges || [];
    const nodeById = new Map(allNodes.map(n => [n.id, n]));

    const query = state.searchQuery.trim();
    const hasActiveFilter =
      state.severityFilter !== 'All' ||
      state.dateFilter !== '30d' ||
      state.domainFilter !== 'all' ||
      query.length > 0;

    // Step 1: Filter issue nodes by domain, date, severity, and search
    const matchingIssues = new Set();
    const matchingDirectEntities = new Set();

    for (const node of allNodes) {
      if (node.node_type === 'issue') {
        if (state.domainFilter !== 'all' && node.domain !== state.domainFilter) continue;
        if (!matchesDateFilter(node)) continue;
        if (!matchesSeverity(node)) continue;
        if (state.collapsedDomains.has(node.domain)) continue;
        if (!matchesSearch(node, query)) continue;
        matchingIssues.add(node.id);
      } else if (['vendor', 'ttp', 'control'].includes(node.node_type)) {
        if (query && matchesSearch(node, query) && matchesSeverity(node)) {
          matchingDirectEntities.add(node.id);
        }
      }
    }

    // If an entity matched search directly, pull in its connected issues (subject to date/domain/collapsed)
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
          }
        }
      }
    }

    // Step 2: Determine visible entities attached to visible, uncollapsed issues
    const visibleEntityIds = new Set();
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
        visibleEntityIds.add(tgt.id);
      }
    }

    // Step 3: Determine visible structural nodes (root + 6 domains)
    const visibleIds = new Set(['root']);
    for (const node of allNodes) {
      if (node.node_type === 'domain') {
        if (state.domainFilter === 'all' || state.domainFilter === node.id) {
          visibleIds.add(node.id);
        }
      }
    }
    for (const id of matchingIssues) visibleIds.add(id);
    for (const id of visibleEntityIds) visibleIds.add(id);

    // Step 4: Build Cytoscape node & edge objects
    const cyNodes = [];
    for (const id of visibleIds) {
      const n = nodeById.get(id);
      if (!n) continue;
      cyNodes.push({
        data: {
          ...n,
          color: getNodeColor(n),
          borderColor: getNodeBorder(n),
          displayLabel: buildShortLabel(n)
        }
      });
    }

    const cyEdges = [];
    for (const edge of allEdges) {
      if (!visibleIds.has(edge.source) || !visibleIds.has(edge.target)) continue;
      // In Mind Map Tree View, suppress cross-issue 'related_to' edges to preserve a clean hierarchy
      if (state.viewMode === 'tree' && edge.relation === 'related_to') continue;
      cyEdges.push({
        data: {
          id: edge.id,
          source: edge.source,
          target: edge.target,
          relation: edge.relation,
          label: edge.label || edge.relation
        }
      });
    }

    return {
      elements: [...cyNodes, ...cyEdges],
      matchingIssues,
      visibleEntityIds,
      hasActiveFilter
    };
  }

  function buildShortLabel(node) {
    if (node.node_type === 'root' || node.node_type === 'domain') {
      return node.label;
    }
    const maxLen = 34;
    if (node.label.length <= maxLen) return node.label;
    return node.label.slice(0, maxLen - 1) + '…';
  }

  function getNodeColor(node) {
    if (node.node_type === 'root') return '#0f2942';
    if (node.node_type === 'domain') return '#16223b';
    if (node.node_type === 'vendor') return '#2e1647';
    if (node.node_type === 'ttp') return '#42142f';
    if (node.node_type === 'control') return '#102f32';

    switch (node.severity) {
      case 'Critical': return '#3d1020';
      case 'High': return '#3d1e0e';
      case 'Medium': return '#352b09';
      default: return '#0d263a';
    }
  }

  function getNodeBorder(node) {
    if (node.node_type === 'root') return '#38bdf8';
    if (node.node_type === 'domain') return DOMAIN_COLORS[node.id] || '#818cf8';
    if (node.node_type === 'vendor') return '#a855f7';
    if (node.node_type === 'ttp') return '#ec4899';
    if (node.node_type === 'control') return '#14b8a6';
    return SEVERITY_COLORS[node.severity] || '#38bdf8';
  }

  function getCytoscapeStyles() {
    return [
      {
        selector: 'node',
        style: {
          'label': 'data(displayLabel)',
          'color': '#e2e8f0',
          'font-family': 'Inter, sans-serif',
          'font-size': '11px',
          'font-weight': '500',
          'text-valign': 'bottom',
          'text-halign': 'center',
          'text-margin-y': 6,
          'text-wrap': 'wrap',
          'text-max-width': '135px',
          'text-background-color': '#070b14',
          'text-background-opacity': 0.78,
          'text-background-padding': '2px',
          'text-background-shape': 'roundrectangle',
          'background-color': 'data(color)',
          'border-width': 2,
          'border-color': 'data(borderColor)',
          'width': 26,
          'height': 26,
          'transition-property': 'opacity, border-width, width, height',
          'transition-duration': '0.18s'
        }
      },
      {
        selector: 'node[node_type="root"]',
        style: {
          'width': 54,
          'height': 54,
          'font-size': '13px',
          'font-weight': '700',
          'border-width': 3.5,
          'shape': 'hexagon',
          'text-valign': 'bottom',
          'text-margin-y': 8,
          'color': '#f8fafc'
        }
      },
      {
        selector: 'node[node_type="domain"]',
        style: {
          'width': 38,
          'height': 38,
          'font-size': '12px',
          'font-weight': '700',
          'border-width': 2.5,
          'shape': 'round-rectangle',
          'color': '#f1f5f9'
        }
      },
      {
        selector: 'node[node_type="issue"]',
        style: {
          'shape': 'ellipse',
          'width': 24,
          'height': 24
        }
      },
      {
        selector: 'node[node_type="issue"][severity="Critical"]',
        style: {
          'width': 30,
          'height': 30,
          'border-width': 3
        }
      },
      {
        selector: 'node[node_type="vendor"]',
        style: {
          'shape': 'round-octagon',
          'width': 22,
          'height': 22
        }
      },
      {
        selector: 'node[node_type="ttp"]',
        style: {
          'shape': 'diamond',
          'width': 24,
          'height': 24
        }
      },
      {
        selector: 'node[node_type="control"]',
        style: {
          'shape': 'round-rectangle',
          'width': 22,
          'height': 22
        }
      },
      {
        selector: 'edge',
        style: {
          'width': 1.5,
          'line-color': 'rgba(148, 163, 184, 0.28)',
          'target-arrow-color': 'rgba(148, 163, 184, 0.42)',
          'target-arrow-shape': 'triangle',
          'arrow-scale': 0.75,
          'curve-style': 'bezier'
        }
      },
      {
        selector: 'edge[relation="has_domain"]',
        style: {
          'width': 2.4,
          'line-color': 'rgba(56, 189, 248, 0.48)',
          'target-arrow-color': 'rgba(56, 189, 248, 0.65)'
        }
      },
      {
        selector: 'edge[relation="related_to"]',
        style: {
          'line-style': 'dashed',
          'line-color': 'rgba(244, 63, 94, 0.52)',
          'target-arrow-color': 'rgba(244, 63, 94, 0.7)',
          'label': 'data(label)',
          'font-size': '9px',
          'color': '#fda4af',
          'text-rotation': 'autorotate',
          'text-background-color': '#070b14',
          'text-background-opacity': 0.85,
          'text-background-padding': '2px'
        }
      },
      {
        selector: 'edge[relation="mitigated_by"]',
        style: {
          'line-color': 'rgba(20, 184, 166, 0.45)',
          'target-arrow-color': 'rgba(20, 184, 166, 0.7)'
        }
      },
      {
        selector: 'edge[relation="uses_ttp"]',
        style: {
          'line-color': 'rgba(236, 72, 153, 0.45)',
          'target-arrow-color': 'rgba(236, 72, 153, 0.7)'
        }
      },
      {
        selector: 'edge[relation="affects_vendor"]',
        style: {
          'line-color': 'rgba(168, 85, 247, 0.45)',
          'target-arrow-color': 'rgba(168, 85, 247, 0.7)'
        }
      },
      {
        selector: '.dimmed',
        style: {
          'opacity': 0.16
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
          'line-color': '#38bdf8',
          'target-arrow-color': '#38bdf8',
          'z-index': 98
        }
      },
      {
        selector: 'node:selected',
        style: {
          'border-color': '#ffffff',
          'border-width': 4
        }
      }
    ];
  }

  function getLayoutConfig() {
    if (state.viewMode === 'tree') {
      if (hasLayout('dagre')) {
        return {
          name: 'dagre',
          rankDir: 'LR',
          nodeSep: 38,
          rankSep: 95,
          edgeSep: 16,
          animate: true,
          animationDuration: 380,
          fit: true,
          padding: 40
        };
      }
      return {
        name: 'breadthfirst',
        directed: true,
        roots: '#root',
        spacingFactor: 1.35,
        animate: true,
        animationDuration: 380,
        fit: true,
        padding: 40
      };
    }

    if (hasLayout('fcose')) {
      return {
        name: 'fcose',
        quality: 'default',
        randomize: true,
        animate: true,
        animationDuration: 450,
        idealEdgeLength: 115,
        nodeRepulsion: 7500,
        gravity: 0.28,
        fit: true,
        padding: 45
      };
    }
    return {
      name: 'cose',
      animate: true,
      animationDuration: 450,
      nodeRepulsion: 8000,
      idealEdgeLength: 110,
      fit: true,
      padding: 45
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

  function renderGraph() {
    if (!state.raw || typeof cytoscape === 'undefined') return;

    const { elements, matchingIssues, visibleEntityIds, hasActiveFilter } = computeFilteredElements();
    updateKPIStats(matchingIssues, visibleEntityIds);

    const showEmpty = hasActiveFilter && matchingIssues.size === 0 && visibleEntityIds.size === 0;
    dom.emptyState.classList.toggle('hidden', !showEmpty);

    if (state.cy) {
      state.cy.destroy();
    }

    state.cy = cytoscape({
      container: dom.cyContainer,
      elements,
      style: getCytoscapeStyles(),
      minZoom: 0.2,
      maxZoom: 2.8,
      wheelSensitivity: 0.25
    });

    state.cy.layout(getLayoutConfig()).run();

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
    renderGraph();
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
    if (!state.cy) return;
    state.cy.elements().removeClass('highlighted dimmed');
    state.selectedNodeId = null;
  }

  function selectNode(nodeId) {
    const nodeData = (state.raw?.nodes || []).find(n => n.id === nodeId);
    if (!nodeData) return;
    state.selectedNodeId = nodeId;
    highlightNeighborhood(nodeId);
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
      control: 'GRC CONTROL'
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

    // Branch expand/collapse action for domain or issue nodes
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
    } else if (node.node_type === 'issue') {
      const isCollapsed = state.collapsedIssues.has(node.id);
      const btn = createEl('button', 'drawer-action-btn', isCollapsed ? 'Show Linked Entities' : 'Hide Linked Entities');
      btn.type = 'button';
      btn.addEventListener('click', () => {
        toggleIssueCollapse(node.id);
        openDrawer(node);
      });
      dom.drawerActionsBar.appendChild(btn);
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

    // Summary
    dom.drawerSummary.textContent = node.summary || 'No summary provided.';

    // CVEs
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

    // Affected Tech / Vendors
    const tech = node.affected_tech || [];
    dom.drawerTech.innerHTML = '';
    dom.sectionTech.classList.toggle('hidden', tech.length === 0);
    for (const t of tech) {
      dom.drawerTech.appendChild(createEl('span', 'chip', t));
    }

    // MITRE ATT&CK TTPs
    const ttps = node.mitre_ttps || [];
    dom.drawerTtps.innerHTML = '';
    dom.sectionTtps.classList.toggle('hidden', ttps.length === 0);
    for (const ttp of ttps) {
      dom.drawerTtps.appendChild(createEl('span', 'chip mono ttp-chip', ttp));
    }

    // Controls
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

    // Remediation
    dom.sectionRemediation.classList.toggle('hidden', !node.remediation);
    dom.drawerRemediation.textContent = node.remediation || '';

    // Related Nodes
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

    // Source Link
    if (node.source_url) {
      dom.drawerSourceLink.href = node.source_url;
      dom.drawerSourceLink.classList.remove('hidden');
    } else {
      dom.drawerSourceLink.classList.add('hidden');
    }

    dom.drawer.classList.remove('closed');
    dom.drawer.setAttribute('aria-hidden', 'false');
  }

  function closeDrawer() {
    dom.drawer.classList.add('closed');
    dom.drawer.setAttribute('aria-hidden', 'true');
  }

  function setViewMode(mode) {
    state.viewMode = mode;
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

    dom.searchInput.value = '';
    dom.clearSearch.classList.add('hidden');
    dom.dateFilter.value = '30d';

    dom.severityFilters.querySelectorAll('.pill').forEach(p => {
      p.classList.toggle('active', p.dataset.severity === 'All');
    });
    dom.domainQuickbar.querySelectorAll('.domain-chip').forEach(c => {
      c.classList.toggle('active', c.dataset.domain === 'all');
    });
    renderGraph();
  }

  function bindEvents() {
    dom.btnTreeView.addEventListener('click', () => setViewMode('tree'));
    dom.btnGraphView.addEventListener('click', () => setViewMode('graph'));

    dom.severityFilters.addEventListener('click', (e) => {
      const btn = e.target.closest('.pill');
      if (!btn) return;
      state.severityFilter = btn.dataset.severity;
      dom.severityFilters.querySelectorAll('.pill').forEach(p => p.classList.toggle('active', p === btn));
      renderGraph();
    });

    dom.dateFilter.addEventListener('change', (e) => {
      state.dateFilter = e.target.value;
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
      state.cy.zoom({ level: state.cy.zoom() * 1.22, renderedPosition: { x: dom.cyContainer.clientWidth / 2, y: dom.cyContainer.clientHeight / 2 } });
    });

    dom.btnZoomOut.addEventListener('click', () => {
      if (!state.cy) return;
      state.cy.zoom({ level: state.cy.zoom() * 0.82, renderedPosition: { x: dom.cyContainer.clientWidth / 2, y: dom.cyContainer.clientHeight / 2 } });
    });

    dom.btnFit.addEventListener('click', () => {
      if (!state.cy) return;
      state.cy.fit(undefined, 40);
    });

    dom.btnExpandAll.addEventListener('click', () => {
      state.collapsedDomains.clear();
      state.collapsedIssues.clear();
      renderGraph();
    });

    dom.btnCollapseDomains.addEventListener('click', () => {
      for (const n of state.raw?.nodes || []) {
        if (n.node_type === 'domain') state.collapsedDomains.add(n.id);
      }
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

    document.addEventListener('keydown', (e) => {
      if (e.key === '/' && document.activeElement !== dom.searchInput) {
        e.preventDefault();
        dom.searchInput.focus();
      } else if (e.key === 'Escape') {
        clearHighlight();
        closeDrawer();
      }
    });
  }

  async function init() {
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
