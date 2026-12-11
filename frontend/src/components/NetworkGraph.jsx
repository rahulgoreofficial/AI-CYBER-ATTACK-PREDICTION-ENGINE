import { useEffect, useRef, useCallback } from 'react';
import cytoscape from 'cytoscape';
import dagre from 'cytoscape-dagre';

if (!cytoscape._dagreRegistered) {
  cytoscape.use(dagre);
  cytoscape._dagreRegistered = true;
}

/**
 * NetworkGraph — Interactive topology rendered with Cytoscape.js.
 * Supports live simulation states without relayout flicker (in-place node/edge updates).
 */
const TYPE_SHAPE_MAP = {
  server: 'round-rectangle',
  web_server: 'round-rectangle',
  database: 'round-rectangle',
  workstation: 'ellipse',
  router: 'diamond',
  switch: 'hexagon',
  firewall: 'star',
  access_point: 'triangle',
  printer: 'rectangle',
  mobile: 'round-pentagon',
  iot: 'round-octagon',
  synthetic_source: 'vee',
};

export default function NetworkGraph({
  networkData,
  selectedDevice,
  onDeviceSelect,
  attackPath,
  sourceNode = null,
  campaigns = null,
}) {
  const containerRef = useRef(null);
  const cyRef = useRef(null);
  const layoutKeyRef = useRef('');

  const getVisualForNode = useCallback((node) => {
    const simState = node.sim_state;
    const isOffline = node.online === false || node.status === 'offline';

    if (node.is_synthetic_source) {
      return {
        color: '#ff4d5a',
        borderColor: '#ffb020',
        borderWidth: 3,
        borderStyle: 'dashed',
        opacity: 0.95,
        cls: 'synthetic-source-node',
      };
    }

    if (isOffline) {
      return {
        color: '#52525b',
        borderColor: '#71717a',
        borderWidth: 1.5,
        borderStyle: 'solid',
        opacity: 0.38,
        cls: 'offline-device',
      };
    }

    if (simState === 'isolated') {
      return {
        color: '#6c8cff',
        borderColor: '#9ab4ff',
        borderWidth: 3.5,
        borderStyle: 'dashed',
        opacity: 0.95,
        cls: 'isolated-device',
      };
    }
    if (simState === 'under_attack') {
      return {
        color: '#ff1f3d',
        borderColor: '#ffffff',
        borderWidth: 4.5,
        borderStyle: 'solid',
        opacity: 1,
        cls: 'under-attack-device',
      };
    }
    if (simState === 'predicted') {
      return {
        color: '#ffb020',
        borderColor: '#ffd479',
        borderWidth: 4,
        borderStyle: 'solid',
        opacity: 1,
        cls: 'predicted-device',
      };
    }
    if (simState === 'normal') {
      return {
        color: '#2ecc71',
        borderColor: 'rgba(46, 204, 113, 0.7)',
        borderWidth: 2,
        borderStyle: 'solid',
        opacity: 0.9,
        cls: 'normal-sim-device',
      };
    }

    const riskColorMap = {
      critical: '#ef4444',
      high: '#f97316',
      medium: '#eab308',
      low: '#22c55e',
    };
    const level = node.risk_level;
    const baseColor = (level && riskColorMap[level]) || '#6366f1';
    const isCritical = level === 'critical' || level === 'high';
    const isNew = node.status === 'new';

    return {
      color: baseColor,
      borderColor: isNew ? '#22c55e' : isCritical ? baseColor : 'rgba(124, 58, 237, 0.4)',
      borderWidth: isNew ? 4 : isCritical ? 3 : 1.5,
      borderStyle: 'solid',
      opacity: 0.88,
      cls: isNew ? 'new-device' : '',
    };
  }, []);

  const buildElements = useCallback(() => {
    if (!networkData) return { elements: [], structKey: '' };

    const allNodes = [...(networkData.nodes || [])];
    const allEdges = [...(networkData.edges || [])];

    const isolatedMap = {};
    for (const n of allNodes) {
      isolatedMap[n.id] = n.sim_state === 'isolated';
    }

    if (sourceNode && sourceNode.target) {
      allNodes.push({
        id: sourceNode.id,
        name: 'Synthetic source',
        type: 'synthetic_source',
        label: sourceNode.label || `Synthetic source\n(${sourceNode.ip})`,
        criticality: 0.85,
        is_synthetic_source: true,
        virtual: true,
      });
      allEdges.push({
        source: sourceNode.id,
        target: sourceNode.target,
        connection_type: isolatedMap[sourceNode.target] ? 'blocked_telemetry' : 'active_telemetry',
      });
    }

    // Add lateral edges between consecutive compromised nodes across active/recent campaigns
    const campList = Array.isArray(campaigns)
      ? campaigns
      : (campaigns && typeof campaigns === 'object' ? Object.values(campaigns) : []);
    for (const camp of campList) {
      const chain = Array.isArray(camp?.compromised_set) ? camp.compromised_set : [];
      for (let i = 0; i < chain.length - 1; i++) {
        allEdges.push({
          source: chain[i],
          target: chain[i + 1],
          connection_type: 'lateral_hop',
        });
      }
    }

    const elements = [];
    const seenNodeIds = new Set();
    for (const node of allNodes) {
      if (!node || !node.id || seenNodeIds.has(node.id)) continue;
      seenNodeIds.add(node.id);
      const vis = getVisualForNode(node);
      const shape = TYPE_SHAPE_MAP[node.type] || 'ellipse';
      let displayLabel = node.label || node.id.replace(/-/g, '\n');
      if (node.sim_state === 'isolated' && !String(displayLabel).includes('[LOCK]')) {
        displayLabel = `[LOCK] ${displayLabel}`;
      }
      if (node.sim_state === 'under_attack' && !String(displayLabel).includes('UNDER ATTACK')) {
        displayLabel = `${displayLabel}\n[UNDER ATTACK]`;
      }
      if (node.virtual && !node.is_synthetic_source && !String(displayLabel).includes('virtual')) {
        displayLabel = `${displayLabel}\n[virtual]`;
      } else if (!node.virtual && !node.is_synthetic_source && String(node.department || '').includes('Monitored Endpoint') && !String(displayLabel).includes('Monitored Endpoint')) {
        displayLabel = `${displayLabel}\n[Monitored Endpoint]`;
      }

      elements.push({
        group: 'nodes',
        data: {
          id: node.id,
          label: displayLabel,
          type: node.type,
          department: node.department,
          vlan: node.vlan,
          criticality: node.criticality,
          risk_score: node.risk_score,
          risk_level: node.risk_level,
          attack_probability: node.attack_probability,
          manufacturer: node.manufacturer || '',
          hostname: node.hostname || '',
          status: node.status || 'online',
          sim_state: node.sim_state || null,
          virtual: Boolean(node.virtual),
          color: vis.color,
          shape,
          borderWidth: vis.borderWidth,
          borderColor: vis.borderColor,
          borderStyle: vis.borderStyle,
          size: mapSize(node.criticality),
          opacity: vis.opacity,
        },
        classes: `${vis.cls} ${node.virtual ? 'virtual-device' : ''}`.trim(),
      });
    }

    const validEdges = [];
    const seenEdgeIds = new Set();
    for (const edge of allEdges) {
      if (!edge || !edge.source || !edge.target) continue;
      if (!seenNodeIds.has(edge.source) || !seenNodeIds.has(edge.target)) continue;
      const edgeId = `${edge.source}-${edge.target}`;
      if (seenEdgeIds.has(edgeId)) continue;
      seenEdgeIds.add(edgeId);
      validEdges.push(edge);
      const edgeStyle = getEdgeStyle(edge.connection_type);
      elements.push({
        group: 'edges',
        data: {
          id: edgeId,
          source: edge.source,
          target: edge.target,
          connection_type: edge.connection_type,
          label: edgeStyle.edgeLabel || '',
          ...edgeStyle,
        },
        classes: edge.connection_type === 'active_telemetry'
          ? 'telemetry-edge'
          : edge.connection_type === 'lateral_hop'
            ? 'lateral-edge'
            : edge.connection_type === 'blocked_telemetry'
              ? 'blocked-edge'
              : '',
      });
    }

    const nodeKey = [...seenNodeIds].sort().join(',');
    const edgeKey = validEdges.map((e) => `${e.source}->${e.target}`).sort().join(',');
    return { elements, structKey: `${nodeKey}|${edgeKey}` };
  }, [networkData, sourceNode, campaigns, getVisualForNode]);

  // Initialize or update Cytoscape cleanly without relayout flicker
  useEffect(() => {
    if (!containerRef.current || !networkData) return;

    const { elements, structKey } = buildElements();

    if (cyRef.current && layoutKeyRef.current === structKey) {
      const cy = cyRef.current;
      cy.batch(() => {
        for (const el of elements) {
          const target = cy.getElementById(el.data.id);
          if (target.length) {
            target.removeStyle('underlay-opacity underlay-padding');
            target.data(el.data);
            target.classes(el.classes || '');
          }
        }
      });
      return;
    }

    if (cyRef.current) {
      cyRef.current.destroy();
      cyRef.current = null;
    }

    layoutKeyRef.current = structKey;
    const cy = cytoscape({
      container: containerRef.current,
      elements,
      layout: {
        name: 'dagre',
        rankDir: 'TB',
        nodeSep: 55,
        rankSep: 70,
        padding: 30,
      },
      style: [
        {
          selector: 'node',
          style: {
            'background-color': 'data(color)',
            'background-opacity': 'data(opacity)',
            label: 'data(label)',
            color: '#e4e4e7',
            'font-size': '8px',
            'font-family': "system-ui, -apple-system, 'Segoe UI', sans-serif",
            'font-weight': 600,
            'text-valign': 'bottom',
            'text-halign': 'center',
            'text-margin-y': 6,
            'text-wrap': 'wrap',
            'text-max-width': '92px',
            width: 'data(size)',
            height: 'data(size)',
            shape: 'data(shape)',
            'border-width': 'data(borderWidth)',
            'border-color': 'data(borderColor)',
            'border-style': 'data(borderStyle)',
            'border-opacity': 0.9,
            'overlay-padding': '4px',
            'text-outline-width': 1.2,
            'text-outline-color': '#0a0a0f',
            'text-outline-opacity': 0.85,
            'transition-property': 'border-width, border-color, background-color, background-opacity',
            'transition-duration': '150ms',
          },
        },
        {
          selector: 'node:selected',
          style: {
            'border-width': 4,
            'border-color': '#ec4899',
            'background-opacity': 1,
            'z-index': 999,
          },
        },
        {
          selector: 'node.attack-path-node',
          style: {
            'border-width': 4,
            'border-color': '#dc2626',
            'background-opacity': 1,
            'z-index': 998,
          },
        },
        {
          selector: 'node.under-attack-device',
          style: {
            'background-color': '#ff1f3d',
            'border-color': '#ffffff',
            'border-width': 4.5,
            'underlay-color': '#ff1f3d',
            'underlay-padding': 11,
            'underlay-opacity': 0.42,
            'underlay-shape': 'ellipse',
            color: '#ffe5e8',
            'z-index': 1000,
          },
        },
        {
          selector: 'edge',
          style: {
            width: 'data(edgeWidth)',
            'line-color': 'data(edgeColor)',
            'line-opacity': 0.45,
            'curve-style': 'bezier',
            'line-style': 'data(lineStyle)',
            'target-arrow-shape': 'data(arrowShape)',
            'target-arrow-color': 'data(edgeColor)',
            label: 'data(label)',
            'font-size': '7px',
            color: '#b8cbff',
            'text-outline-width': 1,
            'text-outline-color': '#0a0a0f',
            'transition-property': 'line-opacity, line-color, width',
            'transition-duration': '150ms',
          },
        },
        {
          selector: 'edge.telemetry-edge',
          style: {
            'line-opacity': 0.95,
            'arrow-scale': 0.9,
          },
        },
        {
          selector: 'edge.lateral-edge',
          style: {
            'line-opacity': 0.92,
            'line-dash-pattern': [8, 5],
            'arrow-scale': 1.0,
            'z-index': 990,
          },
        },
        {
          selector: 'edge.blocked-edge',
          style: {
            'line-opacity': 0.95,
            'target-arrow-shape': 'tee',
          },
        },
        {
          selector: 'edge.attack-path-edge',
          style: {
            'line-color': '#dc2626',
            'line-opacity': 0.9,
            width: 3,
            'target-arrow-shape': 'triangle',
            'target-arrow-color': '#dc2626',
            'arrow-scale': 0.8,
            'z-index': 999,
          },
        },
        {
          selector: 'node.dimmed',
          style: {
            'background-opacity': 0.15,
            'border-opacity': 0.1,
            'text-opacity': 0.2,
          },
        },
        {
          selector: 'edge.dimmed',
          style: { 'line-opacity': 0.05 },
        },
      ],
      minZoom: 0.3,
      maxZoom: 3,
      wheelSensitivity: 0.3,
    });

    cy.on('tap', 'node', (evt) => {
      const nodeData = evt.target.data();
      onDeviceSelect?.(nodeData);
    });

    cy.on('tap', (evt) => {
      if (evt.target === cy) {
        onDeviceSelect?.(null);
      }
    });

    cy.on('mouseover', 'node', (evt) => {
      evt.target.style({
        'background-opacity': 1,
        'border-width': Math.max(Number(evt.target.data('borderWidth')), 3),
      });
      if (containerRef.current) containerRef.current.style.cursor = 'pointer';
    });

    cy.on('mouseout', 'node', (evt) => {
      if (!evt.target.selected()) {
        evt.target.style({
          'background-opacity': evt.target.data('opacity') ?? 0.88,
          'border-width': evt.target.data('borderWidth'),
        });
      }
      if (containerRef.current) containerRef.current.style.cursor = 'default';
    });

    cyRef.current = cy;
  }, [networkData, buildElements, onDeviceSelect]);

  // Animate dashed telemetry & lateral-hop edges smoothly (respects prefers-reduced-motion)
  useEffect(() => {
    if (typeof window === 'undefined') return undefined;
    if (window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches) {
      return undefined;
    }
    let rafId = 0;
    let offset = 0;
    let lastTick = 0;
    const step = (now) => {
      if (now - lastTick >= 55) {
        lastTick = now;
        offset = (offset - 2) % 26;
        const cy = cyRef.current;
        if (cy) {
          const moving = cy.edges('.lateral-edge, .telemetry-edge');
          if (moving.length > 0) {
            moving.style('line-dash-offset', offset);
          }
          const attacked = cy.nodes('.under-attack-device');
          if (attacked.length > 0) {
            const wave = 0.5 + 0.5 * Math.sin(now / 260);
            attacked.style({
              'underlay-opacity': 0.28 + wave * 0.34,
              'underlay-padding': Math.round(9 + wave * 7),
            });
          }
        }
      }
      rafId = window.requestAnimationFrame(step);
    };
    rafId = window.requestAnimationFrame(step);
    return () => {
      if (rafId) window.cancelAnimationFrame(rafId);
    };
  }, []);

  // Cleanup Cytoscape cleanly on unmount
  useEffect(() => {
    return () => {
      if (cyRef.current) {
        cyRef.current.destroy();
        cyRef.current = null;
      }
    };
  }, []);

  // Highlight selected device without relayout
  useEffect(() => {
    const cy = cyRef.current;
    if (!cy) return;

    cy.nodes().unselect();
    if (selectedDevice) {
      const id = selectedDevice.id || selectedDevice.device_id;
      const node = cy.getElementById(id);
      if (node.length) {
        node.select();
      }
    }
  }, [selectedDevice]);

  // Highlight attack path
  useEffect(() => {
    const cy = cyRef.current;
    if (!cy) return;

    cy.elements().removeClass('attack-path-node attack-path-edge dimmed');

    if (attackPath && attackPath.path && attackPath.path.length > 1) {
      cy.elements().addClass('dimmed');

      for (const step of attackPath.path) {
        const node = cy.getElementById(step.device_id);
        if (node.length) {
          node.removeClass('dimmed').addClass('attack-path-node');
        }
      }

      for (let i = 0; i < attackPath.path.length - 1; i++) {
        const src = attackPath.path[i].device_id;
        const tgt = attackPath.path[i + 1].device_id;
        const edge = cy.getElementById(`${src}-${tgt}`).length
          ? cy.getElementById(`${src}-${tgt}`)
          : cy.getElementById(`${tgt}-${src}`);
        if (edge.length) {
          edge.removeClass('dimmed').addClass('attack-path-edge');
        }
      }
    }
  }, [attackPath]);

  const attackedNodes = (networkData?.nodes || []).filter((n) => n?.sim_state === 'under_attack');

  return (
    <div
      className={`cyber-card network-graph${attackedNodes.length > 0 ? ' network-graph--under-attack' : ''}`}
      style={{ padding: 0, overflow: 'hidden' }}
    >
      {attackedNodes.length > 0 && (
        <div className="network-graph__attack-strip" role="status">
          <span>
            UNDER ATTACK:{' '}
            <span className="font-mono">
              {attackedNodes
                .map((n) => {
                  const base = n.hostname && !String(n.hostname).includes('localhost')
                    ? n.hostname
                    : String(n.label || n.id).replace(/\n+/g, ' ');
                  return n.ip_address && !String(base).includes(n.ip_address)
                    ? `${base} (${n.ip_address})`
                    : base;
                })
                .join(', ')}
            </span>
          </span>
          <span className="dashboard-attack-banner__badge">
            <span className="dashboard-attack-banner__dot" />
            Under Attack
          </span>
        </div>
      )}
      <div ref={containerRef} className="network-graph__canvas" />
      <NetworkLegend />
    </div>
  );
}

function mapSize(criticality) {
  const base = 28;
  const scale = 22;
  return base + (criticality || 0.3) * scale;
}

function getEdgeStyle(connectionType) {
  const styles = {
    trunk:             { edgeWidth: 2.5, edgeColor: '#7c3aed', lineStyle: 'solid', arrowShape: 'none', edgeLabel: '' },
    fiber:             { edgeWidth: 2,   edgeColor: '#6366f1', lineStyle: 'solid', arrowShape: 'none', edgeLabel: '' },
    ethernet:          { edgeWidth: 1.5, edgeColor: '#6366f1', lineStyle: 'solid', arrowShape: 'none', edgeLabel: '' },
    wifi:              { edgeWidth: 1,   edgeColor: '#a855f7', lineStyle: 'dashed', arrowShape: 'none', edgeLabel: '' },
    active_telemetry:  { edgeWidth: 2.5, edgeColor: '#ff4d5a', lineStyle: 'dashed', arrowShape: 'triangle', edgeLabel: 'TELEMETRY' },
    lateral_hop:       { edgeWidth: 3.0, edgeColor: '#ffb020', lineStyle: 'dashed', arrowShape: 'triangle', edgeLabel: 'LATERAL' },
    blocked_telemetry: { edgeWidth: 2.8, edgeColor: '#6c8cff', lineStyle: 'dotted', arrowShape: 'tee', edgeLabel: 'SHIELD BARRIER' },
  };
  return styles[connectionType] || styles.ethernet;
}

function NetworkLegend() {
  const stateItems = [
    { label: 'Normal', color: '#2ecc71' },
    { label: 'Under Attack', color: '#ff1f3d' },
    { label: 'Forecast', color: '#ffb020' },
    { label: 'Isolated', color: '#6c8cff' },
    { label: 'Offline', color: '#71717a' },
    { label: 'Virtual (synthetic)', color: '#9b5cff' },
  ];

  return (
    <div className="network-legend">
      {stateItems.map((item) => (
        <div key={item.label} className="network-legend__item">
          <span
            className="network-legend__dot"
            style={{ background: item.color, boxShadow: `0 0 6px ${item.color}50` }}
          />
          {item.label}
        </div>
      ))}
    </div>
  );
}
