import { useState, useEffect, useCallback, useMemo, useRef } from 'react';
import {
  fetchNetwork,
  fetchRisk,
  fetchPredictions,
  fetchEvaluation,
  fetchExplanation,
  fetchRecommendations,
  fetchAttackPath,
  triggerAnalysis,
  fetchLanDevices,
} from '../services/api';

import NetworkGraph from '../components/NetworkGraph';
import PredictionPanel from '../components/PredictionPanel';
import RiskTable from '../components/RiskTable';
import MetricsPanel from '../components/MetricsPanel';
import ExplanationPanel from '../components/ExplanationPanel';
import RecommendationPanel from '../components/RecommendationPanel';
import AttackPath from '../components/AttackPath';
import SimIncidentTimeline from '../components/SimIncidentTimeline';
import CampaignPanel from '../components/CampaignPanel';
import AttackPropertiesPanel from '../components/AttackPropertiesPanel';

/**
 * Dashboard — Real-time Live SOC Cybersecurity Dashboard.
 * Supports 3 modes:
 *   1. 'lan'    — Real Physical Wi-Fi / LAN Devices
 *   2. 'campus' — Enterprise Simulation (21 Nodes)
 *   3. 'sim'    — Live Simulation (3-device lab)
 */
export default function Dashboard({
  selectedDevice,
  onDeviceSelect,
  onDataLoaded,
  activeSection = 'dashboard',
  networkSource = 'lan',
  onNetworkSourceChange,
  simState = null,
  wsStatus = 'disconnected',
  lastLanEvent = null,
  onOpenLiveIncident = null,
}) {
  // Real-time Data state
  const [networkData, setNetworkData] = useState(null);
  const [riskData, setRiskData] = useState(null);
  const [predictions, setPredictions] = useState(null);
  const [evaluation, setEvaluation] = useState(null);
  const [explanation, setExplanation] = useState(null);
  const [recommendations, setRecommendations] = useState(null);
  const [attackPath, setAttackPath] = useState(null);

  // Live Multi-Model Config
  const [selectedModel, setSelectedModel] = useState('xgboost');
  const [topK] = useState(5);
  const [analyzing, setAnalyzing] = useState(false);

  // Real-Time Streaming Controls
  const [autoStream, setAutoStream] = useState(true);
  const [lastSyncTime, setLastSyncTime] = useState(new Date().toLocaleTimeString());
  const [streamCycles, setStreamCycles] = useState(1);

  // Device change notifications (max 3 visible)
  const [notifications, setNotifications] = useState([]);

  // Dynamic Risk Engine Weights
  const [showRiskTuner, setShowRiskTuner] = useState(false);
  const [riskWeights, setRiskWeights] = useState({
    w_prob: 0.35,
    w_crit: 0.25,
    w_expo: 0.15,
    w_anom: 0.15,
    w_vuln: 0.10,
  });

  // Live LAN Discovery Modal
  const [showLanModal, setShowLanModal] = useState(false);
  const [lanData, setLanData] = useState(null);
  const [loadingLan, setLoadingLan] = useState(false);

  // Loading & bottom tab
  const [loadingMain, setLoadingMain] = useState(true);
  const [bottomTab, setBottomTab] = useState('risk');

  const selectedDeviceRef = useRef(selectedDevice);
  useEffect(() => {
    selectedDeviceRef.current = selectedDevice;
  }, [selectedDevice]);

  const simStateRef = useRef(simState);
  useEffect(() => {
    simStateRef.current = simState;
  }, [simState]);

  const prevDeviceCountRef = useRef(0);
  const toastTimersRef = useRef(new Set());

  useEffect(() => {
    const timers = toastTimersRef.current;
    return () => {
      timers.forEach((t) => clearTimeout(t));
      timers.clear();
    };
  }, []);

  const addNotification = useCallback((type, message) => {
    const id = Date.now() + Math.random();
    setNotifications((prev) => [...prev.slice(-2), { id, type, message, time: new Date().toLocaleTimeString() }]);
    const timer = setTimeout(() => {
      toastTimersRef.current.delete(timer);
      setNotifications((prev) => prev.filter((n) => n.id !== id));
    }, 6000);
    toastTimersRef.current.add(timer);
  }, []);

  const syncNetworkWithRisk = useCallback((netData, riskScores) => {
    if (!netData?.nodes || !riskScores) return netData;
    const riskMap = {};
    for (const r of riskScores) {
      riskMap[r.device_id] = r;
    }
    const updatedNodes = netData.nodes.map((node) => {
      const r = riskMap[node.id];
      if (r) {
        return {
          ...node,
          risk_score: r.dynamic_risk_score,
          risk_level: r.risk_level,
          attack_probability: r.attack_probability,
          ...(r.sim_state !== undefined ? { sim_state: r.sim_state } : {}),
        };
      }
      return node;
    });
    return { ...netData, nodes: updatedNodes };
  }, []);

  const overlayLiveSimOnNetwork = useCallback((netData, simSnapshot, sourceMode) => {
    if (!netData?.nodes || !simSnapshot) return netData;
    const priority = { isolated: 4, under_attack: 3, predicted: 2, normal: 1 };
    const byId = {};
    const byIp = {};
    const registerEntry = (keyMap, key, entry) => {
      if (!key) return;
      const prev = keyMap[key];
      if (!prev || (priority[entry.state] || 0) >= (priority[prev.state] || 0)) {
        keyMap[key] = entry;
      }
    };

    for (const d of simSnapshot.devices || []) {
      if (!d || d.online === false) continue;
      const entry = {
        id: d.id,
        name: d.name || '',
        ip: d.ip || '',
        role: d.role || '',
        state: d.state || 'normal',
      };
      registerEntry(byId, d.id, entry);
      if (d.ip) registerEntry(byIp, d.ip, entry);
    }

    const openInc = simSnapshot.incident && simSnapshot.incident.lifecycle !== 'closed'
      ? simSnapshot.incident
      : null;
    if (openInc) {
      const incEntry = {
        id: openInc.victim,
        name: openInc.victim_name || '',
        ip: openInc.victim_ip || '',
        role: openInc.victim_role || '',
        state: 'under_attack',
      };
      if ((byId[openInc.victim]?.state || '') !== 'isolated') {
        registerEntry(byId, openInc.victim, incEntry);
      }
      if (openInc.victim_ip && (byIp[openInc.victim_ip]?.state || '') !== 'isolated') {
        registerEntry(byIp, openInc.victim_ip, incEntry);
      }
      const predId = openInc.predicted?.id;
      if (predId && (priority[byId[predId]?.state] || 0) < priority.predicted) {
        registerEntry(byId, predId, { id: predId, state: 'predicted', name: '', ip: '' });
      }
    }

    let changed = false;
    const updatedNodes = netData.nodes.map((node) => {
      if (node.is_synthetic_source) return node;
      const match = byId[node.id] || (sourceMode === 'lan' && node.ip_address ? byIp[node.ip_address] : null);
      if (!match || !match.state || match.state === 'normal') {
        if (sourceMode === 'lan' && node.sim_state) {
          changed = true;
          return { ...node, sim_state: null };
        }
        return node;
      }

      const nextNode = { ...node, sim_state: match.state };
      if (match.name && !node.virtual) {
        const ipStr = match.ip || node.ip_address || '';
        const roleTag = match.role === 'mobile' || node.type === 'mobile'
          ? 'MOBILE'
          : String(node.type || match.role || 'ENDPOINT').toUpperCase();
        if (match.name.toLowerCase().includes(roleTag.toLowerCase()) || !ipStr) {
          nextNode.label = match.name;
        } else {
          nextNode.label = match.name.includes(ipStr) ? match.name : `${match.name}\n${ipStr}`;
        }
        nextNode.hostname = match.name;
      }
      if (match.state === 'under_attack') {
        nextNode.risk_level = 'critical';
        nextNode.risk_score = Math.max(Number(node.risk_score || 0), 0.96);
        nextNode.attack_probability = Math.max(Number(node.attack_probability || 0), 0.96);
      }
      changed = true;
      return nextNode;
    });

    return changed ? { ...netData, nodes: updatedNodes } : netData;
  }, []);

  // ── Handle shared LAN WebSocket events in 'lan' mode ──────────────────────
  useEffect(() => {
    if (networkSource !== 'lan' || !lastLanEvent) return;
    const event = lastLanEvent;

    if (event.type === 'full_scan' && event.all_devices) {
      const devices = event.all_devices;
      const onlineDevices = devices.filter((d) => d.status !== 'offline');
      const prevCount = prevDeviceCountRef.current;

      const nodes = [];
      const edges = [];
      let gatewayId = null;

      for (const d of onlineDevices) {
        if (d.device_type === 'router' || (event.gateway && d.ip_address === event.gateway) || (!gatewayId && d.ip_address?.endsWith('.1'))) {
          gatewayId = d.device_id;
          break;
        }
      }
      if (!gatewayId && onlineDevices.length > 0) {
        gatewayId = onlineDevices[0].device_id;
      }

      for (const d of onlineDevices) {
        nodes.push({
          id: d.device_id,
          name: d.role,
          label: d.label,
          type: d.device_type,
          department: d.department,
          vlan: 'VLAN-WIFI-LAN',
          os: d.is_host ? 'Windows / Embedded Linux' : 'Network OS / Android / iOS',
          criticality: d.criticality,
          vulnerability: d.vulnerability,
          open_ports: d.open_ports || [],
          description: d.description || '',
          ip_address: d.ip_address,
          mac_address: d.mac_address,
          manufacturer: d.manufacturer || 'Unknown',
          hostname: d.hostname || '',
          risk_score: d.dynamic_risk_score,
          risk_level: d.risk_level,
          attack_probability: d.attack_probability,
          status: d.status || 'online',
          first_seen: d.first_seen || '',
          last_seen: d.last_seen || '',
        });

        if (d.device_id !== gatewayId && gatewayId) {
          edges.push({
            source: gatewayId,
            target: d.device_id,
            connection_type: d.is_host ? 'ethernet' : 'wifi',
            bandwidth: d.is_host ? '1.2 Gbps (Wi-Fi 6)' : '433 Mbps (802.11ac)',
          });
        }
      }

      const netData = {
        nodes,
        edges,
        total_nodes: nodes.length,
        total_edges: edges.length,
        is_real_lan: true,
      };

      queueMicrotask(() => {
        setNetworkData(overlayLiveSimOnNetwork(netData, simStateRef.current, 'lan'));
        setLastSyncTime(new Date().toLocaleTimeString());
        setStreamCycles(event.scan_cycle || ((c) => c + 1));
        onDataLoaded?.({ deviceCount: nodes.length });

        if (prevCount > 0 && nodes.length > prevCount) {
          addNotification('connect', `${nodes.length - prevCount} new device(s) connected to network`);
          fetchRisk(null, 'lan').then((r) => setRiskData(r)).catch(() => {});
          fetchPredictions(null, topK, selectedModel, 'lan').then((p) => setPredictions(p)).catch(() => {});
        } else if (prevCount > 0 && nodes.length < prevCount) {
          addNotification('disconnect', `${prevCount - nodes.length} device(s) disconnected from network`);
          fetchRisk(null, 'lan').then((r) => setRiskData(r)).catch(() => {});
          fetchPredictions(null, topK, selectedModel, 'lan').then((p) => setPredictions(p)).catch(() => {});
        }
        prevDeviceCountRef.current = nodes.length;
      });
    }

    if (event.type === 'connect' && event.device?.device_id) {
      queueMicrotask(() => addNotification('connect', `Connected: ${event.device.device_id}`));
    }
    if (event.type === 'disconnect' && event.device?.device_id) {
      queueMicrotask(() => addNotification('disconnect', `Disconnected: ${event.device.device_id}`));
    }
    if (event.type === 'network_switch') {
      queueMicrotask(() => addNotification('connect', `Network Switch: subnet ${event.subnet || 'new network'}`));
    }
  }, [lastLanEvent, networkSource, topK, selectedModel, addNotification, onDataLoaded, overlayLiveSimOnNetwork]);

  const lanSimAlertKey = (() => {
    if (!simState) return '';
    const inc = simState.incident;
    const incKey = inc
      ? `${inc.id || ''}:${inc.lifecycle || ''}:${inc.victim || ''}:${inc.victim_name || ''}:${inc.predicted?.id || ''}`
      : 'none';
    const devKey = (simState.devices || [])
      .filter((d) => d && d.online !== false && d.state && d.state !== 'normal')
      .map((d) => `${d.id || ''}:${d.name || ''}:${d.ip || ''}:${d.state || ''}`)
      .sort()
      .join('|');
    return `${incKey}::${devKey}`;
  })();

  useEffect(() => {
    if (networkSource !== 'lan' || !lanSimAlertKey) return undefined;
    let active = true;
    const refreshLanSimState = async () => {
      try {
        const [riskResp, predResp] = await Promise.all([
          fetchRisk(null, 'lan'),
          fetchPredictions(null, topK, selectedModel, 'lan'),
        ]);
        if (!active) return;
        setRiskData(riskResp);
        setPredictions(predResp);
        setNetworkData((prev) =>
          overlayLiveSimOnNetwork(syncNetworkWithRisk(prev, riskResp?.entries), simStateRef.current, 'lan')
        );
        setLastSyncTime(new Date().toLocaleTimeString());
      } catch {
        // Ignore transient poll errors cleanly
      }
    };
    refreshLanSimState();
    return () => { active = false; };
  }, [networkSource, lanSimAlertKey, topK, selectedModel, syncNetworkWithRisk, overlayLiveSimOnNetwork]);

  // ── Live Simulation synchronization when in 'sim' mode ────────────────────
  useEffect(() => {
    if (networkSource !== 'sim' || !simState) return;
    let active = true;
    const syncLabViews = async () => {
      try {
        const [netData, riskResp, predResp] = await Promise.all([
          fetchNetwork(null, 'sim'),
          fetchRisk(null, 'sim'),
          fetchPredictions(null, topK, selectedModel, 'sim'),
        ]);
        if (!active) return;
        setNetworkData(syncNetworkWithRisk(netData, riskResp?.entries));
        setRiskData(riskResp);
        setPredictions(predResp);
        setLastSyncTime(new Date().toLocaleTimeString());
        onDataLoaded?.({ deviceCount: netData?.total_nodes || 0 });
      } catch {
        // Ignore transient poll errors cleanly
      }
    };
    syncLabViews();
    return () => { active = false; };
  }, [networkSource, simState, topK, selectedModel, onDataLoaded, syncNetworkWithRisk]);

  // ── 1. Initial Load on mode/model change ──────────────────────────────────
  useEffect(() => {
    let active = true;
    const initLiveStream = async () => {
      setLoadingMain(true);
      try {
        const [netData, riskResp, predResp, evalData] = await Promise.all([
          fetchNetwork(null, networkSource),
          fetchRisk(null, networkSource),
          fetchPredictions(null, topK, selectedModel, networkSource),
          fetchEvaluation(),
        ]);
        if (!active) return;

        const syncedNet = overlayLiveSimOnNetwork(
          syncNetworkWithRisk(netData, riskResp?.entries),
          simStateRef.current,
          networkSource
        );
        setNetworkData(syncedNet);
        setRiskData(riskResp);
        setPredictions(predResp);
        setEvaluation(evalData);
        setLastSyncTime(new Date().toLocaleTimeString());

        prevDeviceCountRef.current = netData?.total_nodes || 0;

        if (!selectedDeviceRef.current && predResp?.predictions?.length > 0) {
          const top1 = predResp.predictions[0];
          onDeviceSelect?.({
            id: top1.device_id,
            device_id: top1.device_id,
            type: top1.device_type || '',
            department: top1.department || '',
            risk_score: top1.risk_score,
            risk_level: top1.risk_level,
            criticality: top1.criticality,
          });
        }

        onDataLoaded?.({
          deviceCount: netData?.total_nodes || 5,
        });
      } catch (err) {
        console.error('Failed to initialize telemetry stream:', err);
      } finally {
        if (active) setLoadingMain(false);
      }
    };

    initLiveStream();
    return () => { active = false; };
  }, [networkSource, selectedModel, topK, onDeviceSelect, onDataLoaded, syncNetworkWithRisk, overlayLiveSimOnNetwork]);

  // ── 2. Periodic Polling for non-sim modes (6 s) ───────────────────────────
  useEffect(() => {
    if (!autoStream || networkSource === 'sim') return undefined;

    const streamInterval = setInterval(async () => {
      try {
        const [riskResp, predResp] = await Promise.all([
          fetchRisk(null, networkSource),
          fetchPredictions(null, topK, selectedModel, networkSource),
        ]);

        setRiskData(riskResp);
        setPredictions(predResp);
        setNetworkData((prev) =>
          overlayLiveSimOnNetwork(syncNetworkWithRisk(prev, riskResp?.entries), simStateRef.current, networkSource)
        );
        setLastSyncTime(new Date().toLocaleTimeString());
        setStreamCycles((c) => c + 1);
      } catch {
        // Skip failed tick
      }
    }, 6000);

    return () => clearInterval(streamInterval);
  }, [autoStream, networkSource, selectedModel, topK, syncNetworkWithRisk, overlayLiveSimOnNetwork]);

  // ── 3. Load Device-Specific Details (SHAP / Rule-Based, Recs, Attack Path) ─
  useEffect(() => {
    let active = true;
    const deviceId = selectedDevice?.id || selectedDevice?.device_id;
    if (!deviceId) {
      return () => { active = false; };
    }

    const loadLiveDeviceData = async () => {
      const sourceHint = networkSource === 'sim' ? 'sim' : null;
      try {
        const [explResp, recResp, pathResp] = await Promise.all([
          fetchExplanation(deviceId, null, sourceHint),
          fetchRecommendations(deviceId, null, sourceHint),
          fetchAttackPath(deviceId, null, sourceHint),
        ]);
        if (!active) return;
        setExplanation(explResp);
        setRecommendations(recResp);
        setAttackPath(pathResp);
      } catch {
        if (!active) return;
        setExplanation(null);
        setRecommendations(null);
        setAttackPath(null);
      }
    };

    loadLiveDeviceData();
    return () => { active = false; };
  }, [selectedDevice, networkSource, simState?.incident?.id, simState?.incident?.predicted?.id]);

  // ── 4. Trigger Instant AI Scan On-Demand ──────────────────────────────────
  const handleTriggerAnalysis = async () => {
    setAnalyzing(true);
    try {
      const result = await triggerAnalysis(null, selectedModel, topK, riskWeights);

      if (networkSource === 'lan' || networkSource === 'sim') {
        const [riskResp, predResp] = await Promise.all([
          fetchRisk(null, networkSource),
          fetchPredictions(null, topK, selectedModel, networkSource),
        ]);
        setPredictions(predResp);
        setRiskData(riskResp);
        setNetworkData((prev) =>
          overlayLiveSimOnNetwork(syncNetworkWithRisk(prev, riskResp?.entries), simStateRef.current, networkSource)
        );
      } else {
        if (result.predictions) {
          setPredictions({
            model: result.model,
            top_k: topK,
            predictions: result.predictions,
            inference_ms: result.inference_ms,
          });
        }
        if (result.risk_scores) {
          setRiskData({
            entries: result.risk_scores,
            total_devices: result.total_devices,
          });
          setNetworkData((prev) => syncNetworkWithRisk(prev, result.risk_scores));
        }
      }

      setLastSyncTime(new Date().toLocaleTimeString());
      setStreamCycles((c) => c + 1);
    } catch (err) {
      console.error('Live AI inference scan failed:', err);
    } finally {
      setAnalyzing(false);
    }
  };

  // ── 5. Open Live LAN Discovery Modal ──────────────────────────────────────
  const handleOpenLanModal = async () => {
    setShowLanModal(true);
    setLoadingLan(true);
    try {
      const data = await fetchLanDevices();
      setLanData(data);
    } catch (err) {
      console.error('Failed to discover LAN devices:', err);
    } finally {
      setLoadingLan(false);
    }
  };

  const handleDeviceSelect = useCallback((device) => {
    onDeviceSelect?.(device);
    if (!device) {
      setExplanation(null);
      setRecommendations(null);
      setAttackPath(null);
    }
  }, [onDeviceSelect]);

  const topTarget = predictions?.predictions?.[0];
  const isHighThreat = topTarget && topTarget.attack_probability >= 0.5;
  const wsStatusColor = wsStatus === 'connected' ? '#22c55e' : wsStatus === 'connecting' ? '#f59e0b' : '#ef4444';

  const renderNotifications = () => (
    <div
      style={{
        position: 'fixed',
        top: '70px',
        right: '20px',
        zIndex: 10000,
        display: 'flex',
        flexDirection: 'column',
        gap: '8px',
        maxWidth: '400px',
      }}
    >
      {notifications.map((n) => (
        <div
          key={n.id}
          className="animate-fade-in"
          style={{
            padding: '10px 16px',
            borderRadius: 'var(--radius-md)',
            background: n.type === 'connect'
              ? 'linear-gradient(135deg, rgba(34, 197, 94, 0.15), rgba(34, 197, 94, 0.05))'
              : 'linear-gradient(135deg, rgba(239, 68, 68, 0.15), rgba(239, 68, 68, 0.05))',
            border: `1px solid ${n.type === 'connect' ? 'rgba(34, 197, 94, 0.4)' : 'rgba(239, 68, 68, 0.4)'}`,
            backdropFilter: 'blur(12px)',
            display: 'flex',
            justifyContent: 'space-between',
            alignItems: 'center',
            gap: '12px',
            boxShadow: '0 4px 20px rgba(0,0,0,0.3)',
          }}
        >
          <span style={{ fontSize: '0.78rem', color: 'var(--text-primary)', fontWeight: 500 }}>
            {n.message}
          </span>
          <span style={{ fontSize: '0.65rem', color: 'var(--text-muted)', whiteSpace: 'nowrap' }}>
            {n.time}
          </span>
        </div>
      ))}
    </div>
  );

  const renderLiveControlBar = () => (
    <div
      className="cyber-card"
      style={{
        padding: 'var(--space-md) var(--space-lg)',
        background: 'linear-gradient(135deg, rgba(17, 24, 39, 0.90), rgba(15, 23, 42, 0.98))',
        border: '1px solid var(--border-medium)',
        borderRadius: 'var(--radius-md)',
        display: 'flex',
        flexDirection: 'column',
        gap: 'var(--space-sm)',
      }}
    >
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 'var(--space-md)' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 'var(--space-md)', flexWrap: 'wrap' }}>
          <div
            style={{
              display: 'flex',
              alignItems: 'center',
              gap: '6px',
              padding: '3px 10px',
              background: wsStatus === 'connected' ? 'rgba(34, 197, 94, 0.12)' : 'rgba(239, 68, 68, 0.12)',
              border: `1px solid ${wsStatus === 'connected' ? 'rgba(34, 197, 94, 0.4)' : 'rgba(239, 68, 68, 0.4)'}`,
              borderRadius: 'var(--radius-sm)',
            }}
          >
            <span
              style={{
                width: '8px',
                height: '8px',
                borderRadius: '50%',
                background: wsStatusColor,
                boxShadow: `0 0 10px ${wsStatusColor}`,
                display: 'inline-block',
              }}
            />
            <span style={{ color: wsStatusColor, fontWeight: 700, fontSize: '0.7rem', letterSpacing: '0.08em' }}>
              {wsStatus === 'connected' ? 'LIVE SOC STREAM' : wsStatus === 'connecting' ? 'CONNECTING...' : 'RECONNECTING'}
            </span>
          </div>

          {/* 3-Mode Selector Pills */}
          <div style={{ display: 'flex', alignItems: 'center', gap: '4px', flexWrap: 'wrap', background: 'rgba(0,0,0,0.3)', padding: '2px', borderRadius: 'var(--radius-sm)', border: '1px solid var(--border-subtle)' }}>
            <button
              type="button"
              className={`cyber-btn cyber-btn--sm ${networkSource === 'lan' ? 'cyber-btn--active' : ''}`}
              onClick={() => {
                onNetworkSourceChange?.('lan');
                handleDeviceSelect(null);
              }}
              style={{
                fontSize: '0.70rem',
                padding: '3px 10px',
                fontWeight: 600,
                color: networkSource === 'lan' ? '#22c55e' : 'var(--text-muted)',
              }}
            >
              📡 Real Wi-Fi / LAN Devices
            </button>

            <button
              type="button"
              className={`cyber-btn cyber-btn--sm ${networkSource === 'campus' ? 'cyber-btn--active' : ''}`}
              onClick={() => {
                onNetworkSourceChange?.('campus');
                handleDeviceSelect(null);
              }}
              style={{
                fontSize: '0.70rem',
                padding: '3px 10px',
                color: networkSource === 'campus' ? 'var(--accent-magenta)' : 'var(--text-muted)',
              }}
            >
              🏢 Enterprise Simulation (21 Nodes)
            </button>

            <button
              type="button"
              className={`cyber-btn cyber-btn--sm ${networkSource === 'sim' ? 'cyber-btn--active' : ''}`}
              onClick={() => {
                onNetworkSourceChange?.('sim');
                handleDeviceSelect(null);
              }}
              style={{
                fontSize: '0.70rem',
                padding: '3px 10px',
                fontWeight: 600,
                color: networkSource === 'sim' ? '#ffb020' : 'var(--text-muted)',
              }}
            >
              🧪 Live Simulation (3-device lab)
            </button>
          </div>

          {/* AI Model Selector */}
          <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
            <span style={{ fontSize: '0.7rem', color: 'var(--text-muted)', textTransform: 'uppercase' }}>
              Model:
            </span>
            <select
              aria-label="Select AI Model"
              value={selectedModel}
              onChange={(e) => setSelectedModel(e.target.value)}
              style={{
                background: 'var(--bg-card)',
                color: 'var(--accent-magenta)',
                border: '1px solid var(--border-medium)',
                borderRadius: 'var(--radius-sm)',
                padding: '3px 8px',
                fontFamily: 'var(--font-mono)',
                fontSize: '0.74rem',
                outline: 'none',
                cursor: 'pointer',
              }}
            >
              <option value="xgboost">XGBoost + Isolation Forest</option>
              <option value="gnn">Graph Neural Network — GraphSAGE</option>
              <option value="temporal">Temporal LSTM Sequence</option>
            </select>
          </div>
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: 'var(--space-sm)', flexWrap: 'wrap' }}>
          <button
            type="button"
            className="cyber-btn cyber-btn--sm"
            onClick={() => setAutoStream((prev) => !prev)}
            style={{
              fontSize: '0.7rem',
              padding: '4px 10px',
              background: autoStream ? 'rgba(34, 197, 94, 0.15)' : 'rgba(113, 113, 122, 0.15)',
              borderColor: autoStream ? 'rgba(34, 197, 94, 0.4)' : 'rgba(113, 113, 122, 0.3)',
              color: autoStream ? '#22c55e' : 'var(--text-muted)',
            }}
          >
            {autoStream ? '▶ Auto-Stream: ON' : '⏸ Auto-Stream: PAUSED'}
          </button>

          <button
            type="button"
            className={`cyber-btn cyber-btn--sm ${showRiskTuner ? 'cyber-btn--active' : ''}`}
            onClick={() => setShowRiskTuner((prev) => !prev)}
            style={{ fontSize: '0.7rem', padding: '4px 10px' }}
          >
            ⚙ Risk Weights {showRiskTuner ? '▲' : '▼'}
          </button>

          <button
            type="button"
            className="cyber-btn cyber-btn--sm"
            onClick={handleOpenLanModal}
            style={{
              fontSize: '0.7rem',
              padding: '4px 10px',
              background: 'rgba(124, 58, 237, 0.15)',
              borderColor: 'rgba(124, 58, 237, 0.4)',
              color: 'var(--accent-pink)',
            }}
          >
            📡 Subnet Details
          </button>

          <button
            type="button"
            className="cyber-btn cyber-btn--primary cyber-btn--sm"
            onClick={handleTriggerAnalysis}
            disabled={analyzing}
            style={{ padding: '5px 14px', fontWeight: 600, fontSize: '0.75rem' }}
          >
            {analyzing ? '⚡ Evaluating Models...' : '⚡ Scan Real-Time Feed'}
          </button>
        </div>
      </div>

      {showRiskTuner && (
        <div
          className="animate-fade-in"
          style={{
            background: 'rgba(15, 23, 42, 0.95)',
            border: '1px solid var(--accent-purple-soft)',
            borderRadius: 'var(--radius-md)',
            padding: 'var(--space-md) var(--space-lg)',
            marginTop: 'var(--space-xs)',
            display: 'grid',
            gridTemplateColumns: 'repeat(auto-fit, minmax(190px, 1fr))',
            gap: 'var(--space-md)',
          }}
        >
          {[
            ['Attack Prob (w_prob):', 'w_prob', 'var(--accent-red)'],
            ['Criticality (w_crit):', 'w_crit', 'var(--accent-magenta)'],
            ['Topology Exposure (w_expo):', 'w_expo', 'var(--accent-pink)'],
            ['Anomaly Score (w_anom):', 'w_anom', 'var(--accent-cyan)'],
          ].map(([lbl, key, col]) => (
            <div key={key}>
              <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '0.68rem', color: 'var(--text-muted)' }}>
                <span>{lbl}</span>
                <span className="font-mono" style={{ color: col }}>{riskWeights[key].toFixed(2)}</span>
              </div>
              <input
                type="range"
                min="0"
                max="1"
                step="0.05"
                value={riskWeights[key]}
                onChange={(e) => setRiskWeights({ ...riskWeights, [key]: parseFloat(e.target.value) })}
                style={{ width: '100%' }}
              />
            </div>
          ))}
          <div style={{ display: 'flex', alignItems: 'flex-end' }}>
            <button
              type="button"
              className="cyber-btn cyber-btn--sm"
              onClick={handleTriggerAnalysis}
              style={{ width: '100%', fontSize: '0.7rem', background: 'var(--accent-crimson)', color: '#fff' }}
            >
              Apply Live Weights
            </button>
          </div>
        </div>
      )}

      <div
        style={{
          display: 'flex',
          alignItems: 'center',
          gap: 'var(--space-lg)',
          fontSize: '0.68rem',
          color: 'var(--text-muted)',
          paddingTop: '6px',
          borderTop: '1px solid var(--border-subtle)',
          flexWrap: 'wrap',
        }}
      >
        <span style={{ color: networkSource === 'sim' ? '#ffb020' : networkSource === 'lan' ? '#22c55e' : 'var(--text-secondary)', fontWeight: 600 }}>
          {networkSource === 'sim' ? '● Live Simulation (3-device lab)' : networkSource === 'lan' ? '● Real Wi-Fi Network Mode' : '● Enterprise Simulation Mode'}
        </span>
        {networkSource === 'sim' && <span className="sim-source-notice">Source: synthetic lab telemetry</span>}
        <span>
          Endpoints: <span className="font-mono" style={{ color: 'var(--text-primary)', fontWeight: 600 }}>{networkData?.total_nodes ?? '...'} Active</span>
        </span>
        <span>
          Top Risk Target: <span className="font-mono" style={{ color: isHighThreat ? 'var(--accent-red)' : 'var(--accent-pink)', fontWeight: 600 }}>
            {topTarget?.device_id || 'Evaluating...'}
          </span>
        </span>
        <span>
          Scan Cycle: <span className="font-mono">#{typeof streamCycles === 'number' ? streamCycles : '...'}</span>
        </span>
        <span style={{ marginLeft: 'auto', color: 'var(--text-secondary)' }}>
          Last Synced: <span className="font-mono" style={{ color: 'var(--accent-pink)' }}>{lastSyncTime}</span>
        </span>
      </div>
    </div>
  );

  // Live Telemetry Strip + Incident Timeline Stepper for 'sim' mode
  const renderSimWidgets = () => {
    if (networkSource !== 'sim') return null;
    const records = (simState?.telemetry || []).slice(-8).reverse();
    const fmtT = (ts) => (ts ? new Date(ts * 1000).toLocaleTimeString() : '—');

    return (
      <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-md)' }}>
        <SimIncidentTimeline simState={simState} />
        <div className="sim-live-grid">
          <CampaignPanel simState={simState} />
          <AttackPropertiesPanel simState={simState} />
        </div>

        <div className="cyber-card" style={{ padding: 'var(--space-md)' }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '8px' }}>
            <span className="cyber-card__title" style={{ fontSize: '0.74rem' }}>Live Telemetry Strip (Last 8 Records)</span>
            <span className="font-mono" style={{ fontSize: '0.68rem', color: 'var(--text-muted)' }}>
              {Number(simState?.generator_rate_rps ?? 0).toFixed(2)} rec/s
            </span>
          </div>
          <div style={{ overflowX: 'auto' }}>
            <table className="risk-table">
              <thead>
                <tr>
                  <th>Time</th>
                  <th>Source</th>
                  <th>Destination</th>
                  <th>Port</th>
                  <th>Flows</th>
                </tr>
              </thead>
              <tbody>
                {records.length === 0 ? (
                  <tr>
                    <td colSpan={5} style={{ color: 'var(--text-muted)', textAlign: 'center', padding: '10px' }}>
                      No synthetic records ingested yet.
                    </td>
                  </tr>
                ) : (
                  records.map((r, idx) => (
                    <tr key={`${r.ts}-${r.dst_port}-${idx}`}>
                      <td className="font-mono" style={{ fontSize: '0.7rem' }}>{fmtT(r.ts)}</td>
                      <td className="font-mono" style={{ fontSize: '0.72rem' }}>{r.src_ip}</td>
                      <td className="font-mono" style={{ fontSize: '0.72rem' }}>{r.dst_id}</td>
                      <td className="font-mono" style={{ fontSize: '0.72rem', color: 'var(--accent-pink)' }}>:{r.dst_port}</td>
                      <td className="font-mono" style={{ fontSize: '0.72rem' }}>{r.flows}</td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    );
  };

  const displayedNetworkData = useMemo(
    () => (networkSource === 'lan' ? overlayLiveSimOnNetwork(networkData, simState, 'lan') : networkData),
    [networkData, networkSource, simState, overlayLiveSimOnNetwork]
  );

  const graphSourceNode = networkSource === 'sim' ? simState?.source_node || null : null;
  const openSimIncident = simState?.incident && simState.incident.lifecycle !== 'closed' ? simState.incident : null;
  const attackedGraphNodes = (displayedNetworkData?.nodes || []).filter((n) => n?.sim_state === 'under_attack');

  const renderAttackWarningBanner = () => {
    if (!openSimIncident && attackedGraphNodes.length === 0) return null;
    const firstAttacked = attackedGraphNodes[0];
    const rawName = openSimIncident?.victim_name
      || (firstAttacked?.hostname && !String(firstAttacked.hostname).includes('localhost') ? firstAttacked.hostname : '')
      || firstAttacked?.name
      || openSimIncident?.victim
      || firstAttacked?.id
      || 'Monitored Endpoint';
    const targetIp = openSimIncident?.victim_ip || firstAttacked?.ip_address || '';
    const targetDisplay = targetIp && !String(rawName).includes(targetIp)
      ? `${rawName} (${targetIp})`
      : rawName;
    const pattern = openSimIncident?.effective_pattern || openSimIncident?.pattern || 'ANOMALOUS_ACTIVITY';
    const srcIp = openSimIncident?.src_ip || simState?.source_node?.ip || 'lab telemetry source';
    const forecastName = openSimIncident?.predicted?.id || '';

    return (
      <div className="dashboard-attack-banner" role="alert">
        <div className="dashboard-attack-banner__left">
          <span className="dashboard-attack-banner__badge">
            <span className="dashboard-attack-banner__dot" />
            Network Under Attack
          </span>
          <span>
            Active attack hitting <span className="font-mono" style={{ color: '#ffffff' }}>{targetDisplay}</span>
            {' '}— signature <span className="font-mono">{pattern}</span> from <span className="font-mono">{srcIp}</span>
          </span>
          {forecastName && (
            <span className="sim-chip">
              Next target forecast: <span className="font-mono">{forecastName}</span>
            </span>
          )}
          <span className="sim-source-notice">Source: synthetic lab telemetry</span>
        </div>
        {onOpenLiveIncident && (
          <button
            type="button"
            className="cyber-btn cyber-btn--primary cyber-btn--sm"
            onClick={onOpenLiveIncident}
          >
            Inspect &amp; Contain
          </button>
        )}
      </div>
    );
  };

  if (activeSection === 'network') {
    return (
      <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-md)', height: '100%' }}>
        {renderNotifications()}
        {renderAttackWarningBanner()}
        {renderLiveControlBar()}
        <div style={{ flex: 1, minHeight: '620px' }}>
          <NetworkGraph
            networkData={displayedNetworkData}
            selectedDevice={selectedDevice}
            onDeviceSelect={handleDeviceSelect}
            attackPath={attackPath}
            sourceNode={graphSourceNode}
            campaigns={simState?.campaigns}
          />
        </div>
      </div>
    );
  }

  if (activeSection === 'risk') {
    return (
      <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-md)' }}>
        {renderNotifications()}
        {renderAttackWarningBanner()}
        {renderLiveControlBar()}
        <RiskTable
          riskData={riskData}
          selectedDevice={selectedDevice}
          onDeviceSelect={handleDeviceSelect}
          isSimMode={networkSource === 'sim'}
        />
      </div>
    );
  }

  if (activeSection === 'models') {
    return (
      <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-md)' }}>
        {renderNotifications()}
        {renderAttackWarningBanner()}
        {renderLiveControlBar()}
        <MetricsPanel evaluation={evaluation} simMetrics={simState?.metrics} />
      </div>
    );
  }

  if (activeSection === 'explanation') {
    return (
      <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-md)' }}>
        {renderNotifications()}
        {renderAttackWarningBanner()}
        {renderLiveControlBar()}
        <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 'var(--space-lg)' }}>
          <PredictionPanel
            predictions={predictions}
            selectedDevice={selectedDevice}
            onDeviceSelect={handleDeviceSelect}
            isSimMode={networkSource === 'sim'}
          />
          <ExplanationPanel
            explanation={explanation}
            selectedDevice={selectedDevice}
          />
        </div>
      </div>
    );
  }

  if (activeSection === 'attack-path') {
    return (
      <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-md)', height: '100%' }}>
        {renderNotifications()}
        {renderAttackWarningBanner()}
        {renderLiveControlBar()}
        <div style={{ display: 'grid', gridTemplateColumns: '1.2fr 0.8fr', gap: 'var(--space-lg)', flex: 1 }}>
          <div style={{ minHeight: '550px' }}>
            <NetworkGraph
              networkData={displayedNetworkData}
              selectedDevice={selectedDevice}
              onDeviceSelect={handleDeviceSelect}
              attackPath={attackPath}
              sourceNode={graphSourceNode}
              campaigns={simState?.campaigns}
            />
          </div>
          <AttackPath
            attackPath={attackPath}
            selectedDevice={selectedDevice}
            onDeviceSelect={handleDeviceSelect}
          />
        </div>
      </div>
    );
  }

  if (activeSection === 'recommendations') {
    return (
      <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-md)' }}>
        {renderNotifications()}
        {renderAttackWarningBanner()}
        {renderLiveControlBar()}
        <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 'var(--space-lg)' }}>
          <RiskTable
            riskData={riskData}
            selectedDevice={selectedDevice}
            onDeviceSelect={handleDeviceSelect}
            isSimMode={networkSource === 'sim'}
          />
          <RecommendationPanel
            recommendations={recommendations}
            selectedDevice={selectedDevice}
          />
        </div>
      </div>
    );
  }

  return (
    <div className="dashboard">
      {renderNotifications()}

      <div className="dashboard__timeline">
        {renderAttackWarningBanner()}
        {renderLiveControlBar()}
      </div>

      <div className="dashboard__graph">
        {loadingMain ? (
          <div className="cyber-card skeleton-card" style={{ height: '100%' }} aria-busy="true" aria-label="Loading topology">
            <div className="skeleton-line" style={{ width: '40%' }} />
            <div className="skeleton-line" style={{ width: '100%', height: '240px', borderRadius: '10px' }} />
            <div className="skeleton-line" style={{ width: '65%' }} />
          </div>
        ) : (
          <NetworkGraph
            networkData={displayedNetworkData}
            selectedDevice={selectedDevice}
            onDeviceSelect={handleDeviceSelect}
            attackPath={attackPath}
            sourceNode={graphSourceNode}
            campaigns={simState?.campaigns}
          />
        )}
      </div>

      <div className="dashboard__right-panels">
        <PredictionPanel
          predictions={predictions}
          selectedDevice={selectedDevice}
          onDeviceSelect={handleDeviceSelect}
          isSimMode={networkSource === 'sim'}
        />

        {selectedDevice && (
          <>
            <ExplanationPanel
              explanation={explanation}
              selectedDevice={selectedDevice}
            />

            <AttackPath
              attackPath={attackPath}
              selectedDevice={selectedDevice}
              onDeviceSelect={handleDeviceSelect}
            />

            <RecommendationPanel
              recommendations={recommendations}
              selectedDevice={selectedDevice}
            />
          </>
        )}
      </div>

      <div className="dashboard__bottom-panel">
        {renderSimWidgets()}

        <div className="cyber-card" style={{ padding: 0, marginTop: networkSource === 'sim' ? 'var(--space-md)' : 0 }}>
          <div style={{
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            padding: 'var(--space-sm) var(--space-md)',
            borderBottom: '1px solid var(--border-subtle)',
          }}>
            <div style={{ display: 'flex', gap: 'var(--space-xs)' }}>
              <button
                type="button"
                className={`cyber-btn cyber-btn--sm ${bottomTab === 'risk' ? 'cyber-btn--active' : ''}`}
                onClick={() => setBottomTab('risk')}
              >
                ⚠ Device Risk Analysis ({networkSource === 'sim' ? 'Live Lab' : networkSource === 'lan' ? 'Physical Wi-Fi' : 'Campus'})
              </button>
              <button
                type="button"
                className={`cyber-btn cyber-btn--sm ${bottomTab === 'metrics' ? 'cyber-btn--active' : ''}`}
                onClick={() => setBottomTab('metrics')}
              >
                📊 AI Model Benchmarks &amp; Lab Metrics
              </button>
            </div>
            <span style={{ fontSize: '0.65rem', color: 'var(--text-muted)' }}>
              ● Live SOC Telemetry
            </span>
          </div>

          <div style={{ padding: 'var(--space-md)' }}>
            {bottomTab === 'risk' ? (
              <RiskTable
                riskData={riskData}
                selectedDevice={selectedDevice}
                onDeviceSelect={handleDeviceSelect}
                isSimMode={networkSource === 'sim'}
              />
            ) : (
              <MetricsPanel evaluation={evaluation} simMetrics={simState?.metrics} />
            )}
          </div>
        </div>
      </div>

      {showLanModal && (
        <div
          style={{
            position: 'fixed',
            inset: 0,
            background: 'rgba(0, 0, 0, 0.75)',
            backdropFilter: 'blur(8px)',
            zIndex: 9999,
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            padding: 'var(--space-xl)',
          }}
          onClick={() => setShowLanModal(false)}
        >
          <div
            className="cyber-card animate-fade-in"
            style={{
              maxWidth: '950px',
              width: '100%',
              maxHeight: '85vh',
              overflowY: 'auto',
              border: '1px solid var(--accent-purple)',
              boxShadow: '0 0 35px rgba(124, 58, 237, 0.4)',
              background: 'var(--bg-card)',
            }}
            onClick={(e) => e.stopPropagation()}
          >
            <div className="cyber-card__header" style={{ marginBottom: 'var(--space-md)' }}>
              <div className="cyber-card__title">
                <span className="cyber-card__title-icon">📡</span>
                Live Local Area Network (LAN) &amp; Peer Discovery
              </div>
              <button
                type="button"
                className="cyber-btn cyber-btn--sm"
                onClick={() => setShowLanModal(false)}
                style={{ minWidth: '32px', padding: '2px 8px' }}
              >
                ✕
              </button>
            </div>

            {loadingLan ? (
              <div className="loading-state" style={{ minHeight: '160px' }}>
                <div className="loading-spinner" />
                <div className="loading-text">Scanning Local Subnet &amp; ARP Table for Connected Devices...</div>
              </div>
            ) : (
              <div>
                {lanData?.host && (
                  <div
                    style={{
                      background: 'rgba(124, 58, 237, 0.12)',
                      border: '1px solid rgba(124, 58, 237, 0.3)',
                      borderRadius: 'var(--radius-md)',
                      padding: 'var(--space-md)',
                      marginBottom: 'var(--space-md)',
                      display: 'flex',
                      justifyContent: 'space-between',
                      alignItems: 'center',
                      flexWrap: 'wrap',
                      gap: 'var(--space-md)',
                    }}
                  >
                    <div>
                      <span style={{ fontSize: '0.65rem', color: 'var(--text-muted)', textTransform: 'uppercase' }}>Host Machine:</span>
                      <div className="font-mono" style={{ fontSize: '1rem', color: 'var(--accent-pink)', fontWeight: 600 }}>
                        {lanData.host.hostname} ({lanData.host.host_ip})
                      </div>
                    </div>
                    <div>
                      <span style={{ fontSize: '0.65rem', color: 'var(--text-muted)', textTransform: 'uppercase' }}>Dashboard URL for LAN devices:</span>
                      <div className="font-mono" style={{ fontSize: '0.9rem', color: 'var(--text-primary)' }}>
                        http://{lanData.host.host_ip}:5173
                      </div>
                    </div>
                    <span className="risk-badge risk-badge--low">Subnet Active</span>
                  </div>
                )}

                <table className="risk-table">
                  <thead>
                    <tr>
                      <th>Device ID</th>
                      <th>IP Address</th>
                      <th>MAC Address</th>
                      <th>Manufacturer</th>
                      <th>Role / Inferred Type</th>
                      <th>Status</th>
                      <th>Criticality</th>
                      <th>Dynamic Risk</th>
                    </tr>
                  </thead>
                  <tbody>
                    {lanData?.devices?.map((d) => (
                      <tr key={d.device_id} style={{ opacity: d.status === 'offline' ? 0.45 : 1 }}>
                        <td className="font-mono" style={{ fontWeight: 600 }}>
                          {d.device_id}
                        </td>
                        <td className="font-mono" style={{ color: 'var(--accent-magenta)' }}>{d.ip_address}</td>
                        <td className="font-mono" style={{ fontSize: '0.7rem', color: 'var(--text-muted)' }}>{d.mac_address}</td>
                        <td style={{ color: 'var(--accent-cyan)', fontSize: '0.75rem' }}>{d.manufacturer || 'Unknown'}</td>
                        <td>{d.role}</td>
                        <td>{d.status}</td>
                        <td className="font-mono">{(d.criticality * 100).toFixed(0)}%</td>
                        <td>
                          <span className={`risk-badge risk-badge--${d.risk_level}`}>
                            {d.dynamic_risk_score.toFixed(3)} ({d.risk_level})
                          </span>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
