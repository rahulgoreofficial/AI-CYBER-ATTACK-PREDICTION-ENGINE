import { useState, useEffect, useRef, useCallback } from 'react';
import { createNetworkWebSocket, fetchSimState } from '../services/api';

/**
 * Shared real-time WebSocket + REST fallback hook for both LAN scanner events
 * and Live 3-Device Simulation (/sim/*) synchronization.
 * Enforces monotonic `seq` ordering and requests `sim_snapshot` on any gap.
 */
export function useSimSocket() {
  const [wsStatus, setWsStatus] = useState('connecting');
  const [simState, setSimState] = useState(null);
  const [lastSyncedAt, setLastSyncedAt] = useState(null);
  const [toasts, setToasts] = useState([]);
  const [lastLanEvent, setLastLanEvent] = useState(null);

  const wsRef = useRef(null);
  const lastSeqRef = useRef(-1);
  const mountedRef = useRef(true);
  const toastTimersRef = useRef(new Set());
  const deviceIdsRef = useRef(new Set());
  const prevCampFocusRef = useRef({});

  const pushToast = useCallback((kind, message) => {
    if (!mountedRef.current) return;
    const id = `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
    setToasts((prev) => [...prev.slice(-2), { id, kind, message, time: new Date().toLocaleTimeString() }]);
    const timer = setTimeout(() => {
      toastTimersRef.current.delete(timer);
      if (mountedRef.current) {
        setToasts((prev) => prev.filter((t) => t.id !== id));
      }
    }, 6000);
    toastTimersRef.current.add(timer);
  }, []);

  const dismissToast = useCallback((id) => {
    setToasts((prev) => prev.filter((t) => t.id !== id));
  }, []);

  const refreshSimState = useCallback(async () => {
    try {
      const data = await fetchSimState();
      if (!mountedRef.current || !data) return;
      if (typeof data.seq === 'number') {
        lastSeqRef.current = data.seq;
      }
      if (Array.isArray(data.devices)) {
        deviceIdsRef.current = new Set(data.devices.map((d) => d.id));
      }
      setSimState(data);
      setLastSyncedAt(new Date().toLocaleTimeString());
    } catch {
      // Handled gracefully; status indicator reflects disconnected state
    }
  }, []);

  useEffect(() => {
    mountedRef.current = true;
    const timers = toastTimersRef.current;
    queueMicrotask(() => {
      if (mountedRef.current) refreshSimState();
    });

    const wsConn = createNetworkWebSocket(
      (msg) => {
        if (!mountedRef.current || !msg || typeof msg !== 'object') return;
        const type = msg.type;

        // Forward legacy LAN scanner messages untouched
        if (type === 'full_scan' || type === 'connect' || type === 'disconnect' || type === 'update' || type === 'network_switch') {
          setLastLanEvent(msg);
          setLastSyncedAt(new Date().toLocaleTimeString());
          return;
        }

        if (!type) return;

        const isSimEnvelope =
          type.startsWith('sim_') ||
          type === 'campaign_update' ||
          type === 'incident_properties' ||
          type === 'forecast_update' ||
          type === 'forecast_evaluated' ||
          type === 'roster_update';
        if (!isSimEnvelope) return;

        // Authoritative snapshot (initial connect, reconnect after server restart, gap recovery, or reset)
        if (type === 'sim_snapshot') {
          const snapState = msg.state || (msg.devices ? msg : null);
          if (snapState) {
            const snapSeq = typeof msg.seq === 'number' ? msg.seq : (snapState.seq ?? 0);
            lastSeqRef.current = snapSeq;
            if (Array.isArray(snapState.devices)) {
              deviceIdsRef.current = new Set(snapState.devices.map((d) => d.id));
            }
            setSimState(snapState);
            setLastSyncedAt(new Date().toLocaleTimeString());
          }
          return;
        }

        const msgSeq = typeof msg.seq === 'number' ? msg.seq : null;
        if (msgSeq !== null) {
          if (msgSeq <= lastSeqRef.current) {
            return;
          }
          if (lastSeqRef.current >= 0 && msgSeq > lastSeqRef.current + 1) {
            // Gap detected -> request full snapshot and fetch fallback
            wsConn.send({ type: 'request_sim_snapshot' });
            refreshSimState();
            return;
          }
          lastSeqRef.current = msgSeq;
        }

        setLastSyncedAt(new Date().toLocaleTimeString());

        if (type === 'sim_telemetry') {
          const batch = Array.isArray(msg.records) ? msg.records : [];
          const newestTs = batch.length ? batch[batch.length - 1].ts : null;
          setSimState((prev) => {
            if (!prev) return prev;
            const merged = [...(prev.telemetry || []), ...batch].slice(-24);
            return {
              ...prev,
              seq: msgSeq ?? prev.seq,
              telemetry: merged,
              generator_rate_rps: msg.generator_rate_rps ?? prev.generator_rate_rps,
              last_telemetry_ts: msg.last_telemetry_ts ?? newestTs ?? prev.last_telemetry_ts,
            };
          });
          return;
        }

        if (type === 'sim_alert') {
          const inc = msg.incident;
          if (inc) {
            pushToast('alert', `Alert raised: ${inc.effective_pattern || inc.pattern} on ${inc.victim}`);
          }
          refreshSimState();
          return;
        }

        if (type === 'sim_forecast') {
          const pred = msg.predicted;
          if (pred?.id) {
            pushToast('forecast', `Forecast ready: ${pred.id} (${msg.mode || 'markov'})`);
          }
          refreshSimState();
          return;
        }

        if (type === 'sim_node_state') {
          if (msg.joined) {
            pushToast('info', `Endpoint joined: ${msg.device_id}`);
          } else if (msg.online === false) {
            pushToast('warn', `Endpoint offline: ${msg.device_id}`);
          }
          const missingNode = Boolean(msg.joined) || !deviceIdsRef.current.has(msg.device_id);
          if (missingNode) {
            refreshSimState();
            return;
          }
          setSimState((prev) => {
            if (!prev || !Array.isArray(prev.devices)) return prev;
            const nextDevices = prev.devices.map((d) =>
              d.id === msg.device_id
                ? { ...d, status: msg.state ?? d.status, state: msg.state ?? d.state, online: msg.online ?? d.online }
                : d
            );
            return { ...prev, seq: msgSeq ?? prev.seq, devices: nextDevices };
          });
          return;
        }

        if (type === 'sim_containment') {
          if (msg.action === 'isolate') {
            pushToast('contained', `Contained (virtual isolation): ${msg.device_id}`);
          } else if (msg.action === 'restore' || msg.action === 'restore_all') {
            pushToast('restored', `Restored to normal: ${msg.device_id}`);
          }
          refreshSimState();
          return;
        }

        if (type === 'sim_verification') {
          pushToast(
            msg.verified ? 'verified' : 'warn',
            `Verification ${msg.verified ? 'PASSED' : 'MISMATCH'} on ${msg.device_id} (endpoint=${msg.endpoint_mode || 'n/a'})`
          );
          refreshSimState();
          return;
        }

        if (type === 'sim_incident_closed') {
          refreshSimState();
          return;
        }

        if (type === 'campaign_update' && msg.campaign) {
          const cid = msg.campaign.campaign_id || msg.campaign.src_ip;
          const focus = msg.campaign.current_focus_node;
          if (cid && focus && prevCampFocusRef.current[cid] !== focus) {
            prevCampFocusRef.current[cid] = focus;
            pushToast('info', `Hop started: targeting ${focus}`);
          }
          setSimState((prev) => {
            if (!prev) return prev;
            const prevList = Array.isArray(prev.campaigns) ? prev.campaigns : [];
            const filtered = prevList.filter((c) => c.src_ip !== msg.campaign.src_ip);
            return { ...prev, seq: msgSeq ?? prev.seq, campaigns: [...filtered, msg.campaign] };
          });
          return;
        }

        if (type === 'incident_properties' && msg.properties) {
          setSimState((prev) => (prev ? { ...prev, seq: msgSeq ?? prev.seq, incident_properties: msg.properties } : prev));
          return;
        }

        if (type === 'forecast_update' && msg.forecast) {
          setSimState((prev) => {
            if (!prev) return prev;
            const tl = [...(prev.forecast_timeline || []), msg.forecast].slice(-30);
            return { ...prev, seq: msgSeq ?? prev.seq, latest_forecast: msg.forecast, forecast_timeline: tl };
          });
          return;
        }

        if (type === 'forecast_evaluated' && msg.summary) {
          if (msg.entry?.from && msg.entry?.to) {
            const tag = msg.entry.hit_at_1 ? 'HIT@1' : msg.entry.hit_at_3 ? 'HIT@3' : msg.entry.evaluated ? 'MISS' : 'RECORDED';
            pushToast('verified', `Hop evaluated: ${msg.entry.from} → ${msg.entry.to} (${tag})`);
          }
          setSimState((prev) => (prev ? { ...prev, seq: msgSeq ?? prev.seq, eval_summary: msg.summary } : prev));
          return;
        }

        if (type === 'roster_update' && Array.isArray(msg.roster)) {
          setSimState((prev) => (prev ? { ...prev, seq: msgSeq ?? prev.seq, roster: msg.roster } : prev));
        }
      },
      (status) => {
        if (mountedRef.current) {
          if (status === 'connecting' || status === 'disconnected') {
            // Prepare to accept fresh monotonic seq if backend restarts
            lastSeqRef.current = -1;
          }
          setWsStatus(status);
        }
      }
    );

    wsRef.current = wsConn;

    return () => {
      mountedRef.current = false;
      wsConn.close();
      wsRef.current = null;
      timers.forEach((t) => clearTimeout(t));
      timers.clear();
    };
  }, [pushToast, refreshSimState]);

  // REST fallback poll every 2 s when WebSocket is not connected
  useEffect(() => {
    if (wsStatus === 'connected') return undefined;
    const poll = setInterval(() => {
      refreshSimState();
    }, 2000);
    return () => clearInterval(poll);
  }, [wsStatus, refreshSimState]);

  return {
    wsStatus,
    simSocketLabel: wsStatus === 'connected' ? 'live' : 'reconnecting',
    simState,
    lastSyncedAt,
    toasts,
    dismissToast,
    lastLanEvent,
    refreshSimState,
  };
}
