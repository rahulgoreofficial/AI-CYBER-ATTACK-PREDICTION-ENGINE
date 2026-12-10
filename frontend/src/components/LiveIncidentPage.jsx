import { useState, useMemo, useEffect } from 'react';
import SimIncidentTimeline from './SimIncidentTimeline';
import CampaignPanel from './CampaignPanel';
import AttackPropertiesPanel from './AttackPropertiesPanel';
import {
  BarChart,
  Bar,
  XAxis,
  YAxis,
  Tooltip,
  ResponsiveContainer,
  Cell,
} from 'recharts';
import {
  updateSimConfig,
  isolateSimDevice,
  restoreAllSim,
  resetSimLab,
  verifySimDevice,
  pingSimEngine,
  fetchSimRoster,
  getSimAuditCsvUrl,
  getSimIncidentsJsonUrl,
} from '../services/api';

/**
 * LiveIncidentPage — Dedicated SOC Incident Workbench for the 3-device live simulation lab.
 * Displays active incident evidence, Markov/risk next-node forecast, factor breakdown,
 * analyst containment controls (with in-page confirmation modals), verification card,
 * Connection Doctor panel, filterable SQLite audit log, and historical run metrics.
 */
export default function LiveIncidentPage({ simState, refreshSimState, lastSyncedAt = null, onOpenTargetOnDashboard }) {
  const [auditFilter, setAuditFilter] = useState('');
  const [busyAction, setBusyAction] = useState(false);
  const [confirmModal, setConfirmModal] = useState(null); // { title, body, confirmLabel, tone, onConfirm }
  const [verifyResult, setVerifyResult] = useState(null);
  const [doctorProbe, setDoctorProbe] = useState({ testing: false, ok: null, rttMs: null, error: null, rosterCount: null, checkedAt: null });
  const [actionError, setActionError] = useState(null);
  const [nowSec, setNowSec] = useState(() => Date.now() / 1000);

  useEffect(() => {
    const t = setInterval(() => setNowSec(Date.now() / 1000), 1000);
    return () => clearInterval(t);
  }, []);

  const incident = simState?.incident || null;
  const config = simState?.config || { mode: 'forecaster_v1', auto_isolate: false };
  const devices = simState?.devices || [];
  const auditRows = useMemo(() => simState?.audit || [], [simState]);
  const historyRows = simState?.history || [];
  const riskPath = simState?.risk_path || incident?.risk_path || 'rule_based';

  const predicted = incident?.predicted || null;
  const top3 = useMemo(() => incident?.top_3 || [], [incident]);

  const filteredAudit = useMemo(() => {
    const q = auditFilter.trim().toLowerCase();
    const capped = auditRows.slice(-300).reverse();
    if (!q) return capped;
    return capped.filter((r) =>
      `${r.action || ''} ${r.target || ''} ${r.result || ''} ${r.detail || ''} ${r.actor || ''}`
        .toLowerCase()
        .includes(q)
    );
  }, [auditRows, auditFilter]);

  const chartData = useMemo(
    () =>
      top3.map((item) => ({
        name: item.id,
        score: Number((Number(item.probability ?? item.risk ?? 0) * 100).toFixed(1)),
        risk: Number((Number(item.risk ?? 0) * 100).toFixed(1)),
        virtual: Boolean(item.virtual),
      })),
    [top3]
  );

  const showVerifyResult = Boolean(
    verifyResult && (incident || (simState?.alerts?.length ?? 0) > 0 || devices.some((d) => d.state === 'isolated'))
  );
  const activeVerification = (showVerifyResult ? verifyResult : null) || incident?.last_verification || null;

  const runAction = async (fn) => {
    setBusyAction(true);
    setActionError(null);
    try {
      const res = await fn();
      await refreshSimState?.();
      return res;
    } catch (err) {
      setActionError(err?.response?.data?.detail || err?.message || 'Action failed');
      return null;
    } finally {
      setBusyAction(false);
    }
  };

  const askConfirm = (title, body, confirmLabel, tone, actionFn) => {
    setConfirmModal({
      title,
      body,
      confirmLabel,
      tone,
      onConfirm: async () => {
        setConfirmModal(null);
        await runAction(actionFn);
      },
    });
  };

  const handleModeChange = async (newMode) => {
    await runAction(() => updateSimConfig({ mode: newMode }));
  };

  const handleAutoContainToggle = async () => {
    await runAction(() => updateSimConfig({ auto_isolate: !config.auto_isolate }));
  };

  const handleVerify = async (targetId) => {
    if (!targetId) return;
    const res = await runAction(() => verifySimDevice(targetId));
    if (res) {
      setVerifyResult({ device_id: targetId, ...res });
    }
  };

  const handleTestConnection = async () => {
    const t0 = performance.now();
    setDoctorProbe((prev) => ({ ...prev, testing: true, error: null }));
    try {
      const [_ping, roster] = await Promise.all([pingSimEngine(), fetchSimRoster()]);
      await refreshSimState?.();
      const rtt = Math.round(performance.now() - t0);
      setDoctorProbe({
        testing: false,
        ok: true,
        rttMs: rtt,
        error: null,
        rosterCount: Array.isArray(roster) ? roster.length : 0,
        checkedAt: new Date().toLocaleTimeString(),
      });
    } catch (err) {
      const rtt = Math.round(performance.now() - t0);
      setDoctorProbe({
        testing: false,
        ok: false,
        rttMs: rtt,
        error: err?.response?.data?.detail || err?.message || 'Engine probe failed — check backend (:8000) and CORS/firewall.',
        rosterCount: null,
        checkedAt: new Date().toLocaleTimeString(),
      });
    }
  };

  const physicalEndpoints = devices.filter((d) => !d.virtual);
  const onlinePhysicalEndpoints = physicalEndpoints.filter((d) => d.online !== false);
  const reachWarnings = Array.isArray(simState?.reachability_warnings) ? simState.reachability_warnings : [];
  const engineIp = simState?.engine_lan_ip || (typeof window !== 'undefined' ? window.location.hostname : '127.0.0.1');
  const engineLanIps = Array.isArray(simState?.engine_lan_ips) && simState.engine_lan_ips.length ? simState.engine_lan_ips : [engineIp];
  const enginePort = simState?.engine_port || 8000;
  const lastTelemTs = simState?.last_telemetry_ts;
  const lastTelemLabel = lastTelemTs ? `${Math.max(0, Math.round(nowSec - Number(lastTelemTs)))} s ago` : 'never';
  const verifyTargetId =
    predicted && !predicted.virtual
      ? predicted.id
      : incident?.victim && devices.find((d) => d.id === incident.victim && !d.virtual)
        ? incident.victim
        : physicalEndpoints[0]?.id || predicted?.id || null;

  const fmtTime = (ts) => (ts ? new Date(ts * 1000).toLocaleTimeString() : '—');

  if (!simState) {
    return (
      <div className="skeleton-card" aria-busy="true" aria-label="Loading live incident state">
        <div className="skeleton-line skeleton-line--short" />
        <div className="skeleton-line skeleton-line--wide" />
        <div className="skeleton-line skeleton-line--med" />
      </div>
    );
  }

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-lg)' }}>
      {/* Header strip + Synthetic Honesty Disclosure */}
      <div className="cyber-card" style={{ padding: 'var(--space-md) var(--space-lg)' }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '10px' }}>
          <div>
            <div className="cyber-card__title">
              <span className="cyber-card__title-icon">⚡</span>
              Live Incident Workbench
            </div>
            <div style={{ fontSize: '0.74rem', color: 'var(--text-secondary)', marginTop: '4px' }}>
              3-Device Lab Control &amp; Next-Node State Forecast — virtual containment only, no real host firewall edits.
            </div>
            {simState?.latest_forecast && (
              <div style={{ display: 'flex', gap: '6px', flexWrap: 'wrap', marginTop: '6px', alignItems: 'center' }}>
                <span className="sim-chip font-mono" style={{ fontSize: '0.68rem' }}>
                  Model: {simState.latest_forecast.model_version}
                </span>
                <span className="sim-chip font-mono" style={{ fontSize: '0.68rem' }}>
                  Attribution: {simState.latest_forecast.explanation_type === 'shap' ? 'SHAP' : 'rule-based'}
                </span>
                {simState.latest_forecast.fallback_used && (
                  <span
                    className="sim-chip font-mono"
                    role="status"
                    style={{
                      fontSize: '0.68rem',
                      borderColor: 'rgba(255, 176, 32, 0.55)',
                      color: '#ffd47d',
                      background: 'rgba(255, 176, 32, 0.1)',
                    }}
                  >
                    ⚠ Fallback active: {simState.latest_forecast.fallback_reason || 'baseline scorer'}
                  </span>
                )}
              </div>
            )}
          </div>
          <div style={{ display: 'flex', gap: '8px', flexWrap: 'wrap', alignItems: 'center' }}>
            <span className="sim-source-notice" title="Source: synthetic lab telemetry">Lab telemetry · virtual control</span>
            <span className="sim-chip font-mono">Last telemetry received: {lastTelemLabel}</span>
            <span className="sim-chip font-mono">
              Risk Path: <strong style={{ color: riskPath === 'trained_model' ? 'var(--sim-green)' : 'var(--sim-amber)' }}>{riskPath}</strong>
            </span>
          </div>
        </div>
      </div>

      {simState && onlinePhysicalEndpoints.length === 0 && (
        <div
          className="cyber-card font-mono"
          style={{
            padding: '10px 14px',
            borderColor: 'rgba(255, 176, 32, 0.55)',
            background: 'rgba(255, 176, 32, 0.08)',
            color: '#ffd47d',
            fontSize: '0.76rem',
          }}
        >
          Waiting for first heartbeat from a Monitored Endpoint. Configure its --engine to http://{engineIp}:{enginePort}
        </div>
      )}

      {reachWarnings.length > 0 && (
        <div
          className="cyber-card font-mono"
          role="alert"
          style={{
            padding: '10px 14px',
            borderColor: 'rgba(255, 77, 90, 0.65)',
            background: 'rgba(255, 77, 90, 0.12)',
            color: '#ffd3d7',
            fontSize: '0.76rem',
            display: 'flex',
            flexDirection: 'column',
            gap: '4px',
          }}
        >
          {reachWarnings.map((w, idx) => (
            <div key={idx}>⚠ {w}</div>
          ))}
        </div>
      )}

      {actionError && (
        <div className="cyber-card" style={{ padding: '10px 14px', borderColor: 'rgba(255, 77, 90, 0.6)', color: '#ffd3d7' }}>
          Error: {actionError}
        </div>
      )}

      {/* Synchronized Incident Timeline & Registered Lab Node States */}
      <SimIncidentTimeline simState={simState} />

      <div className="cyber-card" style={{ padding: 'var(--space-sm) var(--space-md)' }}>
        <div style={{ display: 'flex', flexWrap: 'wrap', gap: '8px', alignItems: 'center' }}>
          <span style={{ fontSize: '0.68rem', textTransform: 'uppercase', letterSpacing: '0.08em', color: 'var(--text-muted)', marginRight: '4px' }}>
            Lab Nodes:
          </span>
          {devices.map((d) => {
            const st = d.online === false ? 'offline' : (d.state || d.status || 'normal');
            const labelText = d.name && d.name !== d.id ? `${d.name} (${d.id})` : d.id;
            const reachFail = !d.virtual && d.online !== false && d.reachable_from_engine === false;
            return (
              <span key={d.id} className="sim-chip font-mono" data-sim-node={d.id} data-sim-state={st}>
                <span>{labelText}</span>
                <span className={`sim-badge sim-badge--${d.virtual ? 'virtual' : 'normal'}`} style={{ fontSize: '0.58rem' }}>
                  {d.virtual ? 'virtual' : 'Monitored Endpoint'}
                </span>
                <span className={`sim-badge sim-badge--${st}`} style={{ fontSize: '0.58rem' }}>
                  {st}
                </span>
                {reachFail && (
                  <span className="sim-badge sim-badge--under_attack" style={{ fontSize: '0.56rem' }} title={d.reach_warning || d.reach_error || ''}>
                    reach-back fail: {d.reach_error || 'unreachable'}
                  </span>
                )}
              </span>
            );
          })}
        </div>
      </div>

      {/* Engine Connection Doctor */}
      <div className="cyber-card" style={{ padding: 'var(--space-md) var(--space-lg)' }} aria-label="Engine Connection Doctor">
        <div className="cyber-card__header" style={{ marginBottom: '10px', flexWrap: 'wrap', gap: '8px' }}>
          <div className="cyber-card__title">
            <span className="cyber-card__title-icon">🩺</span>
            Connection Doctor (Multi-PC Sync &amp; Reach-Back)
          </div>
          <button
            type="button"
            className="cyber-btn cyber-btn--ghost cyber-btn--sm"
            onClick={handleTestConnection}
            disabled={doctorProbe.testing}
          >
            {doctorProbe.testing ? 'Testing...' : 'Test connection'}
          </button>
        </div>

        <div className="sim-info-grid">
          <InfoBox label="Engine URL" value={`http://${engineIp}:${enginePort}`} mono sub={`All LAN IPs: ${engineLanIps.join(', ')}`} />
          <InfoBox label="Last Sync / Telemetry" value={lastSyncedAt || '—'} mono sub={`Last telemetry: ${lastTelemLabel}`} />
          <InfoBox
            label="Probe Latency"
            value={doctorProbe.rttMs !== null ? `${doctorProbe.rttMs} ms` : 'Click Test connection'}
            mono
            accent={doctorProbe.ok === false ? 'var(--sim-red)' : doctorProbe.ok === true ? 'var(--sim-green)' : 'var(--text-primary)'}
            sub={doctorProbe.checkedAt ? `Checked ${doctorProbe.checkedAt}${doctorProbe.rosterCount !== null ? ` · Roster=${doctorProbe.rosterCount}` : ''}` : 'Uses GET /sim/ping & /sim/lab/roster'}
          />
          <InfoBox
            label="Last Error / Hint"
            value={doctorProbe.error || reachWarnings[0] || 'None — healthy'}
            accent={doctorProbe.error || reachWarnings[0] ? 'var(--sim-red)' : 'var(--sim-green)'}
          />
        </div>

        {physicalEndpoints.length > 0 && (
          <div style={{ marginTop: '10px', display: 'flex', flexWrap: 'wrap', gap: '8px' }}>
            {physicalEndpoints.map((ep) => {
              const reachTxt = ep.online === false
                ? 'offline (>10s stale)'
                : ep.reachable_from_engine === true
                  ? `reachable (${ep.reach_rtt_ms ?? '?'} ms)`
                  : ep.reachable_from_engine === false
                    ? `UNREACHABLE (${ep.reach_error || 'timeout'})`
                    : 'checking...';
              return (
                <div key={ep.id} className="sim-chip font-mono" style={{ fontSize: '0.68rem' }}>
                  <span>{ep.id} ({ep.ip})</span>
                  <span>→ {reachTxt}</span>
                </div>
              );
            })}
          </div>
        )}
      </div>

      {/* Incident Summary + Forecast Panel */}
      <div className="sim-live-grid">
        {/* Incident Summary & Analyst Actions */}
        <div className="cyber-card" style={{ padding: 'var(--space-lg)', display: 'flex', flexDirection: 'column', gap: '14px' }}>
          <div className="cyber-card__header" style={{ marginBottom: 0 }}>
            <div className="cyber-card__title">
              <span className="cyber-card__title-icon">🚨</span>
              Incident Summary
            </div>
            <span className={`sim-badge sim-badge--${incident ? 'under_attack' : 'normal'}`}>
              {incident ? incident.lifecycle || 'open' : 'STANDBY'}
            </span>
          </div>

          {incident ? (
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(150px, 1fr))', gap: '10px' }}>
              <InfoBox label="Alert Signature" value={incident.effective_pattern || incident.pattern} accent="var(--sim-red)" />
              <InfoBox label="Source IP" value={incident.src_ip} mono />
              <InfoBox label="Monitored Destination" value={incident.victim} mono accent="var(--accent-pink)" />
              <InfoBox
                label="ATT&CK Technique / Tactic"
                value={`${incident.technique_id || 'T1046'} / ${incident.tactic_id || 'TA0007'}`}
                sub={incident.mapping_status || 'suggested mapping (offline unverified)'}
              />
              <InfoBox
                label="Evidence (Window)"
                value={`${incident.distinct_ports ?? 0} ports / ${incident.flows ?? 0} flows`}
                sub={`10s window · detect ${incident.detection_latency_s ?? 0}s`}
                mono
              />
              <InfoBox
                label="Detection Time"
                value={fmtTime(incident.alert_ts || incident.ts)}
                sub={`First event: ${fmtTime(incident.first_event_ts)}`}
                mono
              />
            </div>
          ) : (
            <div className="empty-state" style={{ padding: 'var(--space-xl)' }}>
              <div className="empty-state__text">
                No active incident. Start telemetry from Device C or wait for /sim/ingest events.
              </div>
            </div>
          )}

          {/* Analyst Actions */}
          <div>
            <div style={{ fontSize: '0.68rem', textTransform: 'uppercase', letterSpacing: '0.08em', color: 'var(--text-muted)', marginBottom: '8px' }}>
              Analyst Containment &amp; Control Actions
            </div>
            <div style={{ display: 'flex', flexWrap: 'wrap', gap: '8px' }}>
              <button
                type="button"
                className="cyber-btn cyber-btn--primary cyber-btn--sm"
                disabled={busyAction || !predicted}
                onClick={() =>
                  askConfirm(
                    'Contain Forecast Node',
                    `Virtually isolate forecast node ${predicted?.id}? This cuts simulated traffic cleanly and syncs with the Monitored Endpoint.`,
                    'Confirm Virtual Isolation',
                    'warning',
                    () => isolateSimDevice(predicted.id)
                  )
                }
              >
                🛡 Contain forecast node {predicted ? `(${predicted.id})` : ''}
              </button>

              <button
                type="button"
                className="cyber-btn cyber-btn--ghost cyber-btn--sm"
                disabled={busyAction || !incident?.victim}
                onClick={() =>
                  askConfirm(
                    'Contain Alerted Node',
                    `Virtually isolate alerted endpoint ${incident?.victim}?`,
                    'Confirm Isolation',
                    'danger',
                    () => isolateSimDevice(incident.victim)
                  )
                }
              >
                🔒 Contain alerted node {incident?.victim ? `(${incident.victim})` : ''}
              </button>

              <button
                type="button"
                className="cyber-btn cyber-btn--ghost cyber-btn--sm"
                disabled={busyAction}
                onClick={handleAutoContainToggle}
                style={{
                  borderColor: config.auto_isolate ? 'rgba(46, 204, 113, 0.55)' : undefined,
                  color: config.auto_isolate ? '#7ef2ad' : undefined,
                }}
              >
                Auto-contain: {config.auto_isolate ? 'ON' : 'OFF'}
              </button>

              <button
                type="button"
                className="cyber-btn cyber-btn--ghost cyber-btn--sm"
                disabled={busyAction || !verifyTargetId}
                onClick={() => handleVerify(verifyTargetId)}
              >
                ✓ Verify containment {verifyTargetId ? `(${verifyTargetId})` : ''}
              </button>

              <button
                type="button"
                className="cyber-btn cyber-btn--ghost cyber-btn--sm"
                disabled={busyAction}
                onClick={() =>
                  askConfirm(
                    'Restore All Endpoints',
                    'Lift virtual isolation on all endpoints and close any open simulation incident?',
                    'Restore All',
                    'info',
                    () => restoreAllSim()
                  )
                }
              >
                ↺ Restore all
              </button>

              <button
                type="button"
                className="cyber-btn cyber-btn--ghost cyber-btn--sm"
                disabled={busyAction}
                onClick={() =>
                  askConfirm(
                    'Reset Simulation Lab',
                    'Reset all sliding windows, cooldowns, active incidents, and device states? Persisted SQLite audit history is preserved.',
                    'Reset Lab State',
                    'danger',
                    () => resetSimLab()
                  )
                }
              >
                ⟲ Reset
              </button>
            </div>
          </div>

          {/* Verification Result Card */}
          <div
            style={{
              padding: '12px 14px',
              borderRadius: 'var(--radius-md)',
              border: `1px solid ${activeVerification ? (activeVerification.verified ? 'rgba(46, 204, 113, 0.5)' : 'rgba(255, 176, 32, 0.5)') : 'var(--border-subtle)'}`,
              background: 'rgba(11, 11, 20, 0.72)',
            }}
          >
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '6px' }}>
              <span className="label-caps" style={{ fontSize: '0.68rem', color: 'var(--text-secondary)', fontWeight: 700 }}>
                Containment Verification Card (GET /status)
              </span>
              {activeVerification && (
                <span className={`sim-badge sim-badge--${activeVerification.verified ? 'normal' : 'predicted'}`}>
                  {activeVerification.verified ? 'MATCH VERIFIED' : 'MISMATCH / VIRTUAL'}
                </span>
              )}
            </div>
            {activeVerification ? (
              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(120px, 1fr))', gap: '8px', fontSize: '0.76rem' }}>
                <div>Engine state: <span className="font-mono">{activeVerification.engine_state}</span></div>
                <div>Endpoint mode: <span className="font-mono">{activeVerification.endpoint_mode ?? 'n/a'}</span></div>
                <div>Blocked hits: <span className="font-mono">{activeVerification.blocked_attempts ?? 0}</span></div>
                <div>Checked: <span className="font-mono">{fmtTime(activeVerification.checked_at)}</span></div>
              </div>
            ) : (
              <div style={{ fontSize: '0.74rem', color: 'var(--text-muted)' }}>
                Click “Verify containment” to query the registered Monitored Endpoint’s /status directly.
              </div>
            )}
          </div>
        </div>

        {/* Forecast Panel + Top-3 Chart + Factor Breakdown */}
        <div className="cyber-card" style={{ padding: 'var(--space-lg)', display: 'flex', flexDirection: 'column', gap: '14px' }}>
          <div className="cyber-card__header" style={{ marginBottom: 0 }}>
            <div>
              <div className="cyber-card__title">
                <span className="cyber-card__title-icon">🎯</span>
                Next-Node State Forecast
              </div>
              <div style={{ fontSize: '0.68rem', color: 'var(--sim-amber)', marginTop: '2px', display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
                <span>Forecast, not a guarantee · synthetic lab transition score (not calibrated probability)</span>
                {simState?.latest_forecast?.model_version && (
                  <span className="sim-chip font-mono" style={{ fontSize: '0.64rem' }}>
                    {simState.latest_forecast.model_version}
                  </span>
                )}
                {simState?.latest_forecast?.fallback_used && (
                  <span className="sim-badge sim-badge--predicted" title={simState.latest_forecast.fallback_reason || ''}>
                    Fallback baseline active
                  </span>
                )}
              </div>
            </div>
            <select
              aria-label="Forecast method"
              value={config.mode || 'forecaster_v1'}
              onChange={(e) => handleModeChange(e.target.value)}
              disabled={busyAction}
              style={{
                background: 'var(--bg-primary)',
                color: 'var(--text-primary)',
                border: '1px solid var(--border-medium)',
                borderRadius: '6px',
                padding: '4px 8px',
                fontSize: '0.74rem',
              }}
            >
              <option value="forecaster_v1">ML Forecaster v1</option>
              <option value="markov">Markov Transition</option>
              <option value="top_ranked">Top-Ranked Risk</option>
              <option value="weighted_random">Weighted Random</option>
            </select>
          </div>

          {predicted ? (
            <div style={{ padding: '10px 12px', borderRadius: '8px', background: 'rgba(255, 176, 32, 0.1)', border: '1px solid rgba(255, 176, 32, 0.4)' }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '8px' }}>
                <div>
                  <span style={{ fontSize: '0.68rem', color: 'var(--sim-amber)', textTransform: 'uppercase', fontWeight: 700 }}>
                    Most Probable Next Node ({config.mode})
                  </span>
                  <div className="font-mono" style={{ fontSize: '1.05rem', fontWeight: 700, color: '#fff', display: 'flex', alignItems: 'center', gap: '8px' }}>
                    {predicted.id}
                    {predicted.virtual && <span className="sim-badge sim-badge--virtual">virtual (synthetic)</span>}
                  </div>
                </div>
                <button
                  type="button"
                  className="cyber-btn cyber-btn--ghost cyber-btn--sm"
                  onClick={() => onOpenTargetOnDashboard?.(predicted.id)}
                >
                  Inspect Explanations
                </button>
              </div>
            </div>
          ) : (
            <div style={{ fontSize: '0.76rem', color: 'var(--text-muted)' }}>
              Awaiting alert telemetry to compute next-node transition distribution.
            </div>
          )}

          {/* Top-3 Distribution Chart */}
          {chartData.length > 0 && (
            <div style={{ height: '150px', width: '100%' }}>
              <ResponsiveContainer>
                <BarChart data={chartData} layout="vertical" margin={{ top: 4, right: 20, left: 10, bottom: 4 }}>
                  <XAxis type="number" domain={[0, 100]} tick={{ fill: '#94a3b8', fontSize: 10 }} />
                  <YAxis type="category" dataKey="name" width={125} tick={{ fill: '#e2e8f0', fontSize: 10 }} />
                  <Tooltip
                    contentStyle={{ background: '#121222', border: '1px solid #2a2a44', borderRadius: '8px', fontSize: '12px' }}
                  />
                  <Bar dataKey="score" isAnimationActive={false} radius={[0, 6, 6, 0]}>
                    {chartData.map((entry, idx) => (
                      <Cell key={entry.name} fill={idx === 0 ? '#ffb020' : '#9b5cff'} />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>
          )}

          {/* Factor Breakdown */}
          {predicted?.factors?.length > 0 && (
            <div>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '6px' }}>
                <span style={{ fontSize: '0.68rem', textTransform: 'uppercase', letterSpacing: '0.08em', color: 'var(--text-muted)' }}>
                  Factor Breakdown ({predicted.id})
                </span>
                <span className="sim-badge sim-badge--virtual">
                  {predicted.explanation_type === 'shap' ? 'SHAP' : 'rule-based'}
                </span>
              </div>
              <div style={{ display: 'flex', flexDirection: 'column', gap: '5px' }}>
                {predicted.factors.map((f) => (
                  <div
                    key={f.name}
                    style={{
                      display: 'flex',
                      justifyContent: 'space-between',
                      fontSize: '0.75rem',
                      padding: '5px 8px',
                      borderRadius: '6px',
                      background: 'rgba(11, 11, 20, 0.72)',
                      border: '1px solid var(--border-subtle)',
                    }}
                  >
                    <span>{f.name}</span>
                    <span className="font-mono" style={{ color: 'var(--accent-pink)' }}>
                      {Number(f.value) >= 0 ? '+' : ''}{Number(f.value).toFixed(3)} ({f.contribution_pct}%)
                    </span>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* Live Evaluation Ledger Summary + Per-Hop History */}
          {simState?.eval_summary && (
            <div style={{ padding: '10px 12px', borderRadius: '8px', background: 'rgba(11, 11, 20, 0.72)', border: '1px solid var(--border-subtle)' }} data-testid="evaluation-panel">
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '6px', flexWrap: 'wrap', gap: '6px' }}>
                <span style={{ fontSize: '0.68rem', textTransform: 'uppercase', letterSpacing: '0.08em', color: 'var(--text-muted)' }}>
                  Live Evaluation Ledger
                </span>
                <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
                  <span className="sim-chip font-mono" style={{ fontSize: '0.65rem' }}>
                    {simState.eval_summary.label || 'demo statistics (small n)'}
                  </span>
                  <button
                    type="button"
                    className="cyber-btn cyber-btn--ghost cyber-btn--sm"
                    style={{ fontSize: '0.64rem', padding: '2px 7px' }}
                    onClick={() => {
                      const payload = JSON.stringify({ provenance: 'lab_generated', ...simState.eval_summary }, null, 2);
                      const blob = new Blob([payload], { type: 'application/json' });
                      const url = URL.createObjectURL(blob);
                      const a = document.createElement('a');
                      a.href = url;
                      a.download = 'sim_eval_summary.json';
                      document.body.appendChild(a);
                      a.click();
                      document.body.removeChild(a);
                      URL.revokeObjectURL(url);
                    }}
                  >
                    ⬇ Export Eval JSON
                  </button>
                </div>
              </div>
              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(110px, 1fr))', gap: '8px', fontSize: '0.74rem', marginBottom: '8px' }}>
                <div>Hops: <span className="font-mono">{simState.eval_summary.evaluated_hops ?? 0}/{simState.eval_summary.total_hops ?? 0}</span></div>
                <div>Hit@1: <span className="font-mono">{simState.eval_summary.hit_at_1_rate != null ? `${(simState.eval_summary.hit_at_1_rate * 100).toFixed(1)}%` : '—'}</span></div>
                <div>Hit@3: <span className="font-mono">{simState.eval_summary.hit_at_3_rate != null ? `${(simState.eval_summary.hit_at_3_rate * 100).toFixed(1)}%` : '—'}</span></div>
                <div>Mean Lead: <span className="font-mono">{simState.eval_summary.mean_lead_time_s != null ? `${simState.eval_summary.mean_lead_time_s}s` : '—'}</span></div>
              </div>
              {Array.isArray(simState.eval_summary.entries) && simState.eval_summary.entries.length > 0 && (
                <div style={{ maxHeight: '130px', overflowY: 'auto', borderTop: '1px solid var(--border-subtle)', paddingTop: '6px' }}>
                  <table className="risk-table">
                    <thead>
                      <tr>
                        <th>Hop</th>
                        <th>Result</th>
                        <th>Rank</th>
                        <th>Lead</th>
                      </tr>
                    </thead>
                    <tbody>
                      {simState.eval_summary.entries.slice(-8).reverse().map((e, i) => (
                        <tr key={`${e.ts}-${i}`}>
                          <td className="font-mono" style={{ fontSize: '0.68rem' }}>{e.from} → {e.to}</td>
                          <td>
                            <span className={`sim-badge sim-badge--${e.hit_at_3 ? 'normal' : 'under_attack'}`} style={{ fontSize: '0.6rem' }}>
                              {e.hit_at_1 ? 'HIT@1' : e.hit_at_3 ? 'HIT@3' : e.evaluated ? 'MISS' : 'UNSCORED'}
                            </span>
                          </td>
                          <td className="font-mono" style={{ fontSize: '0.68rem' }}>{e.rank ?? '—'}</td>
                          <td className="font-mono" style={{ fontSize: '0.68rem' }}>{e.lead_time_s != null ? `${Number(e.lead_time_s).toFixed(2)}s` : '—'}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          )}
        </div>
      </div>

      {/* Multi-Hop Campaign Tracker & Behavioral Attack Properties */}
      <div className="sim-live-grid">
        <CampaignPanel simState={simState} />
        <AttackPropertiesPanel simState={simState} />
      </div>

      {/* Audit Trail + Incident History */}
      <div className="sim-live-grid">
        <div className="cyber-card" style={{ padding: 'var(--space-lg)' }}>
          <div className="cyber-card__header" style={{ marginBottom: '10px', flexWrap: 'wrap', gap: '8px' }}>
            <div className="cyber-card__title">
              <span className="cyber-card__title-icon">📜</span>
              SQLite Audit Trail ({filteredAudit.length})
            </div>
            <div style={{ display: 'flex', gap: '8px', alignItems: 'center', flexWrap: 'wrap' }}>
              <input
                type="text"
                aria-label="Filter audit trail"
                placeholder="Filter actions..."
                value={auditFilter}
                onChange={(e) => setAuditFilter(e.target.value)}
                style={{
                  background: 'var(--bg-primary)',
                  color: 'var(--text-primary)',
                  border: '1px solid var(--border-subtle)',
                  borderRadius: '6px',
                  padding: '4px 8px',
                  fontSize: '0.72rem',
                }}
              />
              <a
                href={getSimAuditCsvUrl()}
                className="cyber-btn cyber-btn--ghost cyber-btn--sm"
                download="sim_audit.csv"
              >
                ⬇ Export CSV
              </a>
            </div>
          </div>

          <div style={{ maxHeight: '260px', overflowY: 'auto', overflowX: 'auto' }}>
            <table className="risk-table">
              <thead>
                <tr>
                  <th>Time</th>
                  <th>Action</th>
                  <th>Target</th>
                  <th>Result</th>
                  <th>Detail</th>
                </tr>
              </thead>
              <tbody>
                {filteredAudit.map((row, idx) => (
                  <tr key={`${row.ts}-${idx}`}>
                    <td className="font-mono" style={{ fontSize: '0.7rem', whiteSpace: 'nowrap' }}>{fmtTime(row.ts)}</td>
                    <td className="font-mono" style={{ fontSize: '0.72rem', color: 'var(--accent-magenta)' }}>{row.action || row.kind}</td>
                    <td className="font-mono" style={{ fontSize: '0.72rem' }}>{row.target || '—'}</td>
                    <td className="font-mono" style={{ fontSize: '0.7rem' }}>{row.result || '—'}</td>
                    <td style={{ fontSize: '0.72rem', color: 'var(--text-secondary)' }}>{row.detail || row.msg}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        <div className="cyber-card" style={{ padding: 'var(--space-lg)' }}>
          <div className="cyber-card__header" style={{ marginBottom: '10px', flexWrap: 'wrap', gap: '8px' }}>
            <div className="cyber-card__title">
              <span className="cyber-card__title-icon">⏱</span>
              Incident History ({historyRows.length})
            </div>
            <a
              href={getSimIncidentsJsonUrl()}
              className="cyber-btn cyber-btn--ghost cyber-btn--sm"
              download="sim_incidents.json"
            >
              ⬇ Export JSON
            </a>
          </div>

          <div style={{ maxHeight: '260px', overflowY: 'auto', overflowX: 'auto' }}>
            <table className="risk-table">
              <thead>
                <tr>
                  <th>Signature</th>
                  <th>Destination</th>
                  <th>Detect (s)</th>
                  <th>Contain (s)</th>
                  <th>Status</th>
                </tr>
              </thead>
              <tbody>
                {historyRows.length === 0 ? (
                  <tr>
                    <td colSpan={5} style={{ color: 'var(--text-muted)', textAlign: 'center', padding: '18px' }}>
                      No closed incidents yet.
                    </td>
                  </tr>
                ) : (
                  [...historyRows].reverse().map((h) => (
                    <tr key={h.id}>
                      <td className="font-mono" style={{ fontSize: '0.72rem' }}>{h.effective_pattern || h.pattern}</td>
                      <td className="font-mono" style={{ fontSize: '0.72rem' }}>{h.victim}</td>
                      <td className="font-mono" style={{ fontSize: '0.72rem' }}>{h.detection_latency_s ?? '—'}</td>
                      <td className="font-mono" style={{ fontSize: '0.72rem' }}>{h.time_to_contain_s ?? '—'}</td>
                      <td>
                        <span className="sim-badge sim-badge--normal">{h.close_reason || h.lifecycle || 'closed'}</span>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      </div>

      {/* In-page Confirmation Dialog (replaces window.confirm) */}
      {confirmModal && (
        <div className="sim-modal-backdrop" role="dialog" aria-modal="true" aria-labelledby="simConfirmTitle">
          <div className="cyber-card" style={{ width: 'min(440px, 100%)', padding: '20px 22px', border: '1px solid var(--accent-purple)' }}>
            <h3 id="simConfirmTitle" style={{ fontSize: '1rem', fontWeight: 700, marginBottom: '8px' }}>
              {confirmModal.title}
            </h3>
            <p style={{ fontSize: '0.84rem', color: 'var(--text-secondary)', marginBottom: '16px' }}>
              {confirmModal.body}
            </p>
            <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '8px' }}>
              <button type="button" className="cyber-btn cyber-btn--ghost cyber-btn--sm" onClick={() => setConfirmModal(null)}>
                Cancel
              </button>
              <button type="button" className="cyber-btn cyber-btn--primary cyber-btn--sm" onClick={confirmModal.onConfirm}>
                {confirmModal.confirmLabel}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

function InfoBox({ label, value, sub = null, mono = false, accent = 'var(--text-primary)' }) {
  return (
    <div style={{ padding: '9px 11px', borderRadius: '8px', background: 'rgba(11, 11, 20, 0.72)', border: '1px solid var(--border-subtle)' }}>
      <div style={{ fontSize: '0.62rem', textTransform: 'uppercase', letterSpacing: '0.07em', color: 'var(--text-muted)' }}>
        {label}
      </div>
      <div className={mono ? 'font-mono' : ''} style={{ fontSize: '0.84rem', fontWeight: 700, color: accent, marginTop: '2px', wordBreak: 'break-word' }}>
        {value}
      </div>
      {sub && (
        <div style={{ fontSize: '0.66rem', color: 'var(--text-muted)', marginTop: '2px' }}>
          {sub}
        </div>
      )}
    </div>
  );
}
