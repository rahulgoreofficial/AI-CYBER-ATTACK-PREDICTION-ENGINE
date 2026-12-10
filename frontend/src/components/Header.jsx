import { useState, useEffect } from 'react';
import { fetchHealth, getSimDatasetCardUrl } from '../services/api';

/**
 * Header — Live SOC top bar with health status, real-time clock,
 * monitored device count, and live 3-device simulation status chips.
 */
export default function Header({ deviceCount, simState, simSocketLabel = 'reconnecting', lastSyncedAt = null }) {
  const [health, setHealth] = useState(null);
  const [aboutOpen, setAboutOpen] = useState(false);
  const [clockState, setClockState] = useState(() => ({
    label: new Date().toLocaleTimeString(),
    nowSec: Date.now() / 1000,
  }));

  useEffect(() => {
    let mounted = true;
    const checkHealth = async () => {
      try {
        const data = await fetchHealth();
        if (mounted) setHealth(data);
      } catch {
        if (mounted) setHealth({ status: 'error' });
      }
    };
    checkHealth();
    const interval = setInterval(checkHealth, 30000);
    return () => { mounted = false; clearInterval(interval); };
  }, []);

  useEffect(() => {
    const timer = setInterval(() => {
      setClockState({ label: new Date().toLocaleTimeString(), nowSec: Date.now() / 1000 });
    }, 1000);
    return () => clearInterval(timer);
  }, []);

  useEffect(() => {
    if (!aboutOpen) return undefined;
    const onKeyDown = (e) => {
      if (e.key === 'Escape') setAboutOpen(false);
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [aboutOpen]);

  const isHealthy = health?.status === 'healthy';
  const currentHost = typeof window !== 'undefined' ? window.location.hostname : 'localhost';

  const simDevices = simState?.devices || [];
  const endpointsOnline = simDevices.filter((d) => !d.virtual && d.online).length;
  const reachWarnings = Array.isArray(simState?.reachability_warnings) ? simState.reachability_warnings : [];
  const genRate = Number(simState?.generator_rate_rps ?? 0).toFixed(1);
  const engineIp = simState?.engine_lan_ip || (currentHost === 'localhost' || currentHost === '127.0.0.1' ? currentHost : currentHost);
  const enginePort = simState?.engine_port || 8000;
  const lastTelemTs = simState?.last_telemetry_ts;
  const lastTelemLabel = lastTelemTs
    ? `${Math.max(0, Math.round(clockState.nowSec - Number(lastTelemTs)))} s ago`
    : 'never';

  return (
    <header className="header">
      <div className="header__left">
        <h1 className="header__title">
          <span className="text-gradient">Threat Intelligence</span> Dashboard
        </h1>

        <div className="header__stats">
          <div className="header__stat">
            <span>Network Devices:</span>
            <span className="header__stat-value">{deviceCount ?? 21} Active</span>
          </div>

          <span className="sim-chip font-mono">
            Endpoints online ({endpointsOnline})
          </span>

          <span className="sim-chip font-mono">
            Generator: {genRate} records/s
          </span>

          <span className="sim-chip font-mono">
            Last telemetry received: {lastTelemLabel}
          </span>

          <span className="sim-chip font-mono">
            <span
              style={{
                width: '7px',
                height: '7px',
                borderRadius: '50%',
                background: simSocketLabel === 'live' ? '#2ecc71' : '#ffb020',
                display: 'inline-block',
              }}
            />
            sim socket: {simSocketLabel}
          </span>

          <span className="sim-chip font-mono" title="Provenance: lab_generated synthetic telemetry">
            Lab telemetry
          </span>

          <button
            type="button"
            className="cyber-btn cyber-btn--ghost cyber-btn--sm"
            onClick={() => setAboutOpen(true)}
            style={{ fontSize: '0.7rem', padding: '3px 9px' }}
          >
            About this data
          </button>

          <div className="header__stat">
            <span>Synced:</span>
            <span className="header__stat-value font-mono" style={{ color: 'var(--accent-pink)' }}>
              {lastSyncedAt || clockState.label}
            </span>
          </div>
        </div>

        {simState && endpointsOnline === 0 && (
          <div
            className="sim-chip font-mono"
            style={{
              borderColor: 'rgba(255, 176, 32, 0.5)',
              color: '#ffd47d',
              background: 'rgba(255, 176, 32, 0.08)',
              fontSize: '0.67rem',
            }}
          >
            Waiting for first heartbeat from a Monitored Endpoint. Configure its --engine to http://{engineIp}:{enginePort}
          </div>
        )}

        {reachWarnings.length > 0 && (
          <div
            className="sim-chip font-mono"
            role="status"
            style={{
              borderColor: 'rgba(255, 77, 90, 0.6)',
              color: '#ffd0d5',
              background: 'rgba(255, 77, 90, 0.12)',
              fontSize: '0.67rem',
            }}
          >
            ⚠ {reachWarnings[0]}
          </div>
        )}
      </div>

      <div className="header__right">
        <div
          className="header__stat"
          style={{
            background: 'var(--bg-card)',
            border: '1px solid var(--border-subtle)',
            borderRadius: 'var(--radius-sm)',
            padding: '3px 10px',
            fontSize: '0.7rem',
          }}
        >
          <span style={{ color: 'var(--accent-pink)', marginRight: 4 }}>LAN:</span>
          <span className="font-mono" style={{ color: 'var(--text-primary)', fontWeight: 600 }}>
            {currentHost}:5173
          </span>
        </div>

        <div className="header__health">
          <span
            className={`header__health-dot ${!isHealthy ? 'header__health-dot--error' : ''}`}
          />
          <span>{isHealthy ? 'Engine online' : 'Engine offline'}</span>
        </div>
      </div>

      {aboutOpen && (
        <div
          className="sim-modal-backdrop"
          role="dialog"
          aria-modal="true"
          aria-labelledby="aboutDataModalTitle"
          onClick={(e) => {
            if (e.target === e.currentTarget) setAboutOpen(false);
          }}
        >
          <div className="cyber-card" style={{ width: 'min(540px, 100%)', padding: '20px 22px', border: '1px solid var(--accent-purple)' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '10px', marginBottom: '12px' }}>
              <h3 id="aboutDataModalTitle" style={{ fontSize: '1.02rem', fontWeight: 700, margin: 0 }}>
                About This Data — Provenance &amp; Honesty Disclosure
              </h3>
              <button
                type="button"
                className="cyber-btn cyber-btn--ghost cyber-btn--sm"
                onClick={() => setAboutOpen(false)}
              >
                Close
              </button>
            </div>
            <div style={{ display: 'flex', flexDirection: 'column', gap: '10px', fontSize: '0.82rem', color: 'var(--text-secondary)', lineHeight: 1.5 }}>
              <div>
                <span className="sim-chip font-mono" style={{ marginRight: '8px' }}>
                  provenance: {simState?.provenance || 'lab_generated'}
                </span>
                <span className="sim-source-notice">Source: synthetic lab telemetry</span>
              </div>
              <p style={{ margin: 0 }}>
                <strong>Lab Telemetry Stream:</strong> Events ingested via <code className="font-mono">/sim/ingest</code> (Telemetry Schema V2) are synthetic lab-generated records carrying only observable network metadata (never ground-truth hints or offensive traffic).
              </p>
              <p style={{ margin: 0 }}>
                <strong>Forecasts &amp; Explanations:</strong> Next-node state forecasts and percentages are decision-support transition rankings, not calibrated probabilities or guarantees. Rule-based factor breakdowns are labelled as <code className="font-mono">rule_based</code> separately from Tree SHAP model explanations.
              </p>
              <p style={{ margin: 0 }}>
                <strong>Virtual Nodes &amp; Containment:</strong> Simulated lab assets carry <code className="font-mono">virtual</code> tags and containment changes simulation state only (no firewall mutations).
              </p>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '8px', paddingTop: '6px' }}>
                <span className="font-mono" style={{ fontSize: '0.72rem', color: 'var(--text-muted)' }}>
                  Dataset Card: docs/DATASET_CARD.md
                </span>
                <a
                  href={getSimDatasetCardUrl()}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="cyber-btn cyber-btn--primary cyber-btn--sm"
                >
                  Open Dataset Card
                </a>
              </div>
            </div>
          </div>
        </div>
      )}
    </header>
  );
}
