import { useState, useCallback } from 'react';
import Sidebar from './components/Sidebar';
import Header from './components/Header';
import Dashboard from './pages/Dashboard';
import LiveIncidentPage from './components/LiveIncidentPage';
import { useSimSocket } from './hooks/useSimSocket';

/**
 * App — Root component managing the global layout, shared WebSocket/simulation state,
 * global open-incident banner, toast queue (max 3), and section navigation.
 */
export default function App() {
  const [selectedDevice, setSelectedDevice] = useState(null);
  const [activeSection, setActiveSection] = useState('dashboard');
  const [networkSource, setNetworkSource] = useState('lan');
  const [stats, setStats] = useState({ deviceCount: null });

  const {
    wsStatus,
    simSocketLabel,
    simState,
    lastSyncedAt,
    toasts,
    dismissToast,
    lastLanEvent,
    refreshSimState,
  } = useSimSocket();

  const handleDeviceSelect = useCallback((device) => {
    setSelectedDevice(device);
  }, []);

  const handleDataLoaded = useCallback((data) => {
    setStats((prev) => ({ ...prev, ...data }));
  }, []);

  const openIncident = simState?.incident && simState.incident.lifecycle !== 'closed'
    ? simState.incident
    : null;

  const handleOpenTargetExplanation = useCallback((deviceId) => {
    if (!deviceId) return;
    setNetworkSource('sim');
    setSelectedDevice({ id: deviceId, device_id: deviceId, type: 'server' });
    setActiveSection('explanation');
  }, []);

  return (
    <div className="app-layout">
      <Sidebar
        selectedDevice={selectedDevice}
        activeSection={activeSection}
        onSectionChange={setActiveSection}
        hasOpenIncident={Boolean(openIncident)}
      />

      <main className="app-main">
        <Header
          deviceCount={stats.deviceCount}
          simState={simState}
          simSocketLabel={simSocketLabel}
          lastSyncedAt={lastSyncedAt}
        />

        {/* Global open-incident banner visible on every page */}
        {openIncident && (
          <div className="sim-global-banner" role="alert">
            <div style={{ display: 'flex', alignItems: 'center', gap: '10px', flexWrap: 'wrap' }}>
              <span className="sim-badge sim-badge--under_attack">Lab telemetry · active alert</span>
              <span>
                ALERT: anomalous activity detected ({openIncident.effective_pattern || openIncident.pattern}) — Source{' '}
                <span className="font-mono">{openIncident.src_ip}</span> →{' '}
                <span className="font-mono">
                  {openIncident.victim_name || openIncident.victim}
                  {openIncident.victim_ip && !String(openIncident.victim_name || '').includes(openIncident.victim_ip)
                    ? ` (${openIncident.victim_ip})`
                    : ''}
                </span>
              </span>
              <span className="sim-source-notice">Source: synthetic lab telemetry</span>
            </div>
            <button
              type="button"
              className="cyber-btn cyber-btn--primary cyber-btn--sm"
              onClick={() => setActiveSection('live-incident')}
            >
              Open incident
            </button>
          </div>
        )}

        {/* Global Toast Stack (max 3 visible) */}
        {toasts.length > 0 && (
          <div
            style={{
              position: 'fixed',
              bottom: '20px',
              right: '20px',
              zIndex: 10000,
              display: 'flex',
              flexDirection: 'column',
              gap: '8px',
              maxWidth: 'min(360px, calc(100vw - 32px))',
            }}
          >
            {toasts.slice(-3).map((t) => (
              <div
                key={t.id}
                className="cyber-card animate-fade-in"
                style={{
                  padding: '9px 14px',
                  background: 'rgba(13, 13, 24, 0.96)',
                  backdropFilter: 'blur(10px)',
                  borderColor: t.kind === 'alert' ? 'rgba(255, 77, 90, 0.55)' : t.kind === 'contained' ? 'rgba(108, 140, 255, 0.55)' : 'rgba(155, 92, 255, 0.45)',
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  gap: '10px',
                }}
              >
                <span style={{ fontSize: '0.76rem', color: 'var(--text-primary)' }}>{t.message}</span>
                <button
                  type="button"
                  aria-label="Dismiss notification"
                  onClick={() => dismissToast(t.id)}
                  style={{ background: 'none', border: 'none', color: 'var(--text-muted)', cursor: 'pointer', fontSize: '0.78rem' }}
                >
                  ✕
                </button>
              </div>
            ))}
          </div>
        )}

        <div className="app-content">
          {activeSection === 'live-incident' ? (
            <LiveIncidentPage
              simState={simState}
              refreshSimState={refreshSimState}
              lastSyncedAt={lastSyncedAt}
              onOpenTargetOnDashboard={handleOpenTargetExplanation}
            />
          ) : (
            <Dashboard
              selectedDevice={selectedDevice}
              onDeviceSelect={handleDeviceSelect}
              onDataLoaded={handleDataLoaded}
              activeSection={activeSection}
              networkSource={networkSource}
              onNetworkSourceChange={setNetworkSource}
              simState={simState}
              wsStatus={wsStatus}
              lastLanEvent={lastLanEvent}
              onOpenLiveIncident={() => setActiveSection('live-incident')}
            />
          )}
        </div>
      </main>
    </div>
  );
}
