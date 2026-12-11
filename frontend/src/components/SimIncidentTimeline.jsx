/**
 * SimIncidentTimeline — Shared 6-stage lifecycle stepper for Live Simulation Mode.
 * Displays wall timestamps and relative offsets from the first synthetic telemetry event.
 */
export default function SimIncidentTimeline({ simState }) {
  const lastHistory = simState?.history?.[simState.history.length - 1] || null;
  const hasSessionActivity = Boolean((simState?.alerts?.length ?? 0) > 0 || (simState?.telemetry?.length ?? 0) > 0);
  const inc = simState?.incident || (hasSessionActivity && lastHistory?.close_reason !== 'reset' ? lastHistory : null);
  const fmtT = (ts) => (ts ? new Date(ts * 1000).toLocaleTimeString() : '—');
  const firstTs = inc?.first_event_ts;

  const steps = [
    { label: 'Telemetry started', ts: inc?.first_event_ts, done: Boolean(inc?.first_event_ts) },
    { label: 'Alert raised', ts: inc?.alert_ts, done: Boolean(inc?.alert_ts) },
    { label: 'Forecast ready', ts: inc?.forecast_ts, done: Boolean(inc?.forecast_ts) },
    { label: 'Contained', ts: inc?.containment_ts, done: Boolean(inc?.containment_ts) },
    { label: 'Verified', ts: inc?.verified_ts, done: Boolean(inc?.verified_ts) },
    { label: 'Closed', ts: inc?.closed_ts, done: Boolean(inc?.closed_ts) },
  ];

  return (
    <div className="cyber-card" style={{ padding: 'var(--space-md)' }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '8px', flexWrap: 'wrap', gap: '8px' }}>
        <span className="cyber-card__title" style={{ fontSize: '0.74rem' }}>Incident Timeline</span>
        <span className="sim-source-notice">Source: synthetic lab telemetry</span>
      </div>
      <div className="sim-timeline-stepper">
        {steps.map((st, idx) => {
          const prevDone = idx === 0 ? true : steps[idx - 1].done;
          const isActive = !st.done && prevDone && Boolean(inc);
          const elapsed = st.ts && firstTs ? `+${(st.ts - firstTs).toFixed(2)}s` : '';
          return (
            <div key={st.label} className={`sim-step ${st.done ? 'sim-step--done' : isActive ? 'sim-step--active' : ''}`}>
              <div style={{ fontWeight: 700, color: st.done ? '#7ef2ad' : 'var(--text-primary)' }}>{st.label}</div>
              <div className="font-mono" style={{ fontSize: '0.68rem', color: 'var(--text-muted)', marginTop: '2px' }}>
                {fmtT(st.ts)} {elapsed && `(${elapsed})`}
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}
