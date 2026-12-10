import { useMemo } from 'react';

/**
 * CampaignPanel — Multi-hop campaign tracker view showing source origin,
 * compromised hop chain, stage progression per node, and capped hop timeline.
 */
export default function CampaignPanel({ simState }) {
  const campaigns = useMemo(() => {
    const raw = simState?.campaigns;
    if (Array.isArray(raw)) return raw;
    if (raw && typeof raw === 'object') return Object.values(raw);
    return [];
  }, [simState]);

  const activeCamp = useMemo(() => {
    if (!campaigns.length) return null;
    const running = campaigns.find((c) => c.status === 'active');
    return running || campaigns[campaigns.length - 1];
  }, [campaigns]);

  const fmtTime = (ts) => (ts ? new Date(Number(ts) * 1000).toLocaleTimeString([], { hour12: false }) : '—');

  if (!activeCamp) {
    return (
      <div className="cyber-card" style={{ padding: 'var(--space-md)' }} data-testid="campaign-panel">
        <div className="cyber-card__header" style={{ marginBottom: '6px' }}>
          <div className="cyber-card__title" style={{ fontSize: '0.78rem' }}>
            <span className="cyber-card__title-icon">⛓</span>
            Campaign Progression
          </div>
          <span className="sim-source-notice">Source: synthetic lab telemetry</span>
        </div>
        <div style={{ fontSize: '0.74rem', color: 'var(--text-muted)', padding: '8px 0' }}>
          No active lateral campaign detected yet. Waiting for correlated alerts across endpoints.
        </div>
      </div>
    );
  }

  const hops = Array.isArray(activeCamp.compromised_set) ? activeCamp.compromised_set : [];
  const stageHist = activeCamp.per_node_stage_history || {};
  const timeline = Array.isArray(activeCamp.timeline) ? activeCamp.timeline.slice(-15).reverse() : [];

  return (
    <div className="cyber-card" style={{ padding: 'var(--space-md)' }} data-testid="campaign-panel">
      <div className="cyber-card__header" style={{ marginBottom: '10px', flexWrap: 'wrap', gap: '8px' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
          <div className="cyber-card__title" style={{ fontSize: '0.78rem' }}>
            <span className="cyber-card__title-icon">⛓</span>
            Campaign Progression
          </div>
          <span className="sim-source-notice">Source: synthetic lab telemetry</span>
        </div>
        <div style={{ display: 'flex', alignItems: 'center', gap: '6px', flexWrap: 'wrap' }}>
          <span className="sim-chip font-mono" style={{ fontSize: '0.66rem' }}>
            ID: {activeCamp.campaign_id}
          </span>
          <span className={`sim-badge sim-badge--${activeCamp.status === 'active' ? 'under_attack' : 'normal'}`}>
            {activeCamp.status || 'active'}
          </span>
        </div>
      </div>

      {/* Source + Focus Summary */}
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(150px, 1fr))', gap: '8px', marginBottom: '10px' }}>
        <div className="sim-mini-box">
          <div className="sim-mini-box__label">Origin Source</div>
          <div className="font-mono sim-mini-box__val">{activeCamp.src_ip || '—'}</div>
        </div>
        <div className="sim-mini-box">
          <div className="sim-mini-box__label">Current Focus Node</div>
          <div className="font-mono sim-mini-box__val" style={{ color: 'var(--accent-pink)' }}>
            {activeCamp.current_focus_node || hops[hops.length - 1] || '—'}
          </div>
        </div>
        <div className="sim-mini-box">
          <div className="sim-mini-box__label">Hops Observed</div>
          <div className="font-mono sim-mini-box__val">{hops.length} node{hops.length === 1 ? '' : 's'}</div>
        </div>
      </div>

      {/* Node Hop Chain + Per-Node Stage */}
      <div style={{ display: 'flex', alignItems: 'center', gap: '6px', flexWrap: 'wrap', marginBottom: '10px' }}>
        <span className="sim-chip font-mono" style={{ borderColor: 'rgba(255, 77, 90, 0.45)', color: '#ffb4bc' }}>
          SRC {activeCamp.src_ip}
        </span>
        {hops.map((nid, idx) => {
          const hist = Array.isArray(stageHist[nid]) ? stageHist[nid] : [];
          const latest = hist[hist.length - 1];
          const isFocus = nid === activeCamp.current_focus_node;
          return (
            <div key={nid} style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
              <span style={{ color: 'var(--text-muted)', fontSize: '0.78rem' }} aria-hidden="true">→</span>
              <span
                className="sim-chip font-mono"
                style={{
                  borderColor: isFocus ? 'rgba(255, 77, 90, 0.65)' : 'rgba(155, 92, 255, 0.4)',
                  background: isFocus ? 'rgba(255, 77, 90, 0.14)' : 'rgba(11, 11, 20, 0.72)',
                }}
              >
                <span>H{idx + 1}: {nid}</span>
                {latest?.stage && (
                  <span style={{ color: '#ffd479', fontSize: '0.62rem' }}>
                    [{latest.stage}]
                  </span>
                )}
              </span>
            </div>
          );
        })}
      </div>

      {/* Capped Hop Timeline */}
      {timeline.length > 0 && (
        <div style={{ maxHeight: '140px', overflowY: 'auto', borderTop: '1px solid var(--border-subtle)', paddingTop: '8px', display: 'flex', flexDirection: 'column', gap: '4px' }}>
          {timeline.map((ev, i) => (
            <div key={`${ev.ts}-${i}`} style={{ display: 'flex', justifyContent: 'space-between', gap: '8px', fontSize: '0.7rem' }}>
              <span className="font-mono" style={{ color: 'var(--text-muted)', whiteSpace: 'nowrap' }}>{fmtTime(ev.ts)}</span>
              <span className="font-mono" style={{ color: 'var(--accent-magenta)', whiteSpace: 'nowrap' }}>{ev.event}</span>
              <span style={{ flex: 1, color: 'var(--text-secondary)', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                {ev.detail}
              </span>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
