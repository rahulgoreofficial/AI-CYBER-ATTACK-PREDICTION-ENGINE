import { useState, useMemo, useRef, useEffect } from 'react';

/**
 * PredictionPanel — Top-K predicted targets / next-node state forecasts.
 * Shows risk/forecast bar, delta arrow vs previous score, method tag, and virtual markers.
 */
export default function PredictionPanel({ predictions, selectedDevice, onDeviceSelect, isSimMode = false }) {
  const prevScoresRef = useRef({});
  const [deltas, setDeltas] = useState({});
  const [changedIds, setChangedIds] = useState({});

  const list = useMemo(() => predictions?.predictions || [], [predictions]);

  useEffect(() => {
    const nextDeltas = {};
    const nextChanged = {};
    let changed = false;
    for (const p of list) {
      const prev = prevScoresRef.current[p.device_id];
      const curr = Number(p.attack_probability ?? 0);
      if (prev !== undefined) {
        const diff = curr - prev;
        if (Math.abs(diff) > 0.005) {
          nextDeltas[p.device_id] = diff;
          nextChanged[p.device_id] = true;
          changed = true;
        }
      }
      prevScoresRef.current[p.device_id] = curr;
    }
    if (!changed) return undefined;
    const changedKeys = Object.keys(nextChanged);
    const t = setTimeout(() => {
      setDeltas((prev) => ({ ...prev, ...nextDeltas }));
      setChangedIds((prev) => ({ ...prev, ...nextChanged }));
    }, 0);
    const clearT = setTimeout(() => {
      setChangedIds((prev) => {
        const next = { ...prev };
        for (const k of changedKeys) delete next[k];
        return next;
      });
    }, 3000);
    return () => {
      clearTimeout(t);
      clearTimeout(clearT);
    };
  }, [list]);

  if (!predictions || !list.length) {
    return (
      <div className="cyber-card">
        <div className="cyber-card__header">
          <div className="cyber-card__title">
            <span className="cyber-card__title-icon">⎯⟫</span>
            Predicted Targets
          </div>
        </div>
        <div className="empty-state">
          <div className="empty-state__icon">◌</div>
          <div className="empty-state__text">No predictions available</div>
        </div>
      </div>
    );
  }

  const selectedId = selectedDevice?.id || selectedDevice?.device_id;

  return (
    <div className="cyber-card">
      <div className="cyber-card__header">
        <div>
          <div className="cyber-card__title">
            <span className="cyber-card__title-icon">⎯⟫</span>
            Predicted Targets
          </div>
          {isSimMode && (
            <div style={{ fontSize: '0.62rem', color: 'var(--sim-amber)', marginTop: '2px' }}>
              Estimate, not a guarantee · Source: synthetic lab telemetry
            </div>
          )}
        </div>
        <span className="cyber-card__badge" style={{
          background: 'var(--accent-red-soft)',
          color: 'var(--accent-red)',
          border: '1px solid rgba(220, 38, 38, 0.3)',
        }}>
          TOP {list.length}
        </span>
      </div>

      <div className="prediction-list">
        {list.map((pred) => {
          const isSelected = selectedId === pred.device_id;
          const rankClass = pred.rank <= 3
            ? `prediction-item__rank--${pred.rank}`
            : 'prediction-item__rank--default';
          const probPct = (Number(pred.attack_probability || 0) * 100).toFixed(1);
          const probColor = getProbColor(pred.attack_probability);
          const deltaShown = deltas[pred.device_id] || 0;

          return (
            <button
              type="button"
              key={pred.device_id}
              className={`prediction-item animate-fade-in ${isSelected ? 'prediction-item--selected' : ''} ${changedIds[pred.device_id] ? 'tr--recently-changed' : ''}`}
              style={{ animationDelay: `${(pred.rank - 1) * 40}ms`, width: '100%', textAlign: 'left' }}
              onClick={() => onDeviceSelect?.({
                id: pred.device_id,
                device_id: pred.device_id,
                type: pred.device_type || '',
                department: pred.department || '',
                risk_score: pred.risk_score,
                risk_level: pred.risk_level,
                criticality: pred.criticality,
              })}
            >
              <div className={`prediction-item__rank ${rankClass}`}>
                #{pred.rank}
              </div>

              <div className="prediction-item__info" style={{ minWidth: 0 }}>
                <div className="prediction-item__name" style={{ display: 'flex', alignItems: 'center', gap: '5px', flexWrap: 'wrap', wordBreak: 'break-word' }}>
                  <span>{pred.device_id}</span>
                  {String(pred.department || '').includes('virtual') && (
                    <span className="sim-badge sim-badge--virtual" style={{ fontSize: '0.54rem', flexShrink: 0 }}>virtual</span>
                  )}
                </div>
                <div className="prediction-item__type">
                  {pred.device_type || 'device'}
                  {pred.department ? ` · ${pred.department}` : ''}
                </div>
              </div>

              <div className="prediction-item__prob">
                <div className="prediction-item__prob-value" style={{ color: probColor }}>
                  {probPct}%{' '}
                  {deltaShown > 0.005 ? (
                    <span style={{ color: '#ff4d5a', fontSize: '0.68rem' }}>▲</span>
                  ) : deltaShown < -0.005 ? (
                    <span style={{ color: '#2ecc71', fontSize: '0.68rem' }}>▼</span>
                  ) : null}
                </div>
                <div className="prediction-item__prob-bar">
                  <div
                    className="prediction-item__prob-fill"
                    style={{ width: `${Math.max(Number(probPct), 3)}%` }}
                  />
                </div>
              </div>

              {pred.risk_level && (
                <span className={`risk-badge risk-badge--${pred.risk_level}`}>
                  {pred.risk_level}
                </span>
              )}
            </button>
          );
        })}
      </div>

      <div style={{
        marginTop: 'var(--space-md)',
        paddingTop: 'var(--space-sm)',
        borderTop: '1px solid var(--border-subtle)',
        display: 'flex',
        justifyContent: 'space-between',
        fontSize: '0.65rem',
        color: 'var(--text-muted)',
      }}>
        <span>Method: <span className="font-mono" style={{ color: 'var(--accent-magenta)' }}>{(predictions.model || 'xgboost').toUpperCase()}</span></span>
        <span>Feed: <span className="font-mono" style={{ color: '#22c55e' }}>● Real-Time Stream</span></span>
      </div>
    </div>
  );
}

function getProbColor(prob) {
  if (prob >= 0.8) return 'var(--risk-critical)';
  if (prob >= 0.6) return 'var(--risk-high)';
  if (prob >= 0.3) return 'var(--risk-medium)';
  return 'var(--risk-low)';
}
