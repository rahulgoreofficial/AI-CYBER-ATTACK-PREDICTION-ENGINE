import { useState, useMemo, useRef, useEffect } from 'react';

/**
 * RiskTable — Full device risk dashboard with sortable columns,
 * live trend arrows, 3-second change highlights, and risk-level badges.
 */
export default function RiskTable({ riskData, selectedDevice, onDeviceSelect, isSimMode = false }) {
  const [sortKey, setSortKey] = useState('dynamic_risk_score');
  const [sortDir, setSortDir] = useState('desc');
  const [changedIds, setChangedIds] = useState({});
  const [trends, setTrends] = useState({});
  const prevScoresRef = useRef({});

  const columns = [
    { key: 'risk_rank', label: '#', width: '40px' },
    { key: 'device_id', label: 'Device', width: 'auto' },
    { key: 'dynamic_risk_score', label: 'Risk Score', width: '105px' },
    { key: 'attack_probability', label: isSimMode ? 'Score' : 'Attack Prob', width: '95px' },
    { key: 'anomaly_score', label: 'Anomaly', width: '80px' },
    { key: 'asset_criticality', label: 'Criticality', width: '80px' },
    { key: 'vulnerability_score', label: 'Vuln', width: '70px' },
    { key: 'risk_level', label: 'Level', width: '90px' },
  ];

  const entries = useMemo(() => riskData?.entries || [], [riskData]);

  useEffect(() => {
    if (!entries.length) return undefined;
    const nextChanged = {};
    const nextTrends = {};
    for (const e of entries) {
      const prev = prevScoresRef.current[e.device_id];
      const curr = Number(e.dynamic_risk_score ?? 0);
      if (prev !== undefined && Math.abs(curr - prev) > 0.005) {
        nextTrends[e.device_id] = curr - prev;
        nextChanged[e.device_id] = true;
      }
      prevScoresRef.current[e.device_id] = curr;
    }
    const keys = Object.keys(nextChanged);
    if (keys.length > 0) {
      const initTimer = setTimeout(() => {
        setTrends((prev) => ({ ...prev, ...nextTrends }));
        setChangedIds((prev) => ({ ...prev, ...nextChanged }));
      }, 0);
      const clearTimer = setTimeout(() => {
        setChangedIds((prev) => {
          const updated = { ...prev };
          for (const k of keys) delete updated[k];
          return updated;
        });
      }, 3000);
      return () => {
        clearTimeout(initTimer);
        clearTimeout(clearTimer);
      };
    }
    return undefined;
  }, [entries]);

  const sortedEntries = useMemo(() => {
    if (!entries.length) return [];
    return [...entries].sort((a, b) => {
      let aVal = a[sortKey];
      let bVal = b[sortKey];
      if (typeof aVal === 'string') aVal = aVal.toLowerCase();
      if (typeof bVal === 'string') bVal = bVal.toLowerCase();
      if (aVal < bVal) return sortDir === 'asc' ? -1 : 1;
      if (aVal > bVal) return sortDir === 'asc' ? 1 : -1;
      return 0;
    });
  }, [entries, sortKey, sortDir]);

  const handleSort = (key) => {
    if (sortKey === key) {
      setSortDir(sortDir === 'asc' ? 'desc' : 'asc');
    } else {
      setSortKey(key);
      setSortDir('desc');
    }
  };

  const selectedId = selectedDevice?.id || selectedDevice?.device_id;

  if (!entries.length) {
    return (
      <div className="cyber-card">
        <div className="cyber-card__header">
          <div className="cyber-card__title">
            <span className="cyber-card__title-icon">⚠</span>
            Device Risk Analysis
          </div>
        </div>
        <div className="empty-state">
          <div className="empty-state__icon">◌</div>
          <div className="empty-state__text">No risk data available</div>
        </div>
      </div>
    );
  }

  return (
    <div className="cyber-card" style={{ padding: 'var(--space-lg)' }}>
      <div className="cyber-card__header">
        <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
          <div className="cyber-card__title">
            <span className="cyber-card__title-icon">⚠</span>
            Device Risk Analysis
          </div>
          {isSimMode && <span className="sim-source-notice">Source: synthetic lab telemetry</span>}
        </div>
        <span className="cyber-card__badge" style={{
          background: 'var(--accent-purple-soft)',
          color: 'var(--accent-magenta)',
          border: '1px solid rgba(124, 58, 237, 0.3)',
        }}>
          {entries.length} DEVICES
        </span>
      </div>

      <div className="risk-table-wrapper" style={{ maxHeight: '320px', overflowY: 'auto' }}>
        <table className="risk-table">
          <thead>
            <tr>
              {columns.map((col) => (
                <th
                  key={col.key}
                  style={{ width: col.width }}
                  className={sortKey === col.key ? 'th--sorted' : ''}
                  onClick={() => handleSort(col.key)}
                >
                  {col.label}
                  {sortKey === col.key && (
                    <span style={{ marginLeft: 4, fontSize: '0.6rem' }}>
                      {sortDir === 'asc' ? '▲' : '▼'}
                    </span>
                  )}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {sortedEntries.map((entry) => {
              const isSelected = selectedId === entry.device_id;
              const isRecent = Boolean(changedIds[entry.device_id]);
              const trend = trends[entry.device_id] || 0;
              return (
                <tr
                  key={entry.device_id}
                  className={`${isSelected ? 'tr--selected' : ''} ${isRecent ? 'tr--recently-changed' : ''}`.trim()}
                  onClick={() => onDeviceSelect?.({
                    id: entry.device_id,
                    device_id: entry.device_id,
                    risk_score: entry.dynamic_risk_score,
                    risk_level: entry.risk_level,
                    type: '',
                    department: '',
                  })}
                >
                  <td>
                    <span className="font-mono" style={{ fontSize: '0.7rem', color: 'var(--text-muted)' }}>
                      {entry.risk_rank}
                    </span>
                  </td>
                  <td>
                    <span className="risk-table__device">{entry.device_id}</span>
                  </td>
                  <td>
                    <span
                      className="risk-table__score"
                      style={{
                        color: getRiskColor(entry.dynamic_risk_score),
                        textShadow: entry.dynamic_risk_score > 0.7
                          ? `0 0 8px ${getRiskColor(entry.dynamic_risk_score)}40`
                          : 'none',
                      }}
                    >
                      {(entry.dynamic_risk_score * 100).toFixed(1)}%{' '}
                      {trend > 0.005 ? <span style={{ color: '#ff4d5a' }}>▲</span> : trend < -0.005 ? <span style={{ color: '#2ecc71' }}>▼</span> : null}
                    </span>
                  </td>
                  <td>
                    <span className="risk-table__score" style={{ color: 'var(--text-secondary)' }}>
                      {(entry.attack_probability * 100).toFixed(1)}%
                    </span>
                  </td>
                  <td>
                    <ScoreBar value={entry.anomaly_score} />
                  </td>
                  <td>
                    <ScoreBar value={entry.asset_criticality} color="var(--accent-purple)" />
                  </td>
                  <td>
                    <ScoreBar value={entry.vulnerability_score} color="var(--accent-pink)" />
                  </td>
                  <td>
                    <span className={`risk-badge risk-badge--${entry.risk_level || 'low'}`}>
                      {entry.risk_level || 'low'}
                    </span>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </div>
  );
}

function ScoreBar({ value, color }) {
  const pct = Math.min(Math.max((value || 0) * 100, 0), 100);
  const barColor = color || getRiskColor(value);

  return (
    <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
      <div style={{
        width: 44,
        height: 4,
        borderRadius: 2,
        background: 'rgba(124, 58, 237, 0.1)',
        overflow: 'hidden',
        flexShrink: 0,
      }}>
        <div style={{
          width: `${pct}%`,
          height: '100%',
          borderRadius: 2,
          background: barColor,
          transition: 'width 300ms ease',
        }} />
      </div>
      <span className="font-mono" style={{ fontSize: '0.68rem', color: 'var(--text-muted)' }}>
        {(value || 0).toFixed(2)}
      </span>
    </div>
  );
}

function getRiskColor(score) {
  if (score >= 0.75) return 'var(--risk-critical)';
  if (score >= 0.5) return 'var(--risk-high)';
  if (score >= 0.25) return 'var(--risk-medium)';
  return 'var(--risk-low)';
}
