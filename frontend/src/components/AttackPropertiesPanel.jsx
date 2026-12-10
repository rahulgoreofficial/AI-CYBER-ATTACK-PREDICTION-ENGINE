import { useMemo } from 'react';
import {
  ResponsiveContainer,
  ScatterChart,
  Scatter,
  XAxis,
  YAxis,
  Tooltip,
  BarChart,
  Bar,
  LineChart,
  Line,
} from 'recharts';

const STAGE_LADDER = [
  { key: 'Reconnaissance', tactic: 'TA0043' },
  { key: 'Discovery', tactic: 'TA0007' },
  { key: 'Lateral / Access', tactic: 'TA0008' },
  { key: 'Impact / Exfil', tactic: 'TA0040' },
];

/**
 * AttackPropertiesPanel — Displays extracted per-incident behavioral features,
 * ATT&CK mapping, tempo/stealth indicators, and 4 compact offline charts.
 */
export default function AttackPropertiesPanel({ simState }) {
  const props = simState?.incident_properties || simState?.incident?.properties || null;
  const telemetry = useMemo(() => (simState?.telemetry || []).slice(-60), [simState?.telemetry]);

  const { portScatter, iaHistogram, rateSeries } = useMemo(() => {
    const scatter = telemetry.map((r, idx) => ({
      seq: idx + 1,
      port: Number(r.dst_port || 0),
    }));

    const buckets = [
      { bin: '<0.3s', count: 0 },
      { bin: '0.3-0.7s', count: 0 },
      { bin: '0.7-1.5s', count: 0 },
      { bin: '>1.5s', count: 0 },
    ];
    const perSec = {};
    for (let i = 0; i < telemetry.length; i++) {
      const ts = Number(telemetry[i].ts || 0);
      if (ts > 0) {
        const sec = Math.floor(ts);
        perSec[sec] = (perSec[sec] || 0) + Number(telemetry[i].flows || 1);
      }
      if (i > 0) {
        const dt = Math.max(0, Number(telemetry[i].ts || 0) - Number(telemetry[i - 1].ts || 0));
        if (dt < 0.3) buckets[0].count += 1;
        else if (dt < 0.7) buckets[1].count += 1;
        else if (dt <= 1.5) buckets[2].count += 1;
        else buckets[3].count += 1;
      }
    }

    const secKeys = Object.keys(perSec).map(Number).sort((a, b) => a - b).slice(-12);
    const rate = secKeys.map((sec, idx) => ({
      t: `t+${idx}s`,
      flows: perSec[sec],
    }));

    return { portScatter: scatter, iaHistogram: buckets, rateSeries: rate };
  }, [telemetry]);

  const activeStageStr = String(props?.stage || simState?.incident?.tactic_id || '').toLowerCase();
  const atkMap = props?.attack_mapping || {};

  return (
    <div className="cyber-card" style={{ padding: 'var(--space-md)' }} data-testid="attack-properties-panel">
      <div className="cyber-card__header" style={{ marginBottom: '10px', flexWrap: 'wrap', gap: '8px' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
          <div className="cyber-card__title" style={{ fontSize: '0.78rem' }}>
            <span className="cyber-card__title-icon">🔬</span>
            Alert Behavioral Properties
          </div>
          <span className="sim-source-notice">Source: synthetic lab telemetry</span>
        </div>
        {props?.tempo_class && (
          <div style={{ display: 'flex', gap: '6px', flexWrap: 'wrap' }}>
            <span className="sim-chip font-mono" style={{ fontSize: '0.66rem' }}>
              Tempo: {props.tempo_class}
            </span>
            <span className="sim-chip font-mono" style={{ fontSize: '0.66rem' }}>
              Stealth: {Number(props.stealth_score ?? 0).toFixed(2)}
            </span>
            <span className="sim-badge sim-badge--predicted">
              Severity: {Number(props.severity_score ?? 0).toFixed(2)}
            </span>
          </div>
        )}
      </div>

      {props ? (
        <>
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(120px, 1fr))', gap: '8px', marginBottom: '10px' }}>
            <StatMini label="Distinct Ports" value={props.distinct_ports ?? 0} />
            <StatMini label="Port Entropy" value={Number(props.port_entropy ?? 0).toFixed(2)} />
            <StatMini label="Sequentiality" value={Number(props.sequentiality ?? 0).toFixed(2)} />
            <StatMini label="Burstiness" value={Number(props.burstiness ?? 0).toFixed(2)} />
            <StatMini label="Rate (rec/s)" value={Number(props.rate_rps ?? 0).toFixed(2)} />
            <StatMini label="ATT&CK (Suggested)" value={`${atkMap.technique_id || simState?.incident?.technique_id || 'T1046'} / ${atkMap.tactic_id || simState?.incident?.tactic_id || 'TA0007'}`} />
          </div>

          {/* Stage Ladder */}
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(4, minmax(0, 1fr))', gap: '6px', marginBottom: '10px' }}>
            {STAGE_LADDER.map((st, idx) => {
              const reached =
                (idx === 0 && (activeStageStr.includes('recon') || activeStageStr.includes('ta0043') || telemetry.length > 0))
                || (idx === 1 && (activeStageStr.includes('discov') || activeStageStr.includes('ta0007') || Number(props.distinct_ports || 0) >= 8))
                || (idx === 2 && (activeStageStr.includes('lateral') || activeStageStr.includes('access') || activeStageStr.includes('multi')))
                || (idx === 3 && (activeStageStr.includes('impact') || activeStageStr.includes('exfil') || activeStageStr.includes('ta0040') || Number(props.burstiness || 0) > 1.2));
              return (
                <div
                  key={st.key}
                  style={{
                    padding: '6px 8px',
                    borderRadius: '6px',
                    border: `1px solid ${reached ? 'rgba(255, 176, 32, 0.55)' : 'var(--border-subtle)'}`,
                    background: reached ? 'rgba(255, 176, 32, 0.12)' : 'rgba(11, 11, 20, 0.72)',
                    fontSize: '0.67rem',
                  }}
                >
                  <div style={{ fontWeight: 700, color: reached ? '#ffe2a8' : 'var(--text-muted)' }}>{st.key}</div>
                  <div className="font-mono" style={{ color: 'var(--text-secondary)', fontSize: '0.62rem' }}>{st.tactic}</div>
                </div>
              );
            })}
          </div>
        </>
      ) : (
        <div style={{ fontSize: '0.74rem', color: 'var(--text-muted)', marginBottom: '8px' }}>
          Awaiting synthetic alert window to populate extracted statistical properties.
        </div>
      )}

      {/* 3 Compact Charts: Port-Order Scatter, Inter-Arrival Histogram, Rate Over Time */}
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(210px, 1fr))', gap: '10px' }}>
        <div className="sim-chart-box">
          <div className="sim-mini-box__label" style={{ marginBottom: '4px' }}>Port-Order Scatter</div>
          <div style={{ height: '110px', width: '100%' }}>
            <ResponsiveContainer>
              <ScatterChart margin={{ top: 4, right: 8, bottom: 0, left: -12 }}>
                <XAxis dataKey="seq" type="number" tick={{ fill: '#a1a1aa', fontSize: 9 }} />
                <YAxis dataKey="port" type="number" domain={[0, 'auto']} tick={{ fill: '#a1a1aa', fontSize: 9 }} />
                <Tooltip contentStyle={{ background: '#121222', border: '1px solid #2a2a44', fontSize: '11px' }} />
                <Scatter data={portScatter} fill="#ff4d5a" isAnimationActive={false} />
              </ScatterChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="sim-chart-box">
          <div className="sim-mini-box__label" style={{ marginBottom: '4px' }}>Inter-Arrival Histogram</div>
          <div style={{ height: '110px', width: '100%' }}>
            <ResponsiveContainer>
              <BarChart data={iaHistogram} margin={{ top: 4, right: 8, bottom: 0, left: -18 }}>
                <XAxis dataKey="bin" tick={{ fill: '#a1a1aa', fontSize: 9 }} />
                <YAxis allowDecimals={false} tick={{ fill: '#a1a1aa', fontSize: 9 }} />
                <Tooltip contentStyle={{ background: '#121222', border: '1px solid #2a2a44', fontSize: '11px' }} />
                <Bar dataKey="count" fill="#9b5cff" isAnimationActive={false} radius={[4, 4, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="sim-chart-box">
          <div className="sim-mini-box__label" style={{ marginBottom: '4px' }}>Flow Rate Over Time</div>
          <div style={{ height: '110px', width: '100%' }}>
            <ResponsiveContainer>
              <LineChart data={rateSeries} margin={{ top: 4, right: 8, bottom: 0, left: -18 }}>
                <XAxis dataKey="t" tick={{ fill: '#a1a1aa', fontSize: 9 }} />
                <YAxis allowDecimals={false} tick={{ fill: '#a1a1aa', fontSize: 9 }} />
                <Tooltip contentStyle={{ background: '#121222', border: '1px solid #2a2a44', fontSize: '11px' }} />
                <Line type="monotone" dataKey="flows" stroke="#2ecc71" strokeWidth={2} dot={false} isAnimationActive={false} />
              </LineChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>
    </div>
  );
}

function StatMini({ label, value }) {
  return (
    <div className="sim-mini-box">
      <div className="sim-mini-box__label">{label}</div>
      <div className="font-mono sim-mini-box__val">{value}</div>
    </div>
  );
}
