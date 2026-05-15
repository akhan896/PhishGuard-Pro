export default function VerdictCard({
  verdict, confidence, urlScore, emailScore, vtScore,
  riskLevel, reasons = [], indiaFlags = [], scanId, inferenceMs,
}) {
  const pct = Math.round((confidence || 0) * 100)

  const COLOR_MAP = {
    phishing:  { text: '#ff6b6b', icon: '🎣', title: 'PHISHING DETECTED' },
    suspicious:{ text: '#fbbf24', icon: '⚠️', title: 'SUSPICIOUS'         },
    safe:      { text: '#34d399', icon: '✅', title: 'SAFE'               },
  }
  const cm = COLOR_MAP[verdict] || COLOR_MAP.safe

  const ScoreRow = ({ label, score, color }) => (
    <div style={{ marginBottom: 12 }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 6, fontSize: 12, color: 'var(--text-muted)' }}>
        <span>{label}</span>
        <span style={{ color, fontWeight: 700 }}>{Math.round(score * 100)}%</span>
      </div>
      <div className="score-bar-track">
        <div
          className="score-bar-fill"
          style={{ width: `${Math.round(score * 100)}%`, background: color }}
        />
      </div>
    </div>
  )

  return (
    <div>
      {/* Main verdict */}
      <div className={`verdict-card-large ${verdict}`} style={{ marginBottom: 20 }}>
        <div className="verdict-icon">{cm.icon}</div>
        <div className="verdict-title" style={{ color: cm.text }}>{cm.title}</div>
        <div className="verdict-confidence" style={{ color: cm.text }}>
          {pct}<span style={{ fontSize: 24 }}>%</span>
        </div>
        <div style={{ marginTop: 8, fontSize: 13, color: 'rgba(255,255,255,0.6)' }}>
          Risk: <strong style={{ color: cm.text }}>{riskLevel?.toUpperCase()}</strong>
          {inferenceMs && <span style={{ marginLeft: 16 }}>⚡ {inferenceMs}ms</span>}
        </div>
        {scanId && (
          <div style={{ marginTop: 8, fontFamily: 'var(--font-mono)', fontSize: 10, color: 'rgba(255,255,255,0.3)' }}>
            ID: {scanId}
          </div>
        )}
      </div>

      {/* Score breakdown */}
      <div className="card" style={{ marginBottom: 16 }}>
        <h3 style={{ fontSize: 14, fontWeight: 700, color: 'var(--text-primary)', marginBottom: 16 }}>
          📊 Score Breakdown
        </h3>
        <ScoreRow label="🔗 URL Model Score"          score={urlScore   || 0} color="#4f8ef7" />
        <ScoreRow label="✉️  BERT Email Score"         score={emailScore || 0} color="#8b5cf6" />
        <ScoreRow label="🦠 VirusTotal Score"          score={vtScore    || 0} color="#ef4444" />
        <ScoreRow label="🎯 Final Ensemble Confidence" score={confidence || 0} color={cm.text} />
      </div>

      {/* Reasons */}
      {reasons.length > 0 && (
        <div className="card" style={{ marginBottom: 16 }}>
          <h3 style={{ fontSize: 14, fontWeight: 700, color: 'var(--text-primary)', marginBottom: 12 }}>
            🔎 Detection Reasons
          </h3>
          <ul className="reasons-list">
            {reasons.map((r, i) => (
              <li key={i} className="reason-item">
                <span className="reason-icon">⚡</span>
                {r}
              </li>
            ))}
          </ul>
        </div>
      )}

      {/* India flags */}
      {indiaFlags?.length > 0 && (
        <div className="card">
          <h3 style={{ fontSize: 14, fontWeight: 700, color: 'var(--accent-amber)', marginBottom: 12 }}>
            🇮🇳 India-Specific Threat Flags
          </h3>
          <div className="india-flags">
            {indiaFlags.map((flag, i) => (
              <div key={i} className="india-flag-item">
                <span>🚨</span>
                {flag}
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Safe message */}
      {verdict === 'safe' && reasons.length === 0 && (
        <div className="card" style={{ textAlign: 'center', padding: 24 }}>
          <div style={{ fontSize: 40, marginBottom: 12 }}>🎉</div>
          <div style={{ color: 'var(--accent-green)', fontWeight: 700, fontSize: 16 }}>No threats detected</div>
          <div style={{ color: 'var(--text-muted)', fontSize: 13, marginTop: 8 }}>
            This URL appears to be safe. Always stay vigilant.
          </div>
        </div>
      )}
    </div>
  )
}
