import { useState, useEffect, useCallback } from 'react'
import { API_BASE, API_KEY } from '../App'

const VERDICTS = ['', 'phishing', 'suspicious', 'safe']
const RISK_LEVELS = ['', 'critical', 'high', 'suspicious', 'safe']

function VerdictBadge({ verdict }) {
  return <span className={`badge badge-${verdict}`}>{verdict === 'phishing' ? '🎣' : verdict === 'safe' ? '✅' : '⚠️'} {verdict}</span>
}

function RiskBadge({ level }) {
  const cls = level === 'critical' ? 'badge-critical' : level === 'high' ? 'badge-phishing' : level === 'suspicious' ? 'badge-suspicious' : 'badge-safe'
  return <span className={`badge ${cls}`}>{level}</span>
}

export default function ScanHistory() {
  const [scans,   setScans]   = useState([])
  const [loading, setLoading] = useState(true)
  const [page,    setPage]    = useState(1)
  const [total,   setTotal]   = useState(0)
  const [verdict, setVerdict] = useState('')
  const [risk,    setRisk]    = useState('')
  const LIMIT = 15

  const fetchHistory = useCallback(async () => {
    setLoading(true)
    try {
      const params = new URLSearchParams({ page, limit: LIMIT })
      if (verdict) params.set('verdict', verdict)
      if (risk)    params.set('risk_level', risk)
      const resp = await fetch(`${API_BASE}/api/v1/history?${params}`, { headers: { 'X-API-Key': API_KEY } })
      const data = await resp.json()
      setScans(data.scans || [])
      setTotal(data.total || 0)
    } catch (e) {
      console.error(e)
    } finally {
      setLoading(false)
    }
  }, [page, verdict, risk])

  useEffect(() => { fetchHistory() }, [fetchHistory])

  const handleExport = async () => {
    const resp = await fetch(`${API_BASE}/api/v1/export?format=csv`, { headers: { 'X-API-Key': API_KEY } })
    const blob = await resp.blob()
    const url  = URL.createObjectURL(blob)
    const a    = document.createElement('a')
    a.href = url; a.download = 'phishguard_history.csv'; a.click()
    URL.revokeObjectURL(url)
  }

  const totalPages = Math.ceil(total / LIMIT)

  return (
    <div>
      <div className="page-header">
        <h1 className="page-title">📜 Scan History</h1>
        <p className="page-subtitle">Full paginated history of all URL and email scans</p>
      </div>

      {/* Filter bar */}
      <div className="filter-bar" style={{ marginBottom: 16 }}>
        <select id="filter-verdict" className="filter-select" value={verdict} onChange={e => { setVerdict(e.target.value); setPage(1) }}>
          <option value="">All Verdicts</option>
          {VERDICTS.slice(1).map(v => <option key={v} value={v}>{v}</option>)}
        </select>

        <select id="filter-risk" className="filter-select" value={risk} onChange={e => { setRisk(e.target.value); setPage(1) }}>
          <option value="">All Risk Levels</option>
          {RISK_LEVELS.slice(1).map(r => <option key={r} value={r}>{r}</option>)}
        </select>

        <div style={{ flex: 1 }} />

        <button className="btn btn-ghost" onClick={handleExport} id="export-csv-btn">
          ⬇️ Export CSV
        </button>

        <button className="btn btn-ghost" onClick={fetchHistory}>
          🔄 Refresh
        </button>
      </div>

      <div className="card" style={{ padding: 0 }}>
        {loading ? (
          <div className="spinner-wrapper"><div className="spinner" /> Loading history…</div>
        ) : scans.length === 0 ? (
          <div style={{ padding: 32, textAlign: 'center', color: 'var(--text-muted)' }}>
            No scans match the current filters.
          </div>
        ) : (
          <div className="table-wrapper">
            <table>
              <thead>
                <tr>
                  <th>Timestamp</th>
                  <th>URL</th>
                  <th>Verdict</th>
                  <th>Confidence</th>
                  <th>Risk</th>
                  <th>Reasons</th>
                </tr>
              </thead>
              <tbody>
                {scans.map(s => (
                  <tr key={s.id}>
                    <td style={{ fontSize: 12, color: 'var(--text-muted)', fontFamily: 'var(--font-mono)', whiteSpace: 'nowrap' }}>
                      {s.created_at ? new Date(s.created_at).toLocaleString('en-IN') : '—'}
                    </td>
                    <td>
                      <span
                        className="url-cell"
                        title={s.url}
                        style={{ display: 'block', maxWidth: 220 }}
                      >
                        {s.url}
                      </span>
                    </td>
                    <td><VerdictBadge verdict={s.verdict} /></td>
                    <td>
                      <div className="score-bar-wrapper">
                        <div className="score-bar-track" style={{ width: 80 }}>
                          <div
                            className="score-bar-fill"
                            style={{
                              width: `${(s.confidence * 100).toFixed(0)}%`,
                              background: s.verdict === 'phishing' ? '#ef4444' : s.verdict === 'suspicious' ? '#f59e0b' : '#10b981',
                            }}
                          />
                        </div>
                        <span style={{ fontSize: 12, color: 'var(--text-secondary)', minWidth: 32 }}>
                          {(s.confidence * 100).toFixed(0)}%
                        </span>
                      </div>
                    </td>
                    <td><RiskBadge level={s.risk_level} /></td>
                    <td>
                      <span style={{
                        display: 'inline-flex', alignItems: 'center', gap: 6,
                        fontSize: 12, color: 'var(--text-muted)',
                        background: 'rgba(255,255,255,0.04)',
                        border: '1px solid var(--border-subtle)',
                        borderRadius: 20, padding: '2px 10px',
                      }}>
                        {(s.reasons || []).length} reason{(s.reasons || []).length !== 1 ? 's' : ''}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {/* Pagination */}
        {totalPages > 1 && (
          <div className="pagination" style={{ padding: 16 }}>
            <button className="page-btn" onClick={() => setPage(p => Math.max(1, p - 1))} disabled={page === 1}>‹</button>
            {Array.from({ length: Math.min(totalPages, 7) }, (_, i) => {
              const p = i + 1
              return (
                <button key={p} className={`page-btn${page === p ? ' active' : ''}`} onClick={() => setPage(p)}>
                  {p}
                </button>
              )
            })}
            <button className="page-btn" onClick={() => setPage(p => Math.min(totalPages, p + 1))} disabled={page === totalPages}>›</button>
            <span style={{ fontSize: 12, color: 'var(--text-muted)', marginLeft: 8 }}>
              {total} total
            </span>
          </div>
        )}
      </div>
    </div>
  )
}
