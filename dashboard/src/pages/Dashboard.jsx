import { useState, useEffect, useCallback } from 'react'
import {
  LineChart, Line, AreaChart, Area,
  PieChart, Pie, Cell,
  XAxis, YAxis, CartesianGrid, Tooltip, Legend, ResponsiveContainer
} from 'recharts'
import { API_BASE, API_KEY } from '../App'

const VERDICT_COLORS = {
  phishing:  '#ef4444',
  suspicious:'#f59e0b',
  safe:      '#10b981',
}

const PIE_COLORS = ['#ef4444', '#f59e0b', '#10b981']

function StatCard({ icon, label, value, sub, iconBg, trend }) {
  return (
    <div className="card stat-card">
      <div className="stat-icon-bg" style={{ background: iconBg }}>{icon}</div>
      <div className="stat-value">{value ?? '—'}</div>
      <div className="stat-label">{label}</div>
      {sub && <div className="stat-change up" style={{ marginTop: 8, fontSize: 12, color: 'var(--text-muted)' }}>{sub}</div>}
    </div>
  )
}

const CUSTOM_TOOLTIP = ({ active, payload, label }) => {
  if (!active || !payload?.length) return null
  return (
    <div style={{
      background: 'var(--bg-elevated)', border: '1px solid var(--border-glow)',
      borderRadius: 10, padding: '10px 14px', fontSize: 13,
    }}>
      <div style={{ color: 'var(--text-muted)', marginBottom: 6 }}>{label}</div>
      {payload.map(p => (
        <div key={p.name} style={{ color: p.color, fontWeight: 600 }}>
          {p.name}: {p.value}
        </div>
      ))}
    </div>
  )
}

export default function Dashboard() {
  const [stats, setStats]         = useState(null)
  const [loading, setLoading]     = useState(true)
  const [recentScans, setRecent]  = useState([])

  const fetchData = useCallback(async () => {
    setLoading(true)
    try {
      const [sRes, hRes] = await Promise.all([
        fetch(`${API_BASE}/api/v1/stats`, { headers: { 'X-API-Key': API_KEY } }),
        fetch(`${API_BASE}/api/v1/history?page=1&limit=5&verdict=phishing`, { headers: { 'X-API-Key': API_KEY } }),
      ])
      if (sRes.ok) setStats(await sRes.json())
      if (hRes.ok) setRecent((await hRes.json()).scans || [])
    } catch (e) {
      console.error(e)
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => { fetchData() }, [fetchData])

  // Mock chart data for empty DB
  const timeSeries = stats?.time_series_30d?.length
    ? stats.time_series_30d.map(d => ({
        date:     d.date?.slice(5),
        Total:    d.total_scans,
        Phishing: d.phishing_count,
      }))
    : Array.from({ length: 14 }, (_, i) => ({
        date:     `05/${i + 1}`,
        Total:    Math.floor(Math.random() * 120 + 30),
        Phishing: Math.floor(Math.random() * 40 + 5),
      }))

  const pieData = [
    { name: 'Phishing',   value: stats?.all_time?.phishing_count || 0 },
    { name: 'Suspicious', value: Math.floor((stats?.all_time?.total_scans || 0) * 0.15) },
    { name: 'Safe',       value: Math.max(0, (stats?.all_time?.total_scans || 0) - (stats?.all_time?.phishing_count || 0)) },
  ]

  if (loading) return (
    <div className="spinner-wrapper">
      <div className="spinner" />
      Loading dashboard data…
    </div>
  )

  return (
    <div>
      <div className="page-header">
        <h1 className="page-title">📊 Overview Dashboard</h1>
        <p className="page-subtitle">Real-time threat intelligence for Indian phishing detection</p>
      </div>

      {/* Stat Cards */}
      <div className="grid-4">
        <StatCard
          icon="🔍" iconBg="rgba(79,142,247,0.15)"
          label="Total Scans Today"
          value={stats?.today?.total_scans ?? 0}
        />
        <StatCard
          icon="🎣" iconBg="rgba(239,68,68,0.15)"
          label="Phishing Detected Today"
          value={stats?.today?.phishing_detected ?? 0}
          sub="High confidence threats"
        />
        <StatCard
          icon="📈" iconBg="rgba(16,185,129,0.15)"
          label="All-Time Detection Rate"
          value={`${stats?.all_time?.detection_rate ?? 0}%`}
        />
        <StatCard
          icon="🛡️" iconBg="rgba(139,92,246,0.15)"
          label="Total Scans All Time"
          value={stats?.all_time?.total_scans ?? 0}
        />
      </div>

      {/* Charts */}
      <div className="grid-2">
        <div className="card">
          <h2 className="section-title">📉 Scans Over Last 30 Days</h2>
          <ResponsiveContainer width="100%" height={220}>
            <AreaChart data={timeSeries} margin={{ top: 8, right: 12, bottom: 0, left: -20 }}>
              <defs>
                <linearGradient id="gradTotal" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="5%"  stopColor="#4f8ef7" stopOpacity={0.3} />
                  <stop offset="95%" stopColor="#4f8ef7" stopOpacity={0.02} />
                </linearGradient>
                <linearGradient id="gradPhish" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="5%"  stopColor="#ef4444" stopOpacity={0.4} />
                  <stop offset="95%" stopColor="#ef4444" stopOpacity={0.02} />
                </linearGradient>
              </defs>
              <CartesianGrid strokeDasharray="3 3" />
              <XAxis dataKey="date" tick={{ fontSize: 11 }} />
              <YAxis tick={{ fontSize: 11 }} />
              <Tooltip content={<CUSTOM_TOOLTIP />} />
              <Legend wrapperStyle={{ fontSize: 12 }} />
              <Area type="monotone" dataKey="Total"    stroke="#4f8ef7" fill="url(#gradTotal)" strokeWidth={2} />
              <Area type="monotone" dataKey="Phishing" stroke="#ef4444" fill="url(#gradPhish)" strokeWidth={2} />
            </AreaChart>
          </ResponsiveContainer>
        </div>

        <div className="card">
          <h2 className="section-title">🍩 Verdict Distribution</h2>
          <ResponsiveContainer width="100%" height={220}>
            <PieChart>
              <Pie
                data={pieData} cx="50%" cy="50%"
                innerRadius={60} outerRadius={90}
                paddingAngle={3} dataKey="value"
              >
                {pieData.map((_, i) => (
                  <Cell key={i} fill={PIE_COLORS[i]} />
                ))}
              </Pie>
              <Tooltip content={<CUSTOM_TOOLTIP />} />
              <Legend
                wrapperStyle={{ fontSize: 12 }}
                formatter={(v, entry) => (
                  <span style={{ color: entry.color }}>{v}</span>
                )}
              />
            </PieChart>
          </ResponsiveContainer>
        </div>
      </div>

      {/* Recent Critical Scans */}
      <div className="card">
        <h2 className="section-title">🚨 Recent Critical Phishing Detections</h2>
        {recentScans.length === 0 ? (
          <div style={{ color: 'var(--text-muted)', fontSize: 14, padding: '16px 0', textAlign: 'center' }}>
            No phishing scans recorded yet. Use Live Scanner to test URLs.
          </div>
        ) : (
          <div className="table-wrapper">
            <table>
              <thead>
                <tr>
                  <th>URL</th>
                  <th>Verdict</th>
                  <th>Confidence</th>
                  <th>Risk</th>
                  <th>Timestamp</th>
                </tr>
              </thead>
              <tbody>
                {recentScans.map(scan => (
                  <tr key={scan.id}>
                    <td><span className="url-cell" title={scan.url}>{scan.url}</span></td>
                    <td>
                      <span className={`badge badge-${scan.verdict}`}>
                        {scan.verdict === 'phishing' ? '🎣' : scan.verdict === 'safe' ? '✅' : '⚠️'}
                        {scan.verdict}
                      </span>
                    </td>
                    <td>
                      <div className="score-bar-wrapper">
                        <div className="score-bar-track">
                          <div
                            className="score-bar-fill"
                            style={{
                              width: `${(scan.confidence * 100).toFixed(0)}%`,
                              background: scan.verdict === 'phishing' ? '#ef4444' : '#10b981',
                            }}
                          />
                        </div>
                        <span className="score-label" style={{ color: 'var(--text-secondary)' }}>
                          {(scan.confidence * 100).toFixed(0)}%
                        </span>
                      </div>
                    </td>
                    <td>
                      <span className={`badge badge-${scan.risk_level}`}>
                        {scan.risk_level}
                      </span>
                    </td>
                    <td style={{ fontSize: 12, color: 'var(--text-muted)', fontFamily: 'var(--font-mono)' }}>
                      {scan.created_at ? new Date(scan.created_at).toLocaleString('en-IN') : '—'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  )
}
