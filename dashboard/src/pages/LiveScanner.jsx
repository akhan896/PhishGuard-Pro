import { useState, useEffect } from 'react'
import { API_BASE, API_KEY } from '../App'
import VerdictCard from '../components/VerdictCard'

export default function LiveScanner() {
  const [url,        setUrl]        = useState('')
  const [subject,    setSubject]    = useState('')
  const [body,       setBody]       = useState('')
  const [loading,    setLoading]    = useState(false)
  const [result,     setResult]     = useState(null)
  const [error,      setError]      = useState('')

  const handleScan = async () => {
    if (!url.trim()) { setError('Please enter a URL to scan'); return }
    setError('')
    setResult(null)
    setLoading(true)
    try {
      const resp = await fetch(`${API_BASE}/api/v1/predict`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-API-Key': API_KEY },
        body: JSON.stringify({ url: url.trim(), email_subject: subject, email_body: body }),
      })
      const data = await resp.json()
      if (!resp.ok) throw new Error(data.error || 'Scan failed')
      setResult(data)
    } catch (e) {
      setError(e.message)
    } finally {
      setLoading(false)
    }
  }

  const handleKeyDown = (e) => {
    if (e.key === 'Enter' && !e.shiftKey) handleScan()
  }

  return (
    <div>
      <div className="page-header">
        <h1 className="page-title">🔍 Live URL & Email Scanner</h1>
        <p className="page-subtitle">Analyse any URL or email in real-time using our ML ensemble + VirusTotal</p>
      </div>

      <div style={{ display: 'grid', gridTemplateColumns: result ? '1fr 1fr' : '1fr', gap: 24, alignItems: 'start' }}>
        {/* Input Panel */}
        <div className="card">
          <h2 className="section-title">🎯 Scan a URL / Email</h2>

          <div className="input-group" style={{ marginBottom: 16 }}>
            <label className="input-label" htmlFor="scan-url">Target URL *</label>
            <input
              id="scan-url"
              className="input-field"
              type="url"
              placeholder="https://example.com or paste phishing URL here…"
              value={url}
              onChange={e => setUrl(e.target.value)}
              onKeyDown={handleKeyDown}
              autoComplete="off"
              spellCheck={false}
            />
          </div>

          <details style={{ marginBottom: 16 }}>
            <summary style={{ cursor: 'pointer', fontSize: 13, color: 'var(--text-muted)', marginBottom: 12, userSelect: 'none' }}>
              ✉️ Optional: Add email content for BERT analysis
            </summary>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 12, marginTop: 12 }}>
              <div className="input-group">
                <label className="input-label" htmlFor="email-subject">Email Subject</label>
                <input
                  id="email-subject"
                  className="input-field"
                  placeholder="e.g. Urgent: Your SBI account has been suspended"
                  value={subject}
                  onChange={e => setSubject(e.target.value)}
                />
              </div>
              <div className="input-group">
                <label className="input-label" htmlFor="email-body">Email Body</label>
                <textarea
                  id="email-body"
                  className="input-field"
                  placeholder="Paste the email body here…"
                  value={body}
                  onChange={e => setBody(e.target.value)}
                  rows={5}
                />
              </div>
            </div>
          </details>

          {error && (
            <div style={{
              background: 'rgba(239,68,68,0.1)', border: '1px solid rgba(239,68,68,0.3)',
              borderRadius: 'var(--radius-md)', padding: '12px 16px',
              color: '#ff6b6b', fontSize: 14, marginBottom: 16,
            }}>
              ⚠️ {error}
            </div>
          )}

          <button
            id="scan-btn"
            className="btn btn-primary"
            style={{ width: '100%', justifyContent: 'center', padding: '14px' }}
            onClick={handleScan}
            disabled={loading}
          >
            {loading ? (
              <>
                <div className="spinner" style={{ width: 18, height: 18, borderWidth: 2 }} />
                Analysing…
              </>
            ) : '🚀 Scan Now'}
          </button>

          {/* Quick test URLs */}
          <div style={{ marginTop: 20 }}>
            <p style={{ fontSize: 12, color: 'var(--text-muted)', marginBottom: 10 }}>Quick test examples:</p>
            <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8 }}>
              {[
                'http://sbi-verify.tk/login',
                'http://hdfc-kyc.ml/update',
                'https://www.google.com',
                'http://paytm-blocked.gq/kyc',
              ].map(u => (
                <button
                  key={u}
                  className="btn btn-ghost"
                  style={{ fontSize: 11, padding: '5px 10px' }}
                  onClick={() => setUrl(u)}
                >
                  {u.length > 30 ? u.slice(0, 30) + '…' : u}
                </button>
              ))}
            </div>
          </div>
        </div>

        {/* Result */}
        {result && (
          <div>
            <VerdictCard
              verdict={result.verdict}
              confidence={result.confidence}
              urlScore={result.url_score}
              emailScore={result.email_score}
              vtScore={result.virustotal_score}
              riskLevel={result.risk_level}
              reasons={result.reasons}
              indiaFlags={result.india_specific_flags}
              scanId={result.scan_id}
              inferenceMs={result.inference_ms}
            />
          </div>
        )}
      </div>
    </div>
  )
}
