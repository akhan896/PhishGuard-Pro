import { BrowserRouter, Routes, Route, NavLink, useLocation } from 'react-router-dom'
import { useState, useEffect } from 'react'
import Dashboard from './pages/Dashboard'
import Analytics from './pages/Analytics'
import ScanHistory from './pages/ScanHistory'
import LiveScanner from './pages/LiveScanner'

const API_BASE = import.meta.env.VITE_API_URL || 'http://localhost:5000'
const API_KEY  = 'phishguard-dev-key-12345'

export { API_BASE, API_KEY }

const NAV_LINKS = [
  { icon: '📊', label: 'Dashboard',    path: '/'             },
  { icon: '🔍', label: 'Live Scanner', path: '/scanner'      },
  { icon: '📜', label: 'Scan History', path: '/history'      },
  { icon: '📈', label: 'Analytics',    path: '/analytics'    },
]

function Sidebar({ apiOnline }) {
  return (
    <aside className="sidebar">
      <div className="sidebar-logo">
        <div className="sidebar-logo-inner">
          <div className="logo-icon">🛡️</div>
          <div className="logo-text">
            <span className="logo-title">PhishGuard Pro</span>
            <span className="logo-subtitle">v1.0 · BTech Final Year</span>
          </div>
        </div>
      </div>

      <nav className="sidebar-nav">
        {NAV_LINKS.map(({ icon, label, path }) => (
          <NavLink
            key={path}
            to={path}
            end={path === '/'}
            className={({ isActive }) => `nav-item${isActive ? ' active' : ''}`}
          >
            <span className="nav-icon">{icon}</span>
            {label}
          </NavLink>
        ))}
      </nav>

      <div className="sidebar-footer">
        <div className="api-status">
          <div className={`status-dot${apiOnline ? '' : ' offline'}`} />
          <span>API {apiOnline ? 'Connected' : 'Offline'}</span>
        </div>
      </div>
    </aside>
  )
}

export default function App() {
  const [apiOnline, setApiOnline] = useState(false)

  useEffect(() => {
    fetch(`${API_BASE}/api/v1/health`)
      .then(r => r.ok ? setApiOnline(true) : setApiOnline(false))
      .catch(() => setApiOnline(false))
  }, [])

  return (
    <BrowserRouter>
      <div className="app-layout">
        <Sidebar apiOnline={apiOnline} />
        <main className="main-content">
          <Routes>
            <Route path="/"          element={<Dashboard />}   />
            <Route path="/scanner"   element={<LiveScanner />} />
            <Route path="/history"   element={<ScanHistory />} />
            <Route path="/analytics" element={<Analytics />}   />
          </Routes>
        </main>
      </div>
    </BrowserRouter>
  )
}
