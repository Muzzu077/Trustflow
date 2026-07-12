import { useState, useEffect } from 'react';
import { Laptop, ShieldAlert, Upload, Plus, RefreshCw, AlertTriangle, ShieldCheck } from 'lucide-react';
import { request } from '../api/client';

export default function AssetsPage() {
  const [assets, setAssets] = useState([]);
  const [vulns, setVulns] = useState([]);
  const [loading, setLoading] = useState(true);
  const [submitting, setSubmitting] = useState(false);
  const [importType, setImportType] = useState('nmap');
  const [importFile, setImportFile] = useState(null);

  // Manual Asset State
  const [newAsset, setNewAsset] = useState({
    hostname: '',
    ip_address: '',
    owner: 'Unknown',
    environment: 'Production',
    criticality: 'Medium',
    asset_type: 'server',
    tags: ''
  });

  const [message, setMessage] = useState('');

  const fetchData = async () => {
    try {
      const aData = await request('/api/assets');
      const vData = await request('/api/vulnerabilities');
      if (aData?.data) setAssets(aData.data);
      if (vData?.data) setVulns(vData.data);
    } catch (e) {
      console.error(e);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchData();
  }, []);

  const handleCreateAsset = async (e) => {
    e.preventDefault();
    setSubmitting(true);
    try {
      await request('/api/assets', {
        method: 'POST',
        body: JSON.stringify(newAsset)
      });
      setMessage('Asset registered successfully!');
      setNewAsset({
        hostname: '',
        ip_address: '',
        owner: 'Unknown',
        environment: 'Production',
        criticality: 'Medium',
        asset_type: 'server',
        tags: ''
      });
      fetchData();
    } catch (err) {
      setMessage('Failed to register asset.');
    } finally {
      setSubmitting(false);
    }
  };

  const handleImportScan = async (e) => {
    e.preventDefault();
    if (!importFile) {
      setMessage('Please select a file to import.');
      return;
    }
    setSubmitting(true);
    setMessage('Parsing scan file... Please wait.');
    try {
      const formData = new FormData();
      formData.append('file', importFile);
      formData.append('scanner_type', importType);

      // We call backend with FormData. Since client.js request wrapper processes JSON stringify by default,
      // we'll make a direct fetch to preserve multipart/form-data.
      const tokens = JSON.parse(localStorage.getItem('tp_tokens') || '{}');
      const resp = await fetch('/api/v1/vulnerabilities/import', {
        method: 'POST',
        headers: {
          'Authorization': `Bearer ${tokens.access_token}`
        },
        body: formData
      });
      
      const res = await resp.json();
      if (resp.ok) {
        setMessage(res.message || 'Scan imported successfully!');
        fetchData();
      } else {
        setMessage(`Error: ${res.detail || 'Failed to import scan.'}`);
      }
    } catch (err) {
      setMessage('Failed to upload/import scan file.');
    } finally {
      setSubmitting(false);
    }
  };

  const criticalAssets = assets.filter(a => a.criticality === 'Critical');
  const criticalVulns = vulns.filter(v => v.severity === 'Critical');

  return (
    <div className="page-container" style={{ padding: '24px 32px' }}>
      {/* Header */}
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 32 }}>
        <div>
          <h1 style={{ fontSize: '2rem', fontWeight: 700, margin: 0, fontFamily: 'var(--font-display)', color: 'var(--text-primary)' }}>
            Asset Inventory &amp; Vulnerabilities
          </h1>
          <p style={{ margin: '8px 0 0 0', color: 'var(--text-faint)', fontSize: '0.9rem' }}>
            Centralized Asset registry correlated with CVE reports, CVSS vulnerability rankings, and scan import profiles.
          </p>
        </div>
        <button className="btn btn-ghost" onClick={fetchData}>
          <RefreshCw size={16} style={{ marginRight: 8 }} />
          Sync
        </button>
      </div>

      {/* Top Banner Alert Message */}
      {message && (
        <div style={{
          background: 'rgba(255, 255, 255, 0.02)',
          border: '1px solid var(--border-color)',
          color: 'var(--text-primary)',
          borderRadius: 8, padding: '12px 16px', marginBottom: 24, fontSize: '0.85rem'
        }}>
          {message}
        </div>
      )}

      {/* Grid Stats */}
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: 20, marginBottom: 32 }}>
        <div className="metric-card" style={{ background: 'rgba(255, 255, 255, 0.02)', border: '1px solid var(--border-color)', borderRadius: 12, padding: 20 }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', color: 'var(--text-faint)', fontSize: '0.8rem', fontWeight: 600, letterSpacing: '0.05em', textTransform: 'uppercase' }}>
            Registered Assets
            <Laptop size={16} style={{ color: 'var(--accent)' }} />
          </div>
          <div style={{ fontSize: '2.2rem', fontWeight: 700, margin: '12px 0 4px 0', color: 'var(--text-primary)' }}>
            {assets.length}
          </div>
          <div style={{ fontSize: '0.75rem', color: 'var(--text-faint)' }}>
            Servers, endpoints, and databases
          </div>
        </div>

        <div className="metric-card" style={{ background: 'rgba(255, 255, 255, 0.02)', border: '1px solid var(--border-color)', borderRadius: 12, padding: 20 }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', color: 'var(--text-faint)', fontSize: '0.8rem', fontWeight: 600, letterSpacing: '0.05em', textTransform: 'uppercase' }}>
            Critical Assets
            <ShieldAlert size={16} style={{ color: '#ff6b6b' }} />
          </div>
          <div style={{ fontSize: '2.2rem', fontWeight: 700, margin: '12px 0 4px 0', color: '#ff6b6b' }}>
            {criticalAssets.length}
          </div>
          <div style={{ fontSize: '0.75rem', color: 'var(--text-faint)' }}>
            Requiring heightened perimeter audits
          </div>
        </div>

        <div className="metric-card" style={{ background: 'rgba(255, 255, 255, 0.02)', border: '1px solid var(--border-color)', borderRadius: 12, padding: 20 }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', color: 'var(--text-faint)', fontSize: '0.8rem', fontWeight: 600, letterSpacing: '0.05em', textTransform: 'uppercase' }}>
            Active Vulnerabilities
            <AlertTriangle size={16} style={{ color: '#ff922b' }} />
          </div>
          <div style={{ fontSize: '2.2rem', fontWeight: 700, margin: '12px 0 4px 0', color: '#ff922b' }}>
            {vulns.length}
          </div>
          <div style={{ fontSize: '0.75rem', color: '#ff6b6b', fontWeight: 500 }}>
            {criticalVulns.length} Critical severity CVEs
          </div>
        </div>
      </div>

      {/* Main Content Grid */}
      <div style={{ display: 'grid', gridTemplateColumns: '1.5fr 1fr', gap: 24, marginBottom: 32 }}>
        {/* Assets Inventory Table */}
        <div className="panel" style={{ background: 'rgba(255, 255, 255, 0.01)', border: '1px solid var(--border-color)', borderRadius: 12, padding: 24 }}>
          <h2 style={{ fontSize: '1.2rem', fontWeight: 600, margin: '0 0 20px 0', color: 'var(--text-primary)' }}>
            Asset Catalog
          </h2>
          {loading ? (
            <div>Loading catalog...</div>
          ) : assets.length === 0 ? (
            <div style={{ textAlign: 'center', padding: 40, color: 'var(--text-faint)' }}>
              No assets logged. Register an asset or import a vulnerability scan to populate catalog.
            </div>
          ) : (
            <div style={{ overflowX: 'auto' }}>
              <table style={{ width: '100%', borderCollapse: 'collapse', textAlign: 'left', fontSize: '0.85rem' }}>
                <thead>
                  <tr style={{ borderBottom: '1px solid var(--border-color)', color: 'var(--text-faint)' }}>
                    <th style={{ padding: '12px 8px' }}>Hostname</th>
                    <th style={{ padding: '12px 8px' }}>IP Address</th>
                    <th style={{ padding: '12px 8px' }}>Criticality</th>
                    <th style={{ padding: '12px 8px' }}>Environment</th>
                    <th style={{ padding: '12px 8px' }}>Type</th>
                  </tr>
                </thead>
                <tbody>
                  {assets.map((a, idx) => (
                    <tr key={idx} style={{ borderBottom: '1px solid rgba(255, 255, 255, 0.02)' }}>
                      <td style={{ padding: '12px 8px', fontWeight: 600, color: 'var(--text-primary)' }}>{a.hostname}</td>
                      <td style={{ padding: '12px 8px', fontFamily: 'var(--font-mono)' }}>{a.ip_address}</td>
                      <td style={{ padding: '12px 8px' }}>
                        <span style={{
                          color: a.criticality === 'Critical' ? '#ff6b6b' : a.criticality === 'High' ? '#ff922b' : 'var(--text-primary)',
                          background: a.criticality === 'Critical' ? 'rgba(255, 107, 107, 0.05)' : 'transparent',
                          padding: '2px 6px', borderRadius: 4, fontSize: '0.75rem', fontWeight: 600
                        }}>
                          {a.criticality}
                        </span>
                      </td>
                      <td style={{ padding: '12px 8px', color: 'var(--text-faint)' }}>{a.environment}</td>
                      <td style={{ padding: '12px 8px' }}>{a.asset_type}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        {/* Scan Import & Manual Register Forms */}
        <div style={{ display: 'flex', flexDirection: 'column', gap: 24 }}>
          {/* Scan XML Import Panel */}
          <div className="panel" style={{ background: 'rgba(255, 255, 255, 0.01)', border: '1px solid var(--border-color)', borderRadius: 12, padding: 24 }}>
            <h2 style={{ fontSize: '1.1rem', fontWeight: 600, margin: '0 0 16px 0', color: 'var(--text-primary)', display: 'flex', alignItems: 'center', gap: 8 }}>
              <Upload size={18} style={{ color: 'var(--accent)' }} />
              Import Scanner Scan
            </h2>
            <form onSubmit={handleImportScan}>
              <div style={{ marginBottom: 16 }}>
                <label style={{ display: 'block', fontSize: '0.8rem', color: 'var(--text-faint)', marginBottom: 8 }}>Scanner Engine</label>
                <select
                  value={importType}
                  onChange={(e) => setImportType(e.target.value)}
                  style={{ width: '100%', background: 'rgba(255, 255, 255, 0.02)', border: '1px solid var(--border-color)', borderRadius: 6, padding: '8px 12px', color: 'var(--text-primary)' }}
                >
                  <option value="nmap">Nmap XML Report</option>
                  <option value="nessus">Nessus v2 Report</option>
                  <option value="openvas">OpenVAS XML Report</option>
                </select>
              </div>
              <div style={{ marginBottom: 20 }}>
                <label style={{ display: 'block', fontSize: '0.8rem', color: 'var(--text-faint)', marginBottom: 8 }}>Scan File</label>
                <input
                  type="file"
                  onChange={(e) => setImportFile(e.target.files[0])}
                  style={{ fontSize: '0.85rem', color: 'var(--text-primary)' }}
                />
              </div>
              <button className="btn btn-primary" type="submit" style={{ width: '100%' }} disabled={submitting}>
                Parse &amp; Ingest
              </button>
            </form>
          </div>

          {/* Manual Register Panel */}
          <div className="panel" style={{ background: 'rgba(255, 255, 255, 0.01)', border: '1px solid var(--border-color)', borderRadius: 12, padding: 24 }}>
            <h2 style={{ fontSize: '1.1rem', fontWeight: 600, margin: '0 0 16px 0', color: 'var(--text-primary)', display: 'flex', alignItems: 'center', gap: 8 }}>
              <Plus size={18} style={{ color: 'var(--accent)' }} />
              Register Asset
            </h2>
            <form onSubmit={handleCreateAsset} style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
              <input
                type="text" placeholder="Hostname (e.g. db-server)" required
                value={newAsset.hostname}
                onChange={(e) => setNewAsset({ ...newAsset, hostname: e.target.value })}
                style={{ width: '100%', background: 'rgba(255, 255, 255, 0.02)', border: '1px solid var(--border-color)', borderRadius: 6, padding: '8px 12px', color: 'var(--text-primary)', fontSize: '0.85rem' }}
              />
              <input
                type="text" placeholder="IP Address (e.g. 192.168.1.10)" required
                value={newAsset.ip_address}
                onChange={(e) => setNewAsset({ ...newAsset, ip_address: e.target.value })}
                style={{ width: '100%', background: 'rgba(255, 255, 255, 0.02)', border: '1px solid var(--border-color)', borderRadius: 6, padding: '8px 12px', color: 'var(--text-primary)', fontSize: '0.85rem' }}
              />
              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 8 }}>
                <select
                  value={newAsset.criticality}
                  onChange={(e) => setNewAsset({ ...newAsset, criticality: e.target.value })}
                  style={{ background: 'rgba(255, 255, 255, 0.02)', border: '1px solid var(--border-color)', borderRadius: 6, padding: '8px 12px', color: 'var(--text-primary)', fontSize: '0.85rem' }}
                >
                  <option value="Low">Low</option>
                  <option value="Medium">Medium</option>
                  <option value="High">High</option>
                  <option value="Critical">Critical</option>
                </select>
                <select
                  value={newAsset.asset_type}
                  onChange={(e) => setNewAsset({ ...newAsset, asset_type: e.target.value })}
                  style={{ background: 'rgba(255, 255, 255, 0.02)', border: '1px solid var(--border-color)', borderRadius: 6, padding: '8px 12px', color: 'var(--text-primary)', fontSize: '0.85rem' }}
                >
                  <option value="server">Server</option>
                  <option value="endpoint">Workstation</option>
                  <option value="database">Database</option>
                  <option value="network">Network Device</option>
                </select>
              </div>
              <button className="btn btn-primary" type="submit" disabled={submitting} style={{ marginTop: 8 }}>
                Add to Inventory
              </button>
            </form>
          </div>
        </div>
      </div>

      {/* Vulnerabilities List */}
      <div className="panel" style={{ background: 'rgba(255, 255, 255, 0.01)', border: '1px solid var(--border-color)', borderRadius: 12, padding: 24 }}>
        <h2 style={{ fontSize: '1.2rem', fontWeight: 600, margin: '0 0 20px 0', color: 'var(--text-primary)' }}>
          Known Vulnerabilities (CVE Context)
        </h2>
        {vulns.length === 0 ? (
          <div style={{ textAlign: 'center', padding: 40, color: 'var(--text-faint)' }}>
            No vulnerability scans imported. Import Nessus or OpenVAS reports to map active vulnerabilities.
          </div>
        ) : (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
            {vulns.map((v, idx) => (
              <div key={idx} style={{
                background: 'rgba(255, 255, 255, 0.01)', border: '1px solid var(--border-color)',
                borderRadius: 8, padding: 16, display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: 16
              }}>
                <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                    <span style={{ fontWeight: 700, color: 'var(--text-primary)', fontSize: '0.9rem' }}>{v.cve}</span>
                    <span style={{
                      fontSize: '0.72rem', fontWeight: 600, padding: '2px 8px', borderRadius: 4,
                      background: v.severity === 'Critical' ? 'rgba(255,107,107,0.1)' : v.severity === 'High' ? 'rgba(255,146,43,0.1)' : 'rgba(255,255,255,0.03)',
                      color: v.severity === 'Critical' ? '#ff6b6b' : v.severity === 'High' ? '#ff922b' : 'var(--text-faint)'
                    }}>
                      CVSS: {v.cvss_score} ({v.severity})
                    </span>
                  </div>
                  <div style={{ fontSize: '0.85rem', color: 'var(--text-primary)' }}>{v.description}</div>
                  <div style={{ fontSize: '0.75rem', color: 'var(--accent)' }}>
                    <strong>Remediation:</strong> {v.remediation}
                  </div>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
