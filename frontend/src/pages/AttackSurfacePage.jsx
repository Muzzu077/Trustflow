import { useState, useEffect, useRef, useMemo } from 'react';
import { useNavigate } from 'react-router-dom';
import { 
  LineChart, Line, XAxis, YAxis, Tooltip, ResponsiveContainer, CartesianGrid 
} from 'recharts';
import { 
  Globe, ShieldAlert, AlertTriangle, ShieldCheck, RefreshCw, Play, Trash2, 
  Plus, Calendar, Download, List, ExternalLink, FileText, ChevronDown, 
  ChevronRight, Info, Activity, Cpu, Clock, ArrowRight, Search, Server, 
  AlertCircle
} from 'lucide-react';
import { 
  triggerAsmScan, fetchAsmScans, fetchAsmScan, fetchAsmAssets, 
  fetchAsmFindings, createAsmSchedule, fetchAsmSchedules, 
  deleteAsmSchedule, api, apiBase 
} from '../api/client';
import ExecutiveSummary from '../components/ExecutiveSummary';
import QuickActionDock from '../components/QuickActionDock';

const SEV_COLORS = {
  critical: '#ff4b4b',
  high: '#ff922b',
  medium: '#fcc419',
  low: '#51cf66'
};

const SCAN_STAGES = [
  { id: 'subdomain', label: 'Subdomain Discovery', minProgress: 10 },
  { id: 'port', label: 'Port Scan', minProgress: 30 },
  { id: 'vuln', label: 'Vulnerability Scan', minProgress: 75 },
  { id: 'ai', label: 'AI Analysis', minProgress: 90 },
  { id: 'report', label: 'Report Generation', minProgress: 100 }
];

export default function AttackSurfacePage() {
  const navigate = useNavigate();
  const [activeTab, setActiveTab] = useState('overview');
  const [scans, setScans] = useState([]);
  const [assets, setAssets] = useState([]);
  const [findings, setFindings] = useState([]);
  const [schedules, setSchedules] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  
  // Scan Form & Progress Polling States
  const [scanDomain, setScanDomain] = useState('');
  const [activeScanId, setActiveScanId] = useState(null);
  const [activeScan, setActiveScan] = useState(null);
  const [scanningStatusMsg, setScanningStatusMsg] = useState('');
  const [initiatingScan, setInitiatingScan] = useState(false);

  // Schedule Form States
  const [scheduleDomain, setScheduleDomain] = useState('');
  const [scheduleFrequency, setScheduleFrequency] = useState('weekly');
  const [creatingSchedule, setCreatingSchedule] = useState(false);

  // Findings UI States
  const [expandedFindingId, setExpandedFindingId] = useState(null);
  const [evidenceTabs, setEvidenceTabs] = useState({}); // { findingId: 'ai' | 'request' | 'response' | 'headers' | 'output' }

  // Assets UI States
  const [assetSearch, setAssetSearch] = useState('');
  
  // Feedback messages
  const [successMsg, setSuccessMsg] = useState('');
  const [errorMsg, setErrorMsg] = useState('');

  // Fetch initial/refreshed data
  const fetchData = async () => {
    try {
      const [scansData, assetsData, findingsData, schedulesData] = await Promise.all([
        fetchAsmScans(),
        fetchAsmAssets(),
        fetchAsmFindings(),
        fetchAsmSchedules()
      ]);
      if (scansData?.data) setScans(scansData.data);
      if (assetsData?.data) setAssets(assetsData.data);
      if (findingsData?.data) setFindings(findingsData.data);
      if (schedulesData?.data) setSchedules(schedulesData.data);
      setError('');
    } catch (err) {
      console.error(err);
      setError('Failed to fetch Attack Surface Management data. Please check connection.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchData();
  }, []);

  // Poll active scan progress
  useEffect(() => {
    if (!activeScanId) return;

    let intervalId;
    const poll = async () => {
      try {
        const res = await fetchAsmScan(activeScanId);
        if (res && res.data) {
          setActiveScan(res.data);
          if (res.data.status === 'completed' || res.data.status === 'failed') {
            setActiveScanId(null);
            setScanningStatusMsg(
              res.data.status === 'completed' 
                ? 'Scan completed successfully!' 
                : 'Scan failed. Check target settings.'
            );
            fetchData(); // Reload all inventory and charts
          }
        }
      } catch (e) {
        console.error("Polling error", e);
      }
    };

    poll();
    intervalId = setInterval(poll, 2500);

    return () => clearInterval(intervalId);
  }, [activeScanId]);

  // WebSocket real-time subscription for active scans
  useEffect(() => {
    let accessToken = '';
    try {
      const raw = localStorage.getItem('tp_tokens');
      if (raw) accessToken = JSON.parse(raw).access_token || '';
    } catch {}
    if (!accessToken) return;

    const origin = apiBase || `${window.location.protocol}//${window.location.host}`;
    const wsUrl = origin.replace(/^http/, 'ws') + '/ws/live-feed?token=' + encodeURIComponent(accessToken);
    const ws = new WebSocket(wsUrl);

    ws.onmessage = (e) => {
      try {
        const msg = JSON.parse(e.data);
        if (msg.type === 'asm_scan_progress') {
          // Check if this progress event matches our enqueued/active scan
          if (activeScanId && msg.scan_id === activeScanId) {
            setActiveScan({
              id: msg.scan_id,
              target_domain: msg.target_domain,
              progress: msg.progress,
              status: msg.status,
              score: msg.score,
              grade: msg.grade,
              findings_count: msg.findings_count
            });
            if (msg.status === 'completed' || msg.status === 'failed') {
              setActiveScanId(null);
              setScanningStatusMsg(
                msg.status === 'completed' 
                  ? 'Scan completed successfully!' 
                  : 'Scan failed.'
              );
              fetchData();
            }
          } else if (!activeScanId && msg.status === 'scanning') {
            // Pick up background or other active scans
            setActiveScanId(msg.scan_id);
            setActiveScan(msg);
          }
        }
      } catch (err) {
        console.error("WS parse error:", err);
      }
    };

    return () => {
      ws.close();
    };
  }, [activeScanId]);

  // Start a new scan
  const handleStartScan = async (e) => {
    e.preventDefault();
    if (!scanDomain.trim()) return;
    
    setInitiatingScan(true);
    setScanningStatusMsg('Initializing scan request...');
    setErrorMsg('');
    setSuccessMsg('');

    try {
      const res = await triggerAsmScan(scanDomain.trim());
      if (res.success && res.scan_id) {
        setActiveScanId(res.scan_id);
        setActiveScan({
          id: res.scan_id,
          target_domain: scanDomain.trim(),
          progress: 0,
          status: 'queued'
        });
        setScanningStatusMsg('Scan queued. Awaiting agent assignment...');
        setSuccessMsg(`Scan triggered successfully for ${scanDomain.trim()}`);
      } else {
        setErrorMsg('Failed to initialize scan: ' + (res.message || 'Unknown response'));
        setScanningStatusMsg('');
      }
    } catch (err) {
      console.error(err);
      setErrorMsg(err.response?.data?.detail || 'Failed to start scan.');
      setScanningStatusMsg('');
    } finally {
      setInitiatingScan(false);
    }
  };

  // Create scheduled scan
  const handleCreateSchedule = async (e) => {
    e.preventDefault();
    if (!scheduleDomain.trim()) return;

    setCreatingSchedule(true);
    setErrorMsg('');
    setSuccessMsg('');

    try {
      const res = await createAsmSchedule(scheduleDomain.trim(), scheduleFrequency);
      if (res.success) {
        setSuccessMsg(`Schedule created for ${scheduleDomain.trim()} (${scheduleFrequency})`);
        setScheduleDomain('');
        const schedulesData = await fetchAsmSchedules();
        if (schedulesData?.data) setSchedules(schedulesData.data);
      }
    } catch (err) {
      console.error(err);
      setErrorMsg(err.response?.data?.detail || 'Failed to create schedule.');
    } finally {
      setCreatingSchedule(false);
    }
  };

  // Delete scheduled scan
  const handleDeleteSchedule = async (id) => {
    if (!window.confirm('Are you sure you want to delete this schedule?')) return;
    try {
      const res = await deleteAsmSchedule(id);
      if (res.success) {
        setSuccessMsg('Scan schedule deleted successfully.');
        setSchedules(prev => prev.filter(s => s.id !== id));
      }
    } catch (err) {
      console.error(err);
      setErrorMsg('Failed to delete schedule.');
    }
  };

  // Download scan reports
  const downloadReport = async (scanId, format) => {
    try {
      const response = await api.get(`/attack-surface/scans/${scanId}/report`, {
        params: { format },
        responseType: 'blob'
      });
      const mimeTypes = {
        pdf: 'application/pdf',
        html: 'text/html',
        json: 'application/json'
      };
      const blob = new Blob([response.data], { type: mimeTypes[format] || 'application/octet-stream' });
      const url = window.URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.setAttribute('download', `asm_report_${scanId}.${format}`);
      document.body.appendChild(link);
      link.click();
      link.parentNode.removeChild(link);
    } catch (err) {
      console.error(err);
      alert('Failed to download report. Ensure the scan completed successfully.');
    }
  };

  // Build hierarchical asset tree map
  const assetTree = useMemo(() => {
    const map = {};
    const roots = [];

    // Map all domains
    assets.forEach(asset => {
      map[asset.domain] = { ...asset, children: [] };
    });

    // Establish parent-child links
    assets.forEach(asset => {
      const parent = asset.parent_domain;
      if (parent && map[parent] && parent !== asset.domain) {
        map[parent].children.push(map[asset.domain]);
      } else {
        roots.push(map[asset.domain]);
      }
    });

    // Filter out duplicates that got nested
    const childDomains = new Set();
    assets.forEach(asset => {
      const parent = asset.parent_domain;
      if (parent && map[parent] && parent !== asset.domain) {
        childDomains.add(asset.domain);
      }
    });

    return roots.filter(root => !childDomains.has(root.domain));
  }, [assets]);

  // Sort completed scans by completed_at for historical charts
  const sortedScanHistory = useMemo(() => {
    return [...scans]
      .filter(s => s.status === 'completed' && s.completed_at)
      .sort((a, b) => new Date(a.completed_at) - new Date(b.completed_at));
  }, [scans]);

  // Latest completed scan for current score
  const latestCompletedScan = useMemo(() => {
    const completed = scans.filter(s => s.status === 'completed');
    if (completed.length === 0) return null;
    return completed.sort((a, b) => new Date(b.completed_at) - new Date(a.completed_at))[0];
  }, [scans]);

  // Summary Metrics calculations
  const securityScore = latestCompletedScan ? latestCompletedScan.score : 100;
  const securityGrade = latestCompletedScan ? latestCompletedScan.grade : 'A+';

  const openVulnsCount = useMemo(() => {
    const counts = { critical: 0, high: 0, medium: 0, low: 0 };
    findings.forEach(f => {
      const sev = f.severity?.toLowerCase();
      if (counts[sev] !== undefined) {
        counts[sev]++;
      }
    });
    return counts;
  }, [findings]);

  // Filtered Assets list
  const filteredAssets = useMemo(() => {
    if (!assetSearch.trim()) return assets;
    const query = assetSearch.toLowerCase();
    return assets.filter(a => 
      a.domain.toLowerCase().includes(query) || 
      (a.ip && a.ip.includes(query)) ||
      (a.provider && a.provider.toLowerCase().includes(query))
    );
  }, [assets, assetSearch]);

  // Recharts Chart Config
  const chartData = useMemo(() => {
    return sortedScanHistory.map(s => ({
      date: new Date(s.completed_at).toLocaleDateString(undefined, { month: 'short', day: 'numeric' }),
      Score: s.score,
      Findings: s.findings_count
    }));
  }, [sortedScanHistory]);

  const toggleFindingExpanded = (id) => {
    if (expandedFindingId === id) {
      setExpandedFindingId(null);
    } else {
      setExpandedFindingId(id);
      if (!evidenceTabs[id]) {
        setEvidenceTabs(prev => ({ ...prev, [id]: 'ai' }));
      }
    }
  };

  const setEvidenceTab = (findingId, tabId) => {
    setEvidenceTabs(prev => ({ ...prev, [findingId]: tabId }));
  };

  const getScoreColor = (score) => {
    if (score >= 90) return 'var(--accent-green, #10b981)';
    if (score >= 75) return '#eab308'; // orange/yellow
    if (score >= 60) return '#ea580c'; // orange
    return '#ef4444'; // red
  };

  // Circular progress math
  const strokeRadius = 45;
  const strokeCircumference = 2 * Math.PI * strokeRadius;
  const strokeOffset = strokeCircumference - (securityScore / 100) * strokeCircumference;

  // Tree Node Renderer Component
  const TreeNode = ({ node }) => {
    const [collapsed, setCollapsed] = useState(false);
    const hasChildren = node.children && node.children.length > 0;

    return (
      <div style={{ marginLeft: 24, borderLeft: '1px solid var(--border-dim, rgba(255,255,255,0.08))', paddingLeft: 16, position: 'relative', marginVertical: 6 }}>
        <div style={{
          position: 'absolute',
          left: 0,
          top: 14,
          width: 14,
          height: 1,
          background: 'var(--border-dim, rgba(255,255,255,0.08))'
        }} />
        
        <div style={{ display: 'flex', alignItems: 'center', gap: 10, padding: '6px 0' }}>
          {hasChildren && (
            <button 
              onClick={() => setCollapsed(!collapsed)}
              style={{ 
                background: 'transparent', border: 'none', color: 'var(--text-muted, #868e96)', 
                cursor: 'pointer', display: 'flex', padding: 2, alignItems: 'center' 
              }}
            >
              <ChevronDown size={14} style={{ transform: collapsed ? 'rotate(-90deg)' : 'none', transition: 'transform 0.2s', color: 'var(--text-primary)' }} />
            </button>
          )}
          {!hasChildren && <span style={{ width: 18 }} />}
          
          <Globe size={14} style={{ color: hasChildren ? 'var(--accent, #3b82f6)' : 'var(--text-muted, #868e96)' }} />
          <span style={{ fontFamily: 'var(--font-mono)', fontSize: '0.85rem', color: 'var(--text-primary, #f8f9fa)', fontWeight: hasChildren ? 600 : 400 }}>
            {node.domain}
          </span>
          {node.ip && (
            <span style={{ fontSize: '0.75rem', color: 'var(--text-muted, #868e96)', background: 'rgba(255,255,255,0.04)', padding: '2px 8px', borderRadius: 4, fontFamily: 'var(--font-mono)' }}>
              {node.ip}
            </span>
          )}
          {node.provider && (
            <span style={{ fontSize: '0.7rem', color: 'var(--accent-green, #10b981)', border: '1px solid rgba(16, 185, 129, 0.2)', padding: '1px 6px', borderRadius: 4, fontFamily: 'var(--font-mono)', textTransform: 'uppercase' }}>
              {node.provider}
            </span>
          )}
        </div>

        {node.technology && node.technology.length > 0 && (
          <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', marginTop: 4, marginLeft: 28 }}>
            {node.technology.map((techName, idx) => (
              <span 
                key={idx} 
                style={{ 
                  fontSize: '0.68rem', padding: '2px 6px', 
                  background: 'rgba(255, 255, 255, 0.05)', 
                  border: '1px solid rgba(255, 255, 255, 0.08)',
                  color: 'var(--text-muted, #adb5bd)', borderRadius: 4 
                }}
              >
                {techName}
              </span>
            ))}
          </div>
        )}

        {hasChildren && !collapsed && (
          <div style={{ marginTop: 4 }}>
            {node.children.map((child, idx) => (
              <TreeNode key={child.domain + '-' + idx} node={child} />
            ))}
          </div>
        )}
      </div>
    );
  };

  // Loading indicator for full page syncs
  if (loading && scans.length === 0) {
    return (
      <div style={{ display: 'flex', flexDirection: 'column', gap: 24, padding: '20px 0 40px 0' }} className="ed-fade">
        <div className="card skeleton-loading" style={{ height: 120, borderRadius: 'var(--radius-md)', border: '1px solid var(--border-mid)', background: 'rgba(255,255,255,0.25)' }}>
          <div className="skeleton-line" style={{ width: '40%', height: 16, margin: '24px 24px 12px' }} />
          <div className="skeleton-line" style={{ width: '70%', height: 12, margin: '0 24px' }} />
        </div>
        <div className="grid-3">
          {[1, 2, 3].map(i => (
            <div key={i} className="card skeleton-loading" style={{ height: 110, borderRadius: 'var(--radius-md)', border: '1px solid var(--border-mid)', background: 'rgba(255,255,255,0.25)' }}>
              <div className="skeleton-line" style={{ width: '50%', height: 10, margin: '18px 20px 14px' }} />
              <div className="skeleton-line" style={{ width: '30%', height: 32, margin: '0 20px' }} />
            </div>
          ))}
        </div>
        <div style={{ display: 'grid', gridTemplateColumns: '300px 1fr', gap: 16 }}>
          <div className="card skeleton-loading" style={{ height: 320, borderRadius: 'var(--radius-md)', border: '1px solid var(--border-mid)', background: 'rgba(255,255,255,0.25)' }}>
            <div className="skeleton-line" style={{ width: '60%', height: 14, margin: '20px' }} />
            <div className="skeleton-line" style={{ width: '80%', height: 200, margin: '0 20px' }} />
          </div>
          <div className="card skeleton-loading" style={{ height: 320, borderRadius: 'var(--radius-md)', border: '1px solid var(--border-mid)', background: 'rgba(255,255,255,0.25)' }}>
            <div className="skeleton-line" style={{ width: '40%', height: 14, margin: '20px' }} />
            {[1, 2, 3, 4].map(j => (
              <div key={j} style={{ display: 'flex', gap: 16, margin: '0 20px 16px' }}>
                <div className="skeleton-circle" style={{ width: 24, height: 24, borderRadius: 6 }} />
                <div style={{ flex: 1, display: 'flex', flexDirection: 'column', gap: 6 }}>
                  <div className="skeleton-line" style={{ width: '30%', height: 10 }} />
                  <div className="skeleton-line" style={{ width: '80%', height: 8 }} />
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>
    );
  }

  const TABS = [
    { id: 'overview', label: 'Overview' },
    { id: 'tree', label: 'Asset Tree' },
    { id: 'assets', label: 'Assets' },
    { id: 'findings', label: 'Findings' },
    { id: 'scan', label: 'Scan & Schedule' },
    { id: 'reports', label: 'Reports' }
  ];

  return (
    <div className="page-enter page-container" style={{ padding: '24px 32px', display: 'flex', flexDirection: 'column', gap: 24 }}>
      
      {/* ── Premium Hero Section ── */}
      <div style={{
        display: 'grid',
        gridTemplateColumns: '1fr 280px',
        gap: 32,
        alignItems: 'flex-start',
        borderBottom: '1px solid var(--border-dim)',
        paddingBottom: 28,
        marginBottom: 8
      }} className="ed-fade">
        <div>
          <div className="ed-page-head-eyebrow">§ PERIMETER DEFENSE · ATTACK SURFACE</div>
          <h1 className="ed-page-head-title" style={{ marginTop: 6, fontSize: '2.4rem', fontFamily: 'var(--font-display)', color: 'var(--text-primary)' }}>
            Know your <em>public exposure.</em>
          </h1>
          <p className="ed-page-head-dek" style={{ fontSize: '0.88rem', lineHeight: 1.5, color: 'var(--text-secondary)', marginTop: 10, maxWidth: 680 }}>
            Continuously monitor domains, subdomains, certificates, DNS structures, security headers, open ports, and surface level vulnerabilities. TrustFlow uncovers perimeter weaknesses before they are discovered by external adversaries.
          </p>
          <div style={{ marginTop: 20 }}>
            <QuickActionDock
              onUploadClick={() => setActiveTab('reports')}
              onSearchClick={() => {
                const searchBtn = document.querySelector('button[title="Search (⌘K)"]');
                if (searchBtn) searchBtn.click();
              }}
            />
          </div>
        </div>

        {/* Elegant stats cards panel */}
        <div style={{
          background: 'var(--bg-glass-heavy)',
          border: '1px solid var(--border-light)',
          borderRadius: 'var(--radius-lg)',
          padding: '20px 24px',
          display: 'flex',
          flexDirection: 'column',
          gap: 16,
          boxShadow: 'var(--shadow-sm)'
        }}>
          <div>
            <span style={{ fontFamily: 'var(--font-mono)', fontSize: '0.62rem', letterSpacing: 2, color: 'var(--text-muted)', textTransform: 'uppercase' }}>Security Grade</span>
            <div style={{ display: 'flex', alignItems: 'baseline', gap: 8, marginTop: 4 }}>
              <span style={{ fontSize: '2.2rem', fontFamily: 'var(--font-display)', fontWeight: 700, color: 'var(--accent)' }}>
                {securityGrade}
              </span>
              <span style={{ fontSize: '0.86rem', color: 'var(--text-secondary)', fontFamily: 'var(--font-mono)' }}>
                ({securityScore}/100)
              </span>
            </div>
          </div>
          <div style={{ borderTop: '1px solid var(--border-dim)', paddingTop: 12 }}>
            <span style={{ fontFamily: 'var(--font-mono)', fontSize: '0.62rem', letterSpacing: 2, color: 'var(--text-muted)', textTransform: 'uppercase' }}>Last Monitored</span>
            <div style={{ fontSize: '0.82rem', color: 'var(--text-primary)', marginTop: 4, fontWeight: 500 }}>
              {latestCompletedScan ? `${new Date(latestCompletedScan.completed_at).toLocaleDateString()} (${new Date(latestCompletedScan.completed_at).toLocaleTimeString()})` : 'Never scanned'}
            </div>
          </div>
          <button 
            className="btn btn-primary" 
            onClick={fetchData} 
            style={{ width: '100%', display: 'flex', justifyContent: 'center', alignItems: 'center', gap: 8, fontSize: 11, padding: '8px 16px' }}
          >
            <RefreshCw size={12} /> Sync Inventory
          </button>
        </div>
      </div>

      {/* Executive Summary Panel */}
      <ExecutiveSummary
        status={findings.length > 0 ? (openVulnsCount.critical > 0 || openVulnsCount.high > 0 ? 'critical' : 'warning') : 'secure'}
        message={findings.length > 0 ? `${findings.length} perimeter vulnerabilities require mitigation.` : 'Everything looks healthy.'}
        details={findings.length > 0 ? `Detected ${openVulnsCount.critical} critical, ${openVulnsCount.high} high, and ${openVulnsCount.medium} medium vulnerabilities.` : 'All discovered domains are secure. Zero external attack vectors detected.'}
      />

      {/* Global Feedback Banner */}
      {successMsg && (
        <div style={{ background: 'rgba(16, 185, 129, 0.1)', border: '1px solid rgba(16, 185, 129, 0.2)', color: '#a7f3d0', padding: '12px 16px', borderRadius: 8, fontSize: '0.85rem', display: 'flex', alignItems: 'center', gap: 8 }}>
          <ShieldCheck size={16} />
          <span>{successMsg}</span>
        </div>
      )}
      {errorMsg && (
        <div style={{ background: 'rgba(239, 68, 68, 0.1)', border: '1px solid rgba(239, 68, 68, 0.2)', color: '#fca5a5', padding: '12px 16px', borderRadius: 8, fontSize: '0.85rem', display: 'flex', alignItems: 'center', gap: 8 }}>
          <AlertCircle size={16} />
          <span>{errorMsg}</span>
        </div>
      )}

      {/* Tab Navigation */}
      <div style={{ display: 'flex', gap: 4, borderBottom: '1px solid var(--border-dim, rgba(255,255,255,0.08))', overflowX: 'auto' }}>
        {TABS.map(tab => (
          <button
            key={tab.id}
            onClick={() => setActiveTab(tab.id)}
            style={{
              padding: '10px 20px',
              background: activeTab === tab.id ? 'rgba(255,255,255,0.03)' : 'transparent',
              border: 'none',
              borderBottom: activeTab === tab.id ? '2px solid var(--accent, #3b82f6)' : '2px solid transparent',
              color: activeTab === tab.id ? 'var(--accent, #3b82f6)' : 'var(--text-muted, #868e96)',
              fontFamily: 'var(--font-mono)',
              fontSize: 11,
              fontWeight: 600,
              letterSpacing: '0.08em',
              cursor: 'pointer',
              transition: 'all 0.2s',
              borderRadius: '6px 6px 0 0',
              whiteSpace: 'nowrap'
            }}
          >
            {tab.label.toUpperCase()}
          </button>
        ))}
      </div>

      {/* ─── TAB: OVERVIEW ─── */}
      {activeTab === 'overview' && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 24 }}>
          {/* Top Row: Score circle and Stats cards */}
          <div style={{ display: 'grid', gridTemplateColumns: '320px 1fr', gap: 24 }}>
            
            {/* Circular Progress Card */}
            <div className="panel" style={{ background: 'var(--bg-card, rgba(255,255,255,0.01))', border: '1px solid var(--border-color, rgba(255,255,255,0.08))', borderRadius: 12, padding: 24, display: 'flex', flexDirection: 'column', alignItems: 'center', justifyContent: 'center', textAlign: 'center' }}>
              <div style={{ fontFamily: 'var(--font-mono)', fontSize: '0.75rem', color: 'var(--text-muted)', letterSpacing: '0.05em', textTransform: 'uppercase', marginBottom: 20 }}>
                Security Posture
              </div>
              
              <div style={{ position: 'relative', width: 130, height: 130, marginBottom: 20 }}>
                <svg width="130" height="130" viewBox="0 0 100 100" style={{ transform: 'rotate(-90deg)' }}>
                  {/* Background Circle */}
                  <circle 
                    cx="50" cy="50" r={strokeRadius} 
                    fill="transparent" 
                    stroke="rgba(255,255,255,0.04)" 
                    strokeWidth="6" 
                  />
                  {/* Progress Circle */}
                  <circle 
                    cx="50" cy="50" r={strokeRadius} 
                    fill="transparent" 
                    stroke={getScoreColor(securityScore)} 
                    strokeWidth="6" 
                    strokeDasharray={strokeCircumference}
                    strokeDashoffset={strokeOffset}
                    strokeLinecap="round"
                    style={{ transition: 'stroke-dashoffset 0.8s ease-in-out' }}
                  />
                </svg>
                {/* Center Text */}
                <div style={{ position: 'absolute', inset: 0, display: 'flex', flexDirection: 'column', alignItems: 'center', justifyContent: 'center' }}>
                  <span style={{ fontSize: '2rem', fontWeight: 800, color: 'var(--text-primary)', fontFamily: 'var(--font-display)', lineHeight: 1 }}>
                    {securityScore}
                  </span>
                  <span style={{ fontSize: '0.85rem', color: getScoreColor(securityScore), fontWeight: 700, fontFamily: 'var(--font-mono)', marginTop: 2 }}>
                    Grade {securityGrade}
                  </span>
                </div>
              </div>

              <div style={{ fontSize: '0.75rem', color: 'var(--text-muted)', lineHeight: 1.4 }}>
                {latestCompletedScan 
                  ? `Based on latest completed perimeter scan of ${latestCompletedScan.target_domain}`
                  : 'No perimeter scans recorded yet.'}
              </div>
            </div>

            {/* Quick Metrics Grid */}
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: 20 }}>
              
              {/* Card: Total Discovered Assets */}
              <div className="panel" style={{ background: 'var(--bg-card, rgba(255,255,255,0.01))', border: '1px solid var(--border-color, rgba(255,255,255,0.08))', borderRadius: 12, padding: 24, display: 'flex', flexDirection: 'column', justifyContent: 'space-between' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', color: 'var(--text-muted)', fontSize: '0.75rem', fontWeight: 600, letterSpacing: '0.05em', textTransform: 'uppercase' }}>
                  Discovered Assets
                  <Globe size={16} style={{ color: 'var(--accent)' }} />
                </div>
                <div style={{ fontSize: '2.5rem', fontWeight: 700, margin: '16px 0 8px 0', color: 'var(--text-primary)', fontFamily: 'var(--font-display)' }}>
                  {assets.length}
                </div>
                <div style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>
                  Perimeter hostnames, API endpoints & servers mapped
                </div>
              </div>

              {/* Card: Critical Vulnerabilities */}
              <div className="panel" style={{ background: 'var(--bg-card, rgba(255,255,255,0.01))', border: '1px solid var(--border-color, rgba(255,255,255,0.08))', borderRadius: 12, padding: 24, display: 'flex', flexDirection: 'column', justifyContent: 'space-between' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', color: 'var(--text-muted)', fontSize: '0.75rem', fontWeight: 600, letterSpacing: '0.05em', textTransform: 'uppercase' }}>
                  Critical Severity
                  <ShieldAlert size={16} style={{ color: SEV_COLORS.critical }} />
                </div>
                <div style={{ fontSize: '2.5rem', fontWeight: 700, margin: '16px 0 8px 0', color: SEV_COLORS.critical, fontFamily: 'var(--font-display)' }}>
                  {openVulnsCount.critical}
                </div>
                <div style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>
                  High-priority security vulnerabilities requiring fix
                </div>
              </div>

              {/* Card: Severity Breakdown */}
              <div className="panel" style={{ background: 'var(--bg-card, rgba(255,255,255,0.01))', border: '1px solid var(--border-color, rgba(255,255,255,0.08))', borderRadius: 12, padding: 24 }}>
                <div style={{ color: 'var(--text-muted)', fontSize: '0.75rem', fontWeight: 600, letterSpacing: '0.05em', textTransform: 'uppercase', marginBottom: 16 }}>
                  Vulnerabilities by Severity
                </div>
                <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                  {Object.entries(openVulnsCount).map(([severity, count]) => (
                    <div key={severity} style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', fontSize: '0.8rem' }}>
                      <span style={{ display: 'inline-block', width: 8, height: 8, borderRadius: '50%', background: SEV_COLORS[severity], marginRight: 8 }} />
                      <span style={{ textTransform: 'capitalize', color: 'var(--text-secondary)', flexGrow: 1 }}>{severity}</span>
                      <span style={{ fontFamily: 'var(--font-mono)', fontWeight: 600, color: 'var(--text-primary)' }}>{count}</span>
                    </div>
                  ))}
                </div>
              </div>

            </div>
          </div>

          {/* Historical Trend Chart */}
          <div className="panel" style={{ background: 'var(--bg-card, rgba(255,255,255,0.01))', border: '1px solid var(--border-color, rgba(255,255,255,0.08))', borderRadius: 12, padding: 24 }}>
            <h2 style={{ fontSize: '1.1rem', fontWeight: 600, margin: '0 0 20px 0', color: 'var(--text-primary)' }}>
              Historical Security Score Trend
            </h2>
            {chartData.length === 0 ? (
              <div style={{ height: 200, display: 'flex', alignItems: 'center', justifyContent: 'center', color: 'var(--text-muted)', fontSize: '0.85rem' }}>
                Complete a scan to see historical posture trends.
              </div>
            ) : (
              <div style={{ width: '100%', height: 280 }}>
                <ResponsiveContainer>
                  <LineChart data={chartData} margin={{ top: 10, right: 30, left: 0, bottom: 0 }}>
                    <CartesianGrid strokeDasharray="3 3" stroke="rgba(255,255,255,0.04)" />
                    <XAxis dataKey="date" stroke="var(--text-muted)" style={{ fontSize: 10, fontFamily: 'var(--font-mono)' }} />
                    <YAxis domain={[0, 100]} stroke="var(--text-muted)" style={{ fontSize: 10, fontFamily: 'var(--font-mono)' }} />
                    <Tooltip 
                      contentStyle={{ background: 'rgba(20,20,20,0.9)', border: '1px solid var(--border-color)', borderRadius: 8 }}
                      labelStyle={{ color: 'var(--text-muted)', fontSize: 11, fontFamily: 'var(--font-mono)' }}
                      itemStyle={{ color: 'var(--text-primary)', fontSize: 11 }}
                    />
                    <Line type="monotone" dataKey="Score" stroke="var(--accent, #3b82f6)" strokeWidth={2} dot={{ r: 4 }} activeDot={{ r: 6 }} />
                    <Line type="monotone" dataKey="Findings" stroke="#f03e3e" strokeWidth={1} dot={{ r: 3 }} />
                  </LineChart>
                </ResponsiveContainer>
              </div>
            )}
          </div>
        </div>
      )}

      {/* ─── TAB: ASSET RELATIONSHIP TREE ─── */}
      {activeTab === 'tree' && (
        <div className="panel" style={{ background: 'var(--bg-card, rgba(255,255,255,0.01))', border: '1px solid var(--border-color, rgba(255,255,255,0.08))', borderRadius: 12, padding: 24 }}>
          <h2 style={{ fontSize: '1.1rem', fontWeight: 600, margin: '0 0 16px 0', color: 'var(--text-primary)' }}>
            Asset Domain Hierarchy Tree
          </h2>
          <p style={{ color: 'var(--text-muted)', fontSize: '0.85rem', margin: '0 0 24px 0', lineHeight: 1.4 }}>
            Discovered hostnames nested by parent-child domain relationships. Expand nodes to view subdomains, IPs, cloud hosting providers, and software technology fingerprints.
          </p>

          {assetTree.length === 0 ? (
            <div style={{ textAlign: 'center', padding: 48, color: 'var(--text-muted)', fontSize: '0.85rem' }}>
              No assets discovered. Go to the "Scan & Schedule" tab to run subdomain discovery.
            </div>
          ) : (
            <div style={{ background: 'rgba(0,0,0,0.15)', borderRadius: 8, padding: 16, border: '1px solid rgba(255,255,255,0.03)' }}>
              {assetTree.map((rootNode, idx) => (
                <div key={rootNode.domain + '-' + idx} style={{ marginBottom: 12 }}>
                  {/* Render root domains */}
                  <div style={{ display: 'flex', alignItems: 'center', gap: 10, padding: '4px 0' }}>
                    <Server size={14} style={{ color: 'var(--accent, #3b82f6)' }} />
                    <span style={{ fontFamily: 'var(--font-mono)', fontSize: '0.9rem', color: '#ffffff', fontWeight: 600 }}>
                      {rootNode.domain}
                    </span>
                    {rootNode.ip && (
                      <span style={{ fontSize: '0.75rem', color: 'var(--text-muted)', background: 'rgba(255,255,255,0.04)', padding: '2px 8px', borderRadius: 4, fontFamily: 'var(--font-mono)' }}>
                        {rootNode.ip}
                      </span>
                    )}
                    {rootNode.provider && (
                      <span style={{ fontSize: '0.7rem', color: 'var(--accent-green, #10b981)', border: '1px solid rgba(16, 185, 129, 0.2)', padding: '1px 6px', borderRadius: 4, fontFamily: 'var(--font-mono)' }}>
                        {rootNode.provider}
                      </span>
                    )}
                  </div>
                  {/* Render child tree */}
                  {rootNode.children && rootNode.children.map((childNode, childIdx) => (
                    <TreeNode key={childNode.domain + '-' + childIdx} node={childNode} />
                  ))}
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* ─── TAB: ASSETS ─── */}
      {activeTab === 'assets' && (
        <div className="panel" style={{ background: 'var(--bg-card, rgba(255,255,255,0.01))', border: '1px solid var(--border-color, rgba(255,255,255,0.08))', borderRadius: 12, padding: 24 }}>
          
          {/* Table Header Filter */}
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 20, gap: 16 }}>
            <h2 style={{ fontSize: '1.1rem', fontWeight: 600, margin: 0, color: 'var(--text-primary)' }}>
              Discovered Perimeter Assets ({filteredAssets.length})
            </h2>
            <div style={{ position: 'relative', width: 260 }}>
              <input 
                type="text" 
                placeholder="Search domain, IP, or host..." 
                value={assetSearch}
                onChange={(e) => setAssetSearch(e.target.value)}
                style={{ 
                  width: '100%', padding: '6px 12px 6px 32px', background: 'rgba(255,255,255,0.03)', 
                  border: '1px solid var(--border-color, rgba(255,255,255,0.08))', borderRadius: 6, 
                  color: 'var(--text-primary)', fontSize: '0.8rem', outline: 'none' 
                }}
              />
              <Search size={14} style={{ position: 'absolute', left: 10, top: 9, color: 'var(--text-muted)' }} />
            </div>
          </div>

          {filteredAssets.length === 0 ? (
            <div style={{ textAlign: 'center', padding: 48, color: 'var(--text-muted)', fontSize: '0.85rem' }}>
              No perimeter assets found matching search criteria.
            </div>
          ) : (
            <div style={{ overflowX: 'auto' }}>
              <table style={{ width: '100%', borderCollapse: 'collapse', textAlign: 'left', fontSize: '0.85rem' }}>
                <thead>
                  <tr style={{ borderBottom: '1px solid rgba(255,255,255,0.08)', color: 'var(--text-muted)' }}>
                    <th style={{ padding: '12px 8px' }}>Perimeter Domain</th>
                    <th style={{ padding: '12px 8px' }}>IP Address</th>
                    <th style={{ padding: '12px 8px' }}>Hosting Provider</th>
                    <th style={{ padding: '12px 8px' }}>Tech Fingerprints</th>
                    <th style={{ padding: '12px 8px' }}>First Seen</th>
                    <th style={{ padding: '12px 8px' }}>Last Seen</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredAssets.map(asset => (
                    <tr key={asset.id} style={{ borderBottom: '1px solid rgba(255,255,255,0.04)', color: 'var(--text-secondary)' }}>
                      <td style={{ padding: '14px 8px', fontFamily: 'var(--font-mono)', color: 'var(--text-primary)', fontWeight: 600 }}>
                        {asset.domain}
                      </td>
                      <td style={{ padding: '14px 8px', fontFamily: 'var(--font-mono)' }}>
                        {asset.ip || '\u2014'}
                      </td>
                      <td style={{ padding: '14px 8px' }}>
                        {asset.provider ? (
                          <span style={{ color: 'var(--accent-green, #10b981)', fontSize: '0.8rem', background: 'rgba(16, 185, 129, 0.05)', padding: '2px 8px', borderRadius: 4 }}>
                            {asset.provider}
                          </span>
                        ) : '\u2014'}
                      </td>
                      <td style={{ padding: '14px 8px' }}>
                        <div style={{ display: 'flex', gap: 4, flexWrap: 'wrap' }}>
                          {asset.technology && asset.technology.length > 0 ? (
                            asset.technology.map((t, idx) => (
                              <span key={idx} style={{ fontSize: '0.7rem', padding: '1px 5px', background: 'rgba(255,255,255,0.06)', borderRadius: 4 }}>
                                {t}
                              </span>
                            ))
                          ) : (
                            <span style={{ color: 'var(--text-muted)', fontSize: '0.75rem' }}>None</span>
                          )}
                        </div>
                      </td>
                      <td style={{ padding: '14px 8px', fontSize: '0.8rem', color: 'var(--text-muted)' }}>
                        {asset.first_seen ? new Date(asset.first_seen).toLocaleString() : '\u2014'}
                      </td>
                      <td style={{ padding: '14px 8px', fontSize: '0.8rem', color: 'var(--text-muted)' }}>
                        {asset.last_seen ? new Date(asset.last_seen).toLocaleString() : '\u2014'}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      {/* ─── TAB: FINDINGS ─── */}
      {activeTab === 'findings' && (
        <div className="panel" style={{ background: 'var(--bg-card, rgba(255,255,255,0.01))', border: '1px solid var(--border-color, rgba(255,255,255,0.08))', borderRadius: 12, padding: 24 }}>
          <h2 style={{ fontSize: '1.1rem', fontWeight: 600, margin: '0 0 20px 0', color: 'var(--text-primary)' }}>
            Detected Vulnerabilities ({findings.length})
          </h2>

          {findings.length === 0 ? (
            <div style={{ textAlign: 'center', padding: 48, color: 'var(--text-muted)', fontSize: '0.85rem' }}>
              No vulnerabilities identified on the active perimeter.
            </div>
          ) : (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
              {findings.map(finding => {
                const isExpanded = expandedFindingId === finding.id;
                const activeEvTab = evidenceTabs[finding.id] || 'ai';

                return (
                  <div 
                    key={finding.id} 
                    style={{ 
                      background: 'rgba(255,255,255,0.01)', 
                      border: '1px solid rgba(255,255,255,0.06)', 
                      borderRadius: 8, 
                      overflow: 'hidden',
                      transition: 'all 0.2s'
                    }}
                  >
                    {/* Header Row */}
                    <div 
                      onClick={() => toggleFindingExpanded(finding.id)}
                      style={{ 
                        padding: '16px 20px', 
                        display: 'grid', 
                        gridTemplateColumns: '1fr 80px 100px 180px 40px', 
                        alignItems: 'center',
                        cursor: 'pointer',
                        background: isExpanded ? 'rgba(255,255,255,0.02)' : 'transparent'
                      }}
                    >
                      <div style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
                        <span style={{ fontSize: '0.95rem', fontWeight: 600, color: 'var(--text-primary)' }}>
                          {finding.title}
                        </span>
                        <span style={{ fontSize: '0.75rem', color: 'var(--text-muted)', fontFamily: 'var(--font-mono)' }}>
                          Target asset: {assets.find(a => a.id === finding.asset_id)?.domain || 'Unknown Asset'}
                        </span>
                      </div>
                      
                      {/* CVSS Score */}
                      <div style={{ fontFamily: 'var(--font-mono)', fontSize: '0.9rem', color: getScoreColor(finding.cvss_score * 10), fontWeight: 700 }}>
                        {finding.cvss_score ? finding.cvss_score.toFixed(1) : '0.0'}
                      </div>

                      {/* Severity Badge */}
                      <div>
                        <span style={{ 
                          display: 'inline-block', fontSize: '0.7rem', padding: '2px 8px', borderRadius: 4, 
                          background: `${SEV_COLORS[finding.severity?.toLowerCase() || 'low']}20`, 
                          color: SEV_COLORS[finding.severity?.toLowerCase() || 'low'], 
                          fontWeight: 700, border: `1px solid ${SEV_COLORS[finding.severity?.toLowerCase() || 'low']}40`,
                          textTransform: 'uppercase', letterSpacing: '0.05em'
                        }}>
                          {finding.severity || 'LOW'}
                        </span>
                      </div>

                      {/* OWASP category */}
                      <div style={{ fontSize: '0.78rem', color: 'var(--text-muted)', fontFamily: 'var(--font-mono)' }}>
                        {finding.owasp_category || 'A00: General'}
                      </div>

                      {/* Toggle arrow */}
                      <div style={{ display: 'flex', justifyContent: 'flex-end', color: 'var(--text-muted)' }}>
                        <ChevronDown size={18} style={{ transform: isExpanded ? 'rotate(180deg)' : 'none', transition: 'transform 0.2s' }} />
                      </div>
                    </div>

                    {/* Expandable Details Container */}
                    {isExpanded && (
                      <div style={{ padding: '20px 24px', borderTop: '1px solid rgba(255,255,255,0.06)', background: 'rgba(0,0,0,0.1)' }}>
                        
                        {/* Tab Sub-navigation inside expanded row */}
                        <div style={{ display: 'flex', gap: 6, borderBottom: '1px solid rgba(255,255,255,0.06)', paddingBottom: 10, marginBottom: 16 }}>
                          <button 
                            onClick={() => setEvidenceTab(finding.id, 'ai')}
                            style={{ 
                              background: activeEvTab === 'ai' ? 'rgba(255,255,255,0.05)' : 'transparent', 
                              border: 'none', color: activeEvTab === 'ai' ? 'var(--accent)' : 'var(--text-muted)',
                              fontFamily: 'var(--font-mono)', fontSize: 10, padding: '4px 10px', borderRadius: 4, cursor: 'pointer' 
                            }}
                          >
                            AI Pentest Analyst
                          </button>
                          {finding.request_raw && (
                            <button 
                              onClick={() => setEvidenceTab(finding.id, 'request')}
                              style={{ 
                                background: activeEvTab === 'request' ? 'rgba(255,255,255,0.05)' : 'transparent', 
                                border: 'none', color: activeEvTab === 'request' ? 'var(--accent)' : 'var(--text-muted)',
                                fontFamily: 'var(--font-mono)', fontSize: 10, padding: '4px 10px', borderRadius: 4, cursor: 'pointer' 
                              }}
                            >
                              Request Raw
                            </button>
                          )}
                          {finding.response_raw && (
                            <button 
                              onClick={() => setEvidenceTab(finding.id, 'response')}
                              style={{ 
                                background: activeEvTab === 'response' ? 'rgba(255,255,255,0.05)' : 'transparent', 
                                border: 'none', color: activeEvTab === 'response' ? 'var(--accent)' : 'var(--text-muted)',
                                fontFamily: 'var(--font-mono)', fontSize: 10, padding: '4px 10px', borderRadius: 4, cursor: 'pointer' 
                              }}
                            >
                              Response Raw
                            </button>
                          )}
                          {finding.headers_raw && (
                            <button 
                              onClick={() => setEvidenceTab(finding.id, 'headers')}
                              style={{ 
                                background: activeEvTab === 'headers' ? 'rgba(255,255,255,0.05)' : 'transparent', 
                                border: 'none', color: activeEvTab === 'headers' ? 'var(--accent)' : 'var(--text-muted)',
                                fontFamily: 'var(--font-mono)', fontSize: 10, padding: '4px 10px', borderRadius: 4, cursor: 'pointer' 
                              }}
                            >
                              Headers
                            </button>
                          )}
                          {finding.tool_output && (
                            <button 
                              onClick={() => setEvidenceTab(finding.id, 'output')}
                              style={{ 
                                background: activeEvTab === 'output' ? 'rgba(255,255,255,0.05)' : 'transparent', 
                                border: 'none', color: activeEvTab === 'output' ? 'var(--accent)' : 'var(--text-muted)',
                                fontFamily: 'var(--font-mono)', fontSize: 10, padding: '4px 10px', borderRadius: 4, cursor: 'pointer' 
                              }}
                            >
                              Tool Output
                            </button>
                          )}
                        </div>

                        {/* Evidence Tab Panels */}
                        {activeEvTab === 'ai' && (
                          <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
                            <div style={{ background: 'rgba(59, 130, 246, 0.03)', borderLeft: '3px solid var(--accent, #3b82f6)', padding: '12px 16px', borderRadius: '0 8px 8px 0' }}>
                              <h4 style={{ margin: '0 0 6px 0', fontSize: '0.85rem', color: 'var(--accent)', fontFamily: 'var(--font-mono)' }}>AI Remediations</h4>
                              <p style={{ margin: 0, fontSize: '0.82rem', color: 'var(--text-secondary)', lineHeight: 1.5 }}>
                                {finding.remediation || 'Generating AI remediation plan...'}
                              </p>
                            </div>
                            <div>
                              <h4 style={{ margin: '0 0 6px 0', fontSize: '0.85rem', color: 'var(--text-primary)' }}>Impact Assessment</h4>
                              <p style={{ margin: 0, fontSize: '0.82rem', color: 'var(--text-muted)', lineHeight: 1.5 }}>
                                {finding.impact || 'Evaluating operational exploitation impact...'}
                              </p>
                            </div>
                            {finding.ai_explanation && (
                              <div>
                                <h4 style={{ margin: '0 0 6px 0', fontSize: '0.85rem', color: 'var(--text-primary)' }}>Threat Analysis Explanation</h4>
                                <p style={{ margin: 0, fontSize: '0.82rem', color: 'var(--text-muted)', lineHeight: 1.5 }}>
                                  {finding.ai_explanation}
                                </p>
                              </div>
                            )}
                          </div>
                        )}

                        {activeEvTab === 'request' && finding.request_raw && (
                          <pre style={{ margin: 0, padding: 14, background: '#0a0a0a', border: '1px solid rgba(255,255,255,0.06)', borderRadius: 6, overflowX: 'auto', fontSize: '0.78rem', color: '#a5d6ff', fontFamily: 'var(--font-mono)', lineHeight: 1.4 }}>
                            {finding.request_raw}
                          </pre>
                        )}

                        {activeEvTab === 'response' && finding.response_raw && (
                          <pre style={{ margin: 0, padding: 14, background: '#0a0a0a', border: '1px solid rgba(255,255,255,0.06)', borderRadius: 6, overflowX: 'auto', fontSize: '0.78rem', color: '#85e89d', fontFamily: 'var(--font-mono)', lineHeight: 1.4 }}>
                            {finding.response_raw}
                          </pre>
                        )}

                        {activeEvTab === 'headers' && finding.headers_raw && (
                          <pre style={{ margin: 0, padding: 14, background: '#0a0a0a', border: '1px solid rgba(255,255,255,0.06)', borderRadius: 6, overflowX: 'auto', fontSize: '0.78rem', color: '#ffab70', fontFamily: 'var(--font-mono)', lineHeight: 1.4 }}>
                            {finding.headers_raw}
                          </pre>
                        )}

                        {activeEvTab === 'output' && finding.tool_output && (
                          <pre style={{ margin: 0, padding: 14, background: '#0a0a0a', border: '1px solid rgba(255,255,255,0.06)', borderRadius: 6, overflowX: 'auto', fontSize: '0.78rem', color: '#f6f8fa', fontFamily: 'var(--font-mono)', lineHeight: 1.4 }}>
                            {finding.tool_output}
                          </pre>
                        )}

                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </div>
      )}

      {/* ─── TAB: SCAN & SCHEDULE ─── */}
      {activeTab === 'scan' && (
        <div style={{ display: 'grid', gridTemplateColumns: '1.2fr 1fr', gap: 24 }}>
          
          {/* Active Scan / Run Scan Panel */}
          <div className="panel" style={{ background: 'var(--bg-card, rgba(255,255,255,0.01))', border: '1px solid var(--border-color, rgba(255,255,255,0.08))', borderRadius: 12, padding: 24, display: 'flex', flexDirection: 'column', gap: 20 }}>
            <div>
              <h2 style={{ fontSize: '1.1rem', fontWeight: 600, margin: 0, color: 'var(--text-primary)' }}>
                Trigger Perimeter Audit Scan
              </h2>
              <p style={{ color: 'var(--text-muted)', fontSize: '0.8rem', margin: '4px 0 0 0' }}>
                Enqueues a background discovery and vulnerability audit for the target domain.
              </p>
            </div>

            {/* Run Scan Form */}
            <form onSubmit={handleStartScan} style={{ display: 'flex', gap: 10 }}>
              <input 
                type="text" 
                placeholder="e.g. company.com" 
                value={scanDomain}
                onChange={(e) => setScanDomain(e.target.value)}
                disabled={!!activeScanId || initiatingScan}
                style={{ 
                  flexGrow: 1, padding: '10px 16px', background: 'rgba(255,255,255,0.03)', 
                  border: '1px solid var(--border-color, rgba(255,255,255,0.08))', borderRadius: 8, 
                  color: 'var(--text-primary)', fontSize: '0.85rem', outline: 'none' 
                }}
              />
              <button 
                type="submit" 
                className="btn btn-primary"
                disabled={!!activeScanId || initiatingScan || !scanDomain.trim()}
                style={{ 
                  display: 'flex', alignItems: 'center', gap: 8, fontFamily: 'var(--font-mono)', fontSize: 11,
                  background: 'var(--accent)', border: 'none', color: '#ffffff', borderRadius: 8, padding: '10px 18px', cursor: 'pointer' 
                }}
              >
                {initiatingScan ? <RefreshCw size={14} className="spinner" /> : <Play size={14} />}
                Audit Domain
              </button>
            </form>

            {/* Scanning Progress Bar */}
            {activeScan && (
              <div style={{ marginTop: 12, padding: 16, background: 'rgba(255,255,255,0.02)', border: '1px solid rgba(255,255,255,0.04)', borderRadius: 8 }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 10 }}>
                  <span style={{ fontSize: '0.82rem', fontWeight: 600, color: 'var(--text-primary)' }}>
                    Scanning: <span style={{ fontFamily: 'var(--font-mono)' }}>{activeScan.target_domain}</span>
                  </span>
                  <span style={{ fontSize: '0.82rem', fontWeight: 700, fontFamily: 'var(--font-mono)', color: 'var(--accent)' }}>
                    {activeScan.progress}%
                  </span>
                </div>
                
                {/* Progress bar line */}
                <div style={{ width: '100%', height: 6, background: 'rgba(255,255,255,0.06)', borderRadius: 3, overflow: 'hidden', marginBottom: 16 }}>
                  <div style={{ 
                    width: `${activeScan.progress}%`, height: '100%', 
                    background: activeScan.status === 'failed' ? '#ef4444' : 'var(--accent, #3b82f6)', 
                    borderRadius: 3, transition: 'width 0.4s ease-in-out' 
                  }} />
                </div>

                {/* Status Message Log */}
                {scanningStatusMsg && (
                  <div style={{ fontSize: '0.75rem', color: 'var(--text-muted)', marginBottom: 16, display: 'flex', alignItems: 'center', gap: 6 }}>
                    <Info size={12} />
                    <span>{scanningStatusMsg}</span>
                  </div>
                )}

                {/* Checklist Stages */}
                <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                  {SCAN_STAGES.map((stage) => {
                    const isCompleted = activeScan.progress >= stage.minProgress && activeScan.status !== 'failed';
                    return (
                      <div key={stage.id} style={{ display: 'flex', alignItems: 'center', gap: 10, fontSize: '0.8rem' }}>
                        <span style={{ 
                          display: 'inline-flex', width: 16, height: 16, borderRadius: '50%', 
                          alignItems: 'center', justifyContent: 'center', 
                          background: isCompleted ? 'rgba(16, 185, 129, 0.15)' : 'rgba(255,255,255,0.04)', 
                          color: isCompleted ? '#10b981' : 'var(--text-muted)',
                          border: `1px solid ${isCompleted ? 'rgba(16, 185, 129, 0.3)' : 'rgba(255,255,255,0.08)'}`
                        }}>
                          {isCompleted ? '✓' : '○'}
                        </span>
                        <span style={{ color: isCompleted ? 'var(--text-secondary)' : 'var(--text-muted)' }}>
                          {stage.label}
                        </span>
                      </div>
                    );
                  })}
                </div>
              </div>
            )}
          </div>

          {/* Scan Scheduling Panel */}
          <div className="panel" style={{ background: 'var(--bg-card, rgba(255,255,255,0.01))', border: '1px solid var(--border-color, rgba(255,255,255,0.08))', borderRadius: 12, padding: 24, display: 'flex', flexDirection: 'column', gap: 20 }}>
            <div>
              <h2 style={{ fontSize: '1.1rem', fontWeight: 600, margin: 0, color: 'var(--text-primary)' }}>
                Scheduled Perimeter Sweeps
              </h2>
              <p style={{ color: 'var(--text-muted)', fontSize: '0.8rem', margin: '4px 0 0 0' }}>
                Automate subdomain discovery and vulnerability mappings on a recurring cron interval.
              </p>
            </div>

            {/* Create Schedule Form */}
            <form onSubmit={handleCreateSchedule} style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
              <div style={{ display: 'flex', gap: 10 }}>
                <input 
                  type="text" 
                  placeholder="Target domain (e.g. api.company.com)" 
                  value={scheduleDomain}
                  onChange={(e) => setScheduleDomain(e.target.value)}
                  style={{ 
                    flexGrow: 1, padding: '10px 16px', background: 'rgba(255,255,255,0.03)', 
                    border: '1px solid var(--border-color, rgba(255,255,255,0.08))', borderRadius: 8, 
                    color: 'var(--text-primary)', fontSize: '0.85rem', outline: 'none' 
                  }}
                />
                <select 
                  value={scheduleFrequency}
                  onChange={(e) => setScheduleFrequency(e.target.value)}
                  style={{ 
                    padding: '10px 12px', background: 'rgba(255,255,255,0.03)', 
                    border: '1px solid var(--border-color, rgba(255,255,255,0.08))', borderRadius: 8, 
                    color: 'var(--text-primary)', fontSize: '0.85rem', outline: 'none' 
                  }}
                >
                  <option value="daily" style={{ background: '#1c1c1e' }}>Daily</option>
                  <option value="weekly" style={{ background: '#1c1c1e' }}>Weekly</option>
                  <option value="monthly" style={{ background: '#1c1c1e' }}>Monthly</option>
                </select>
              </div>
              <button 
                type="submit" 
                className="btn btn-primary"
                disabled={creatingSchedule || !scheduleDomain.trim()}
                style={{ 
                  alignSelf: 'flex-end', display: 'flex', alignItems: 'center', gap: 8, fontFamily: 'var(--font-mono)', fontSize: 11,
                  background: 'var(--bg-glass-heavy, rgba(255,255,255,0.03))', border: '1px solid var(--border-mid, rgba(255,255,255,0.12))', color: '#ffffff', borderRadius: 8, padding: '10px 16px', cursor: 'pointer' 
                }}
              >
                {creatingSchedule ? <RefreshCw size={14} className="spinner" /> : <Plus size={14} />}
                Add Schedule
              </button>
            </form>

            <span style={{ borderBottom: '1px solid rgba(255,255,255,0.06)' }} />

            {/* Schedules List */}
            {schedules.length === 0 ? (
              <div style={{ textAlign: 'center', padding: 24, color: 'var(--text-muted)', fontSize: '0.8rem' }}>
                No active schedules found. Create one above to automate scans.
              </div>
            ) : (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
                {schedules.map((sched) => (
                  <div key={sched.id} style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', padding: '10px 14px', background: 'rgba(255,255,255,0.01)', border: '1px solid rgba(255,255,255,0.04)', borderRadius: 8 }}>
                    <div style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
                      <span style={{ fontSize: '0.82rem', fontWeight: 600, color: 'var(--text-primary)', fontFamily: 'var(--font-mono)' }}>
                        {sched.target_domain}
                      </span>
                      <span style={{ fontSize: '0.72rem', color: 'var(--text-muted)' }}>
                        Frequency: <span style={{ textTransform: 'uppercase', fontWeight: 700, color: 'var(--accent)' }}>{sched.frequency}</span>
                        {sched.last_run && ` · Last run: ${new Date(sched.last_run).toLocaleDateString()}`}
                      </span>
                    </div>
                    <button 
                      onClick={() => handleDeleteSchedule(sched.id)}
                      style={{ 
                        background: 'transparent', border: 'none', color: '#f03e3e', cursor: 'pointer', padding: 6, display: 'flex', alignItems: 'center' 
                      }}
                    >
                      <Trash2 size={14} />
                    </button>
                  </div>
                ))}
              </div>
            )}

          </div>
        </div>
      )}

      {/* ─── TAB: REPORTS ─── */}
      {activeTab === 'reports' && (
        <div className="panel" style={{ background: 'var(--bg-card, rgba(255,255,255,0.01))', border: '1px solid var(--border-color, rgba(255,255,255,0.08))', borderRadius: 12, padding: 24 }}>
          <h2 style={{ fontSize: '1.1rem', fontWeight: 600, margin: '0 0 20px 0', color: 'var(--text-primary)' }}>
            Completed Perimeter Scans &amp; Exportable Reports
          </h2>

          {scans.filter(s => s.status === 'completed').length === 0 ? (
            <div style={{ textAlign: 'center', padding: 48, color: 'var(--text-muted)', fontSize: '0.85rem' }}>
              No completed scans recorded. Run a scan to generate audit reports.
            </div>
          ) : (
            <div style={{ overflowX: 'auto' }}>
              <table style={{ width: '100%', borderCollapse: 'collapse', textAlign: 'left', fontSize: '0.85rem' }}>
                <thead>
                  <tr style={{ borderBottom: '1px solid rgba(255,255,255,0.08)', color: 'var(--text-muted)' }}>
                    <th style={{ padding: '12px 8px' }}>Target Domain</th>
                    <th style={{ padding: '12px 8px' }}>Security Rating</th>
                    <th style={{ padding: '12px 8px' }}>Vulnerabilities Found</th>
                    <th style={{ padding: '12px 8px' }}>Scan Completed</th>
                    <th style={{ padding: '12px 8px', textAlign: 'right' }}>Export Documents</th>
                  </tr>
                </thead>
                <tbody>
                  {scans
                    .filter(s => s.status === 'completed')
                    .sort((a, b) => new Date(b.completed_at) - new Date(a.completed_at))
                    .map(scan => (
                      <tr key={scan.id} style={{ borderBottom: '1px solid rgba(255,255,255,0.04)', color: 'var(--text-secondary)' }}>
                        <td style={{ padding: '14px 8px', fontFamily: 'var(--font-mono)', color: '#ffffff', fontWeight: 600 }}>
                          {scan.target_domain}
                        </td>
                        <td style={{ padding: '14px 8px' }}>
                          <span style={{ 
                            fontFamily: 'var(--font-mono)', fontWeight: 700, 
                            color: getScoreColor(scan.score) 
                          }}>
                            {scan.score} / 100 ({scan.grade})
                          </span>
                        </td>
                        <td style={{ padding: '14px 8px', fontWeight: 600 }}>
                          {scan.findings_count} findings
                        </td>
                        <td style={{ padding: '14px 8px', color: 'var(--text-muted)', fontSize: '0.8rem' }}>
                          {scan.completed_at ? new Date(scan.completed_at).toLocaleString() : '\u2014'}
                        </td>
                        <td style={{ padding: '14px 8px', textAlign: 'right' }}>
                          <div style={{ display: 'flex', gap: 6, justifyContent: 'flex-end' }}>
                            <button 
                              onClick={() => downloadReport(scan.id, 'pdf')}
                              className="btn btn-ghost"
                              style={{ display: 'flex', alignItems: 'center', gap: 6, fontSize: '0.7rem', padding: '4px 8px', color: '#ffc9c9', border: '1px solid rgba(255, 201, 201, 0.2)' }}
                            >
                              <FileText size={12} />
                              PDF
                            </button>
                            <button 
                              onClick={() => downloadReport(scan.id, 'html')}
                              className="btn btn-ghost"
                              style={{ display: 'flex', alignItems: 'center', gap: 6, fontSize: '0.7rem', padding: '4px 8px', color: '#d0ebff', border: '1px solid rgba(208, 235, 255, 0.2)' }}
                            >
                              <Globe size={12} />
                              HTML
                            </button>
                            <button 
                              onClick={() => downloadReport(scan.id, 'json')}
                              className="btn btn-ghost"
                              style={{ display: 'flex', alignItems: 'center', gap: 6, fontSize: '0.7rem', padding: '4px 8px', color: '#e5dbff', border: '1px solid rgba(229, 219, 255, 0.2)' }}
                            >
                              <Cpu size={12} />
                              JSON
                            </button>
                          </div>
                        </td>
                      </tr>
                    ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

    </div>
  );
}
