import { useState, useEffect } from 'react';
import { Briefcase, MessageSquare, User, RefreshCw, Send, Plus, Calendar } from 'lucide-react';
import { request } from '../api/client';

export default function CasesPage() {
  const [cases, setCases] = useState([]);
  const [selectedCaseId, setSelectedCaseId] = useState(null);
  const [caseDetails, setCaseDetails] = useState(null);
  const [loading, setLoading] = useState(true);
  const [commentText, setCommentText] = useState('');
  
  // Create case state
  const [showCreateForm, setShowCreateForm] = useState(false);
  const [newCase, setNewCase] = useState({
    title: '',
    description: '',
    severity: 'Medium',
    assigned_to: 'Unassigned'
  });

  const fetchCases = async () => {
    try {
      const res = await request('/api/cases');
      if (res?.data) {
        setCases(res.data);
      }
    } catch (e) {
      console.error(e);
    } finally {
      setLoading(false);
    }
  };

  const fetchCaseDetails = async (id) => {
    try {
      const res = await request(`/api/cases/${id}`);
      if (res) {
        setCaseDetails(res);
      }
    } catch (e) {
      console.error(e);
    }
  };

  useEffect(() => {
    fetchCases();
  }, []);

  useEffect(() => {
    if (selectedCaseId) {
      fetchCaseDetails(selectedCaseId);
    } else {
      setCaseDetails(null);
    }
  }, [selectedCaseId]);

  const handleCreateCase = async (e) => {
    e.preventDefault();
    try {
      await request('/api/cases', {
        method: 'POST',
        body: JSON.stringify(newCase)
      });
      setShowCreateForm(false);
      setNewCase({ title: '', description: '', severity: 'Medium', assigned_to: 'Unassigned' });
      fetchCases();
    } catch (e) {
      console.error(e);
    }
  };

  const handleUpdateStatus = async (status) => {
    if (!selectedCaseId) return;
    try {
      await request(`/api/cases/${selectedCaseId}`, {
        method: 'PUT',
        body: JSON.stringify({ status })
      });
      fetchCases();
      fetchCaseDetails(selectedCaseId);
    } catch (e) {
      console.error(e);
    }
  };

  const handleUpdateAssignment = async (assigned_to) => {
    if (!selectedCaseId) return;
    try {
      await request(`/api/cases/${selectedCaseId}`, {
        method: 'PUT',
        body: JSON.stringify({ assigned_to })
      });
      fetchCases();
      fetchCaseDetails(selectedCaseId);
    } catch (e) {
      console.error(e);
    }
  };

  const handleAddComment = async (e) => {
    e.preventDefault();
    if (!commentText.trim()) return;
    try {
      await request(`/api/cases/${selectedCaseId}/comments`, {
        method: 'POST',
        body: JSON.stringify({ comment: commentText })
      });
      setCommentText('');
      fetchCaseDetails(selectedCaseId);
    } catch (e) {
      console.error(e);
    }
  };

  return (
    <div className="page-container" style={{ padding: '24px 32px' }}>
      {/* Header */}
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 32 }}>
        <div>
          <h1 style={{ fontSize: '2rem', fontWeight: 700, margin: 0, fontFamily: 'var(--font-display)', color: 'var(--text-primary)' }}>
            Case Investigations
          </h1>
          <p style={{ margin: '8px 0 0 0', color: 'var(--text-faint)', fontSize: '0.9rem' }}>
            Escalate incidents to full cases, track investigation milestones, assign analysts, and collect forensic notes.
          </p>
        </div>
        <div style={{ display: 'flex', gap: 12 }}>
          <button className="btn btn-ghost" onClick={() => setShowCreateForm(!showCreateForm)}>
            <Plus size={16} style={{ marginRight: 8 }} />
            New Case
          </button>
          <button className="btn btn-ghost" onClick={fetchCases}>
            <RefreshCw size={16} />
          </button>
        </div>
      </div>

      {/* Create Case Modal Form Overlay */}
      {showCreateForm && (
        <div className="panel" style={{ background: 'rgba(255, 255, 255, 0.02)', border: '1px solid var(--border-color)', borderRadius: 12, padding: 24, marginBottom: 24 }}>
          <h2 style={{ fontSize: '1.1rem', fontWeight: 600, margin: '0 0 16px 0', color: 'var(--text-primary)' }}>
            Escalate Incident to New Case
          </h2>
          <form onSubmit={handleCreateCase} style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
            <input
              type="text" placeholder="Case Title" required
              value={newCase.title}
              onChange={(e) => setNewCase({ ...newCase, title: e.target.value })}
              style={{ width: '100%', background: 'rgba(255, 255, 255, 0.02)', border: '1px solid var(--border-color)', borderRadius: 6, padding: '8px 12px', color: 'var(--text-primary)', fontSize: '0.85rem' }}
            />
            <textarea
              placeholder="Detailed investigation description..." rows={3}
              value={newCase.description}
              onChange={(e) => setNewCase({ ...newCase, description: e.target.value })}
              style={{ width: '100%', background: 'rgba(255, 255, 255, 0.02)', border: '1px solid var(--border-color)', borderRadius: 6, padding: '8px 12px', color: 'var(--text-primary)', fontSize: '0.85rem' }}
            />
            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 8 }}>
              <select
                value={newCase.severity}
                onChange={(e) => setNewCase({ ...newCase, severity: e.target.value })}
                style={{ background: 'rgba(255, 255, 255, 0.02)', border: '1px solid var(--border-color)', borderRadius: 6, padding: '8px 12px', color: 'var(--text-primary)', fontSize: '0.85rem' }}
              >
                <option value="Low">Low Severity</option>
                <option value="Medium">Medium Severity</option>
                <option value="High">High Severity</option>
                <option value="Critical">Critical Severity</option>
              </select>
              <input
                type="text" placeholder="Assigned Analyst (e.g. analyst@trustflow.com)"
                value={newCase.assigned_to}
                onChange={(e) => setNewCase({ ...newCase, assigned_to: e.target.value })}
                style={{ background: 'rgba(255, 255, 255, 0.02)', border: '1px solid var(--border-color)', borderRadius: 6, padding: '8px 12px', color: 'var(--text-primary)', fontSize: '0.85rem' }}
              />
            </div>
            <div style={{ display: 'flex', gap: 8, justifyContent: 'flex-end', marginTop: 8 }}>
              <button className="btn btn-ghost" type="button" onClick={() => setShowCreateForm(false)}>Cancel</button>
              <button className="btn btn-primary" type="submit">Create Case</button>
            </div>
          </form>
        </div>
      )}

      {/* Split Layout */}
      <div style={{ display: 'grid', gridTemplateColumns: '1.2fr 2fr', gap: 24 }}>
        {/* Case List panel */}
        <div className="panel" style={{ background: 'rgba(255, 255, 255, 0.01)', border: '1px solid var(--border-color)', borderRadius: 12, padding: 24 }}>
          <h2 style={{ fontSize: '1.2rem', fontWeight: 600, margin: '0 0 20px 0', color: 'var(--text-primary)' }}>
            Open Investigations
          </h2>
          {loading ? (
            <div>Loading cases...</div>
          ) : cases.length === 0 ? (
            <div style={{ textAlign: 'center', padding: 40, color: 'var(--text-faint)' }}>
              No cases cataloged. Click "New Case" above to start an investigation.
            </div>
          ) : (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
              {cases.map((c) => (
                <div
                  key={c.id}
                  onClick={() => setSelectedCaseId(c.id)}
                  style={{
                    background: selectedCaseId === c.id ? 'rgba(74, 93, 79, 0.05)' : 'rgba(255, 255, 255, 0.01)',
                    border: selectedCaseId === c.id ? '1px solid var(--accent)' : '1px solid var(--border-color)',
                    borderRadius: 8, padding: 16, cursor: 'pointer',
                    transition: 'all 0.2s ease'
                  }}
                >
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 6 }}>
                    <span style={{ fontSize: '0.75rem', fontWeight: 600, color: 'var(--text-faint)' }}>
                      CASE #{c.id}
                    </span>
                    <span style={{
                      fontSize: '0.7rem',
                      background: c.severity === 'Critical' ? 'rgba(235,94,85,0.1)' : 'rgba(255,255,255,0.03)',
                      color: c.severity === 'Critical' ? '#ff6b6b' : 'var(--text-faint)',
                      padding: '2px 6px', borderRadius: 4, fontWeight: 600
                    }}>
                      {c.severity}
                    </span>
                  </div>
                  <div style={{ fontWeight: 600, color: 'var(--text-primary)', fontSize: '0.9rem', marginBottom: 8 }}>
                    {c.title}
                  </div>
                  <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '0.75rem', color: 'var(--text-faint)' }}>
                    <span>Status: <strong style={{ color: 'var(--text-primary)' }}>{c.status}</strong></span>
                    <span>Analyst: <strong>{c.assigned_to}</strong></span>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>

        {/* Selected Case Detail and Forensic Comments Timeline */}
        <div className="panel" style={{ background: 'rgba(255, 255, 255, 0.01)', border: '1px solid var(--border-color)', borderRadius: 12, padding: 24 }}>
          {!caseDetails ? (
            <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', justifyContent: 'center', padding: '100px 0', color: 'var(--text-faint)', gap: 12 }}>
              <Briefcase size={32} style={{ opacity: 0.3 }} />
              Select an investigation case to view audit log and forensic comments.
            </div>
          ) : (
            <div>
              {/* Header */}
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', borderBottom: '1px solid var(--border-color)', paddingBottom: 16, marginBottom: 20 }}>
                <div>
                  <div style={{ fontSize: '0.8rem', color: 'var(--text-faint)', fontWeight: 600 }}>CASE #{caseDetails.case.id}</div>
                  <h2 style={{ fontSize: '1.3rem', fontWeight: 600, color: 'var(--text-primary)', margin: '4px 0 0 0' }}>
                    {caseDetails.case.title}
                  </h2>
                </div>
                <div style={{ display: 'flex', gap: 8 }}>
                  <select
                    value={caseDetails.case.status}
                    onChange={(e) => handleUpdateStatus(e.target.value)}
                    style={{ background: 'rgba(255,255,255,0.03)', border: '1px solid var(--border-color)', borderRadius: 6, padding: '4px 8px', color: 'var(--text-primary)', fontSize: '0.8rem' }}
                  >
                    <option value="Open">Open</option>
                    <option value="Investigating">Investigating</option>
                    <option value="Contained">Contained</option>
                    <option value="Resolved">Resolved</option>
                    <option value="Closed">Closed</option>
                  </select>
                </div>
              </div>

              {/* Description */}
              <div style={{ background: 'rgba(255,255,255,0.01)', border: '1px solid var(--border-color)', borderRadius: 8, padding: 16, marginBottom: 24 }}>
                <div style={{ fontSize: '0.75rem', color: 'var(--text-faint)', fontWeight: 600, textTransform: 'uppercase', marginBottom: 6 }}>
                  Investigation Summary
                </div>
                <p style={{ margin: 0, fontSize: '0.88rem', color: 'var(--text-primary)', lineHeight: 1.5 }}>
                  {caseDetails.case.description || 'No description provided.'}
                </p>
              </div>

              {/* Assignment details */}
              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 16, marginBottom: 24, fontSize: '0.8rem' }}>
                <div>
                  <span style={{ color: 'var(--text-faint)' }}>Assigned Analyst: </span>
                  <input
                    type="text"
                    value={caseDetails.case.assigned_to}
                    onChange={(e) => handleUpdateAssignment(e.target.value)}
                    style={{ display: 'inline-block', border: 'none', background: 'transparent', color: 'var(--text-primary)', borderBottom: '1px dotted var(--border-color)', padding: 0, fontWeight: 600, width: '130px' }}
                  />
                </div>
                <div style={{ display: 'flex', alignItems: 'center', gap: 6, color: 'var(--text-faint)' }}>
                  <Calendar size={14} />
                  <span>Escalated at: <strong>{new Date(caseDetails.case.created_at).toLocaleDateString()}</strong></span>
                </div>
              </div>

              {/* Comments Timeline */}
              <div style={{ borderTop: '1px solid var(--border-color)', paddingTop: 20 }}>
                <h3 style={{ fontSize: '1rem', fontWeight: 600, margin: '0 0 16px 0', color: 'var(--text-primary)', display: 'flex', alignItems: 'center', gap: 8 }}>
                  <MessageSquare size={16} style={{ color: 'var(--accent)' }} />
                  Forensic Activity Log
                </h3>

                {caseDetails.comments.length === 0 ? (
                  <div style={{ color: 'var(--text-faint)', fontSize: '0.8rem', padding: '12px 0' }}>
                    No comments or audits logged yet for this case.
                  </div>
                ) : (
                  <div style={{ display: 'flex', flexDirection: 'column', gap: 12, marginBottom: 24 }}>
                    {caseDetails.comments.map((cm, idx) => (
                      <div key={idx} style={{
                        background: 'rgba(255, 255, 255, 0.01)', border: '1px solid var(--border-color)',
                        borderRadius: 6, padding: '10px 14px'
                      }}>
                        <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '0.72rem', color: 'var(--text-faint)', marginBottom: 4 }}>
                          <span style={{ fontWeight: 600, color: 'var(--text-primary)' }}>{cm.user}</span>
                          <span>{new Date(cm.created_at).toLocaleString()}</span>
                        </div>
                        <p style={{ margin: 0, fontSize: '0.82rem', color: 'var(--text-primary)' }}>{cm.comment}</p>
                      </div>
                    ))}
                  </div>
                )}

                {/* Add Comment Input */}
                <form onSubmit={handleAddComment} style={{ display: 'flex', gap: 8 }}>
                  <input
                    type="text" placeholder="Add forensic note or audit comment..." required
                    value={commentText}
                    onChange={(e) => setCommentText(e.target.value)}
                    style={{ flex: 1, background: 'rgba(255, 255, 255, 0.02)', border: '1px solid var(--border-color)', borderRadius: 6, padding: '8px 12px', color: 'var(--text-primary)', fontSize: '0.85rem' }}
                  />
                  <button className="btn btn-ghost" type="submit" style={{ padding: '8px 12px' }}>
                    <Send size={14} />
                  </button>
                </form>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
