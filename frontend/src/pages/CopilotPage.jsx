import { useState } from 'react';
import { Bot, User, Send, ShieldAlert, Sparkles, RefreshCw } from 'lucide-react';
import { request } from '../api/client';

export default function CopilotPage() {
  const [messages, setMessages] = useState([
    {
      role: 'copilot',
      content: "Hello! I am your AI Security Copilot. You can ask me to search and explain incidents, summarize risk states, evaluate assets, or suggest remediation workflows.\n\n*Try asking: 'What happened last night?' or 'Summarize today's incidents.'*"
    }
  ]);
  const [input, setInput] = useState('');
  const [loading, setLoading] = useState(false);

  const handleSend = async (e) => {
    e.preventDefault();
    if (!input.trim() || loading) return;

    const userText = input;
    setInput('');
    setMessages(prev => [...prev, { role: 'user', content: userText }]);
    setLoading(true);

    try {
      const data = await request('/api/copilot/chat', {
        method: 'POST',
        body: JSON.stringify({ message: userText })
      });
      
      if (data?.response) {
        setMessages(prev => [...prev, { role: 'copilot', content: data.response }]);
      } else {
        setMessages(prev => [...prev, { role: 'copilot', content: "Failed to fetch response from Copilot." }]);
      }
    } catch (err) {
      setMessages(prev => [...prev, { role: 'copilot', content: "Error connecting to AI Security Copilot backend. Ensure API keys are active." }]);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="page-container" style={{ padding: '24px 32px', height: 'calc(100vh - 80px)', display: 'flex', flexDirection: 'column' }}>
      {/* Header */}
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 20 }}>
        <div>
          <h1 style={{ fontSize: '2rem', fontWeight: 700, margin: 0, fontFamily: 'var(--font-display)', color: 'var(--text-primary)', display: 'flex', alignItems: 'center', gap: 12 }}>
            Security Copilot
            <Sparkles size={24} style={{ color: 'var(--accent)' }} />
          </h1>
          <p style={{ margin: '8px 0 0 0', color: 'var(--text-faint)', fontSize: '0.9rem' }}>
            Interact with TrustFlow's threat telemetry and incident DB using natural language.
          </p>
        </div>
      </div>

      {/* Chat Window Panel */}
      <div className="panel" style={{
        flex: 1,
        background: 'rgba(255, 255, 255, 0.01)',
        border: '1px solid var(--border-color)',
        borderRadius: 12,
        padding: 24,
        display: 'flex',
        flexDirection: 'column',
        gap: 16,
        overflow: 'hidden'
      }}>
        {/* Messages Body */}
        <div style={{
          flex: 1,
          overflowY: 'auto',
          display: 'flex',
          flexDirection: 'column',
          gap: 20,
          paddingRight: 8
        }}>
          {messages.map((m, idx) => (
            <div key={idx} style={{
              display: 'flex',
              gap: 16,
              alignItems: 'flex-start',
              alignSelf: m.role === 'user' ? 'flex-end' : 'flex-start',
              maxWidth: '85%'
            }}>
              {m.role === 'copilot' && (
                <div style={{
                  background: 'rgba(74, 93, 79, 0.1)',
                  color: 'var(--accent)',
                  padding: 8,
                  borderRadius: 8,
                  border: '1px solid var(--border-color)',
                  flexShrink: 0
                }}>
                  <Bot size={20} />
                </div>
              )}

              <div style={{
                background: m.role === 'user' ? 'rgba(74, 93, 79, 0.05)' : 'rgba(255, 255, 255, 0.02)',
                border: m.role === 'user' ? '1px solid var(--accent)' : '1px solid var(--border-color)',
                borderRadius: 12,
                padding: '12px 18px',
                color: 'var(--text-primary)',
                fontSize: '0.88rem',
                lineHeight: 1.5,
                whiteSpace: 'pre-wrap',
                fontFamily: m.role === 'copilot' ? 'inherit' : 'var(--font-mono)'
              }}>
                {m.content}
              </div>

              {m.role === 'user' && (
                <div style={{
                  background: 'rgba(255, 255, 255, 0.03)',
                  color: 'var(--text-primary)',
                  padding: 8,
                  borderRadius: 8,
                  border: '1px solid var(--border-color)',
                  flexShrink: 0
                }}>
                  <User size={20} />
                </div>
              )}
            </div>
          ))}

          {loading && (
            <div style={{ display: 'flex', gap: 16, alignItems: 'center', color: 'var(--text-faint)', fontSize: '0.85rem' }}>
              <div style={{ background: 'rgba(74, 93, 79, 0.1)', padding: 8, borderRadius: 8 }}>
                <Bot size={20} className="spin" />
              </div>
              <span>Copilot is parsing telemetry...</span>
            </div>
          )}
        </div>

        {/* Input Bar */}
        <form onSubmit={handleSend} style={{
          display: 'flex',
          gap: 12,
          borderTop: '1px solid var(--border-color)',
          paddingTop: 16
        }}>
          <input
            type="text"
            required
            value={input}
            onChange={(e) => setInput(e.target.value)}
            placeholder="Query (e.g. 'Show all critical assets and their vulnerabilities' or 'What happened yesterday?')"
            style={{
              flex: 1,
              background: 'rgba(255, 255, 255, 0.02)',
              border: '1px solid var(--border-color)',
              borderRadius: 8,
              padding: '12px 16px',
              color: 'var(--text-primary)',
              fontSize: '0.9rem',
              outline: 'none'
            }}
          />
          <button className="btn btn-primary" type="submit" disabled={loading} style={{ padding: '0 20px', display: 'flex', alignItems: 'center', gap: 8 }}>
            <Send size={16} />
            Ask
          </button>
        </form>
      </div>
    </div>
  );
}
