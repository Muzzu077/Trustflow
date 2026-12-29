import axios from 'axios';

// API origin resolution order (first non-empty wins):
//   1. window.__APP_CONFIG__.API_URL  — runtime injection (override)
//   2. VITE_API_URL                    — build-time env (when actually wired)
//   3. derived from window.location    — production fallback that doesn't rely
//      on Dokploy passing build args:  trustflow.* → trustflowapi.*
//   4. relative '/api'                 — local dev / vite proxy
const resolveApiOrigin = () => {
  if (typeof window !== 'undefined') {
    const injected = window.__APP_CONFIG__?.API_URL;
    if (injected) return String(injected).replace(/\/$/, '');
  }
  const buildEnv = import.meta.env.VITE_API_URL;
  // Treat the Dockerfile default as "not configured" so we fall through
  // to the runtime derivation in production.
  if (buildEnv && !/^https?:\/\/localhost(:|\/|$)/.test(buildEnv)) {
    return buildEnv.replace(/\/$/, '');
  }
  if (typeof window !== 'undefined' && window.location?.hostname) {
    const { protocol, hostname } = window.location;
    // trustflow.welocalhost.com  →  trustflowapi.welocalhost.com
    if (hostname.startsWith('trustflow.')) {
      return `${protocol}//trustflowapi.${hostname.slice('trustflow.'.length)}`;
    }
    if (hostname === 'trustflow.welocalhost.com') {
      return `${protocol}//trustflowapi.welocalhost.com`;
    }
  }
  return '';
};

const API_ORIGIN = resolveApiOrigin();
const BASE = `${API_ORIGIN}/api/v1`;

export const apiBase = API_ORIGIN;
export const api = axios.create({ baseURL: BASE });

// ─── JWT Interceptors ────────────────────────────────────────────────────────

api.interceptors.request.use((config) => {
  const tokens = localStorage.getItem('tp_tokens');
  if (tokens) {
    try {
      const { access_token } = JSON.parse(tokens);
      if (access_token) {
        config.headers.Authorization = `Bearer ${access_token}`;
      }
    } catch {}
  }
  return config;
});

api.interceptors.response.use(
  (response) => response,
  async (error) => {
    const originalRequest = error.config;
    if (error.response?.status === 401 && !originalRequest._retry) {
      originalRequest._retry = true;
      try {
        const tokens = JSON.parse(localStorage.getItem('tp_tokens') || '{}');
        if (tokens.refresh_token) {
          const res = await axios.post(`${BASE}/auth/refresh`, {
            refresh_token: tokens.refresh_token,
          });
          localStorage.setItem('tp_tokens', JSON.stringify(res.data));
          originalRequest.headers.Authorization = `Bearer ${res.data.access_token}`;
          return api(originalRequest);
        }
      } catch {
        localStorage.removeItem('tp_tokens');
        localStorage.removeItem('tp_user');
        window.location.href = '/login';
      }
    }
    // 403 with an admin-role detail means the user's role on the server is
    // out of sync with what the SPA cached at login. Nudge the app to re-read
    // the role from /auth/me so the sidebar and gate components update.
    if (error.response?.status === 403) {
      const detail = String(error.response?.data?.detail || '');
      if (/admin/i.test(detail) && typeof window !== 'undefined') {
        window.dispatchEvent(new CustomEvent('tp:role-may-have-changed'));
      }
    }
    return Promise.reject(error);
  }
);

// ─── Auth ────────────────────────────────────────────────────────────────────

export const authRegister = (email, password, display_name) =>
  api.post('/auth/register', { email, password, display_name }).then(r => r.data);

export const authLogin = (email, password) =>
  api.post('/auth/login', { email, password }).then(r => r.data);

export const authMe = () => api.get('/auth/me').then(r => r.data);

export const authLogout = (refresh_token) =>
  api.post('/auth/logout', { refresh_token }).then(r => r.data);

export const authForgotPassword = (email) =>
  api.post('/auth/forgot-password', { email }).then(r => r.data);

export const authResetPassword = (token, password) =>
  api.post('/auth/reset-password', { token, password }).then(r => r.data);

export const authMfaLogin = (mfa_token, code) =>
  api.post('/auth/login/mfa', { mfa_token, code }).then(r => r.data);

export const authMfaSetup = (password = '') =>
  api.post('/auth/mfa/setup', password ? { password } : {}).then(r => r.data);

export const authMfaVerify = (code) =>
  api.post('/auth/mfa/verify', { code }).then(r => r.data);

export const authMfaDisable = (password, code) =>
  api.post('/auth/mfa/disable', { password, code }).then(r => r.data);

export const fetchHealth = () =>
  axios.get(`${API_ORIGIN}/api/health`, { timeout: 5000 }).then(r => r.data);

export const fetchHealthReady = () =>
  axios.get(`${API_ORIGIN}/health/ready`, { timeout: 5000 }).then(r => r.data);


// ─── API Keys ────────────────────────────────────────────────────────────────

export const fetchApiKeys = () => api.get('/keys').then(r => r.data);
export const createApiKey = (name, applicationId = null) =>
  api.post('/keys', { name, application_id: applicationId }).then(r => r.data);
export const revokeApiKey = (id) => api.delete(`/keys/${id}`).then(r => r.data);

// ─── Applications ────────────────────────────────────────────────────────────

export const fetchApplications = () => api.get('/applications').then(r => r.data);
export const fetchApplication = (id) => api.get(`/applications/${id}`).then(r => r.data);
export const createApplication = (payload) => api.post('/applications', payload).then(r => r.data);
export const updateApplication = (id, payload) => api.patch(`/applications/${id}`, payload).then(r => r.data);
export const deleteApplication = (id) => api.delete(`/applications/${id}`).then(r => r.data);
export const fetchApplicationKeys = (id) => api.get(`/applications/${id}/keys`).then(r => r.data);
export const fetchApplicationStats = (id) => api.get(`/applications/${id}/stats`).then(r => r.data);

// ─── Admin ───────────────────────────────────────────────────────────────────

export const fetchAdminUsers = () => api.get('/admin/users').then(r => r.data);
export const setUserRole = (userId, role) => api.patch(`/admin/users/${userId}/role`, { role }).then(r => r.data);
export const deleteUser  = (userId) => api.delete(`/admin/users/${userId}`).then(r => r.data);

// ─── Notifications ───────────────────────────────────────────────────────────

export const fetchNotificationPrefs = () => api.get('/notifications/preferences').then(r => r.data);
export const updateNotificationPrefs = (payload) => api.put('/notifications/preferences', payload).then(r => r.data);
export const sendTestAlert = (channel) => api.post('/notifications/test', { channel }).then(r => r.data);
export const testSiemConnection = () => api.post('/notifications/siem/test').then(r => r.data);

// ─── Phase 2: Advanced ML ────────────────────────────────────────────────────

export const fetchEnsembleMetrics = () => api.get('/ml/ensemble').then(r => r.data);
export const trainEnsemble = () => api.post('/ml/ensemble/train').then(r => r.data);
export const fetchZeroDayClusters = () => api.get('/ml/zero-day').then(r => r.data);
export const fetchSequenceAnomaly = (topK = 10) => api.get('/ml/sequence-anomaly', { params: { top_k: topK } }).then(r => r.data);
export const trainSequenceModel = (epochs = 5) => api.post('/ml/sequence-anomaly/train', null, { params: { epochs } }).then(r => r.data);

// ─── Phase 3: Compliance ──────────────────────────────────────────────────────

export const fetchComplianceReport = (framework = 'soc2', days = 90) =>
  api.get('/compliance/report', { params: { framework, days } }).then(r => r.data);

// ─── Phase 3: Custom Playbooks ───────────────────────────────────────────────

export const fetchCustomPlaybooks = () => api.get('/playbooks/custom').then(r => r.data);
export const fetchCustomPlaybook  = (id) => api.get(`/playbooks/custom/${id}`).then(r => r.data);
export const createCustomPlaybook = (payload) => api.post('/playbooks/custom', payload).then(r => r.data);
export const updateCustomPlaybook = (id, payload) => api.patch(`/playbooks/custom/${id}`, payload).then(r => r.data);
export const deleteCustomPlaybook = (id) => api.delete(`/playbooks/custom/${id}`).then(r => r.data);
export const dryRunCustomPlaybook = (id, sample_event) =>
  api.post(`/playbooks/custom/${id}/dry-run`, { sample_event }).then(r => r.data);

// ─── Events ──────────────────────────────────────────────────────────────────

export const fetchEvents = (page = 1, limit = 50, minRisk = 0, filters = {}) =>
  api.get('/events', { params: { page, limit, min_risk: minRisk, ...filters } }).then(r => r.data);

// Stats
export const fetchStats = () => api.get('/stats').then(r => r.data);

// Incidents
export const fetchIncidents = (status = null) =>
  api.get('/incidents', { params: status ? { status } : {} }).then(r => r.data);

export const fetchIncident = (id) => api.get(`/incidents/${id}`).then(r => r.data);

export const updateIncidentStatus = (id, status, owner = 'Admin') =>
  api.patch(`/incidents/${id}`, { status, owner }).then(r => r.data);

// SOAR
export const triggerResponse = (incidentId, force = false) =>
  api.post(`/incidents/${incidentId}/trigger-response`, { force }).then(r => r.data);

export const fetchResponseLog = (limit = 50) =>
  api.get('/response/log', { params: { limit } }).then(r => r.data);

export const fetchBlockedIps = () => api.get('/response/blocked-ips').then(r => r.data);
export const fetchDisabledAccounts = () => api.get('/response/disabled-accounts').then(r => r.data);

// Attack Graph
export const fetchAttackGraph = () => api.get('/attack-graph').then(r => r.data);
export const fetchAttackChains = () => api.get('/attack-chains').then(r => r.data);

// ML
export const fetchMLMetrics = () => api.get('/ml-metrics').then(r => r.data);

// Threat Intel
export const fetchThreatIntel = (ip) => api.get('/threat-intel/check-ip', { params: { ip } }).then(r => r.data);
export const fetchGeoDistribution = () => api.get('/geo-distribution').then(r => r.data);

// MITRE ATT&CK
export const fetchMitreMapping = (attackType, action = '') =>
  api.get('/mitre/mapping', { params: { attack_type: attackType, action } }).then(r => r.data);
export const fetchMitreTechniques = () => api.get('/mitre/techniques').then(r => r.data);
export const fetchEventsWithMitre = (limit = 50, minRisk = 50) =>
  api.get('/events/mitre', { params: { limit, min_risk: minRisk } }).then(r => r.data);

// SHAP Explainability
export const fetchExplainability = () => api.get('/explainability').then(r => r.data);

// Threat Prediction
export const fetchPrediction = () => api.get('/prediction').then(r => r.data);

// Attack Timeline
export const fetchTimeline = (incidentId) => api.get(`/timeline/${incidentId}`).then(r => r.data);

// MTTD/MTTR Metrics
export const fetchMttdMttr = () => api.get('/metrics/mttd-mttr').then(r => r.data);

// Feedback Loop
export const submitFeedback = (incidentId, label, analyst = 'Admin') =>
  api.post(`/feedback/${incidentId}`, { label, analyst }).then(r => r.data);

export const fetchFeedbackStats = () => api.get('/feedback/stats').then(r => r.data);
export const fetchModelDrift = () => api.get('/model/drift').then(r => r.data);

// Closed-Loop Retraining
export const fetchRetrainStatus = () => api.get('/retrain/status').then(r => r.data);
export const triggerRetrain = () => api.post('/retrain').then(r => r.data);

// Uploads (authenticated multipart)
export const uploadLogsCsv = (file) => {
  const formData = new FormData();
  formData.append('file', file);
  return api.post('/upload-logs', formData).then(r => r.data);
};

export const importVulnerabilityScan = (file, scannerType) => {
  const formData = new FormData();
  formData.append('file', file);
  formData.append('scanner_type', scannerType);
  return api.post('/vulnerabilities/import', formData).then(r => r.data);
};

// Ingest Queue Health
export const fetchQueueStatus = () => api.get('/ingest/queue-status').then(r => r.data);

// Adversarial Testing
export const fetchAdversarialResults = () => api.get('/adversarial/results').then(r => r.data);
export const runAdversarialTests = () => api.post('/adversarial/run').then(r => r.data);

// SOAR Playbooks
export const fetchPlaybooks = () => api.get('/playbooks').then(r => r.data);
export const previewPlaybook = (attackType, riskScore = 80) =>
  api.get(`/playbooks/${attackType}`, { params: { risk_score: riskScore } }).then(r => r.data);
export const executePlaybook = (incidentId) =>
  api.post(`/playbooks/execute/${incidentId}`).then(r => r.data);

// OSINT Feeds
export const fetchOsintFeeds = () => api.get('/osint/feeds').then(r => r.data);
export const checkIpOsint = (ip) => api.get(`/osint/check/${ip}`).then(r => r.data);
export const fetchUrlhaus = () => api.get('/osint/urlhaus').then(r => r.data);

// ─── Attack Surface Management (ASM) ──────────────────────────────────────────
export const triggerAsmScan = (targetDomain) =>
  api.post('/attack-surface/scan', { target_domain: targetDomain }).then(r => r.data);

export const fetchAsmScans = () =>
  api.get('/attack-surface/scans').then(r => r.data);

export const fetchAsmScan = (scanId) =>
  api.get(`/attack-surface/scans/${scanId}`).then(r => r.data);

export const fetchAsmAssets = () =>
  api.get('/attack-surface/assets').then(r => r.data);

export const fetchAsmFindings = () =>
  api.get('/attack-surface/findings').then(r => r.data);

export const createAsmSchedule = (targetDomain, frequency) =>
  api.post('/attack-surface/schedule', { target_domain: targetDomain, frequency }).then(r => r.data);

export const fetchAsmSchedules = () =>
  api.get('/attack-surface/schedules').then(r => r.data);

export const deleteAsmSchedule = (scheduleId) =>
  api.delete(`/attack-surface/schedules/${scheduleId}`).then(r => r.data);

export const fetchSecurityTimeline = () =>
  api.get('/security-timeline').then(r => r.data);

export const request = (url, options = {}) => {
  const method = options.method || 'get';
  let data = undefined;
  if (options.body) {
    if (options.body instanceof FormData) {
      data = options.body;
    } else {
      try {
        data = JSON.parse(options.body);
      } catch {
        data = options.body;
      }
    }
  }
  let cleanUrl = url;
  if (url.startsWith('/api/')) {
    cleanUrl = url.slice('/api'.length);
  }
  return api({
    url: cleanUrl,
    method,
    data,
    params: options.params
  }).then(r => r.data);
};
