const API_BASE = import.meta.env.VITE_API_BASE_URL || '';
const TOKEN_KEY = 'ai_sentinel_token';
const REFRESH_KEY = 'ai_sentinel_refresh_token';

export function getToken() {
  return localStorage.getItem(TOKEN_KEY) || sessionStorage.getItem(TOKEN_KEY);
}

export function getRefreshToken() {
  return localStorage.getItem(REFRESH_KEY) || sessionStorage.getItem(REFRESH_KEY);
}

export function setTokens(accessToken, refreshToken, remember = true) {
  localStorage.removeItem(TOKEN_KEY);
  sessionStorage.removeItem(TOKEN_KEY);
  localStorage.removeItem(REFRESH_KEY);
  sessionStorage.removeItem(REFRESH_KEY);
  const store = remember ? localStorage : sessionStorage;
  if (accessToken) store.setItem(TOKEN_KEY, accessToken);
  if (refreshToken) store.setItem(REFRESH_KEY, refreshToken);
}

export function clearTokens() {
  setTokens(null, null, true);
}

let refreshPromise = null;

async function attemptTokenRefresh() {
  const rt = getRefreshToken();
  if (!rt) return false;
  if (!refreshPromise) {
    refreshPromise = (async () => {
      try {
        const res = await fetch(`${API_BASE}/api/auth/refresh`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ refresh_token: rt }),
        });
        if (!res.ok) return false;
        const data = await res.json();
        const remember = Boolean(localStorage.getItem(REFRESH_KEY));
        setTokens(data.access_token, data.refresh_token, remember);
        return true;
      } catch {
        return false;
      } finally {
        refreshPromise = null;
      }
    })();
  }
  return refreshPromise;
}

async function request(path, options = {}, _retried = false) {
  const token = getToken();
  const headers = { ...(options.headers || {}) };
  if (token) headers['Authorization'] = `Bearer ${token}`;
  if (!(options.body instanceof FormData) && options.body && !headers['Content-Type']) {
    headers['Content-Type'] = 'application/json';
  }

  const res = await fetch(`${API_BASE}${path}`, { ...options, headers });

  if (
    res.status === 401 &&
    !_retried &&
    !path.includes('/api/auth/login') &&
    !path.includes('/api/auth/register') &&
    !path.includes('/api/auth/refresh')
  ) {
    const refreshed = await attemptTokenRefresh();
    if (refreshed) {
      return request(path, options, true);
    }
    clearTokens();
    window.dispatchEvent(new CustomEvent('sentinel:unauthorized'));
  }

  if (!res.ok) {
    let errMsg = `Request failed (${res.status})`;
    try {
      const data = await res.json();
      if (data?.detail) {
        errMsg = Array.isArray(data.detail)
          ? data.detail.map((d) => d.msg).join(', ')
          : data.detail;
      }
    } catch {
      // non-json error
    }
    throw new Error(errMsg);
  }

  const ct = res.headers.get('content-type') || '';
  return ct.includes('application/json') ? res.json() : res;
}

async function downloadFile(path, fallbackFilename, _retried = false) {
  const token = getToken();
  const res = await fetch(`${API_BASE}${path}`, {
    headers: token ? { Authorization: `Bearer ${token}` } : {},
  });
  if (res.status === 401 && !_retried) {
    const refreshed = await attemptTokenRefresh();
    if (refreshed) {
      return downloadFile(path, fallbackFilename, true);
    }
    clearTokens();
    window.dispatchEvent(new CustomEvent('sentinel:unauthorized'));
  }
  if (!res.ok) {
    let errMsg = `Download failed (${res.status})`;
    try {
      const data = await res.json();
      if (data?.detail) errMsg = data.detail;
    } catch {
      // ignore
    }
    throw new Error(errMsg);
  }
  const blob = await res.blob();
  const disp = res.headers.get('content-disposition') || '';
  const match = disp.match(/filename="([^"]+)"/);
  const filename = match ? match[1] : fallbackFilename;
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
  return filename;
}

export const api = {
  // Auth & Sessions
  login: (username, password) =>
    request('/api/auth/login', { method: 'POST', body: JSON.stringify({ username, password }) }),
  register: (payload) =>
    request('/api/auth/register', { method: 'POST', body: JSON.stringify(payload) }),
  me: () => request('/api/auth/me'),
  logout: () => request('/api/auth/logout', { method: 'POST' }),
  logoutAll: () => request('/api/auth/logout-all', { method: 'POST' }),
  getSessions: () => request('/api/auth/sessions'),
  revokeSession: (id) => request(`/api/auth/sessions/${id}`, { method: 'DELETE' }),
  changePassword: (current_password, new_password) =>
    request('/api/auth/change-password', {
      method: 'POST',
      body: JSON.stringify({ current_password, new_password }),
    }),

  // Admin RBAC, Audit & Database Diagnostics
  getAuthConfig: () => request('/api/auth/config'),
  getUsers: () => request('/api/auth/users'),
  createUserAdmin: (payload) =>
    request('/api/auth/users', { method: 'POST', body: JSON.stringify(payload) }),
  updateUserAdmin: (id, payload) =>
    request(`/api/auth/users/${id}`, { method: 'PATCH', body: JSON.stringify(payload) }),
  getAuditLogs: (limit = 40) => request(`/api/auth/audit-logs?limit=${limit}`),
  getWsTicket: () => request('/api/auth/ws-ticket', { method: 'POST' }),
  getDbStatus: () => request('/api/admin/db/status'),
  pruneDatabase: () => request('/api/admin/db/prune', { method: 'POST' }),

  // Dashboard
  getDashboardStats: (window = 'all') => request(`/api/dashboard/stats?window=${window}`),
  getDashboardTraffic: (window = '24h') => request(`/api/dashboard/traffic?window=${window}`),

  // Detection & CSV
  uploadCsv: (file) => {
    const fd = new FormData();
    fd.append('file', file);
    return request('/api/detection/upload', { method: 'POST', body: fd });
  },
  predictBatch: (batch_id, save_to_db = true) =>
    request('/api/detection/predict', {
      method: 'POST',
      body: JSON.stringify({ batch_id, save_to_db }),
    }),
  getDetectionHistory: (limit = 40) => request(`/api/detection/history?limit=${limit}`),

  // AI Models
  getDatasets: () => request('/api/model/datasets'),
  getModelMetrics: () => request('/api/model/metrics'),
  getModelHistory: () => request('/api/model/metrics/history'),
  getTrainingStatus: () => request('/api/model/training-status'),
  trainModel: (payload) =>
    request('/api/model/train', { method: 'POST', body: JSON.stringify(payload) }),
  activateModel: (id) => request(`/api/model/${id}/activate`, { method: 'POST' }),
  deleteModel: (id) => request(`/api/model/${id}`, { method: 'DELETE' }),

  // Monitoring
  getMonitoringInterfaces: () => request('/api/monitoring/interfaces'),
  getMonitoringStatus: () => request('/api/monitoring/status'),
  getMonitoringEvents: (limit = 50) => request(`/api/monitoring/events?limit=${limit}`),
  startMonitoring: (payload) =>
    request('/api/monitoring/start', { method: 'POST', body: JSON.stringify(payload) }),
  stopMonitoring: () => request('/api/monitoring/stop', { method: 'POST' }),

  // Threats
  getThreats: (params = {}) => {
    const qs = new URLSearchParams();
    Object.entries(params).forEach(([k, v]) => {
      if (v !== undefined && v !== null && v !== '' && v !== 'All') qs.set(k, String(v));
    });
    return request(`/api/threats?${qs.toString()}`);
  },
  getThreatById: (id) => request(`/api/threats/${id}`),
  updateThreatStatus: (id, status, note) =>
    request(`/api/threats/${id}/status`, {
      method: 'PATCH',
      body: JSON.stringify({ status, note }),
    }),
  addThreatNote: (id, content) =>
    request(`/api/threats/${id}/notes`, {
      method: 'POST',
      body: JSON.stringify({ content }),
    }),

  // Notifications
  getNotifications: (unreadOnly = false) =>
    request(`/api/notifications?unread_only=${unreadOnly}`),
  markNotificationRead: (id) => request(`/api/notifications/${id}/read`, { method: 'PATCH' }),
  markAllNotificationsRead: () => request('/api/notifications/read-all', { method: 'POST' }),

  // Reports
  listReports: () => request('/api/reports'),
  getReportSummary: (period = 'weekly') => request(`/api/reports/summary?period=${period}`),
  exportReport: (format = 'csv', period = 'weekly') =>
    downloadFile(
      `/api/reports/export?format=${format}&period=${period}`,
      `ai_sentinel_${period}.${format}`
    ),
  downloadSavedReport: (id, filename) =>
    downloadFile(`/api/reports/${id}/download`, filename || `report_${id}`),
  deleteReport: (id) => request(`/api/reports/${id}`, { method: 'DELETE' }),

  // Settings
  getSettings: () => request('/api/settings'),
  updateSettings: (payload) =>
    request('/api/settings', { method: 'PUT', body: JSON.stringify(payload) }),
};
