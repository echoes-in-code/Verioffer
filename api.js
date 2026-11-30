const TOKEN_KEY = 'verioffer_token';

export function getStoredToken() {
    return localStorage.getItem(TOKEN_KEY);
}

export function setStoredToken(token) {
    if (token) localStorage.setItem(TOKEN_KEY, token);
    else localStorage.removeItem(TOKEN_KEY);
}

async function request(url, options = {}) {
    const token = getStoredToken();
    const headers = { ...(options.headers || {}) };
    if (token) headers.Authorization = `Bearer ${token}`;
    if (!(options.body instanceof FormData) && !headers['Content-Type'] && options.body) {
        headers['Content-Type'] = 'application/json';
    }

    const res = await fetch(url, { ...options, headers });
    const contentType = res.headers.get('content-type') || '';
    if (contentType.includes('application/pdf')) {
        if (!res.ok) throw new Error('Failed to download PDF');
        return res.blob();
    }
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
        throw new Error(data.error || `Request failed (${res.status})`);
    }
    return data;
}

export const api = {
    health: () => request('/api/health'),
    demoLogin: (email) =>
        request('/api/auth/demo-login', { method: 'POST', body: JSON.stringify({ email }) }),
    login: (email, password) =>
        request('/api/auth/login', { method: 'POST', body: JSON.stringify({ email, password }) }),
    register: (payload) =>
        request('/api/auth/register', { method: 'POST', body: JSON.stringify(payload) }),
    me: () => request('/api/auth/me'),
    companies: () => request('/api/companies'),
    stats: () => request('/api/dashboard/stats'),

    offers: () => request('/api/offers'),
    issueOffer: (payload) =>
        request('/api/offers/issue', { method: 'POST', body: JSON.stringify(payload) }),
    uploadOffer: (formData) =>
        request('/api/offers/upload', { method: 'POST', body: formData }),
    verifyCode: (verificationCode) =>
        request('/api/offers/verify-code', {
            method: 'POST',
            body: JSON.stringify({ verificationCode }),
        }),
    updateLifecycle: (id, status) =>
        request(`/api/offers/${id}/lifecycle`, {
            method: 'PATCH',
            body: JSON.stringify({ status }),
        }),
    downloadOfferPdf: async (id, filename) => {
        const blob = await request(`/api/offers/${id}/pdf`);
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = filename || 'verioffer_signed.pdf';
        document.body.appendChild(a);
        a.click();
        a.remove();
        URL.revokeObjectURL(url);
    },

    consents: () => request('/api/consents'),
    createConsent: (payload) =>
        request('/api/consents', { method: 'POST', body: JSON.stringify(payload) }),
    revokeConsent: (id) =>
        request(`/api/consents/${id}/revoke`, { method: 'POST' }),
    redeemConsent: (shareToken) =>
        request('/api/consents/redeem', {
            method: 'POST',
            body: JSON.stringify({ shareToken }),
        }),

    fraudReports: () => request('/api/fraud-reports'),
    submitFraudReport: (formData) =>
        request('/api/fraud-reports', { method: 'POST', body: formData }),
    reviewFraudReport: (id, payload) =>
        request(`/api/fraud-reports/${id}/review`, {
            method: 'POST',
            body: JSON.stringify(payload),
        }),
    disputeFraudReport: (id, responseText) =>
        request(`/api/fraud-reports/${id}/dispute`, {
            method: 'POST',
            body: JSON.stringify({ responseText }),
        }),

    blacklist: (q = '') =>
        request(`/api/blacklist${q ? `?q=${encodeURIComponent(q)}` : ''}`),
    appealBlacklist: (id, appealNotes) =>
        request(`/api/blacklist/${id}/appeal`, {
            method: 'POST',
            body: JSON.stringify({ appealNotes }),
        }),
    resolveBlacklistAppeal: (id, outcome, notes) =>
        request(`/api/blacklist/${id}/resolve-appeal`, {
            method: 'POST',
            body: JSON.stringify({ outcome, notes }),
        }),

    auditLedger: () => request('/api/audit-ledger'),
};

