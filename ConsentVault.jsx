import React, { useEffect, useState } from 'react';
import {
    CheckCircle2,
    Copy,
    Eye,
    KeyRound,
    LockKeyhole,
    ShieldCheck,
    SlidersHorizontal,
    XCircle,
} from 'lucide-react';
import { api } from './api.js';
import { VerdictBadge } from './StatusBadges.jsx';

const FIELD_OPTIONS = [
    { key: 'totalComp', label: 'Total Compensation' },
    { key: 'baseSalary', label: 'Base Salary' },
    { key: 'annualBonus', label: 'Annual Bonus' },
    { key: 'signingBonus', label: 'Signing Bonus' },
    { key: 'equityAnnual', label: 'Annual Equity / RSU' },
    { key: 'roleTitle', label: 'Role Title' },
    { key: 'verificationBadge', label: 'Ed25519 Signature Proof' },
];

export default function ConsentVault({ user, offers, preselectedOffer, onClearPreselect }) {
    const [grants, setGrants] = useState([]);
    const [companies, setCompanies] = useState([]);
    const [loading, setLoading] = useState(true);

    // Create Consent form (Candidate)
    const [offerId, setOfferId] = useState('');
    const [recipientEmail, setRecipientEmail] = useState('marcus.vance@finledger.com');
    const [recipientCompanyId, setRecipientCompanyId] = useState('');
    const [disclosureMode, setDisclosureMode] = useState('EXACT');
    const [rangeThreshold, setRangeThreshold] = useState('250000');
    const [allowedFields, setAllowedFields] = useState([
        'totalComp',
        'baseSalary',
        'roleTitle',
        'verificationBadge',
    ]);
    const [maxViews, setMaxViews] = useState('5');
    const [expiresInHours, setExpiresInHours] = useState('168');
    const [purpose, setPurpose] = useState('Competitive compensation benchmarking & offer matching');
    const [createMsg, setCreateMsg] = useState('');
    const [createErr, setCreateErr] = useState('');

    // Redeem Consent token (HR / Company / Verifier)
    const [redeemToken, setRedeemToken] = useState('shr_maya_finledger_demo');
    const [redeemed, setRedeemed] = useState(null);
    const [redeemErr, setRedeemErr] = useState('');

    async function load() {
        setLoading(true);
        try {
            const [gData, cData] = await Promise.all([api.consents(), api.companies()]);
            setGrants(gData.grants);
            setCompanies(cData.companies.filter((c) => c.verified));
        } finally {
            setLoading(false);
        }
    }

    useEffect(() => {
        load();
    }, []);

    useEffect(() => {
        if (preselectedOffer) {
            setOfferId(preselectedOffer.id);
        } else if (!offerId && offers.length > 0) {
            const valid = offers.find((o) => o.verificationStatus !== 'FAKE_DETECTED');
            if (valid) setOfferId(valid.id);
        }
    }, [preselectedOffer, offers]);

    function toggleField(key) {
        setAllowedFields((prev) =>
            prev.includes(key) ? prev.filter((k) => k !== key) : [...prev, key]
        );
    }

    async function handleCreateConsent(e) {
        e.preventDefault();
        setCreateErr('');
        setCreateMsg('');
        try {
            const res = await api.createConsent({
                offerId,
                recipientEmail: recipientEmail || null,
                recipientCompanyId: recipientCompanyId || null,
                allowedFields,
                disclosureMode,
                rangeThreshold: disclosureMode === 'RANGE_PROOF' ? Number(rangeThreshold) : null,
                maxViews: Number(maxViews),
                expiresInHours: Number(expiresInHours),
                purpose,
            });
            setCreateMsg(`Share token created: ${res.grant.shareToken}`);
            setRedeemToken(res.grant.shareToken);
            if (onClearPreselect) onClearPreselect();
            await load();
        } catch (err) {
            setCreateErr(err.message);
        }
    }

    async function handleRevoke(id) {
        try {
            await api.revokeConsent(id);
            await load();
        } catch (err) {
            alert(err.message);
        }
    }

    async function handleRedeem(e) {
        e.preventDefault();
        setRedeemErr('');
        setRedeemed(null);
        try {
            const data = await api.redeemConsent(redeemToken);
            setRedeemed(data);
            await load();
        } catch (err) {
            setRedeemErr(err.message);
        }
    }

    const shareableOffers = offers.filter((o) => o.verificationStatus !== 'FAKE_DETECTED');

    return (
        <div className="space-y-6">
            <div>
                <h2 className="text-xl font-bold text-white flex items-center gap-2">
                    <LockKeyhole className="w-6 h-6 text-sky-400" />
                    Consent-Based Verified Compensation Vault
                </h2>
                <p className="text-xs text-slate-400 mt-1">
                    Candidates control exact vs. range-proof disclosure, recipient locks, expiration, view limits, and instant revocation with an immutable access log.
                </p>
            </div>

            <div className="grid lg:grid-cols-12 gap-6">
                {/* Left: Candidate Create Consent OR HR Redeem Token */}
                {user.role === 'CANDIDATE' ? (
                    <form
                        onSubmit={handleCreateConsent}
                        className="lg:col-span-5 rounded-2xl border border-slate-800 bg-slate-900/70 p-5 space-y-4"
                    >
                        <div className="flex items-center gap-2 text-sm font-semibold text-white">
                            <SlidersHorizontal className="w-4 h-4 text-sky-400" />
                            Grant Compensation Disclosure Consent
                        </div>

                        <div>
                            <label className="block text-xs text-slate-400 mb-1">Verified Offer</label>
                            <select
                                required
                                value={offerId}
                                onChange={(e) => setOfferId(e.target.value)}
                                className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-sm text-white"
                            >
                                {shareableOffers.map((o) => (
                                    <option key={o.id} value={o.id}>
                                        {o.companyName} — {o.roleTitle} ({o.verificationCode})
                                    </option>
                                ))}
                            </select>
                        </div>

                        <div className="grid sm:grid-cols-2 gap-3">
                            <div>
                                <label className="block text-xs text-slate-400 mb-1">Recipient HR Email (Optional)</label>
                                <input
                                    value={recipientEmail}
                                    onChange={(e) => setRecipientEmail(e.target.value)}
                                    placeholder="hr@company.com"
                                    className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-sm text-white"
                                />
                            </div>
                            <div>
                                <label className="block text-xs text-slate-400 mb-1">Lock to Verified Company</label>
                                <select
                                    value={recipientCompanyId}
                                    onChange={(e) => setRecipientCompanyId(e.target.value)}
                                    className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-sm text-white"
                                >
                                    <option value="">Any Token Holder / Email Match</option>
                                    {companies.map((c) => (
                                        <option key={c.id} value={c.id}>
                                            {c.name} ({c.domain})
                                        </option>
                                    ))}
                                </select>
                            </div>
                        </div>

                        <div>
                            <label className="block text-xs text-slate-400 mb-1.5">Disclosure Mode</label>
                            <div className="grid grid-cols-2 gap-2">
                                <button
                                    type="button"
                                    onClick={() => setDisclosureMode('EXACT')}
                                    className={`py-2 px-3 rounded-lg border text-xs font-medium cursor-pointer ${disclosureMode === 'EXACT'
                                        ? 'bg-sky-500/20 border-sky-500/50 text-sky-200'
                                        : 'bg-slate-950 border-slate-800 text-slate-400'
                                        }`}
                                >
                                    Exact Breakdown
                                </button>
                                <button
                                    type="button"
                                    onClick={() => setDisclosureMode('RANGE_PROOF')}
                                    className={`py-2 px-3 rounded-lg border text-xs font-medium cursor-pointer ${disclosureMode === 'RANGE_PROOF'
                                        ? 'bg-emerald-500/20 border-emerald-500/50 text-emerald-200'
                                        : 'bg-slate-950 border-slate-800 text-slate-400'
                                        }`}
                                >
                                    Privacy Range Proof
                                </button>
                            </div>
                        </div>

                        {disclosureMode === 'RANGE_PROOF' ? (
                            <div>
                                <label className="block text-xs text-slate-400 mb-1">
                                    Minimum Threshold Attestation ($ USD)
                                </label>
                                <input
                                    type="number"
                                    value={rangeThreshold}
                                    onChange={(e) => setRangeThreshold(e.target.value)}
                                    className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-sm text-white"
                                />
                                <p className="text-[11px] text-slate-500 mt-1">
                                    Proves total verified compensation meets or exceeds this threshold without disclosing exact salary.
                                </p>
                            </div>
                        ) : (
                            <div>
                                <label className="block text-xs text-slate-400 mb-1.5">Permitted Fields</label>
                                <div className="flex flex-wrap gap-1.5">
                                    {FIELD_OPTIONS.map((f) => {
                                        const active = allowedFields.includes(f.key);
                                        return (
                                            <button
                                                key={f.key}
                                                type="button"
                                                onClick={() => toggleField(f.key)}
                                                className={`px-2.5 py-1 rounded-md text-[11px] border cursor-pointer ${active
                                                    ? 'bg-sky-500/15 border-sky-500/40 text-sky-200'
                                                    : 'bg-slate-950 border-slate-800 text-slate-500'
                                                    }`}
                                            >
                                                {f.label}
                                            </button>
                                        );
                                    })}
                                </div>
                            </div>
                        )}

                        <div className="grid grid-cols-2 gap-3">
                            <div>
                                <label className="block text-xs text-slate-400 mb-1">Max Views</label>
                                <input
                                    type="number"
                                    min="1"
                                    max="50"
                                    value={maxViews}
                                    onChange={(e) => setMaxViews(e.target.value)}
                                    className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-sm text-white"
                                />
                            </div>
                            <div>
                                <label className="block text-xs text-slate-400 mb-1">Expiry (Hours)</label>
                                <input
                                    type="number"
                                    min="1"
                                    value={expiresInHours}
                                    onChange={(e) => setExpiresInHours(e.target.value)}
                                    className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-sm text-white"
                                />
                            </div>
                        </div>

                        <div>
                            <label className="block text-xs text-slate-400 mb-1">Sharing Purpose</label>
                            <input
                                value={purpose}
                                onChange={(e) => setPurpose(e.target.value)}
                                className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-sm text-white"
                            />
                        </div>

                        {createErr && (
                            <div className="p-2.5 rounded-lg bg-rose-500/10 border border-rose-500/30 text-xs text-rose-300">
                                {createErr}
                            </div>
                        )}
                        {createMsg && (
                            <div className="p-2.5 rounded-lg bg-emerald-500/10 border border-emerald-500/30 text-xs font-mono text-emerald-300">
                                {createMsg}
                            </div>
                        )}

                        <button
                            type="submit"
                            disabled={shareableOffers.length === 0}
                            className="w-full py-2.5 rounded-xl bg-sky-600 hover:bg-sky-500 text-white text-sm font-semibold cursor-pointer disabled:opacity-50"
                        >
                            Generate Consent Share Token
                        </button>
                    </form>
                ) : (
                    <div className="lg:col-span-5 rounded-2xl border border-slate-800 bg-slate-900/70 p-5 space-y-4">
                        <div className="flex items-center gap-2 text-sm font-semibold text-white">
                            <KeyRound className="w-4 h-4 text-emerald-400" />
                            Redeem Candidate Consent Share Token
                        </div>
                        <p className="text-xs text-slate-400">
                            Inspect verified compensation details explicitly authorized by a candidate. Every view is logged immutably.
                        </p>
                        <form onSubmit={handleRedeem} className="space-y-3">
                            <input
                                required
                                value={redeemToken}
                                onChange={(e) => setRedeemToken(e.target.value)}
                                placeholder="shr_..."
                                className="w-full px-3.5 py-2.5 rounded-xl bg-slate-950 border border-slate-800 text-sm font-mono text-white"
                            />
                            <button
                                type="submit"
                                className="w-full py-2.5 rounded-xl bg-emerald-600 hover:bg-emerald-500 text-white text-sm font-semibold cursor-pointer"
                            >
                                Verify & View Disclosed Compensation
                            </button>
                        </form>

                        {redeemErr && (
                            <div className="p-3 rounded-xl bg-rose-500/10 border border-rose-500/30 text-xs text-rose-300">
                                {redeemErr}
                            </div>
                        )}

                        {redeemed && (
                            <div className="rounded-xl bg-slate-950 border border-emerald-500/30 p-4 space-y-3 text-xs">
                                <div className="flex items-center justify-between">
                                    <VerdictBadge verdict={redeemed.disclosed.verificationStatus} />
                                    <span className="text-slate-400">Views remaining: {redeemed.remainingViews}</span>
                                </div>
                                <div className="space-y-1 text-slate-300">
                                    <div><span className="text-slate-500">Candidate:</span> {redeemed.disclosed.candidateName}</div>
                                    <div><span className="text-slate-500">Issuing Employer:</span> {redeemed.disclosed.issuingCompany} ({redeemed.disclosed.issuerDomain})</div>
                                    {redeemed.disclosed.roleTitle && (
                                        <div><span className="text-slate-500">Role:</span> {redeemed.disclosed.roleTitle}</div>
                                    )}
                                    <div><span className="text-slate-500">Ed25519 Signed:</span> {redeemed.disclosed.cryptographicallySigned ? 'Yes (Verified)' : 'External'}</div>
                                </div>
                                {redeemed.disclosed.rangeProof ? (
                                    <div className="p-3 rounded-lg bg-emerald-500/10 border border-emerald-500/30 space-y-1">
                                        <div className="font-semibold text-emerald-300">
                                            Range Proof Attestation: {redeemed.disclosed.rangeProof.meetsThreshold ? 'PASSES THRESHOLD' : 'BELOW THRESHOLD'}
                                        </div>
                                        <div className="text-slate-300">
                                            Threshold Checked: {redeemed.disclosed.rangeProof.currency}{' '}
                                            {Number(redeemed.disclosed.rangeProof.threshold).toLocaleString()}
                                        </div>
                                        <div className="text-slate-400">Verified Band: {redeemed.disclosed.rangeProof.verifiedBand}</div>
                                    </div>
                                ) : (
                                    <div className="grid grid-cols-2 gap-2 pt-2 border-t border-slate-800">
                                        {redeemed.disclosed.baseSalary !== undefined && (
                                            <div><span className="text-slate-500">Base:</span> ${Number(redeemed.disclosed.baseSalary).toLocaleString()}</div>
                                        )}
                                        {redeemed.disclosed.annualBonus !== undefined && (
                                            <div><span className="text-slate-500">Bonus:</span> ${Number(redeemed.disclosed.annualBonus).toLocaleString()}</div>
                                        )}
                                        {redeemed.disclosed.equityAnnual !== undefined && (
                                            <div><span className="text-slate-500">Equity/yr:</span> ${Number(redeemed.disclosed.equityAnnual).toLocaleString()}</div>
                                        )}
                                        {redeemed.disclosed.totalComp !== undefined && (
                                            <div className="font-bold text-emerald-300">
                                                Total: ${Number(redeemed.disclosed.totalComp).toLocaleString()}
                                            </div>
                                        )}
                                    </div>
                                )}
                            </div>
                        )}
                    </div>
                )}

                {/* Right: Active Grants & Access Audit History */}
                <div className="lg:col-span-7 space-y-4">
                    <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-5 space-y-4">
                        <div className="flex items-center justify-between">
                            <h3 className="text-sm font-semibold text-white flex items-center gap-2">
                                <ShieldCheck className="w-4 h-4 text-emerald-400" />
                                {user.role === 'CANDIDATE' ? 'My Issued Consent Grants & Access Logs' : 'Grants Shared With You'}
                            </h3>
                            <span className="text-xs text-slate-400">{grants.length} grant(s)</span>
                        </div>

                        {loading ? (
                            <div className="text-xs text-slate-400 py-6 text-center">Loading consent grants…</div>
                        ) : grants.length === 0 ? (
                            <div className="text-xs text-slate-500 py-8 text-center">No consent grants found.</div>
                        ) : (
                            <div className="space-y-3">
                                {grants.map((g) => {
                                    const isRevoked = Boolean(g.revokedAt);
                                    const isExpired = new Date(g.expiresAt).getTime() < Date.now();
                                    return (
                                        <div
                                            key={g.id}
                                            className="rounded-xl border border-slate-800 bg-slate-950 p-4 space-y-3"
                                        >
                                            <div className="flex flex-wrap items-start justify-between gap-2">
                                                <div>
                                                    <div className="text-sm font-semibold text-white">
                                                        {g.issuingCompanyName} · {g.roleTitle}
                                                    </div>
                                                    <div className="text-xs text-slate-400 mt-0.5">
                                                        {g.recipientEmail ? `Recipient: ${g.recipientEmail}` : 'Bearer Token Grant'}
                                                        {' · '}Mode: <span className="text-sky-300">{g.disclosureMode}</span>
                                                        {' · '}Views: {g.viewsUsed}/{g.maxViews}
                                                    </div>
                                                </div>

                                                <div className="flex items-center gap-2">
                                                    {isRevoked ? (
                                                        <span className="px-2 py-0.5 rounded text-[11px] bg-rose-500/15 text-rose-300 border border-rose-500/30 flex items-center gap-1">
                                                            <XCircle className="w-3 h-3" /> Revoked
                                                        </span>
                                                    ) : isExpired ? (
                                                        <span className="px-2 py-0.5 rounded text-[11px] bg-slate-800 text-slate-400">
                                                            Expired
                                                        </span>
                                                    ) : (
                                                        <span className="px-2 py-0.5 rounded text-[11px] bg-emerald-500/15 text-emerald-300 border border-emerald-500/30 flex items-center gap-1">
                                                            <CheckCircle2 className="w-3 h-3" /> Active
                                                        </span>
                                                    )}

                                                    {user.role === 'CANDIDATE' && !isRevoked && (
                                                        <button
                                                            type="button"
                                                            onClick={() => handleRevoke(g.id)}
                                                            className="px-2.5 py-1 rounded bg-rose-500/15 hover:bg-rose-500/25 text-rose-300 text-[11px] cursor-pointer"
                                                        >
                                                            Revoke
                                                        </button>
                                                    )}
                                                </div>
                                            </div>

                                            <div className="flex flex-wrap items-center justify-between gap-2 text-xs bg-slate-900 rounded-lg px-3 py-2 border border-slate-800">
                                                <span className="font-mono text-slate-300 truncate">{g.shareToken}</span>
                                                <div className="flex gap-2">
                                                    <button
                                                        type="button"
                                                        onClick={() => navigator.clipboard?.writeText(g.shareToken)}
                                                        className="text-slate-400 hover:text-white flex items-center gap-1 cursor-pointer"
                                                    >
                                                        <Copy className="w-3.5 h-3.5" /> Copy
                                                    </button>
                                                    {user.role !== 'CANDIDATE' && !isRevoked && (
                                                        <button
                                                            type="button"
                                                            onClick={() => setRedeemToken(g.shareToken)}
                                                            className="text-emerald-400 hover:text-emerald-300 cursor-pointer"
                                                        >
                                                            Load Token
                                                        </button>
                                                    )}
                                                </div>
                                            </div>

                                            {g.accessLogs.length > 0 && (
                                                <div className="space-y-1.5 pt-1">
                                                    <div className="text-[11px] font-semibold text-slate-400 flex items-center gap-1">
                                                        <Eye className="w-3.5 h-3.5" /> Access Audit Log
                                                    </div>
                                                    {g.accessLogs.map((log) => (
                                                        <div
                                                            key={log.id}
                                                            className="text-[11px] text-slate-400 flex flex-wrap justify-between gap-2 bg-slate-900/60 px-2.5 py-1.5 rounded"
                                                        >
                                                            <span>
                                                                <strong className="text-slate-200">{log.accessorEmail}</strong> ({log.accessorCompanyName})
                                                            </span>
                                                            <span>{new Date(log.accessedAt).toLocaleString()}</span>
                                                        </div>
                                                    ))}
                                                </div>
                                            )}
                                        </div>
                                    );
                                })}
                            </div>
                        )}
                    </div>
                </div>
            </div>
        </div>
    );
}

