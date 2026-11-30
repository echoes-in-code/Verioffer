import React, { useState } from 'react';
import {
    Check,
    Download,
    FileCheck2,
    Lock,
    Plus,
    Share2,
    X,
} from 'lucide-react';
import { api } from './api.js';
import { HashPill, VerdictBadge } from './StatusBadges.jsx';

export default function OfferVault({ user, offers, onRefresh, onOpenShareModal }) {
    const [showIssueModal, setShowIssueModal] = useState(false);
    const [form, setForm] = useState({
        candidateName: 'Maya Lin',
        candidateEmail: 'maya.lin@candidate.dev',
        roleTitle: 'Staff Infrastructure Engineer',
        department: 'Cloud Core',
        location: 'San Francisco, CA',
        employmentType: 'Full-Time',
        startDate: '2027-01-15',
        currency: 'USD',
        baseSalary: '215000',
        annualBonus: '30000',
        signingBonus: '25000',
        equityAnnual: '65000',
    });
    const [issuing, setIssuing] = useState(false);
    const [error, setError] = useState('');

    const canIssue = user.role === 'HR_PROFESSIONAL' || user.role === 'COMPANY_ADMIN';

    async function handleIssue(e) {
        e.preventDefault();
        setError('');
        setIssuing(true);
        try {
            await api.issueOffer(form);
            setShowIssueModal(false);
            await onRefresh();
        } catch (err) {
            setError(err.message);
        } finally {
            setIssuing(false);
        }
    }

    async function handleLifecycle(offerId, status) {
        try {
            await api.updateLifecycle(offerId, status);
            await onRefresh();
        } catch (err) {
            alert(err.message);
        }
    }

    return (
        <div className="space-y-6">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
                <div>
                    <h2 className="text-xl font-bold text-white flex items-center gap-2">
                        <FileCheck2 className="w-6 h-6 text-sky-400" />
                        {user.role === 'CANDIDATE'
                            ? 'My Encrypted Offer Vault'
                            : canIssue
                                ? 'Company Issued Offers Registry'
                                : 'Ecosystem Offer Ledger (Comp Masked)'}
                    </h2>
                    <p className="text-xs text-slate-400 mt-1">
                        Compensation is AES-256-GCM encrypted at rest and never exposed outside the candidate & issuing HR without explicit consent.
                    </p>
                </div>

                {canIssue && (
                    <button
                        type="button"
                        onClick={() => setShowIssueModal(true)}
                        className="px-4 py-2.5 rounded-xl bg-emerald-600 hover:bg-emerald-500 text-white text-sm font-semibold flex items-center gap-2 transition cursor-pointer shrink-0"
                    >
                        <Plus className="w-4 h-4" />
                        Issue Signed Offer
                    </button>
                )}
            </div>

            {offers.length === 0 ? (
                <div className="rounded-2xl border border-slate-800 bg-slate-900/50 p-10 text-center text-sm text-slate-400">
                    No offers found in this view yet.
                </div>
            ) : (
                <div className="grid gap-4">
                    {offers.map((offer) => (
                        <div
                            key={offer.id}
                            className="rounded-2xl border border-slate-800 bg-slate-900/70 p-5 space-y-4"
                        >
                            <div className="flex flex-wrap items-start justify-between gap-4">
                                <div className="space-y-1">
                                    <div className="flex flex-wrap items-center gap-2.5">
                                        <h3 className="text-base font-bold text-white">{offer.roleTitle}</h3>
                                        <VerdictBadge verdict={offer.verificationStatus} />
                                        <span className="px-2 py-0.5 rounded text-[11px] font-mono bg-slate-800 text-slate-300">
                                            {offer.lifecycleStatus}
                                        </span>
                                    </div>
                                    <p className="text-xs text-slate-400">
                                        <span className="text-slate-200 font-medium">{offer.companyName}</span> ({offer.issuerDomain})
                                        {' · '}Candidate: <span className="text-slate-200">{offer.candidateName}</span>
                                        {offer.candidateEmail && ` (${offer.candidateEmail})`}
                                    </p>
                                </div>

                                <div className="text-right">
                                    <div className="text-xs font-mono text-emerald-300">{offer.verificationCode}</div>
                                    <div className="text-[11px] text-slate-400">
                                        Ref: {offer.offerRefCode} · Score: {offer.authenticityScore}/100
                                    </div>
                                </div>
                            </div>

                            {/* Compensation Box */}
                            {offer.compensation ? (
                                <div className="grid grid-cols-2 sm:grid-cols-5 gap-3 rounded-xl bg-slate-950 border border-slate-800 p-3.5 text-xs">
                                    <div>
                                        <div className="text-slate-500">Base Salary</div>
                                        <div className="font-semibold text-white mt-0.5">
                                            {offer.compCurrency} {Number(offer.compensation.baseSalary || 0).toLocaleString()}
                                        </div>
                                    </div>
                                    <div>
                                        <div className="text-slate-500">Annual Bonus</div>
                                        <div className="font-semibold text-white mt-0.5">
                                            {offer.compCurrency} {Number(offer.compensation.annualBonus || 0).toLocaleString()}
                                        </div>
                                    </div>
                                    <div>
                                        <div className="text-slate-500">Signing Bonus</div>
                                        <div className="font-semibold text-white mt-0.5">
                                            {offer.compCurrency} {Number(offer.compensation.signingBonus || 0).toLocaleString()}
                                        </div>
                                    </div>
                                    <div>
                                        <div className="text-slate-500">Equity / Yr</div>
                                        <div className="font-semibold text-white mt-0.5">
                                            {offer.compCurrency} {Number(offer.compensation.equityAnnual || 0).toLocaleString()}
                                        </div>
                                    </div>
                                    <div>
                                        <div className="text-emerald-400">Total Comp</div>
                                        <div className="font-bold text-emerald-300 mt-0.5">
                                            {offer.compCurrency} {Number(offer.compensation.totalComp || 0).toLocaleString()}
                                        </div>
                                    </div>
                                </div>
                            ) : (
                                <div className="rounded-xl bg-slate-950 border border-slate-800 p-3 text-xs text-amber-300 flex items-center gap-2">
                                    <Lock className="w-4 h-4 shrink-0" />
                                    Exact compensation details are encrypted and require an active candidate Consent Share Token to view.
                                </div>
                            )}

                            <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
                                <div className="flex flex-wrap gap-2">
                                    <HashPill label="File SHA-256" value={offer.fileHash} />
                                    <HashPill label="SimHash" value={offer.simHash} />
                                    {offer.signaturePresent && (
                                        <span className="inline-flex items-center px-2 py-0.5 rounded bg-emerald-500/10 border border-emerald-500/25 text-[11px] font-mono text-emerald-300">
                                            Ed25519 Signed
                                        </span>
                                    )}
                                </div>

                                <div className="flex flex-wrap gap-2">
                                    {offer.compensation && (
                                        <button
                                            type="button"
                                            onClick={() => api.downloadOfferPdf(offer.id, offer.fileName)}
                                            className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs text-slate-200 flex items-center gap-1.5 cursor-pointer"
                                        >
                                            <Download className="w-3.5 h-3.5" /> Signed PDF
                                        </button>
                                    )}

                                    {user.role === 'CANDIDATE' && offer.verificationStatus !== 'FAKE_DETECTED' && (
                                        <button
                                            type="button"
                                            onClick={() => onOpenShareModal(offer)}
                                            className="px-3 py-1.5 rounded-lg bg-sky-600/20 hover:bg-sky-600/30 border border-sky-500/30 text-xs text-sky-300 flex items-center gap-1.5 cursor-pointer"
                                        >
                                            <Share2 className="w-3.5 h-3.5" /> Consent Share
                                        </button>
                                    )}

                                    {user.role === 'CANDIDATE' && offer.lifecycleStatus === 'ACTIVE' && offer.verificationStatus === 'VERIFIED' && (
                                        <>
                                            <button
                                                type="button"
                                                onClick={() => handleLifecycle(offer.id, 'ACCEPTED')}
                                                className="px-3 py-1.5 rounded-lg bg-emerald-600/20 hover:bg-emerald-600/30 border border-emerald-500/30 text-xs text-emerald-300 flex items-center gap-1 cursor-pointer"
                                            >
                                                <Check className="w-3.5 h-3.5" /> Accept
                                            </button>
                                            <button
                                                type="button"
                                                onClick={() => handleLifecycle(offer.id, 'DECLINED')}
                                                className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs text-slate-300 flex items-center gap-1 cursor-pointer"
                                            >
                                                <X className="w-3.5 h-3.5" /> Decline
                                            </button>
                                        </>
                                    )}
                                </div>
                            </div>
                        </div>
                    ))}
                </div>
            )}

            {/* Issue Signed Offer Modal */}
            {showIssueModal && (
                <div className="fixed inset-0 z-50 bg-black/70 backdrop-blur-sm flex items-center justify-center p-4">
                    <div className="bg-slate-900 border border-slate-700 rounded-2xl max-w-xl w-full p-6 space-y-4 max-h-[90vh] overflow-y-auto">
                        <div className="flex items-center justify-between">
                            <h3 className="text-lg font-bold text-white">Issue Cryptographically Signed Offer</h3>
                            <button
                                type="button"
                                onClick={() => setShowIssueModal(false)}
                                className="text-slate-400 hover:text-white cursor-pointer"
                            >
                                <X className="w-5 h-5" />
                            </button>
                        </div>
                        <p className="text-xs text-slate-400">
                            Signs the canonical offer payload using {user.company?.name}'s Ed25519 private key and generates a tamper-evident PDF certificate.
                        </p>
                        <form onSubmit={handleIssue} className="space-y-3">
                            <div className="grid sm:grid-cols-2 gap-3">
                                <div>
                                    <label className="block text-xs text-slate-400 mb-1">Candidate Name</label>
                                    <input
                                        required
                                        value={form.candidateName}
                                        onChange={(e) => setForm({ ...form, candidateName: e.target.value })}
                                        className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-sm text-white"
                                    />
                                </div>
                                <div>
                                    <label className="block text-xs text-slate-400 mb-1">Candidate Email</label>
                                    <input
                                        required
                                        type="email"
                                        value={form.candidateEmail}
                                        onChange={(e) => setForm({ ...form, candidateEmail: e.target.value })}
                                        className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-sm text-white"
                                    />
                                </div>
                                <div>
                                    <label className="block text-xs text-slate-400 mb-1">Role Title</label>
                                    <input
                                        required
                                        value={form.roleTitle}
                                        onChange={(e) => setForm({ ...form, roleTitle: e.target.value })}
                                        className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-sm text-white"
                                    />
                                </div>
                                <div>
                                    <label className="block text-xs text-slate-400 mb-1">Department</label>
                                    <input
                                        value={form.department}
                                        onChange={(e) => setForm({ ...form, department: e.target.value })}
                                        className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-sm text-white"
                                    />
                                </div>
                                <div>
                                    <label className="block text-xs text-slate-400 mb-1">Base Salary ({form.currency})</label>
                                    <input
                                        required
                                        type="number"
                                        value={form.baseSalary}
                                        onChange={(e) => setForm({ ...form, baseSalary: e.target.value })}
                                        className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-sm text-white"
                                    />
                                </div>
                                <div>
                                    <label className="block text-xs text-slate-400 mb-1">Annual Bonus</label>
                                    <input
                                        type="number"
                                        value={form.annualBonus}
                                        onChange={(e) => setForm({ ...form, annualBonus: e.target.value })}
                                        className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-sm text-white"
                                    />
                                </div>
                                <div>
                                    <label className="block text-xs text-slate-400 mb-1">Signing Bonus</label>
                                    <input
                                        type="number"
                                        value={form.signingBonus}
                                        onChange={(e) => setForm({ ...form, signingBonus: e.target.value })}
                                        className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-sm text-white"
                                    />
                                </div>
                                <div>
                                    <label className="block text-xs text-slate-400 mb-1">Annual Equity / RSU</label>
                                    <input
                                        type="number"
                                        value={form.equityAnnual}
                                        onChange={(e) => setForm({ ...form, equityAnnual: e.target.value })}
                                        className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-sm text-white"
                                    />
                                </div>
                            </div>

                            {error && (
                                <div className="p-2.5 rounded-lg bg-rose-500/10 border border-rose-500/30 text-xs text-rose-300">
                                    {error}
                                </div>
                            )}

                            <div className="flex justify-end gap-2 pt-2">
                                <button
                                    type="button"
                                    onClick={() => setShowIssueModal(false)}
                                    className="px-4 py-2 rounded-lg bg-slate-800 text-sm text-slate-300 cursor-pointer"
                                >
                                    Cancel
                                </button>
                                <button
                                    type="submit"
                                    disabled={issuing}
                                    className="px-4 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-sm font-semibold text-white cursor-pointer"
                                >
                                    {issuing ? 'Signing & Issuing…' : 'Sign & Issue Offer'}
                                </button>
                            </div>
                        </form>
                    </div>
                </div>
            )}
        </div>
    );
}

