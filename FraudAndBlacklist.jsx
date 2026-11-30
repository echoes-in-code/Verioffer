import React, { useEffect, useState } from 'react';
import {
    AlertOctagon,
    CheckCircle2,
    FileWarning,
    Gavel,
    Scale,
    Search,
    ShieldAlert,
    XCircle,
} from 'lucide-react';
import { api } from './api.js';
import { HashPill, SeverityBadge } from './StatusBadges.jsx';

export default function FraudAndBlacklist({ user }) {
    const [reports, setReports] = useState([]);
    const [blacklist, setBlacklist] = useState([]);
    const [searchQ, setSearchQ] = useState('');
    const [loading, setLoading] = useState(true);

    // New fraud report form
    const [targetType, setTargetType] = useState('DOMAIN');
    const [targetIdentifier, setTargetIdentifier] = useState('');
    const [targetName, setTargetName] = useState('');
    const [targetDomain, setTargetDomain] = useState('');
    const [category, setCategory] = useState('FORGED_OFFER_LETTER');
    const [severity, setSeverity] = useState('HIGH');
    const [description, setDescription] = useState('');
    const [evidenceSummary, setEvidenceSummary] = useState('');
    const [evidenceText, setEvidenceText] = useState('');
    const [evidenceFile, setEvidenceFile] = useState(null);
    const [submitting, setSubmitting] = useState(false);
    const [formMsg, setFormMsg] = useState('');
    const [formErr, setFormErr] = useState('');

    async function loadAll(q = searchQ) {
        setLoading(true);
        try {
            const [repData, blData] = await Promise.all([api.fraudReports(), api.blacklist(q)]);
            setReports(repData.reports);
            setBlacklist(blData.entries);
        } finally {
            setLoading(false);
        }
    }

    useEffect(() => {
        loadAll('');
    }, []);

    async function handleSubmitReport(e) {
        e.preventDefault();
        setFormErr('');
        setFormMsg('');
        setSubmitting(true);
        try {
            const fd = new FormData();
            fd.append('targetType', targetType);
            fd.append('targetIdentifier', targetIdentifier);
            fd.append('targetName', targetName || targetIdentifier);
            fd.append('targetDomain', targetDomain);
            fd.append('category', category);
            fd.append('severity', severity);
            fd.append('description', description);
            fd.append('evidenceSummary', evidenceSummary);
            if (evidenceFile) fd.append('evidenceFile', evidenceFile);
            else if (evidenceText) fd.append('evidenceText', evidenceText);

            const res = await api.submitFraudReport(fd);
            setFormMsg(
                `Report ${res.report.id} filed with cryptographic evidence SHA-256 ${res.report.evidence_file_hash.slice(0, 16)}…`
            );
            setTargetIdentifier('');
            setTargetName('');
            setTargetDomain('');
            setDescription('');
            setEvidenceSummary('');
            setEvidenceText('');
            setEvidenceFile(null);
            await loadAll();
        } catch (err) {
            setFormErr(err.message);
        } finally {
            setSubmitting(false);
        }
    }

    async function handleReview(id, decision) {
        const notes = window.prompt(
            `Enter moderator verification notes for ${decision}:`,
            decision === 'VERIFIED_FRAUD'
                ? 'Cryptographic evidence hash verified; entity confirmed fraudulent.'
                : 'Insufficient corroborating evidence.'
        );
        if (notes === null) return;
        try {
            await api.reviewFraudReport(id, {
                decision,
                reviewerNotes: notes,
                addToBlacklist: decision === 'VERIFIED_FRAUD',
            });
            await loadAll();
        } catch (err) {
            alert(err.message);
        }
    }

    async function handleDispute(id) {
        const responseText = window.prompt('Enter official entity dispute & counter-evidence summary:');
        if (!responseText) return;
        try {
            await api.disputeFraudReport(id, responseText);
            await loadAll();
        } catch (err) {
            alert(err.message);
        }
    }

    async function handleAppeal(blId) {
        const notes = window.prompt('Submit counter-evidence & appeal statement:');
        if (!notes) return;
        try {
            await api.appealBlacklist(blId, notes);
            await loadAll();
        } catch (err) {
            alert(err.message);
        }
    }

    async function handleResolveAppeal(blId, outcome) {
        const notes = window.prompt(`Moderator decision notes for appeal (${outcome}):`);
        if (notes === null) return;
        try {
            await api.resolveBlacklistAppeal(blId, outcome, notes);
            await loadAll();
        } catch (err) {
            alert(err.message);
        }
    }

    return (
        <div className="space-y-8">
            {/* Verified Blacklist Registry */}
            <div className="rounded-2xl border border-rose-500/25 bg-slate-900/75 p-5 space-y-4">
                <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                    <div>
                        <h2 className="text-lg font-bold text-white flex items-center gap-2">
                            <AlertOctagon className="w-5 h-5 text-rose-400" />
                            Verified Ecosystem Blacklist Registry
                        </h2>
                        <p className="text-xs text-slate-400 mt-0.5">
                            Every listing requires moderator-verified cryptographic evidence and supports formal dispute/appeal due process.
                        </p>
                    </div>
                    <div className="flex gap-2">
                        <input
                            value={searchQ}
                            onChange={(e) => setSearchQ(e.target.value)}
                            placeholder="Search domain, entity, category..."
                            className="px-3 py-1.5 rounded-lg bg-slate-950 border border-slate-800 text-xs text-white"
                        />
                        <button
                            type="button"
                            onClick={() => loadAll(searchQ)}
                            className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs text-white flex items-center gap-1 cursor-pointer"
                        >
                            <Search className="w-3.5 h-3.5" /> Filter
                        </button>
                    </div>
                </div>

                {blacklist.length === 0 ? (
                    <div className="text-xs text-slate-500 py-6 text-center">No matching active blacklist entries.</div>
                ) : (
                    <div className="grid md:grid-cols-2 gap-3">
                        {blacklist.map((b) => (
                            <div
                                key={b.id}
                                className="rounded-xl border border-rose-500/25 bg-slate-950 p-4 space-y-2.5 text-xs"
                            >
                                <div className="flex items-start justify-between gap-2">
                                    <div>
                                        <div className="font-bold text-sm text-white">{b.entity_name}</div>
                                        <div className="font-mono text-rose-300">{b.domain || b.entity_identifier}</div>
                                    </div>
                                    <SeverityBadge severity={b.severity} />
                                </div>
                                <p className="text-slate-300">{b.reason}</p>
                                <div className="rounded-lg bg-slate-900 border border-slate-800 p-2.5 text-slate-400">
                                    <strong className="text-slate-300">Verified Evidence:</strong> {b.evidence_summary}
                                </div>
                                <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
                                    <HashPill label="Evidence SHA-256" value={b.evidence_hash} />
                                    <div className="flex items-center gap-2">
                                        <span className="text-[11px] text-slate-400">Appeal: {b.appeal_status}</span>
                                        {b.appeal_status === 'NONE' && (
                                            <button
                                                type="button"
                                                onClick={() => handleAppeal(b.id)}
                                                className="px-2 py-1 rounded bg-slate-800 hover:bg-slate-700 text-[11px] text-slate-200 flex items-center gap-1 cursor-pointer"
                                            >
                                                <Scale className="w-3 h-3" /> Appeal
                                            </button>
                                        )}
                                        {user.role === 'MODERATOR' && b.appeal_status === 'APPEAL_SUBMITTED' && (
                                            <>
                                                <button
                                                    type="button"
                                                    onClick={() => handleResolveAppeal(b.id, 'UPHELD')}
                                                    className="px-2 py-1 rounded bg-rose-500/20 text-rose-300 text-[11px] cursor-pointer"
                                                >
                                                    Uphold
                                                </button>
                                                <button
                                                    type="button"
                                                    onClick={() => handleResolveAppeal(b.id, 'OVERTURNED')}
                                                    className="px-2 py-1 rounded bg-emerald-500/20 text-emerald-300 text-[11px] cursor-pointer"
                                                >
                                                    Overturn
                                                </button>
                                            </>
                                        )}
                                    </div>
                                </div>
                            </div>
                        ))}
                    </div>
                )}
            </div>

            {/* Report Submission + Review Queue */}
            <div className="grid lg:grid-cols-12 gap-6">
                <form
                    onSubmit={handleSubmitReport}
                    className="lg:col-span-5 rounded-2xl border border-slate-800 bg-slate-900/70 p-5 space-y-3.5"
                >
                    <div className="flex items-center gap-2 text-sm font-semibold text-white">
                        <FileWarning className="w-4 h-4 text-amber-400" />
                        Submit Evidence-Backed Fraud Report
                    </div>
                    <p className="text-xs text-slate-400">
                        Reports without cryptographic evidence (PDF/EML file or raw email/transcript hashed on ingestion) are rejected to prevent baseless blacklisting.
                    </p>

                    <div className="grid grid-cols-2 gap-3">
                        <div>
                            <label className="block text-xs text-slate-400 mb-1">Target Type</label>
                            <select
                                value={targetType}
                                onChange={(e) => setTargetType(e.target.value)}
                                className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-xs text-white"
                            >
                                <option value="DOMAIN">Spoofed / Fraud Domain</option>
                                <option value="COMPANY">Fraudulent Company</option>
                                <option value="RECRUITER">Impersonating Recruiter</option>
                                <option value="CANDIDATE">Forged Offer Submitter</option>
                                <option value="OFFER">Tampered Offer Letter</option>
                            </select>
                        </div>
                        <div>
                            <label className="block text-xs text-slate-400 mb-1">Severity</label>
                            <select
                                value={severity}
                                onChange={(e) => setSeverity(e.target.value)}
                                className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-xs text-white"
                            >
                                <option value="CRITICAL">CRITICAL</option>
                                <option value="HIGH">HIGH</option>
                                <option value="MEDIUM">MEDIUM</option>
                                <option value="LOW">LOW</option>
                            </select>
                        </div>
                    </div>

                    <div className="grid grid-cols-2 gap-3">
                        <div>
                            <label className="block text-xs text-slate-400 mb-1">Target Identifier</label>
                            <input
                                required
                                value={targetIdentifier}
                                onChange={(e) => setTargetIdentifier(e.target.value)}
                                placeholder="domain.com or email"
                                className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-xs text-white"
                            />
                        </div>
                        <div>
                            <label className="block text-xs text-slate-400 mb-1">Entity / Display Name</label>
                            <input
                                required
                                value={targetName}
                                onChange={(e) => setTargetName(e.target.value)}
                                placeholder="Fake Recruiter Corp"
                                className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-xs text-white"
                            />
                        </div>
                    </div>

                    <div className="grid grid-cols-2 gap-3">
                        <div>
                            <label className="block text-xs text-slate-400 mb-1">Target Domain (Optional)</label>
                            <input
                                value={targetDomain}
                                onChange={(e) => setTargetDomain(e.target.value)}
                                placeholder="scam-careers.com"
                                className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-xs text-white"
                            />
                        </div>
                        <div>
                            <label className="block text-xs text-slate-400 mb-1">Fraud Category</label>
                            <select
                                value={category}
                                onChange={(e) => setCategory(e.target.value)}
                                className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-xs text-white"
                            >
                                <option value="FORGED_OFFER_LETTER">Forged Offer Letter</option>
                                <option value="ADVANCE_FEE_FAKE_OFFER">Advance-Fee Scam</option>
                                <option value="DOMAIN_IMPERSONATION">Domain Impersonation</option>
                                <option value="DUPLICATE_COMP_FRAUD">Duplicate / Altered Comp Fraud</option>
                            </select>
                        </div>
                    </div>

                    <div>
                        <label className="block text-xs text-slate-400 mb-1">Incident Description</label>
                        <textarea
                            required
                            rows={2}
                            value={description}
                            onChange={(e) => setDescription(e.target.value)}
                            placeholder="Describe how the fraud occurred..."
                            className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-xs text-white"
                        />
                    </div>

                    <div>
                        <label className="block text-xs text-slate-400 mb-1">Verifiable Evidence Summary</label>
                        <input
                            required
                            value={evidenceSummary}
                            onChange={(e) => setEvidenceSummary(e.target.value)}
                            placeholder="e.g. DKIM-failed .eml header + forged PDF signature"
                            className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-xs text-white"
                        />
                    </div>

                    <div>
                        <label className="block text-xs text-slate-400 mb-1">
                            Attach Evidence File OR Paste Raw Evidence Transcript
                        </label>
                        <input
                            type="file"
                            onChange={(e) => setEvidenceFile(e.target.files?.[0] || null)}
                            className="w-full text-xs text-slate-400 mb-2"
                        />
                        {!evidenceFile && (
                            <textarea
                                rows={2}
                                value={evidenceText}
                                onChange={(e) => setEvidenceText(e.target.value)}
                                placeholder="Paste raw email headers, forged offer snippet, or payment demand text..."
                                className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-xs font-mono text-slate-200"
                            />
                        )}
                    </div>

                    {formErr && (
                        <div className="p-2.5 rounded-lg bg-rose-500/10 border border-rose-500/30 text-xs text-rose-300">
                            {formErr}
                        </div>
                    )}
                    {formMsg && (
                        <div className="p-2.5 rounded-lg bg-emerald-500/10 border border-emerald-500/30 text-xs text-emerald-300">
                            {formMsg}
                        </div>
                    )}

                    <button
                        type="submit"
                        disabled={submitting}
                        className="w-full py-2.5 rounded-xl bg-amber-600 hover:bg-amber-500 text-white text-sm font-semibold cursor-pointer"
                    >
                        {submitting ? 'Hashing Evidence & Filing…' : 'File Verified Fraud Report'}
                    </button>
                </form>

                {/* Review Queue & Submitted Reports */}
                <div className="lg:col-span-7 rounded-2xl border border-slate-800 bg-slate-900/70 p-5 space-y-4">
                    <div className="flex items-center justify-between">
                        <h3 className="text-sm font-semibold text-white flex items-center gap-2">
                            <Gavel className="w-4 h-4 text-amber-400" />
                            {user.role === 'MODERATOR'
                                ? 'Trust & Safety Verification Queue'
                                : 'My Filed Reports & Domain Disputes'}
                        </h3>
                        <span className="text-xs text-slate-400">{reports.length} report(s)</span>
                    </div>

                    {loading ? (
                        <div className="text-xs text-slate-400 py-8 text-center">Loading reports…</div>
                    ) : reports.length === 0 ? (
                        <div className="text-xs text-slate-500 py-8 text-center">No fraud reports visible for this account.</div>
                    ) : (
                        <div className="space-y-3">
                            {reports.map((r) => (
                                <div
                                    key={r.id}
                                    className="rounded-xl border border-slate-800 bg-slate-950 p-4 space-y-2.5 text-xs"
                                >
                                    <div className="flex flex-wrap items-start justify-between gap-2">
                                        <div>
                                            <div className="font-semibold text-sm text-white">
                                                {r.target_name}{' '}
                                                <span className="font-mono text-xs text-slate-400">({r.target_identifier})</span>
                                            </div>
                                            <div className="text-slate-400">
                                                Category: {r.category} · Reported by {r.reporter_name}
                                            </div>
                                        </div>
                                        <div className="flex items-center gap-2">
                                            <SeverityBadge severity={r.severity} />
                                            <span className="px-2 py-0.5 rounded bg-slate-800 text-slate-200 font-mono text-[11px]">
                                                {r.status}
                                            </span>
                                        </div>
                                    </div>

                                    <p className="text-slate-300">{r.description}</p>
                                    <div className="text-slate-400 bg-slate-900/70 p-2.5 rounded-lg border border-slate-800">
                                        <strong className="text-slate-200">Evidence ({r.evidence_file_name}):</strong> {r.evidence_summary}
                                    </div>

                                    {r.entity_response && (
                                        <div className="text-amber-200 bg-amber-500/10 p-2.5 rounded-lg border border-amber-500/25">
                                            <strong>Entity Dispute Response:</strong> {r.entity_response}
                                        </div>
                                    )}

                                    <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
                                        <HashPill label="Evidence SHA-256" value={r.evidence_file_hash} />
                                        <div className="flex flex-wrap gap-2">
                                            {user.role === 'MODERATOR' &&
                                                (r.status === 'UNDER_REVIEW' || r.status === 'SUBMITTED' || r.status === 'DISPUTED') && (
                                                    <>
                                                        <button
                                                            type="button"
                                                            onClick={() => handleReview(r.id, 'VERIFIED_FRAUD')}
                                                            className="px-2.5 py-1 rounded bg-rose-600 hover:bg-rose-500 text-white text-[11px] font-semibold flex items-center gap-1 cursor-pointer"
                                                        >
                                                            <ShieldAlert className="w-3.5 h-3.5" /> Verify & Blacklist
                                                        </button>
                                                        <button
                                                            type="button"
                                                            onClick={() => handleReview(r.id, 'DISMISSED')}
                                                            className="px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-200 text-[11px] flex items-center gap-1 cursor-pointer"
                                                        >
                                                            <XCircle className="w-3.5 h-3.5" /> Dismiss
                                                        </button>
                                                    </>
                                                )}
                                            {user.company?.domain &&
                                                r.target_domain &&
                                                user.company.domain.toLowerCase() === r.target_domain.toLowerCase() && (
                                                    <button
                                                        type="button"
                                                        onClick={() => handleDispute(r.id)}
                                                        className="px-2.5 py-1 rounded bg-amber-600/20 border border-amber-500/30 text-amber-300 text-[11px] cursor-pointer"
                                                    >
                                                        Submit Dispute
                                                    </button>
                                                )}
                                        </div>
                                    </div>
                                </div>
                            ))}
                        </div>
                    )}
                </div>
            </div>
        </div>
    );
}

