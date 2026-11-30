import React, { useState } from 'react';
import {
    AlertTriangle,
    CheckCircle2,
    FileUp,
    Fingerprint,
    ScanSearch,
    ShieldAlert,
    Sparkles,
    XCircle,
} from 'lucide-react';
import { api } from './api.js';
import { HashPill, SeverityBadge, VerdictBadge } from './StatusBadges.jsx';

export default function VerificationLab({ user, onOfferCreated }) {
    const [file, setFile] = useState(null);
    const [documentText, setDocumentText] = useState('');
    const [companyName, setCompanyName] = useState('');
    const [issuerDomain, setIssuerDomain] = useState('');
    const [offerRefCode, setOfferRefCode] = useState('');
    const [verificationCode, setVerificationCode] = useState('');
    const [roleTitle, setRoleTitle] = useState('');
    const [baseSalary, setBaseSalary] = useState('');
    const [totalComp, setTotalComp] = useState('');
    const [scanOnly, setScanOnly] = useState(false);

    const [loading, setLoading] = useState(false);
    const [error, setError] = useState('');
    const [result, setResult] = useState(null);

    function loadTamperedSample() {
        setFile(null);
        setCompanyName('NovaTech Systems');
        setIssuerDomain('novatech.io');
        setOfferRefCode('NT-ENG-2026-441');
        setVerificationCode('VO-2026-9A4C-11F208');
        setRoleTitle('Principal Distributed Systems Engineer');
        setBaseSalary('265000');
        setTotalComp('385000');
        setDocumentText(
            'NovaTech Systems OFFICIAL EMPLOYMENT OFFER LETTER\nVerification Code: VO-2026-9A4C-11F208\nOffer Reference: NT-ENG-2026-441\nCandidate: Maya Lin\nRole: Principal Distributed Systems Engineer\nBase Salary: USD 265,000 / year\nTotal Annualized Compensation: USD 385,000'
        );
        setResult(null);
        setError('');
    }

    function loadSpoofedDomainSample() {
        setFile(null);
        setCompanyName('NovaTech Systems');
        setIssuerDomain('novatech-hr-portal.com');
        setOfferRefCode('NT-FAKE-882');
        setVerificationCode('');
        setRoleTitle('Senior Software Engineer');
        setBaseSalary('220000');
        setTotalComp('250000');
        setDocumentText(
            'Dear Candidate, NovaTech Systems is delighted to extend an urgent offer. Please confirm your bank account and SSN within 24 hours via our onboarding portal.'
        );
        setResult(null);
        setError('');
    }

    function loadBlacklistedSample() {
        setFile(null);
        setCompanyName('Apex Phantom Staffing');
        setIssuerDomain('apex-phantom-hr.biz');
        setOfferRefCode('APX-9902');
        setVerificationCode('');
        setRoleTitle('AI Systems Lead');
        setBaseSalary('280000');
        setTotalComp('280000');
        setDocumentText(
            'Congratulations! Apex Phantom Staffing offers you AI Systems Lead at $280,000 USD base salary. Please pay $450 background onboarding deposit to activate laptop shipment.'
        );
        setResult(null);
        setError('');
    }


    async function handleScan(e) {
        e.preventDefault();
        setError('');
        setLoading(true);
        try {
            const fd = new FormData();
            if (file) fd.append('file', file);
            if (documentText) fd.append('documentText', documentText);
            fd.append('companyName', companyName);
            fd.append('issuerDomain', issuerDomain);
            fd.append('offerRefCode', offerRefCode);
            fd.append('verificationCode', verificationCode);
            fd.append('roleTitle', roleTitle);
            fd.append('baseSalary', baseSalary || '0');
            fd.append('totalComp', totalComp || baseSalary || '0');
            fd.append('scanOnly', String(scanOnly));

            const data = await api.uploadOffer(fd);
            setResult(data);
            if (!scanOnly && onOfferCreated) onOfferCreated();
        } catch (err) {
            setError(err.message);
        } finally {
            setLoading(false);
        }
    }

    const score = result?.detection?.authenticityScore ?? null;
    const scoreColor =
        score >= 80
            ? 'text-emerald-400'
            : score >= 55
                ? 'text-amber-400'
                : 'text-rose-400';

    return (
        <div className="space-y-6">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
                <div>
                    <h2 className="text-xl font-bold text-white flex items-center gap-2">
                        <ScanSearch className="w-6 h-6 text-emerald-400" />
                        Offer Upload & Multi-Layer Detection Lab
                    </h2>
                    <p className="text-xs text-slate-400 mt-1">
                        Inspects binary SHA-256, SimHash near-duplicates, Ed25519 signatures, PDF editor metadata, lookalike domains, and the verified blacklist.
                    </p>
                </div>
                <div className="flex flex-wrap gap-2">
                    <button
                        type="button"
                        onClick={loadTamperedSample}
                        className="px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-700 hover:border-amber-500/50 text-xs text-slate-200 flex items-center gap-1.5 cursor-pointer"
                    >
                        <Sparkles className="w-3.5 h-3.5 text-amber-400" />
                        Test Tampered Duplicate
                    </button>
                    <button
                        type="button"
                        onClick={loadSpoofedDomainSample}
                        className="px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-700 hover:border-orange-500/50 text-xs text-slate-200 flex items-center gap-1.5 cursor-pointer"
                    >
                        <AlertTriangle className="w-3.5 h-3.5 text-orange-400" />
                        Test Spoofed Domain
                    </button>
                    <button
                        type="button"
                        onClick={loadBlacklistedSample}
                        className="px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-700 hover:border-rose-500/50 text-xs text-slate-200 flex items-center gap-1.5 cursor-pointer"
                    >
                        <ShieldAlert className="w-3.5 h-3.5 text-rose-400" />
                        Test Blacklisted Scam
                    </button>
                </div>
            </div>

            <div className="grid lg:grid-cols-12 gap-6">
                <form onSubmit={handleScan} className="lg:col-span-6 rounded-2xl border border-slate-800 bg-slate-900/70 p-5 space-y-4">
                    <div className="rounded-xl border-2 border-dashed border-slate-700 hover:border-emerald-500/60 bg-slate-950/60 p-4 text-center transition">
                        <input
                            type="file"
                            id="offer-file-upload"
                            accept=".pdf,.txt,.json,.eml"
                            className="hidden"
                            onChange={(e) => setFile(e.target.files?.[0] || null)}
                        />
                        <label htmlFor="offer-file-upload" className="cursor-pointer flex flex-col items-center gap-1.5">
                            <FileUp className="w-6 h-6 text-emerald-400" />
                            <span className="text-sm font-medium text-white">
                                {file ? file.name : 'Upload Offer Letter PDF or Document'}
                            </span>
                            <span className="text-xs text-slate-400">
                                {file ? `${(file.size / 1024).toFixed(1)} KB ready for forensic inspection` : 'PDF metadata, %%EOF markers, and FlateDecode text are inspected automatically'}
                            </span>
                        </label>
                    </div>

                    <div className="grid sm:grid-cols-2 gap-3">
                        <div>
                            <label className="block text-xs text-slate-400 mb-1">Company Name</label>
                            <input
                                value={companyName}
                                onChange={(e) => setCompanyName(e.target.value)}
                                placeholder="e.g. NovaTech Systems"
                                className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-sm text-white"
                            />
                        </div>
                        <div>
                            <label className="block text-xs text-slate-400 mb-1">Issuer Domain</label>
                            <input
                                value={issuerDomain}
                                onChange={(e) => setIssuerDomain(e.target.value)}
                                placeholder="e.g. novatech.io"
                                className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-sm text-white"
                            />
                        </div>
                        <div>
                            <label className="block text-xs text-slate-400 mb-1">Verification Code (Optional)</label>
                            <input
                                value={verificationCode}
                                onChange={(e) => setVerificationCode(e.target.value)}
                                placeholder="VO-2026-XXXX-XXXXXX"
                                className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-sm font-mono text-white"
                            />
                        </div>
                        <div>
                            <label className="block text-xs text-slate-400 mb-1">Offer Reference ID</label>
                            <input
                                value={offerRefCode}
                                onChange={(e) => setOfferRefCode(e.target.value)}
                                placeholder="NT-ENG-2026-441"
                                className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-sm font-mono text-white"
                            />
                        </div>
                        <div>
                            <label className="block text-xs text-slate-400 mb-1">Role Title</label>
                            <input
                                value={roleTitle}
                                onChange={(e) => setRoleTitle(e.target.value)}
                                placeholder="Senior Software Engineer"
                                className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-sm text-white"
                            />
                        </div>
                        <div className="grid grid-cols-2 gap-2">
                            <div>
                                <label className="block text-xs text-slate-400 mb-1">Base ($)</label>
                                <input
                                    type="number"
                                    value={baseSalary}
                                    onChange={(e) => setBaseSalary(e.target.value)}
                                    placeholder="180000"
                                    className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-sm text-white"
                                />
                            </div>
                            <div>
                                <label className="block text-xs text-slate-400 mb-1">Total ($)</label>
                                <input
                                    type="number"
                                    value={totalComp}
                                    onChange={(e) => setTotalComp(e.target.value)}
                                    placeholder="240000"
                                    className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-sm text-white"
                                />
                            </div>
                        </div>
                    </div>

                    <div>
                        <label className="block text-xs text-slate-400 mb-1">
                            Or Paste Offer Letter Content (if not uploading a PDF)
                        </label>
                        <textarea
                            rows={4}
                            value={documentText}
                            onChange={(e) => setDocumentText(e.target.value)}
                            placeholder="Paste offer text or email body to run SimHash & shingle similarity checks..."
                            className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-xs font-mono text-slate-200"
                        />
                    </div>

                    <label className="flex items-center gap-2 text-xs text-slate-300 cursor-pointer">
                        <input
                            type="checkbox"
                            checked={scanOnly}
                            onChange={(e) => setScanOnly(e.target.checked)}
                            className="rounded border-slate-700 bg-slate-950"
                        />
                        Forensic dry-run only (do not save to {user.role === 'CANDIDATE' ? 'my Offer Vault' : 'Offers table'})
                    </label>

                    {error && (
                        <div className="p-3 rounded-lg bg-rose-500/10 border border-rose-500/30 text-xs text-rose-300">
                            {error}
                        </div>
                    )}

                    <button
                        type="submit"
                        disabled={loading}
                        className="w-full py-2.5 rounded-xl bg-emerald-600 hover:bg-emerald-500 text-white font-semibold text-sm transition cursor-pointer disabled:opacity-50"
                    >
                        {loading ? 'Running 6-Layer Forensic Scan…' : 'Run Forensic Verification & Duplicate Scan'}
                    </button>
                </form>

                {/* Results Panel */}
                <div className="lg:col-span-6 rounded-2xl border border-slate-800 bg-slate-900/70 p-5 flex flex-col">
                    {!result ? (
                        <div className="flex-1 flex flex-col items-center justify-center text-center py-14 text-slate-500 space-y-3">
                            <Fingerprint className="w-12 h-12 text-slate-700" />
                            <p className="text-sm font-medium text-slate-300">No Forensic Scan Executed Yet</p>
                            <p className="text-xs max-w-sm">
                                Upload an official PDF (downloadable from the Offer Vault), paste offer text, or click a test scenario above to inspect the detection engine output.
                            </p>
                        </div>
                    ) : (
                        <div className="space-y-4">
                            <div className="flex items-center justify-between gap-4 pb-4 border-b border-slate-800">
                                <div className="space-y-1.5">
                                    <VerdictBadge verdict={result.detection.verdict} />
                                    <p className="text-xs text-slate-400">
                                        Scan ID: <span className="font-mono text-slate-300">{result.scanId}</span>
                                        {result.offer && (
                                            <> · Saved as <span className="font-mono text-emerald-300">{result.offer.verificationCode}</span></>
                                        )}
                                    </p>
                                </div>
                                <div className="text-right">
                                    <div className={`text-3xl font-bold ${scoreColor}`}>
                                        {result.detection.authenticityScore}
                                        <span className="text-sm text-slate-500">/100</span>
                                    </div>
                                    <div className="text-[11px] text-slate-400">Authenticity Score</div>
                                </div>
                            </div>

                            <div className="flex flex-wrap gap-2">
                                <HashPill label="SHA-256" value={result.documentInfo.fileHash} />
                                <HashPill label="Content" value={result.documentInfo.contentHash} />
                                <HashPill label="SimHash" value={result.documentInfo.simHash} />
                            </div>

                            {result.documentInfo.isPdf && (
                                <div className="rounded-xl bg-slate-950 border border-slate-800 p-3 text-xs grid grid-cols-2 gap-2 text-slate-300">
                                    <div><span className="text-slate-500">PDF Version:</span> {result.documentInfo.forensics?.pdfVersion || 'Detected'}</div>
                                    <div><span className="text-slate-500">%%EOF Markers:</span> {result.documentInfo.forensics?.eofCount}</div>
                                    <div><span className="text-slate-500">Producer:</span> {result.documentInfo.forensics?.producer || 'None'}</div>
                                    <div><span className="text-slate-500">Creator:</span> {result.documentInfo.forensics?.creator || 'None'}</div>
                                </div>
                            )}

                            <div className="space-y-2.5 max-h-[380px] overflow-y-auto pr-1">
                                {result.detection.findings.map((f, idx) => (
                                    <div
                                        key={idx}
                                        className={`rounded-xl border p-3 text-xs ${f.passed
                                            ? 'bg-emerald-500/5 border-emerald-500/20'
                                            : 'bg-rose-500/5 border-rose-500/25'
                                            }`}
                                    >
                                        <div className="flex items-center justify-between gap-2 mb-1">
                                            <div className="flex items-center gap-2 font-semibold text-slate-100">
                                                {f.passed ? (
                                                    <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
                                                ) : (
                                                    <XCircle className="w-4 h-4 text-rose-400 shrink-0" />
                                                )}
                                                <span>{f.title}</span>
                                            </div>
                                            <SeverityBadge severity={f.severity} />
                                        </div>
                                        <p className="text-slate-400 pl-6">{f.detail}</p>
                                    </div>
                                ))}
                            </div>
                        </div>
                    )}
                </div>
            </div>
        </div>
    );
}

