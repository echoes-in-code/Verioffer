import React, { useState } from 'react';
import {
    Building2,
    CheckCircle2,
    FileSearch,
    Lock,
    Search,
    ShieldAlert,
    ShieldCheck,
    UserCheck,
    Users,
} from 'lucide-react';
import { api } from './api.js';
import { VerdictBadge } from './StatusBadges.jsx';

const DEMO_PERSONAS = [
    {
        email: 'maya.lin@candidate.dev',
        name: 'Maya Lin',
        role: 'CANDIDATE',
        sub: 'Holds verified NovaTech offer + consent grants',
        accent: 'border-sky-500/30 hover:border-sky-400/60 bg-sky-500/5',
    },
    {
        email: 'elena.rostova@novatech.io',
        name: 'Elena Rostova',
        role: 'HR_PROFESSIONAL',
        sub: 'NovaTech Systems — Issue signed offers & review scams',
        accent: 'border-violet-500/30 hover:border-violet-400/60 bg-violet-500/5',
    },
    {
        email: 'marcus.vance@finledger.com',
        name: 'Marcus Vance',
        role: 'COMPANY_ADMIN',
        sub: 'FinLedger Global — Redeem candidate comp shares',
        accent: 'border-indigo-500/30 hover:border-indigo-400/60 bg-indigo-500/5',
    },
    {
        email: 'trust.ops@verioffer.org',
        name: 'Priya Nair',
        role: 'MODERATOR',
        sub: 'Trust & Safety — Verify fraud evidence & blacklist',
        accent: 'border-amber-500/30 hover:border-amber-400/60 bg-amber-500/5',
    },
];

export default function AuthGate({ onAuthSuccess }) {
    const [mode, setMode] = useState('login');
    const [email, setEmail] = useState('');
    const [password, setPassword] = useState('');
    const [name, setName] = useState('');
    const [role, setRole] = useState('CANDIDATE');
    const [companyName, setCompanyName] = useState('');
    const [error, setError] = useState('');
    const [loading, setLoading] = useState(false);

    const [verifyCodeInput, setVerifyCodeInput] = useState('VO-2026-9A4C-11F208');
    const [publicResult, setPublicResult] = useState(null);
    const [publicError, setPublicError] = useState('');

    async function handleDemoLogin(demoEmail) {
        setError('');
        setLoading(true);
        try {
            const data = await api.demoLogin(demoEmail);
            onAuthSuccess(data.token, data.user);
        } catch (err) {
            setError(err.message);
        } finally {
            setLoading(false);
        }
    }

    async function handleSubmit(e) {
        e.preventDefault();
        setError('');
        setLoading(true);
        try {
            const data =
                mode === 'login'
                    ? await api.login(email, password)
                    : await api.register({ email, password, name, role, companyName });
            onAuthSuccess(data.token, data.user);
        } catch (err) {
            setError(err.message);
        } finally {
            setLoading(false);
        }
    }

    async function handlePublicVerify(e) {
        e.preventDefault();
        setPublicError('');
        setPublicResult(null);
        try {
            const data = await api.verifyCode(verifyCodeInput);
            setPublicResult(data);
        } catch (err) {
            setPublicError(err.message);
        }
    }

    return (
        <div className="min-h-screen bg-slate-950 text-slate-100 flex flex-col">
            <header className="border-b border-slate-800/80 bg-slate-950/90 backdrop-blur">
                <div className="max-w-7xl mx-auto px-6 py-4 flex items-center justify-between">
                    <div className="flex items-center gap-3">
                        <div className="w-10 h-10 rounded-xl bg-emerald-500/15 border border-emerald-500/30 flex items-center justify-center">
                            <ShieldCheck className="w-6 h-6 text-emerald-400" />
                        </div>
                        <div>
                            <h1 className="text-lg font-bold tracking-tight text-white">VeriOffer</h1>
                            <p className="text-xs text-slate-400">Cryptographic Recruitment Offer Verification & Trust Ledger</p>
                        </div>
                    </div>
                    <div className="hidden md:flex items-center gap-6 text-xs text-slate-400">
                        <span className="flex items-center gap-1.5"><Lock className="w-3.5 h-3.5 text-emerald-400" /> AES-256-GCM Comp Vault</span>
                        <span className="flex items-center gap-1.5"><UserCheck className="w-3.5 h-3.5 text-sky-400" /> Ed25519 Signed Offers</span>
                        <span className="flex items-center gap-1.5"><ShieldAlert className="w-3.5 h-3.5 text-amber-400" /> Evidence-Backed Blacklist</span>
                    </div>
                </div>
            </header>

            <main className="flex-1 max-w-7xl w-full mx-auto px-6 py-10 grid lg:grid-cols-12 gap-8 items-start">
                <div className="lg:col-span-7 space-y-6">
                    <div className="space-y-3">
                        <span className="inline-flex items-center gap-2 px-3 py-1 rounded-full text-xs font-medium bg-emerald-500/10 text-emerald-300 border border-emerald-500/20">
                            Zero-Trust Hiring Verification Ecosystem
                        </span>
                        <h2 className="text-3xl sm:text-4xl font-bold tracking-tight text-white leading-tight">
                            Detect fake & duplicate offers. Share verified compensation on your terms.
                        </h2>
                        <p className="text-slate-400 text-sm sm:text-base max-w-2xl">
                            Candidates, HR teams, and companies verify offer authenticity via Ed25519 digital signatures, multi-layer PDF & SimHash duplicate forensics, granular consent tokens, and an accountable evidence-backed blacklist.
                        </p>
                    </div>

                    {/* Instant Public Verification Box */}
                    <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-5 space-y-4">
                        <div className="flex items-center justify-between">
                            <div className="flex items-center gap-2">
                                <FileSearch className="w-5 h-5 text-emerald-400" />
                                <h3 className="text-sm font-semibold text-white">Public Offer Code Verification</h3>
                            </div>
                            <span className="text-[11px] text-slate-400">Raw salary remains private without candidate consent</span>
                        </div>
                        <form onSubmit={handlePublicVerify} className="flex gap-2">
                            <input
                                value={verifyCodeInput}
                                onChange={(e) => setVerifyCodeInput(e.target.value)}
                                placeholder="Enter Verification Code (e.g. VO-2026-9A4C-11F208)"
                                className="flex-1 px-3.5 py-2.5 rounded-xl bg-slate-950 border border-slate-800 text-sm font-mono text-white focus:outline-none focus:border-emerald-500"
                            />
                            <button
                                type="submit"
                                className="px-4 py-2.5 rounded-xl bg-emerald-600 hover:bg-emerald-500 text-white text-sm font-medium flex items-center gap-2 transition cursor-pointer"
                            >
                                <Search className="w-4 h-4" /> Verify
                            </button>
                        </form>
                        {publicError && (
                            <div className="text-xs text-rose-300 bg-rose-500/10 border border-rose-500/30 rounded-lg p-3">
                                {publicError}
                            </div>
                        )}
                        {publicResult && (
                            <div className="rounded-xl bg-slate-950 border border-slate-800 p-4 space-y-2 text-xs">
                                <div className="flex flex-wrap items-center justify-between gap-2">
                                    <VerdictBadge verdict={publicResult.verdict} />
                                    <span className="font-mono text-slate-400">
                                        Ed25519 Signature: {publicResult.signatureValid ? 'VALID' : 'ABSENT / UNVERIFIED'}
                                    </span>
                                </div>
                                <div className="grid sm:grid-cols-2 gap-2 pt-2 text-slate-300">
                                    <div><span className="text-slate-500">Issuer:</span> {publicResult.offerSummary.companyName} ({publicResult.offerSummary.issuerDomain})</div>
                                    <div><span className="text-slate-500">Role:</span> {publicResult.offerSummary.roleTitle}</div>
                                    <div><span className="text-slate-500">Authenticity Score:</span> {publicResult.offerSummary.authenticityScore}/100</div>
                                    <div><span className="text-slate-500">Compensation:</span> <span className="text-amber-300">Protected by Candidate Consent</span></div>
                                </div>
                            </div>
                        )}
                    </div>

                    {/* One-Click Demo Personas */}
                    <div className="space-y-3">
                        <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-slate-400">
                            <Users className="w-4 h-4 text-sky-400" />
                            Instant Demo Role Switcher
                        </div>
                        <div className="grid sm:grid-cols-2 gap-3">
                            {DEMO_PERSONAS.map((p) => (
                                <button
                                    key={p.email}
                                    type="button"
                                    disabled={loading}
                                    onClick={() => handleDemoLogin(p.email)}
                                    className={`text-left p-4 rounded-xl border transition cursor-pointer ${p.accent}`}
                                >
                                    <div className="flex items-center justify-between gap-2">
                                        <span className="font-semibold text-sm text-white">{p.name}</span>
                                        <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-slate-900 text-slate-300 border border-slate-700">
                                            {p.role}
                                        </span>
                                    </div>
                                    <p className="text-xs text-slate-400 mt-1">{p.sub}</p>
                                    <p className="text-[11px] font-mono text-slate-500 mt-2">{p.email}</p>
                                </button>
                            ))}
                        </div>
                    </div>
                </div>

                {/* Login / Register Card */}
                <div className="lg:col-span-5 rounded-2xl border border-slate-800 bg-slate-900/80 p-6 shadow-2xl">
                    <div className="flex rounded-xl bg-slate-950 p-1 border border-slate-800 mb-6">
                        <button
                            type="button"
                            onClick={() => { setMode('login'); setError(''); }}
                            className={`flex-1 py-2 text-sm font-medium rounded-lg transition cursor-pointer ${mode === 'login' ? 'bg-slate-800 text-white' : 'text-slate-400 hover:text-white'
                                }`}
                        >
                            Sign In
                        </button>
                        <button
                            type="button"
                            onClick={() => { setMode('register'); setError(''); }}
                            className={`flex-1 py-2 text-sm font-medium rounded-lg transition cursor-pointer ${mode === 'register' ? 'bg-slate-800 text-white' : 'text-slate-400 hover:text-white'
                                }`}
                        >
                            Create Account
                        </button>
                    </div>

                    <form onSubmit={handleSubmit} className="space-y-4">
                        {mode === 'register' && (
                            <>
                                <div>
                                    <label className="block text-xs font-medium text-slate-300 mb-1">Full Name</label>
                                    <input
                                        required
                                        value={name}
                                        onChange={(e) => setName(e.target.value)}
                                        placeholder="Alex Rivera"
                                        className="w-full px-3.5 py-2.5 rounded-xl bg-slate-950 border border-slate-800 text-sm text-white focus:outline-none focus:border-emerald-500"
                                    />
                                </div>
                                <div>
                                    <label className="block text-xs font-medium text-slate-300 mb-1">Account Role</label>
                                    <select
                                        value={role}
                                        onChange={(e) => setRole(e.target.value)}
                                        className="w-full px-3.5 py-2.5 rounded-xl bg-slate-950 border border-slate-800 text-sm text-white focus:outline-none focus:border-emerald-500"
                                    >
                                        <option value="CANDIDATE">Candidate (Upload & Consent-Share Offers)</option>
                                        <option value="HR_PROFESSIONAL">HR Professional (Issue & Verify Offers)</option>
                                        <option value="COMPANY_ADMIN">Company Admin (Register Domain & Keys)</option>
                                    </select>
                                </div>
                                {(role === 'HR_PROFESSIONAL' || role === 'COMPANY_ADMIN') && (
                                    <div>
                                        <label className="block text-xs font-medium text-slate-300 mb-1">
                                            Company Name (Paired with Corporate Email Domain)
                                        </label>
                                        <div className="relative">
                                            <Building2 className="w-4 h-4 text-slate-500 absolute left-3 top-3" />
                                            <input
                                                required
                                                value={companyName}
                                                onChange={(e) => setCompanyName(e.target.value)}
                                                placeholder="Acme Cloud Corp"
                                                className="w-full pl-9 pr-3.5 py-2.5 rounded-xl bg-slate-950 border border-slate-800 text-sm text-white focus:outline-none focus:border-emerald-500"
                                            />
                                        </div>
                                    </div>
                                )}
                            </>
                        )}

                        <div>
                            <label className="block text-xs font-medium text-slate-300 mb-1">Email Address</label>
                            <input
                                type="email"
                                required
                                value={email}
                                onChange={(e) => setEmail(e.target.value)}
                                placeholder="you@company.com"
                                className="w-full px-3.5 py-2.5 rounded-xl bg-slate-950 border border-slate-800 text-sm text-white focus:outline-none focus:border-emerald-500"
                            />
                        </div>

                        <div>
                            <label className="block text-xs font-medium text-slate-300 mb-1">Password</label>
                            <input
                                type="password"
                                required
                                value={password}
                                onChange={(e) => setPassword(e.target.value)}
                                placeholder="Min 8 characters (Demo: VeriOffer#2026)"
                                className="w-full px-3.5 py-2.5 rounded-xl bg-slate-950 border border-slate-800 text-sm text-white focus:outline-none focus:border-emerald-500"
                            />
                        </div>

                        {error && (
                            <div className="p-3 rounded-xl bg-rose-500/10 border border-rose-500/30 text-xs text-rose-300">
                                {error}
                            </div>
                        )}

                        <button
                            type="submit"
                            disabled={loading}
                            className="w-full py-2.5 rounded-xl bg-emerald-600 hover:bg-emerald-500 text-white font-semibold text-sm transition cursor-pointer disabled:opacity-50"
                        >
                            {loading ? 'Authenticating…' : mode === 'login' ? 'Sign In Securely' : 'Create Verified Account'}
                        </button>

                        <div className="pt-3 border-t border-slate-800 flex items-center gap-2 text-[11px] text-slate-400">
                            <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
                            <span>Demo accounts use password <code className="text-slate-200">VeriOffer#2026</code> or click any persona card on the left.</span>
                        </div>
                    </form>
                </div>
            </main>
        </div>
    );
}

