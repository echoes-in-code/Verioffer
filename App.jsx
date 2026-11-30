import React, { useEffect, useState } from 'react';
import {
    AlertOctagon,
    Building2,
    CheckCircle2,
    FileCheck2,
    Link2,
    LockKeyhole,
    LogOut,
    ScanSearch,
    ShieldAlert,
    ShieldCheck,
} from 'lucide-react';
import { api, getStoredToken, setStoredToken } from './api.js';
import AuthGate from './AuthGate.jsx';
import AuditLedgerView from './AuditLedgerView.jsx';
import ConsentVault from './ConsentVault.jsx';
import FraudAndBlacklist from './FraudAndBlacklist.jsx';
import OfferVault from './OfferVault.jsx';
import { RoleBadge } from './StatusBadges.jsx';
import VerificationLab from './VerificationLab.jsx';

const TABS = [
    { id: 'overview', label: 'Ecosystem Overview', icon: ShieldCheck },
    { id: 'lab', label: 'Verify & Detect Lab', icon: ScanSearch },
    { id: 'offers', label: 'Offer Vault', icon: FileCheck2 },
    { id: 'consents', label: 'Consent Sharing', icon: LockKeyhole },
    { id: 'fraud', label: 'Fraud & Blacklist', icon: AlertOctagon },
    { id: 'ledger', label: 'Audit Ledger', icon: Link2 },
];

export default function App() {
    const [user, setUser] = useState(null);
    const [booting, setBooting] = useState(true);
    const [activeTab, setActiveTab] = useState('overview');
    const [stats, setStats] = useState(null);
    const [offers, setOffers] = useState([]);
    const [companies, setCompanies] = useState([]);
    const [preselectedShareOffer, setPreselectedShareOffer] = useState(null);

    async function hydrateWorkspace() {
        const [s, o, c] = await Promise.all([api.stats(), api.offers(), api.companies()]);
        setStats(s);
        setOffers(o.offers);
        setCompanies(c.companies);
    }

    useEffect(() => {
        async function init() {
            const token = getStoredToken();
            if (!token) {
                setBooting(false);
                return;
            }
            try {
                const me = await api.me();
                setUser(me.user);
                await hydrateWorkspace();
            } catch {
                setStoredToken(null);
            } finally {
                setBooting(false);
            }
        }
        init();
    }, []);

    async function handleAuthSuccess(token, loggedInUser) {
        setStoredToken(token);
        setUser(loggedInUser);
        await hydrateWorkspace();
        setActiveTab('overview');
    }

    function handleLogout() {
        setStoredToken(null);
        setUser(null);
        setStats(null);
        setOffers([]);
    }

    if (booting) {
        return (
            <div className="min-h-screen bg-slate-950 flex items-center justify-center text-slate-400 text-sm">
                Initializing VeriOffer Cryptographic Session…
            </div>
        );
    }

    if (!user) {
        return <AuthGate onAuthSuccess={handleAuthSuccess} />;
    }

    return (
        <div className="min-h-screen bg-slate-950 text-slate-100 flex flex-col">
            {/* Top Bar */}
            <header className="border-b border-slate-800 bg-slate-950/90 backdrop-blur sticky top-0 z-30">
                <div className="max-w-7xl mx-auto px-4 sm:px-6 py-3.5 flex flex-wrap items-center justify-between gap-4">
                    <div className="flex items-center gap-3">
                        <div className="w-9 h-9 rounded-xl bg-emerald-500/15 border border-emerald-500/30 flex items-center justify-center">
                            <ShieldCheck className="w-5 h-5 text-emerald-400" />
                        </div>
                        <div>
                            <div className="flex items-center gap-2">
                                <span className="font-bold text-white tracking-tight">VeriOffer</span>
                                <span className="hidden sm:inline text-[11px] px-2 py-0.5 rounded bg-emerald-500/10 text-emerald-300 border border-emerald-500/20">
                                    Ledger {stats?.ledger?.valid ? 'Verified' : 'Checking'}
                                </span>
                            </div>
                            <p className="text-[11px] text-slate-400">
                                {user.company ? `${user.company.name} (${user.company.domain})` : user.headline || user.email}
                            </p>
                        </div>
                    </div>

                    <div className="flex items-center gap-3">
                        <div className="text-right hidden sm:block">
                            <div className="text-xs font-semibold text-white">{user.name}</div>
                            <div className="text-[11px] text-slate-400">{user.email}</div>
                        </div>
                        <RoleBadge role={user.role} />
                        <button
                            type="button"
                            onClick={handleLogout}
                            className="px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-800 hover:border-slate-700 text-xs text-slate-300 flex items-center gap-1.5 cursor-pointer"
                        >
                            <LogOut className="w-3.5 h-3.5" /> Switch / Sign Out
                        </button>
                    </div>
                </div>

                {/* Navigation Tabs */}
                <nav className="max-w-7xl mx-auto px-4 sm:px-6 flex gap-1 overflow-x-auto border-t border-slate-900">
                    {TABS.map((t) => {
                        const Icon = t.icon;
                        const active = activeTab === t.id;
                        return (
                            <button
                                key={t.id}
                                type="button"
                                onClick={() => setActiveTab(t.id)}
                                className={`px-3.5 py-2.5 text-xs font-medium flex items-center gap-2 border-b-2 transition whitespace-nowrap cursor-pointer ${active
                                    ? 'border-emerald-400 text-white bg-slate-900/50'
                                    : 'border-transparent text-slate-400 hover:text-slate-200'
                                    }`}
                            >
                                <Icon className={`w-4 h-4 ${active ? 'text-emerald-400' : 'text-slate-500'}`} />
                                {t.label}
                            </button>
                        );
                    })}
                </nav>
            </header>

            <main className="flex-1 max-w-7xl w-full mx-auto px-4 sm:px-6 py-7">
                {activeTab === 'overview' && (
                    <div className="space-y-6">
                        <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
                            <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-4">
                                <div className="text-xs text-slate-400">Verified Offers on Ledger</div>
                                <div className="text-2xl font-bold text-emerald-400 mt-1">
                                    {stats?.verifiedOffers ?? 0}
                                </div>
                                <div className="text-[11px] text-slate-500 mt-1">Ed25519 signed & domain-verified</div>
                            </div>
                            <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-4">
                                <div className="text-xs text-slate-400">Fake / Duplicate Flagged</div>
                                <div className="text-2xl font-bold text-rose-400 mt-1">
                                    {stats?.flaggedOffers ?? 0}
                                </div>
                                <div className="text-[11px] text-slate-500 mt-1">Caught by SimHash & PDF forensics</div>
                            </div>
                            <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-4">
                                <div className="text-xs text-slate-400">Active Consent Grants</div>
                                <div className="text-2xl font-bold text-sky-400 mt-1">
                                    {stats?.activeConsents ?? 0}
                                </div>
                                <div className="text-[11px] text-slate-500 mt-1">Scoped compensation shares</div>
                            </div>
                            <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-4">
                                <div className="text-xs text-slate-400">Verified Blacklist Entities</div>
                                <div className="text-2xl font-bold text-amber-400 mt-1">
                                    {stats?.activeBlacklist ?? 0}
                                </div>
                                <div className="text-[11px] text-slate-500 mt-1">
                                    {stats?.pendingReports ?? 0} report(s) pending review
                                </div>
                            </div>
                        </div>

                        <div className="grid lg:grid-cols-12 gap-6">
                            <div className="lg:col-span-7 rounded-2xl border border-slate-800 bg-slate-900/70 p-5 space-y-4">
                                <h3 className="text-sm font-semibold text-white flex items-center gap-2">
                                    <Building2 className="w-4 h-4 text-sky-400" />
                                    Registered Employer PKI & Domain Registry
                                </h3>
                                <div className="space-y-2.5">
                                    {companies.map((c) => (
                                        <div
                                            key={c.id}
                                            className="rounded-xl border border-slate-800 bg-slate-950 p-3.5 flex flex-wrap items-center justify-between gap-3 text-xs"
                                        >
                                            <div>
                                                <div className="font-semibold text-white flex items-center gap-2">
                                                    {c.name}
                                                    {c.verified ? (
                                                        <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-emerald-500/15 text-emerald-300 border border-emerald-500/30 text-[10px]">
                                                            <CheckCircle2 className="w-3 h-3" /> Verified Issuer
                                                        </span>
                                                    ) : c.blacklisted ? (
                                                        <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-rose-500/15 text-rose-300 border border-rose-500/30 text-[10px]">
                                                            <ShieldAlert className="w-3 h-3" /> Blacklisted
                                                        </span>
                                                    ) : (
                                                        <span className="px-2 py-0.5 rounded bg-slate-800 text-slate-400 text-[10px]">
                                                            Unverified
                                                        </span>
                                                    )}
                                                </div>
                                                <div className="text-slate-400 mt-0.5">
                                                    Domain: <span className="font-mono text-slate-300">{c.domain}</span> · {c.industry}
                                                </div>
                                            </div>
                                            <div className="text-right font-mono text-[11px] text-slate-400">
                                                Key FP: {c.public_key_fingerprint}
                                            </div>
                                        </div>
                                    ))}
                                </div>
                            </div>

                            <div className="lg:col-span-5 rounded-2xl border border-slate-800 bg-slate-900/70 p-5 space-y-4">
                                <h3 className="text-sm font-semibold text-white">Quick Workflows</h3>
                                <div className="space-y-2.5 text-xs">
                                    <button
                                        type="button"
                                        onClick={() => setActiveTab('lab')}
                                        className="w-full text-left p-3.5 rounded-xl bg-slate-950 border border-slate-800 hover:border-emerald-500/40 transition cursor-pointer"
                                    >
                                        <div className="font-semibold text-emerald-300">1. Detect Fake or Duplicate Offer Letters</div>
                                        <div className="text-slate-400 mt-0.5">Upload a PDF or run prebuilt tampering & spoofed domain test scenarios.</div>
                                    </button>
                                    <button
                                        type="button"
                                        onClick={() => setActiveTab('offers')}
                                        className="w-full text-left p-3.5 rounded-xl bg-slate-950 border border-slate-800 hover:border-sky-500/40 transition cursor-pointer"
                                    >
                                        <div className="font-semibold text-sky-300">2. Manage & Issue Signed Offer Letters</div>
                                        <div className="text-slate-400 mt-0.5">Download Ed25519-signed PDFs or issue new verified offers (HR/Admin).</div>
                                    </button>
                                    <button
                                        type="button"
                                        onClick={() => setActiveTab('consents')}
                                        className="w-full text-left p-3.5 rounded-xl bg-slate-950 border border-slate-800 hover:border-violet-500/40 transition cursor-pointer"
                                    >
                                        <div className="font-semibold text-violet-300">3. Consent-Based Compensation Sharing</div>
                                        <div className="text-slate-400 mt-0.5">Grant scoped, revocable exact or range-proof access or redeem a share token.</div>
                                    </button>
                                    <button
                                        type="button"
                                        onClick={() => setActiveTab('fraud')}
                                        className="w-full text-left p-3.5 rounded-xl bg-slate-950 border border-slate-800 hover:border-amber-500/40 transition cursor-pointer"
                                    >
                                        <div className="font-semibold text-amber-300">4. Fraud Reporting & Evidence-Backed Blacklist</div>
                                        <div className="text-slate-400 mt-0.5">File hashed fraud evidence, review disputes, or inspect blacklisted domains.</div>
                                    </button>
                                </div>
                            </div>
                        </div>
                    </div>
                )}

                {activeTab === 'lab' && (
                    <VerificationLab user={user} onOfferCreated={hydrateWorkspace} />
                )}

                {activeTab === 'offers' && (
                    <OfferVault
                        user={user}
                        offers={offers}
                        onRefresh={hydrateWorkspace}
                        onOpenShareModal={(offer) => {
                            setPreselectedShareOffer(offer);
                            setActiveTab('consents');
                        }}
                    />
                )}

                {activeTab === 'consents' && (
                    <ConsentVault
                        user={user}
                        offers={offers}
                        preselectedOffer={preselectedShareOffer}
                        onClearPreselect={() => setPreselectedShareOffer(null)}
                    />
                )}

                {activeTab === 'fraud' && <FraudAndBlacklist user={user} />}

                {activeTab === 'ledger' && <AuditLedgerView />}
            </main>
        </div>
    );
}

