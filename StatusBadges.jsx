import React from 'react';
import {
    AlertTriangle,
    CheckCircle2,
    CopyCheck,
    ShieldAlert,
    ShieldCheck,
    XCircle,
} from 'lucide-react';

export function VerdictBadge({ verdict }) {
    const map = {
        VERIFIED: {
            cls: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30',
            icon: CheckCircle2,
            label: 'VERIFIED AUTHENTIC',
        },
        DUPLICATE_DETECTED: {
            cls: 'bg-amber-500/15 text-amber-300 border-amber-500/30',
            icon: CopyCheck,
            label: 'DUPLICATE DETECTED',
        },
        SUSPICIOUS: {
            cls: 'bg-orange-500/15 text-orange-300 border-orange-500/30',
            icon: AlertTriangle,
            label: 'SUSPICIOUS',
        },
        FAKE_DETECTED: {
            cls: 'bg-rose-500/15 text-rose-300 border-rose-500/30',
            icon: XCircle,
            label: 'FAKE / TAMPERED',
        },
        BLACKLISTED_ISSUER: {
            cls: 'bg-rose-500/20 text-rose-200 border-rose-500/40',
            icon: ShieldAlert,
            label: 'BLACKLISTED ISSUER',
        },
    };
    const cfg = map[verdict] || {
        cls: 'bg-slate-700/40 text-slate-300 border-slate-600/40',
        icon: ShieldCheck,
        label: verdict || 'PENDING',
    };
    const Icon = cfg.icon;
    return (
        <span className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-xs font-semibold border ${cfg.cls}`}>
            <Icon className="w-3.5 h-3.5" />
            {cfg.label}
        </span>
    );
}

export function SeverityBadge({ severity }) {
    const map = {
        CRITICAL: 'bg-rose-500/20 text-rose-300 border-rose-500/40',
        HIGH: 'bg-orange-500/20 text-orange-300 border-orange-500/40',
        MEDIUM: 'bg-amber-500/20 text-amber-300 border-amber-500/40',
        LOW: 'bg-sky-500/20 text-sky-300 border-sky-500/40',
        INFO: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30',
    };
    return (
        <span className={`inline-flex items-center px-2 py-0.5 rounded text-[11px] font-semibold border ${map[severity] || map.LOW}`}>
            {severity}
        </span>
    );
}

export function RoleBadge({ role }) {
    const map = {
        CANDIDATE: 'bg-sky-500/15 text-sky-300 border-sky-500/30',
        HR_PROFESSIONAL: 'bg-violet-500/15 text-violet-300 border-violet-500/30',
        COMPANY_ADMIN: 'bg-indigo-500/15 text-indigo-300 border-indigo-500/30',
        MODERATOR: 'bg-amber-500/15 text-amber-300 border-amber-500/30',
    };
    return (
        <span className={`inline-flex items-center px-2 py-0.5 rounded-md text-[11px] font-medium border ${map[role] || 'bg-slate-800 text-slate-300 border-slate-700'}`}>
            {role?.replace('_', ' ')}
        </span>
    );
}

export function HashPill({ label, value }) {
    if (!value) return null;
    return (
        <span className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded bg-slate-900 border border-slate-800 text-[11px] font-mono text-slate-400">
            <span className="text-slate-500">{label}:</span>
            <span className="text-slate-200">{String(value).slice(0, 14)}…</span>
        </span>
    );
}

