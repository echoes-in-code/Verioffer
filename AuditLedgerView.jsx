import React, { useEffect, useState } from 'react';
import { CheckCircle2, Link2, RefreshCw, ShieldAlert } from 'lucide-react';
import { api } from './api.js';

export default function AuditLedgerView() {
    const [data, setData] = useState(null);
    const [loading, setLoading] = useState(true);

    async function load() {
        setLoading(true);
        try {
            const res = await api.auditLedger();
            setData(res);
        } finally {
            setLoading(false);
        }
    }

    useEffect(() => {
        load();
    }, []);

    return (
        <div className="space-y-5">
            <div className="flex flex-wrap items-center justify-between gap-4">
                <div>
                    <h2 className="text-xl font-bold text-white flex items-center gap-2">
                        <Link2 className="w-6 h-6 text-emerald-400" />
                        Tamper-Evident Cryptographic Audit Ledger
                    </h2>
                    <p className="text-xs text-slate-400 mt-1">
                        Every offer issuance, forensic flag, consent grant/access, and blacklist decision is SHA-256 hash-chained.
                    </p>
                </div>
                <button
                    type="button"
                    onClick={load}
                    className="px-3.5 py-2 rounded-xl bg-slate-900 border border-slate-700 hover:border-emerald-500/40 text-xs text-slate-200 flex items-center gap-2 cursor-pointer"
                >
                    <RefreshCw className="w-3.5 h-3.5" /> Re-Verify Hash Chain
                </button>
            </div>

            {data?.integrity && (
                <div
                    className={`rounded-2xl border p-4 flex flex-wrap items-center justify-between gap-3 ${data.integrity.valid
                        ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-200'
                        : 'bg-rose-500/10 border-rose-500/30 text-rose-200'
                        }`}
                >
                    <div className="flex items-center gap-2.5 text-sm font-semibold">
                        {data.integrity.valid ? (
                            <CheckCircle2 className="w-5 h-5 text-emerald-400" />
                        ) : (
                            <ShieldAlert className="w-5 h-5 text-rose-400" />
                        )}
                        <span>
                            {data.integrity.valid
                                ? `Hash Chain Integrity Verified (${data.integrity.totalEntries} immutable blocks)`
                                : `Integrity Violation: ${data.integrity.reason}`}
                        </span>
                    </div>
                    {data.integrity.headHash && (
                        <span className="text-xs font-mono opacity-80">
                            Head: {data.integrity.headHash.slice(0, 22)}…
                        </span>
                    )}
                </div>
            )}

            {loading ? (
                <div className="text-xs text-slate-400 py-10 text-center">Verifying ledger blocks…</div>
            ) : (
                <div className="space-y-2.5">
                    {data?.entries?.map((e) => (
                        <div
                            key={e.id}
                            className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 text-xs space-y-2"
                        >
                            <div className="flex flex-wrap items-center justify-between gap-2">
                                <div className="flex items-center gap-2">
                                    <span className="px-2 py-0.5 rounded bg-slate-800 text-slate-300 font-mono">
                                        #{e.id}
                                    </span>
                                    <span className="font-bold text-emerald-300">{e.eventType}</span>
                                    <span className="text-slate-400">by {e.actorEmail || 'system'}</span>
                                </div>
                                <span className="text-slate-500">{new Date(e.createdAt).toLocaleString()}</span>
                            </div>
                            <div className="font-mono text-[11px] text-slate-400 bg-slate-950 rounded-lg p-2.5 border border-slate-800 overflow-x-auto">
                                <div>Target: {e.targetType} / {e.targetId}</div>
                                <div>Prev: {e.prevHash}</div>
                                <div className="text-slate-200">Hash: {e.entryHash}</div>
                                <div className="text-sky-300/80 mt-1">Payload: {JSON.stringify(e.payload)}</div>
                            </div>
                        </div>
                    ))}
                </div>
            )}
        </div>
    );
}

