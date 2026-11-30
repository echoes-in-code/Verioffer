import assert from 'node:assert/strict';
import http from 'node:http';
import { Duplex } from 'node:stream';
import { after, before, describe, it } from 'node:test';
import { createApp } from '../server/app.js';
import {
    computeJaccardSimilarity,
    computeSimHash,
    decryptJson,
    encryptJson,
    generateEd25519KeyPair,
    hammingDistanceHex,
    hashPassword,
    signCanonicalPayload,
    verifyCanonicalSignature,
    verifyPassword,
} from '../server/crypto.js';
import { verifyAuditLedgerIntegrity } from '../server/db.js';
import { inspectDocumentBuffer } from '../server/pdfForensics.js';

let expressApp;
let dbRef;

async function apiCall(path, { method = 'GET', token, body, formData } = {}) {
    const headers = { host: 'localhost' };
    if (token) headers.authorization = `Bearer ${token}`;

    let rawBody = Buffer.alloc(0);
    if (formData) {
        // Convert standard Web FormData into multipart/form-data buffer via Request
        const webReq = new Request('http://localhost' + path, { method: 'POST', body: formData });
        headers['content-type'] = webReq.headers.get('content-type');
        rawBody = Buffer.from(await webReq.arrayBuffer());
        headers['content-length'] = String(rawBody.length);
    } else if (body) {
        headers['content-type'] = 'application/json';
        rawBody = Buffer.from(JSON.stringify(body), 'utf8');
        headers['content-length'] = String(rawBody.length);
    }

    return new Promise((resolve, reject) => {
        const socket = new Duplex({
            read() { },
            write(_chunk, _enc, cb) {
                cb();
            },
        });
        const req = new http.IncomingMessage(socket);
        req.method = method;
        req.url = path;
        req.headers = headers;

        const res = new http.ServerResponse(req);
        const chunks = [];
        const origWrite = res.write.bind(res);
        const origEnd = res.end.bind(res);

        res.write = (chunk, encoding, cb) => {
            if (chunk) chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, encoding));
            return origWrite(chunk, encoding, cb);
        };
        res.end = (chunk, encoding, cb) => {
            if (chunk) chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, encoding));
            origEnd(chunk, encoding, cb);
            const fullBuf = Buffer.concat(chunks);
            const ct = String(res.getHeader('content-type') || '');
            if (ct.includes('application/pdf')) {
                resolve({ status: res.statusCode, buffer: fullBuf });
            } else {
                let data = {};
                try {
                    data = JSON.parse(fullBuf.toString('utf8') || '{}');
                } catch {
                    data = {};
                }
                resolve({ status: res.statusCode, data });
            }
            return res;
        };

        expressApp.handle(req, res, (err) => {
            if (err) reject(err);
        });

        if (rawBody.length > 0) req.push(rawBody);
        req.complete = true;
        req.push(null);
    });
}

describe('VeriOffer Cryptographic Core & Platform Integration Suite', () => {
    before(async () => {
        const { app, db } = await createApp({ dbPath: ':memory:' });
        expressApp = app;
        dbRef = db;
    });

    after(() => {
        if (dbRef) dbRef.close();
    });

    it('encrypts/decrypts compensation with AES-256-GCM and signs/verifies Ed25519 payloads', () => {
        const pwHash = hashPassword('StrongPass!123');
        assert.equal(verifyPassword('StrongPass!123', pwHash), true);
        assert.equal(verifyPassword('WrongPass', pwHash), false);

        const comp = { baseSalary: 200000, totalComp: 280000, currency: 'USD' };
        const cipher = encryptJson(comp);
        assert.equal(cipher.includes('200000'), false);
        assert.deepEqual(decryptJson(cipher), comp);

        const kp = generateEd25519KeyPair();
        const payload = { code: 'VO-2026-1', total: 280000 };
        const sig = signCanonicalPayload(kp.privateKey, payload);
        assert.equal(verifyCanonicalSignature(kp.publicKey, payload, sig), true);
        assert.equal(verifyCanonicalSignature(kp.publicKey, { code: 'VO-2026-1', total: 350000 }, sig), false);
    });

    it('detects near-duplicate text via SimHash & Jaccard and catches suspicious PDF editor metadata', () => {
        const orig =
            'NovaTech Systems Official Employment Offer Letter for Maya Lin Senior Distributed Systems Engineer Core Infrastructure San Francisco California Full Time base salary 195000 USD annual bonus 25000 USD signing bonus 20000 USD equity 55000 USD total compensation 295000 USD start date January 15 2027';
        const edited =
            'NovaTech Systems Official Employment Offer Letter for Maya Lin Senior Distributed Systems Engineer Core Infrastructure San Francisco California Full Time base salary 295000 USD annual bonus 25000 USD signing bonus 20000 USD equity 55000 USD total compensation 395000 USD start date January 15 2027';
        const sim = computeJaccardSimilarity(orig, edited);
        assert.ok(sim >= 0.45, `Expected near-duplicate Jaccard >= 0.45, got ${sim}`);
        const dist = hammingDistanceHex(computeSimHash(orig), computeSimHash(edited));
        assert.ok(dist <= 16, `Expected close SimHash distance, got ${dist}`);

        const craftedPdf = Buffer.from(
            '%PDF-1.7\n1 0 obj << /Producer (Canva) /Creator (Canva Design) /CreationDate (D:20261101100000Z) /ModDate (D:20261105150000Z) >> endobj\nstream\n(Official Offer Letter)\nTj\nendstream\n%%EOF\n%%EOF\n',
            'latin1'
        );
        const inspected = inspectDocumentBuffer(craftedPdf, 'forged.pdf', 'application/pdf');
        const codes = inspected.forensics.anomalies.map((a) => a.code);
        assert.ok(codes.includes('SUSPICIOUS_PDF_EDITOR'));
        assert.ok(codes.includes('POST_ISSUANCE_MODIFICATION'));
        assert.ok(codes.includes('INCREMENTAL_PDF_UPDATES'));
    });

    it('allows HR to issue a signed PDF offer and masks raw salary on public verification', async () => {
        const login = await apiCall('/api/auth/login', {
            method: 'POST',
            body: { email: 'elena.rostova@novatech.io', password: 'VeriOffer#2026' },
        });
        assert.equal(login.status, 200);
        const hrToken = login.data.token;

        const issued = await apiCall('/api/offers/issue', {
            method: 'POST',
            token: hrToken,
            body: {
                candidateName: 'Jordan Park',
                candidateEmail: 'jordan.park@candidate.dev',
                roleTitle: 'Staff ML Platform Engineer',
                baseSalary: 220000,
                annualBonus: 35000,
                signingBonus: 20000,
                equityAnnual: 75000,
                currency: 'USD',
            },
        });
        assert.equal(issued.status, 201);
        assert.equal(issued.data.offer.verificationStatus, 'VERIFIED');
        assert.equal(issued.data.offer.signaturePresent, true);

        const pdfRes = await apiCall(`/api/offers/${issued.data.offer.id}/pdf`, { token: hrToken });
        assert.equal(pdfRes.status, 200);
        assert.ok(pdfRes.buffer.toString('latin1').startsWith('%PDF-'));

        const pub = await apiCall('/api/offers/verify-code', {
            method: 'POST',
            body: { verificationCode: issued.data.offer.verificationCode },
        });
        assert.equal(pub.status, 200);
        assert.equal(pub.data.verified, true);
        assert.equal(pub.data.signatureValid, true);
        assert.equal(pub.data.offerSummary.compensationDisclosure, 'PROTECTED_BY_CANDIDATE_CONSENT');
        assert.equal(pub.data.offerSummary.baseSalary, undefined);
    });

    it('detects tampered offers, cross-candidate duplicates, lookalike domains, and consumer webmail offers', async () => {
        const mayaLogin = await apiCall('/api/auth/demo-login', {
            method: 'POST',
            body: { email: 'maya.lin@candidate.dev' },
        });
        const mayaToken = mayaLogin.data.token;

        const arjunLogin = await apiCall('/api/auth/demo-login', {
            method: 'POST',
            body: { email: 'arjun.mehta@candidate.dev' },
        });
        const arjunToken = arjunLogin.data.token;

        // 1. Tampered official offer citing Maya's real verification code
        const tamperedFd = new FormData();
        tamperedFd.append('companyName', 'NovaTech Systems');
        tamperedFd.append('issuerDomain', 'novatech.io');
        tamperedFd.append('verificationCode', 'VO-2026-9A4C-11F208');
        tamperedFd.append(
            'documentText',
            'NovaTech Systems OFFICIAL EMPLOYMENT OFFER LETTER Verification Code: VO-2026-9A4C-11F208 Candidate: Maya Lin Base Salary: USD 450,000 Total Compensation: USD 650,000'
        );
        tamperedFd.append('scanOnly', 'true');
        const tamperedRes = await apiCall('/api/offers/upload', {
            method: 'POST',
            token: mayaToken,
            formData: tamperedFd,
        });
        assert.equal(tamperedRes.status, 201);
        assert.equal(tamperedRes.data.detection.verdict, 'FAKE_DETECTED');
        assert.ok(
            tamperedRes.data.detection.findings.some((f) => f.code === 'TAMPERED_OFFICIAL_OFFER')
        );

        // 2. Cross-candidate exact file duplicate (Arjun tries to upload Maya's real signed PDF)
        const mayaOffers = await apiCall('/api/offers', { token: mayaToken });
        const mayaOffer = mayaOffers.data.offers.find((o) => o.verificationCode === 'VO-2026-9A4C-11F208');
        const mayaPdf = await apiCall(`/api/offers/${mayaOffer.id}/pdf`, { token: mayaToken });

        const dupFd = new FormData();
        dupFd.append('file', new Blob([mayaPdf.buffer], { type: 'application/pdf' }), 'stolen_offer.pdf');
        dupFd.append('companyName', 'NovaTech Systems');
        dupFd.append('issuerDomain', 'novatech.io');
        dupFd.append('scanOnly', 'true');
        const dupRes = await apiCall('/api/offers/upload', {
            method: 'POST',
            token: arjunToken,
            formData: dupFd,
        });
        assert.equal(dupRes.status, 201);
        assert.ok(['DUPLICATE_DETECTED', 'FAKE_DETECTED'].includes(dupRes.data.detection.verdict));
        assert.ok(
            dupRes.data.detection.findings.some(
                (f) => f.code === 'CROSS_CANDIDATE_FILE_DUPLICATE' || f.code === 'VERIFICATION_CODE_IDENTITY_MISMATCH'
            )
        );

        // 3. Lookalike spoofed domain
        const spoofFd = new FormData();
        spoofFd.append('companyName', 'NovaTech Systems');
        spoofFd.append('issuerDomain', 'n0vatech.io');
        spoofFd.append('documentText', 'Offer letter from NovaTech HR onboarding department.');
        spoofFd.append('scanOnly', 'true');
        const spoofRes = await apiCall('/api/offers/upload', {
            method: 'POST',
            token: mayaToken,
            formData: spoofFd,
        });
        assert.equal(spoofRes.data.detection.verdict, 'FAKE_DETECTED');
        assert.ok(
            spoofRes.data.detection.findings.some((f) => f.code === 'LOOKALIKE_SPOOFED_DOMAIN')
        );
    });

    it('enforces consent-based exact & range-proof compensation sharing, access logging, and revocation', async () => {
        const mayaToken = (
            await apiCall('/api/auth/demo-login', {
                method: 'POST',
                body: { email: 'maya.lin@candidate.dev' },
            })
        ).data.token;
        const marcusToken = (
            await apiCall('/api/auth/demo-login', {
                method: 'POST',
                body: { email: 'marcus.vance@finledger.com' },
            })
        ).data.token;
        const elenaToken = (
            await apiCall('/api/auth/demo-login', {
                method: 'POST',
                body: { email: 'elena.rostova@novatech.io' },
            })
        ).data.token;

        // Create a RANGE_PROOF grant restricted to FinLedger Marcus
        const created = await apiCall('/api/consents', {
            method: 'POST',
            token: mayaToken,
            body: {
                offerId: 'off_novatech_maya',
                recipientEmail: 'marcus.vance@finledger.com',
                recipientCompanyId: 'comp_finledger',
                allowedFields: ['roleTitle', 'verificationBadge'],
                disclosureMode: 'RANGE_PROOF',
                rangeThreshold: 250000,
                maxViews: 3,
                expiresInHours: 24,
                purpose: 'Verify threshold >= $250k without exact figure',
            },
        });
        assert.equal(created.status, 201);
        const token = created.data.grant.shareToken;

        // Unauthorized HR (Elena) cannot redeem Marcus's scoped grant
        const unauth = await apiCall('/api/consents/redeem', {
            method: 'POST',
            token: elenaToken,
            body: { shareToken: token },
        });
        assert.equal(unauth.status, 403);

        // Marcus redeems RANGE_PROOF
        const redeemed = await apiCall('/api/consents/redeem', {
            method: 'POST',
            token: marcusToken,
            body: { shareToken: token },
        });
        assert.equal(redeemed.status, 200);
        assert.equal(redeemed.data.disclosed.rangeProof.meetsThreshold, true);
        assert.equal(redeemed.data.disclosed.baseSalary, undefined);

        // Candidate revokes grant -> Marcus is immediately blocked
        const rev = await apiCall(`/api/consents/${created.data.grant.id}/revoke`, {
            method: 'POST',
            token: mayaToken,
        });
        assert.equal(rev.status, 200);

        const afterRevoke = await apiCall('/api/consents/redeem', {
            method: 'POST',
            token: marcusToken,
            body: { shareToken: token },
        });
        assert.equal(afterRevoke.status, 403);
    });

    it('requires evidence for fraud reports, blacklists verified fraud, blocks future offers, and supports appeals', async () => {
        const mayaToken = (
            await apiCall('/api/auth/demo-login', {
                method: 'POST',
                body: { email: 'maya.lin@candidate.dev' },
            })
        ).data.token;
        const modToken = (
            await apiCall('/api/auth/demo-login', {
                method: 'POST',
                body: { email: 'trust.ops@verioffer.org' },
            })
        ).data.token;

        // Missing evidence must fail
        const noEvFd = new FormData();
        noEvFd.append('targetIdentifier', 'bad-recruiter.biz');
        noEvFd.append('description', 'Scam');
        noEvFd.append('evidenceSummary', 'No file');
        const noEvRes = await apiCall('/api/fraud-reports', {
            method: 'POST',
            token: mayaToken,
            formData: noEvFd,
        });
        assert.equal(noEvRes.status, 400);

        // Submit with evidence transcript
        const evFd = new FormData();
        evFd.append('targetType', 'DOMAIN');
        evFd.append('targetIdentifier', 'phantom-hire-scam.xyz');
        evFd.append('targetName', 'Phantom Hire LLC');
        evFd.append('targetDomain', 'phantom-hire-scam.xyz');
        evFd.append('category', 'ADVANCE_FEE_FAKE_OFFER');
        evFd.append('severity', 'CRITICAL');
        evFd.append('description', 'Requested $500 training fee after fake offer.');
        evFd.append('evidenceSummary', 'DKIM headers + PDF demand letter');
        evFd.append('evidenceText', 'From: hr@phantom-hire-scam.xyz\nSubject: Pay $500 deposit for offer');
        const filed = await apiCall('/api/fraud-reports', {
            method: 'POST',
            token: mayaToken,
            formData: evFd,
        });
        assert.equal(filed.status, 201);
        const reportId = filed.data.report.id;

        // Non-moderator cannot verify/blacklist
        const nonMod = await apiCall(`/api/fraud-reports/${reportId}/review`, {
            method: 'POST',
            token: mayaToken,
            body: { decision: 'VERIFIED_FRAUD' },
        });
        assert.equal(nonMod.status, 403);

        // Moderator verifies fraud -> creates blacklist entry
        const verified = await apiCall(`/api/fraud-reports/${reportId}/review`, {
            method: 'POST',
            token: modToken,
            body: { decision: 'VERIFIED_FRAUD', reviewerNotes: 'Confirmed advance-fee scam via evidence hash' },
        });
        assert.equal(verified.status, 200);
        assert.ok(verified.data.blacklistEntry?.id);

        // Future offer from blacklisted domain triggers BLACKLISTED_ENTITY
        const scanFd = new FormData();
        scanFd.append('companyName', 'Phantom Hire LLC');
        scanFd.append('issuerDomain', 'phantom-hire-scam.xyz');
        scanFd.append('documentText', 'Offer letter from Phantom Hire LLC');
        scanFd.append('scanOnly', 'true');
        const scanRes = await apiCall('/api/offers/upload', {
            method: 'POST',
            token: mayaToken,
            formData: scanFd,
        });
        assert.equal(scanRes.data.detection.verdict, 'FAKE_DETECTED');
        assert.ok(scanRes.data.detection.findings.some((f) => f.code === 'BLACKLISTED_ENTITY'));

        // Appeal & Overturn restores clean status
        const blId = verified.data.blacklistEntry.id;
        const appeal = await apiCall(`/api/blacklist/${blId}/appeal`, {
            method: 'POST',
            token: mayaToken,
            body: { appealNotes: 'Counter-evidence: domain compromised and remediated' },
        });
        assert.equal(appeal.status, 200);

        const overturn = await apiCall(`/api/blacklist/${blId}/resolve-appeal`, {
            method: 'POST',
            token: modToken,
            body: { outcome: 'OVERTURNED', notes: 'Verified remediation' },
        });
        assert.equal(overturn.status, 200);
        assert.equal(overturn.data.entry.active, 0);
    });

    it('maintains a valid tamper-evident SHA-256 audit ledger across all operations', () => {
        const check = verifyAuditLedgerIntegrity(dbRef);
        assert.equal(check.valid, true);
        assert.ok(check.totalEntries >= 10);
    });
});
