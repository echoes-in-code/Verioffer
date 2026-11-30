import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import cors from 'cors';
import express from 'express';
import multer from 'multer';
import {
    createSessionToken,
    decryptJson,
    encryptJson,
    generateEd25519KeyPair,
    generateOpaqueToken,
    generateVerificationCode,
    hashPassword,
    sha256Hex,
    signCanonicalPayload,
    verifyCanonicalSignature,
    verifyPassword,
    verifySessionToken,
} from './crypto.js';
import { appendAuditLog, createDatabase, verifyAuditLedgerIntegrity } from './db.js';
import { extractDomainFromEmail, runOfferDetection } from './detectionEngine.js';
import { generateOfficialOfferPdfBuffer, inspectDocumentBuffer } from './pdfForensics.js';
import { computeCompBand, seedDatabaseIfEmpty } from './seed.js';

const upload = multer({
    storage: multer.memoryStorage(),
    limits: { fileSize: 10 * 1024 * 1024 },
});

function newId(prefix) {
    return `${prefix}_${crypto.randomBytes(6).toString('hex')}`;
}

function sanitizeUser(user, company = null) {
    if (!user) return null;
    return {
        id: user.id,
        email: user.email,
        name: user.name,
        role: user.role,
        companyId: user.company_id || null,
        domainVerified: Boolean(user.domain_verified),
        headline: user.headline || '',
        company: company
            ? {
                id: company.id,
                name: company.name,
                domain: company.domain,
                verified: Boolean(company.verified),
                blacklisted: Boolean(company.blacklisted),
                publicKeyFingerprint: company.public_key_fingerprint,
            }
            : null,
    };
}

function formatOfferForViewer(db, offer, viewer) {
    const isOwnerCandidate =
        viewer &&
        (offer.candidate_email.toLowerCase() === viewer.email.toLowerCase() ||
            offer.uploaded_by_user_id === viewer.id);
    const isIssuingCompany =
        viewer &&
        (viewer.role === 'HR_PROFESSIONAL' || viewer.role === 'COMPANY_ADMIN') &&
        viewer.company_id &&
        offer.company_id === viewer.company_id;

    const canViewExactComp = Boolean(isOwnerCandidate || isIssuingCompany);
    const comp = canViewExactComp ? decryptJson(offer.comp_encrypted) : null;

    let findings = [];
    try {
        findings = JSON.parse(offer.detection_summary_json || '[]');
    } catch {
        findings = [];
    }
    let forensics = {};
    try {
        forensics = JSON.parse(offer.forensics_json || '{}');
    } catch {
        forensics = {};
    }

    return {
        id: offer.id,
        verificationCode: offer.verification_code,
        offerRefCode: offer.offer_ref_code,
        companyId: offer.company_id,
        companyName: offer.company_name,
        issuerDomain: offer.issuer_domain,
        candidateName: canViewExactComp || viewer?.role === 'MODERATOR' ? offer.candidate_name : 'Protected Candidate',
        candidateEmail: canViewExactComp ? offer.candidate_email : undefined,
        roleTitle: offer.role_title,
        department: offer.department,
        location: offer.location,
        employmentType: offer.employment_type,
        startDate: offer.start_date,
        expiresAt: offer.expires_at,
        compensation: comp,
        compensationPrivacy: canViewExactComp ? 'DISCLOSED' : 'CONSENT_REQUIRED',
        compCurrency: offer.comp_currency,
        compTotalBand: canViewExactComp ? offer.comp_total_band : 'Consent Required',
        fileName: offer.file_name,
        fileHash: offer.file_hash,
        contentHash: offer.content_hash,
        simHash: offer.sim_hash,
        signaturePresent: Boolean(offer.signature_b64),
        sourceType: offer.source_type,
        verificationStatus: offer.verification_status,
        authenticityScore: offer.authenticity_score,
        findings,
        forensics,
        lifecycleStatus: offer.offer_lifecycle_status,
        issuedAt: offer.issued_at,
        createdAt: offer.created_at,
    };
}

export async function createApp({ db: providedDb, dbPath, skipSeed = false } = {}) {
    const db = providedDb || createDatabase(dbPath);
    if (!skipSeed) {
        await seedDatabaseIfEmpty(db);
    }

    const app = express();
    app.use(cors());
    app.use(express.json({ limit: '6mb' }));

    // Attach optional user from Bearer token
    app.use((req, _res, next) => {
        const header = req.headers.authorization || '';
        const token = header.startsWith('Bearer ') ? header.slice(7).trim() : null;
        if (token) {
            const claims = verifySessionToken(token);
            if (claims?.userId) {
                const user = db.prepare('SELECT * FROM users WHERE id = ?').get(claims.userId);
                if (user) {
                    req.user = user;
                    req.company = user.company_id
                        ? db.prepare('SELECT * FROM companies WHERE id = ?').get(user.company_id)
                        : null;
                }
            }
        }
        next();
    });

    function requireAuth(req, res, next) {
        if (!req.user) {
            return res.status(401).json({ error: 'Authentication required' });
        }
        next();
    }

    function requireRoles(...roles) {
        return (req, res, next) => {
            if (!req.user) return res.status(401).json({ error: 'Authentication required' });
            if (!roles.includes(req.user.role)) {
                return res.status(403).json({ error: `Role ${req.user.role} is not permitted for this action` });
            }
            next();
        };
    }

    // ---------------- Health & Stats ----------------
    app.get('/api/health', (_req, res) => {
        const ledger = verifyAuditLedgerIntegrity(db);
        res.json({ status: 'ok', service: 'VeriOffer Trust Platform', ledger });
    });

    app.get('/api/dashboard/stats', requireAuth, (req, res) => {
        const totalOffers = db.prepare('SELECT COUNT(*) AS c FROM offers').get().c;
        const verifiedOffers = db
            .prepare("SELECT COUNT(*) AS c FROM offers WHERE verification_status = 'VERIFIED'")
            .get().c;
        const flaggedOffers = db
            .prepare(
                "SELECT COUNT(*) AS c FROM offers WHERE verification_status IN ('FAKE_DETECTED','DUPLICATE_DETECTED','SUSPICIOUS')"
            )
            .get().c;
        const activeBlacklist = db
            .prepare('SELECT COUNT(*) AS c FROM blacklist_entries WHERE active = 1')
            .get().c;
        const pendingReports = db
            .prepare("SELECT COUNT(*) AS c FROM fraud_reports WHERE status IN ('SUBMITTED','UNDER_REVIEW','DISPUTED')")
            .get().c;
        const myConsents =
            req.user.role === 'CANDIDATE'
                ? db
                    .prepare('SELECT COUNT(*) AS c FROM consent_grants WHERE candidate_user_id = ? AND revoked_at IS NULL')
                    .get(req.user.id).c
                : db
                    .prepare(
                        'SELECT COUNT(*) AS c FROM consent_grants WHERE (LOWER(recipient_email) = LOWER(?) OR recipient_company_id = ?) AND revoked_at IS NULL'
                    )
                    .get(req.user.email, req.user.company_id || '').c;
        const ledger = verifyAuditLedgerIntegrity(db);
        const recentScans = db
            .prepare('SELECT * FROM verification_scans ORDER BY created_at DESC LIMIT 5')
            .all()
            .map((s) => ({
                id: s.id,
                fileName: s.file_name,
                verdict: s.verdict,
                authenticityScore: s.authenticity_score,
                createdAt: s.created_at,
            }));

        res.json({
            totalOffers,
            verifiedOffers,
            flaggedOffers,
            activeBlacklist,
            pendingReports,
            activeConsents: myConsents,
            ledger,
            recentScans,
        });
    });

    // ---------------- Auth & Companies ----------------
    app.post('/api/auth/register', (req, res) => {
        const { email, password, name, role = 'CANDIDATE', companyName, headline } = req.body || {};
        const cleanEmail = String(email || '').trim().toLowerCase();
        if (!cleanEmail || !password || !name) {
            return res.status(400).json({ error: 'Name, email, and password are required' });
        }
        if (String(password).length < 8) {
            return res.status(400).json({ error: 'Password must be at least 8 characters' });
        }
        if (!['CANDIDATE', 'HR_PROFESSIONAL', 'COMPANY_ADMIN'].includes(role)) {
            return res.status(400).json({ error: 'Invalid role selected' });
        }
        const existing = db.prepare('SELECT id FROM users WHERE LOWER(email) = ?').get(cleanEmail);
        if (existing) {
            return res.status(409).json({ error: 'An account with this email already exists' });
        }

        const domain = extractDomainFromEmail(cleanEmail);
        let company = null;
        let domainVerified = 0;

        if (role === 'HR_PROFESSIONAL' || role === 'COMPANY_ADMIN') {
            if (!domain) return res.status(400).json({ error: 'Valid corporate email required' });
            company = db.prepare('SELECT * FROM companies WHERE LOWER(domain) = ?').get(domain);
            if (!company && companyName) {
                const kp = generateEd25519KeyPair();
                const fp = sha256Hex(kp.publicKey).slice(0, 24).toUpperCase();
                const compId = newId('comp');
                const createdAt = new Date().toISOString();
                const isFreeMail = ['gmail.com', 'yahoo.com', 'outlook.com', 'hotmail.com'].includes(domain);
                db.prepare(
                    `INSERT INTO companies (id, name, domain, verified, verification_method, public_key_pem, private_key_encrypted, public_key_fingerprint, industry, headquarters, blacklisted, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
                ).run(
                    compId,
                    String(companyName).trim(),
                    domain,
                    isFreeMail ? 0 : 1,
                    isFreeMail ? 'Unverified Webmail' : 'Corporate Domain Email + Ed25519 PKI',
                    kp.publicKey,
                    encryptJson({ privateKey: kp.privateKey }),
                    fp,
                    'Technology & Enterprise',
                    'Verified Remote',
                    0,
                    createdAt
                );
                company = db.prepare('SELECT * FROM companies WHERE id = ?').get(compId);
                domainVerified = isFreeMail ? 0 : 1;
            } else if (company) {
                domainVerified = company.verified ? 1 : 0;
            }
        } else {
            domainVerified = 1;
        }

        const userId = newId('usr');
        const createdAt = new Date().toISOString();
        db.prepare(
            `INSERT INTO users (id, email, name, password_hash, role, company_id, domain_verified, headline, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
        ).run(
            userId,
            cleanEmail,
            String(name).trim(),
            hashPassword(password),
            role,
            company ? company.id : null,
            domainVerified,
            headline ? String(headline).trim() : '',
            createdAt
        );

        const user = db.prepare('SELECT * FROM users WHERE id = ?').get(userId);
        appendAuditLog(db, {
            eventType: 'USER_REGISTERED',
            actorUserId: user.id,
            actorEmail: user.email,
            targetType: 'USER',
            targetId: user.id,
            payload: { role: user.role, companyId: user.company_id },
        });

        const token = createSessionToken({ userId: user.id, role: user.role });
        res.status(201).json({ token, user: sanitizeUser(user, company) });
    });

    app.post('/api/auth/login', (req, res) => {
        const { email, password } = req.body || {};
        const cleanEmail = String(email || '').trim().toLowerCase();
        const user = db.prepare('SELECT * FROM users WHERE LOWER(email) = ?').get(cleanEmail);
        if (!user || !verifyPassword(String(password || ''), user.password_hash)) {
            return res.status(401).json({ error: 'Invalid email or password' });
        }
        const company = user.company_id
            ? db.prepare('SELECT * FROM companies WHERE id = ?').get(user.company_id)
            : null;
        const token = createSessionToken({ userId: user.id, role: user.role });
        res.json({ token, user: sanitizeUser(user, company) });
    });

    app.post('/api/auth/demo-login', (req, res) => {
        const { email } = req.body || {};
        const seededEmails = new Set([
            'maya.lin@candidate.dev',
            'arjun.mehta@candidate.dev',
            'elena.rostova@novatech.io',
            'marcus.vance@finledger.com',
            'trust.ops@verioffer.org',
        ]);
        const cleanEmail = String(email || '').trim().toLowerCase();
        if (!seededEmails.has(cleanEmail)) {
            return res.status(403).json({ error: 'Demo quick-login is restricted to seeded demo personas' });
        }
        const user = db.prepare('SELECT * FROM users WHERE LOWER(email) = ?').get(cleanEmail);
        if (!user) return res.status(404).json({ error: 'Demo persona not found' });
        const company = user.company_id
            ? db.prepare('SELECT * FROM companies WHERE id = ?').get(user.company_id)
            : null;
        const token = createSessionToken({ userId: user.id, role: user.role });
        res.json({ token, user: sanitizeUser(user, company) });
    });

    app.get('/api/auth/me', requireAuth, (req, res) => {
        res.json({ user: sanitizeUser(req.user, req.company) });
    });

    app.get('/api/companies', (_req, res) => {
        const companies = db
            .prepare(
                'SELECT id, name, domain, verified, verification_method, public_key_pem, public_key_fingerprint, industry, headquarters, blacklisted, created_at FROM companies ORDER BY verified DESC, name ASC'
            )
            .all()
            .map((c) => ({
                ...c,
                verified: Boolean(c.verified),
                blacklisted: Boolean(c.blacklisted),
            }));
        res.json({ companies });
    });

    // ---------------- Offers: List, Detail, Issue, Upload, Verify ----------------
    app.get('/api/offers', requireAuth, (req, res) => {
        let rows = [];
        if (req.user.role === 'CANDIDATE') {
            rows = db
                .prepare(
                    'SELECT * FROM offers WHERE LOWER(candidate_email) = LOWER(?) OR uploaded_by_user_id = ? ORDER BY created_at DESC'
                )
                .all(req.user.email, req.user.id);
        } else if (req.user.role === 'HR_PROFESSIONAL' || req.user.role === 'COMPANY_ADMIN') {
            rows = db
                .prepare(
                    'SELECT * FROM offers WHERE company_id = ? OR uploaded_by_user_id = ? ORDER BY created_at DESC'
                )
                .all(req.user.company_id || '', req.user.id);
        } else {
            // MODERATOR sees all offers (with candidate compensation masked!)
            rows = db.prepare('SELECT * FROM offers ORDER BY created_at DESC').all();
        }
        res.json({ offers: rows.map((r) => formatOfferForViewer(db, r, req.user)) });
    });

    app.get('/api/offers/:id', requireAuth, (req, res) => {
        const offer = db.prepare('SELECT * FROM offers WHERE id = ?').get(req.params.id);
        if (!offer) return res.status(404).json({ error: 'Offer not found' });
        const isOwner =
            offer.candidate_email.toLowerCase() === req.user.email.toLowerCase() ||
            offer.uploaded_by_user_id === req.user.id;
        const isIssuer = req.user.company_id && offer.company_id === req.user.company_id;
        if (!isOwner && !isIssuer && req.user.role !== 'MODERATOR') {
            return res.status(403).json({ error: 'Access denied to this offer record' });
        }
        res.json({ offer: formatOfferForViewer(db, offer, req.user) });
    });

    app.get('/api/offers/:id/pdf', requireAuth, async (req, res) => {
        const offer = db.prepare('SELECT * FROM offers WHERE id = ?').get(req.params.id);
        if (!offer) return res.status(404).json({ error: 'Offer not found' });
        const isOwner =
            offer.candidate_email.toLowerCase() === req.user.email.toLowerCase() ||
            offer.uploaded_by_user_id === req.user.id;
        const isIssuer = req.user.company_id && offer.company_id === req.user.company_id;
        if (!isOwner && !isIssuer) {
            return res.status(403).json({ error: 'Only the candidate or issuing HR may download the signed offer PDF' });
        }
        const company = offer.company_id
            ? db.prepare('SELECT * FROM companies WHERE id = ?').get(offer.company_id)
            : { name: offer.company_name, domain: offer.issuer_domain, public_key_fingerprint: 'EXTERNAL' };
        const comp = decryptJson(offer.comp_encrypted) || {};
        const pdfBuf = await generateOfficialOfferPdfBuffer(
            offer,
            company,
            comp,
            offer.signature_b64 || 'EXTERNAL_UNVERIFIED'
        );
        res.setHeader('Content-Type', 'application/pdf');
        res.setHeader(
            'Content-Disposition',
            `attachment; filename="${offer.file_name || `${offer.verification_code}.pdf`}"`
        );
        res.send(pdfBuf);
    });

    app.post(
        '/api/offers/issue',
        requireRoles('HR_PROFESSIONAL', 'COMPANY_ADMIN'),
        upload.single('file'),
        async (req, res) => {
            if (!req.company) {
                return res.status(400).json({ error: 'Your account must be linked to a verified company to issue offers' });
            }
            if (req.company.blacklisted) {
                return res.status(403).json({ error: 'Blacklisted companies cannot issue official offers' });
            }

            const body = req.body || {};
            const candidateEmail = String(body.candidateEmail || '').trim().toLowerCase();
            const candidateName = String(body.candidateName || '').trim();
            const roleTitle = String(body.roleTitle || '').trim();
            if (!candidateEmail || !candidateName || !roleTitle) {
                return res.status(400).json({ error: 'Candidate name, email, and role title are required' });
            }

            const baseSalary = Number(body.baseSalary || 0);
            const annualBonus = Number(body.annualBonus || 0);
            const signingBonus = Number(body.signingBonus || 0);
            const equityAnnual = Number(body.equityAnnual || 0);
            const currency = String(body.currency || 'USD').toUpperCase();
            const totalComp = baseSalary + annualBonus + signingBonus + equityAnnual;
            if (baseSalary <= 0 || totalComp <= 0) {
                return res.status(400).json({ error: 'Positive base salary is required' });
            }

            const verificationCode = generateVerificationCode();
            const offerRefCode =
                String(body.offerRefCode || '').trim() ||
                `${req.company.domain.split('.')[0].slice(0, 3).toUpperCase()}-${new Date().getFullYear()}-${crypto
                    .randomBytes(2)
                    .toString('hex')
                    .toUpperCase()}`;
            const issuedAt = new Date().toISOString();
            const expiresAt =
                body.expiresAt || new Date(Date.now() + 14 * 86400000).toISOString();

            const keyObj = decryptJson(req.company.private_key_encrypted);
            const signPayload = {
                verificationCode,
                offerRefCode,
                companyId: req.company.id,
                issuerDomain: req.company.domain,
                candidateEmail,
                roleTitle,
                totalComp,
                currency,
                issuedAt,
            };
            const signatureB64 = signCanonicalPayload(keyObj.privateKey, signPayload);

            const offerDraft = {
                id: newId('off'),
                verification_code: verificationCode,
                offer_ref_code: offerRefCode,
                candidate_name: candidateName,
                candidate_email: candidateEmail,
                role_title: roleTitle,
                department: String(body.department || 'Engineering').trim(),
                location: String(body.location || 'Remote / Hybrid').trim(),
                employment_type: String(body.employmentType || 'Full-Time').trim(),
                start_date: String(body.startDate || '').trim(),
                expires_at: expiresAt,
                issued_at: issuedAt,
            };

            const compObj = {
                currency,
                baseSalary,
                annualBonus,
                signingBonus,
                equityAnnual,
                totalComp,
            };

            let docInspection;
            let fileName;
            if (req.file) {
                fileName = req.file.originalname;
                docInspection = inspectDocumentBuffer(req.file.buffer, fileName, req.file.mimetype);
            } else {
                fileName = `${req.company.name.replace(/[^a-zA-Z0-9]/g, '_')}_Offer_${verificationCode}.pdf`;
                const pdfBuf = await generateOfficialOfferPdfBuffer(offerDraft, req.company, compObj, signatureB64);
                docInspection = inspectDocumentBuffer(pdfBuf, fileName, 'application/pdf');
            }

            const findings = [
                {
                    layer: 'CRYPTOGRAPHIC_LEDGER',
                    code: 'ED25519_SIGNATURE_VALID',
                    severity: 'INFO',
                    passed: true,
                    title: 'Issued Directly With Ed25519 Signature',
                    detail: `Signed by ${req.company.name} corporate key (${req.company.public_key_fingerprint}).`,
                },
            ];

            db.prepare(
                `INSERT INTO offers (
          id, verification_code, offer_ref_code, company_id, company_name, issuer_domain,
          issued_by_user_id, uploaded_by_user_id, candidate_email, candidate_name, role_title,
          department, location, employment_type, start_date, expires_at, comp_encrypted,
          comp_currency, comp_total_band, file_name, file_hash, content_hash, sim_hash,
          extracted_text, forensics_json, signature_b64, source_type, verification_status,
          authenticity_score, detection_summary_json, offer_lifecycle_status, issued_at, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
            ).run(
                offerDraft.id,
                offerDraft.verification_code,
                offerDraft.offer_ref_code,
                req.company.id,
                req.company.name,
                req.company.domain,
                req.user.id,
                null,
                offerDraft.candidate_email,
                offerDraft.candidate_name,
                offerDraft.role_title,
                offerDraft.department,
                offerDraft.location,
                offerDraft.employment_type,
                offerDraft.start_date,
                offerDraft.expires_at,
                encryptJson(compObj),
                currency,
                computeCompBand(totalComp, currency),
                fileName,
                docInspection.fileHash,
                docInspection.contentHash,
                docInspection.simHash,
                docInspection.extractedText,
                JSON.stringify(docInspection.forensics),
                signatureB64,
                'COMPANY_ISSUED',
                'VERIFIED',
                99,
                JSON.stringify(findings),
                'ACTIVE',
                issuedAt,
                issuedAt
            );

            appendAuditLog(db, {
                eventType: 'OFFER_ISSUED_SIGNED',
                actorUserId: req.user.id,
                actorEmail: req.user.email,
                targetType: 'OFFER',
                targetId: offerDraft.id,
                payload: {
                    verificationCode,
                    offerRefCode,
                    companyId: req.company.id,
                    fileHash: docInspection.fileHash,
                },
            });

            const created = db.prepare('SELECT * FROM offers WHERE id = ?').get(offerDraft.id);
            res.status(201).json({ offer: formatOfferForViewer(db, created, req.user) });
        }
    );

    // Upload or Scan an offer letter (multi-layer fake & duplicate detection)
    app.post('/api/offers/upload', requireAuth, upload.single('file'), (req, res) => {
        const body = req.body || {};
        const scanOnly = body.scanOnly === 'true' || body.scanOnly === true;

        let buffer;
        let fileName;
        let mimeType;
        if (req.file) {
            buffer = req.file.buffer;
            fileName = req.file.originalname;
            mimeType = req.file.mimetype;
        } else if (body.documentText) {
            buffer = Buffer.from(String(body.documentText), 'utf8');
            fileName = String(body.fileName || 'uploaded_offer.txt');
            mimeType = 'text/plain';
        } else {
            return res.status(400).json({ error: 'Please upload an offer letter file (PDF/TXT) or provide document text' });
        }

        const docInspection = inspectDocumentBuffer(buffer, fileName, mimeType);
        const companyName = String(body.companyName || '').trim() || 'Unknown Employer';
        const issuerDomain = String(body.issuerDomain || '').trim().toLowerCase() || '';
        const candidateEmail =
            req.user.role === 'CANDIDATE'
                ? req.user.email.toLowerCase()
                : String(body.candidateEmail || '').trim().toLowerCase();
        const candidateName =
            req.user.role === 'CANDIDATE'
                ? req.user.name
                : String(body.candidateName || 'Unverified Candidate').trim();

        const baseSalary = Number(body.baseSalary || 0);
        const annualBonus = Number(body.annualBonus || 0);
        const signingBonus = Number(body.signingBonus || 0);
        const equityAnnual = Number(body.equityAnnual || 0);
        const currency = String(body.currency || 'USD').toUpperCase();
        const totalComp =
            Number(body.totalComp || 0) || baseSalary + annualBonus + signingBonus + equityAnnual;

        const detection = runOfferDetection(db, docInspection, {
            companyName,
            issuerDomain,
            offerRefCode: body.offerRefCode,
            candidateEmail,
            candidateName,
            roleTitle: body.roleTitle,
            verificationCode: body.verificationCode,
            baseSalary,
            totalComp,
            currency,
        });

        const scanId = newId('scan');
        const now = new Date().toISOString();
        let savedOffer = null;

        if (!scanOnly) {
            const offerId = newId('off');
            const vCode = generateVerificationCode();
            const matchedCo = issuerDomain
                ? db.prepare('SELECT * FROM companies WHERE LOWER(domain) = ?').get(issuerDomain)
                : null;
            const compObj = { currency, baseSalary, annualBonus, signingBonus, equityAnnual, totalComp };

            db.prepare(
                `INSERT INTO offers (
          id, verification_code, offer_ref_code, company_id, company_name, issuer_domain,
          issued_by_user_id, uploaded_by_user_id, candidate_email, candidate_name, role_title,
          department, location, employment_type, start_date, expires_at, comp_encrypted,
          comp_currency, comp_total_band, file_name, file_hash, content_hash, sim_hash,
          extracted_text, forensics_json, signature_b64, source_type, verification_status,
          authenticity_score, detection_summary_json, offer_lifecycle_status, issued_at, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
            ).run(
                offerId,
                vCode,
                String(body.offerRefCode || `UPL-${crypto.randomBytes(3).toString('hex').toUpperCase()}`),
                matchedCo ? matchedCo.id : null,
                companyName,
                issuerDomain || 'unspecified.invalid',
                null,
                req.user.id,
                candidateEmail || req.user.email,
                candidateName,
                String(body.roleTitle || 'Unspecified Role').trim(),
                String(body.department || '').trim(),
                String(body.location || '').trim(),
                String(body.employmentType || 'Full-Time').trim(),
                String(body.startDate || '').trim(),
                body.expiresAt || null,
                encryptJson(compObj),
                currency,
                computeCompBand(totalComp, currency),
                fileName,
                docInspection.fileHash,
                docInspection.contentHash,
                docInspection.simHash,
                docInspection.extractedText,
                JSON.stringify(docInspection.forensics),
                null,
                'CANDIDATE_UPLOAD',
                detection.verdict,
                detection.authenticityScore,
                JSON.stringify(detection.findings),
                detection.verdict === 'FAKE_DETECTED' ? 'REVOKED' : 'ACTIVE',
                now,
                now
            );
            savedOffer = db.prepare('SELECT * FROM offers WHERE id = ?').get(offerId);
        }

        db.prepare(
            `INSERT INTO verification_scans (id, offer_id, scanned_by_user_id, file_name, file_hash, content_hash, sim_hash, authenticity_score, verdict, findings_json, matched_offer_ids_json, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
        ).run(
            scanId,
            savedOffer ? savedOffer.id : null,
            req.user.id,
            fileName,
            docInspection.fileHash,
            docInspection.contentHash,
            docInspection.simHash,
            detection.authenticityScore,
            detection.verdict,
            JSON.stringify(detection.findings),
            JSON.stringify(detection.matchedOfferIds),
            now
        );

        appendAuditLog(db, {
            eventType: `OFFER_SCAN_${detection.verdict}`,
            actorUserId: req.user.id,
            actorEmail: req.user.email,
            targetType: savedOffer ? 'OFFER' : 'SCAN',
            targetId: savedOffer ? savedOffer.id : scanId,
            payload: {
                verdict: detection.verdict,
                score: detection.authenticityScore,
                fileHash: docInspection.fileHash,
                matchedCount: detection.matchedOfferIds.length,
            },
        });

        res.status(201).json({
            scanId,
            detection,
            documentInfo: {
                fileName,
                fileHash: docInspection.fileHash,
                contentHash: docInspection.contentHash,
                simHash: docInspection.simHash,
                isPdf: docInspection.isPdf,
                embeddedVerificationCode: docInspection.embeddedVerificationCode,
                forensics: docInspection.forensics,
            },
            offer: savedOffer ? formatOfferForViewer(db, savedOffer, req.user) : null,
        });
    });

    // Public verification by verificationCode (strictly hides raw compensation)
    app.post('/api/offers/verify-code', (req, res) => {
        const code = String(req.body?.verificationCode || '').trim().toUpperCase();
        if (!code) return res.status(400).json({ error: 'Verification code is required' });
        const offer = db.prepare('SELECT * FROM offers WHERE UPPER(verification_code) = ?').get(code);
        if (!offer) {
            return res.status(404).json({
                verified: false,
                verdict: 'NOT_FOUND',
                message: `No offer record found for verification code ${code}.`,
            });
        }

        const company = offer.company_id
            ? db.prepare('SELECT * FROM companies WHERE id = ?').get(offer.company_id)
            : null;

        let signatureValid = false;
        if (company && offer.signature_b64) {
            const comp = decryptJson(offer.comp_encrypted) || {};
            signatureValid = verifyCanonicalSignature(
                company.public_key_pem,
                {
                    verificationCode: offer.verification_code,
                    offerRefCode: offer.offer_ref_code,
                    companyId: offer.company_id,
                    issuerDomain: offer.issuer_domain,
                    candidateEmail: offer.candidate_email,
                    roleTitle: offer.role_title,
                    totalComp: comp.totalComp,
                    currency: comp.currency,
                    issuedAt: offer.issued_at,
                },
                offer.signature_b64
            );
        }

        const blacklisted = Boolean(
            company?.blacklisted ||
            db
                .prepare('SELECT id FROM blacklist_entries WHERE active = 1 AND LOWER(domain) = LOWER(?)')
                .get(offer.issuer_domain)
        );

        res.json({
            verified: offer.verification_status === 'VERIFIED' && !blacklisted,
            verdict: blacklisted ? 'BLACKLISTED_ISSUER' : offer.verification_status,
            signatureValid,
            blacklisted,
            offerSummary: {
                verificationCode: offer.verification_code,
                offerRefCode: offer.offer_ref_code,
                companyName: offer.company_name,
                issuerDomain: offer.issuer_domain,
                companyVerified: Boolean(company?.verified),
                roleTitle: offer.role_title,
                lifecycleStatus: offer.offer_lifecycle_status,
                authenticityScore: offer.authenticity_score,
                issuedAt: offer.issued_at,
                compensationDisclosure: 'PROTECTED_BY_CANDIDATE_CONSENT',
            },
        });
    });

    app.patch('/api/offers/:id/lifecycle', requireAuth, (req, res) => {
        const { status } = req.body || {};
        if (!['ACCEPTED', 'DECLINED', 'REVOKED'].includes(status)) {
            return res.status(400).json({ error: 'Invalid lifecycle status' });
        }
        const offer = db.prepare('SELECT * FROM offers WHERE id = ?').get(req.params.id);
        if (!offer) return res.status(404).json({ error: 'Offer not found' });

        const isCandidateOwner = offer.candidate_email.toLowerCase() === req.user.email.toLowerCase();
        const isIssuer = req.user.company_id && offer.company_id === req.user.company_id;

        if ((status === 'ACCEPTED' || status === 'DECLINED') && !isCandidateOwner) {
            return res.status(403).json({ error: 'Only the recipient candidate can accept or decline this offer' });
        }
        if (status === 'REVOKED' && !isIssuer && req.user.role !== 'MODERATOR') {
            return res.status(403).json({ error: 'Only the issuing HR team or moderator can revoke this offer' });
        }

        db.prepare('UPDATE offers SET offer_lifecycle_status = ? WHERE id = ?').run(status, offer.id);
        appendAuditLog(db, {
            eventType: `OFFER_${status}`,
            actorUserId: req.user.id,
            actorEmail: req.user.email,
            targetType: 'OFFER',
            targetId: offer.id,
            payload: { verificationCode: offer.verification_code, newStatus: status },
        });
        const updated = db.prepare('SELECT * FROM offers WHERE id = ?').get(offer.id);
        res.json({ offer: formatOfferForViewer(db, updated, req.user) });
    });

    // ---------------- Consent-Based Verified Compensation Sharing ----------------
    app.get('/api/consents', requireAuth, (req, res) => {
        let grants = [];
        if (req.user.role === 'CANDIDATE') {
            grants = db
                .prepare(
                    `SELECT cg.*, o.company_name, o.role_title, o.verification_code, c.name AS recipient_company_name
           FROM consent_grants cg
           JOIN offers o ON o.id = cg.offer_id
           LEFT JOIN companies c ON c.id = cg.recipient_company_id
           WHERE cg.candidate_user_id = ?
           ORDER BY cg.created_at DESC`
                )
                .all(req.user.id);
        } else {
            grants = db
                .prepare(
                    `SELECT cg.*, o.company_name, o.role_title, o.verification_code, u.name AS candidate_name
           FROM consent_grants cg
           JOIN offers o ON o.id = cg.offer_id
           JOIN users u ON u.id = cg.candidate_user_id
           WHERE LOWER(cg.recipient_email) = LOWER(?) OR (cg.recipient_company_id IS NOT NULL AND cg.recipient_company_id = ?)
           ORDER BY cg.created_at DESC`
                )
                .all(req.user.email, req.user.company_id || '');
        }

        const formatted = grants.map((g) => {
            const logs = db
                .prepare('SELECT * FROM consent_access_logs WHERE grant_id = ? ORDER BY accessed_at DESC')
                .all(g.id)
                .map((l) => ({
                    id: l.id,
                    accessorEmail: l.accessor_email,
                    accessorCompanyName: l.accessor_company_name,
                    fieldsViewed: JSON.parse(l.fields_viewed_json || '[]'),
                    disclosureMode: l.disclosure_mode,
                    accessedAt: l.accessed_at,
                }));
            return {
                id: g.id,
                shareToken: g.share_token,
                offerId: g.offer_id,
                verificationCode: g.verification_code,
                issuingCompanyName: g.company_name,
                roleTitle: g.role_title,
                candidateName: g.candidate_name,
                recipientEmail: g.recipient_email,
                recipientCompanyId: g.recipient_company_id,
                recipientCompanyName: g.recipient_company_name,
                allowedFields: JSON.parse(g.allowed_fields_json || '[]'),
                disclosureMode: g.disclosure_mode,
                rangeThreshold: g.range_threshold,
                maxViews: g.max_views,
                viewsUsed: g.views_used,
                expiresAt: g.expires_at,
                revokedAt: g.revoked_at,
                purpose: g.purpose,
                createdAt: g.created_at,
                accessLogs: logs,
            };
        });

        res.json({ grants: formatted });
    });

    app.post('/api/consents', requireRoles('CANDIDATE'), (req, res) => {
        const {
            offerId,
            recipientEmail,
            recipientCompanyId,
            allowedFields = ['totalComp', 'baseSalary', 'roleTitle', 'verificationBadge'],
            disclosureMode = 'EXACT',
            rangeThreshold = null,
            maxViews = 5,
            expiresInHours = 168,
            purpose = 'Verified compensation disclosure',
        } = req.body || {};

        const offer = db.prepare('SELECT * FROM offers WHERE id = ?').get(offerId);
        if (!offer) return res.status(404).json({ error: 'Offer not found' });
        if (
            offer.candidate_email.toLowerCase() !== req.user.email.toLowerCase() &&
            offer.uploaded_by_user_id !== req.user.id
        ) {
            return res.status(403).json({ error: 'You can only grant consent for your own offers' });
        }
        if (offer.verification_status === 'FAKE_DETECTED') {
            return res.status(400).json({ error: 'Offers flagged as FAKE_DETECTED cannot be shared as verified compensation' });
        }
        if (!['EXACT', 'RANGE_PROOF'].includes(disclosureMode)) {
            return res.status(400).json({ error: 'Invalid disclosure mode' });
        }

        const grantId = newId('gr');
        const shareToken = generateOpaqueToken('shr');
        const expiresAt = new Date(Date.now() + Number(expiresInHours) * 3600 * 1000).toISOString();
        const createdAt = new Date().toISOString();

        db.prepare(
            `INSERT INTO consent_grants (id, share_token, offer_id, candidate_user_id, recipient_email, recipient_company_id, allowed_fields_json, disclosure_mode, range_threshold, max_views, views_used, expires_at, revoked_at, purpose, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
        ).run(
            grantId,
            shareToken,
            offer.id,
            req.user.id,
            recipientEmail ? String(recipientEmail).trim().toLowerCase() : null,
            recipientCompanyId || null,
            JSON.stringify(allowedFields),
            disclosureMode,
            rangeThreshold ? Number(rangeThreshold) : null,
            Math.max(1, Math.min(100, Number(maxViews) || 5)),
            0,
            expiresAt,
            null,
            String(purpose || '').trim(),
            createdAt
        );

        appendAuditLog(db, {
            eventType: 'CONSENT_GRANT_CREATED',
            actorUserId: req.user.id,
            actorEmail: req.user.email,
            targetType: 'CONSENT_GRANT',
            targetId: grantId,
            payload: {
                offerId: offer.id,
                recipientEmail: recipientEmail || 'TOKEN_BEARER',
                disclosureMode,
                expiresAt,
            },
        });

        res.status(201).json({
            grant: {
                id: grantId,
                shareToken,
                offerId: offer.id,
                recipientEmail: recipientEmail || null,
                recipientCompanyId: recipientCompanyId || null,
                allowedFields,
                disclosureMode,
                rangeThreshold: rangeThreshold ? Number(rangeThreshold) : null,
                maxViews: Math.max(1, Math.min(100, Number(maxViews) || 5)),
                viewsUsed: 0,
                expiresAt,
                purpose,
                createdAt,
            },
        });
    });

    app.post('/api/consents/:id/revoke', requireRoles('CANDIDATE'), (req, res) => {
        const grant = db.prepare('SELECT * FROM consent_grants WHERE id = ?').get(req.params.id);
        if (!grant) return res.status(404).json({ error: 'Consent grant not found' });
        if (grant.candidate_user_id !== req.user.id) {
            return res.status(403).json({ error: 'Only the granting candidate can revoke consent' });
        }
        const revokedAt = new Date().toISOString();
        db.prepare('UPDATE consent_grants SET revoked_at = ? WHERE id = ?').run(revokedAt, grant.id);
        appendAuditLog(db, {
            eventType: 'CONSENT_GRANT_REVOKED',
            actorUserId: req.user.id,
            actorEmail: req.user.email,
            targetType: 'CONSENT_GRANT',
            targetId: grant.id,
            payload: { offerId: grant.offer_id },
        });
        res.json({ revoked: true, revokedAt });
    });

    app.post('/api/consents/redeem', requireAuth, (req, res) => {
        const shareToken = String(req.body?.shareToken || '').trim();
        if (!shareToken) return res.status(400).json({ error: 'shareToken is required' });

        const grant = db.prepare('SELECT * FROM consent_grants WHERE share_token = ?').get(shareToken);
        if (!grant) return res.status(404).json({ error: 'Consent token not found' });
        if (grant.revoked_at) {
            return res.status(403).json({ error: 'Consent was revoked by the candidate' });
        }
        if (new Date(grant.expires_at).getTime() < Date.now()) {
            return res.status(403).json({ error: 'Consent grant has expired' });
        }
        if (grant.views_used >= grant.max_views) {
            return res.status(403).json({ error: 'Consent maximum view limit reached' });
        }

        // Enforce recipient restriction if set (candidate owner can still preview)
        const isCandidateOwner = grant.candidate_user_id === req.user.id;
        if (!isCandidateOwner) {
            if (
                grant.recipient_email &&
                grant.recipient_email.toLowerCase() !== req.user.email.toLowerCase()
            ) {
                return res.status(403).json({ error: 'This consent grant is restricted to a different recipient email' });
            }
            if (grant.recipient_company_id && grant.recipient_company_id !== req.user.company_id) {
                return res.status(403).json({ error: 'This consent grant is restricted to a different company' });
            }
        }

        const offer = db.prepare('SELECT * FROM offers WHERE id = ?').get(grant.offer_id);
        if (!offer) return res.status(404).json({ error: 'Linked offer not found' });
        const comp = decryptJson(offer.comp_encrypted) || {};
        const allowedFields = JSON.parse(grant.allowed_fields_json || '[]');
        const candidate = db.prepare('SELECT name, email FROM users WHERE id = ?').get(grant.candidate_user_id);

        const disclosed = {
            verificationCode: offer.verification_code,
            verificationStatus: offer.verification_status,
            authenticityScore: offer.authenticity_score,
            issuingCompany: offer.company_name,
            issuerDomain: offer.issuer_domain,
            candidateName: candidate?.name || offer.candidate_name,
            issuedAt: offer.issued_at,
            disclosureMode: grant.disclosure_mode,
        };

        if (allowedFields.includes('roleTitle')) disclosed.roleTitle = offer.role_title;
        if (allowedFields.includes('verificationBadge')) {
            disclosed.cryptographicallySigned = Boolean(offer.signature_b64);
        }

        if (grant.disclosure_mode === 'RANGE_PROOF') {
            const threshold = Number(grant.range_threshold || 0);
            disclosed.rangeProof = {
                currency: comp.currency || 'USD',
                threshold,
                meetsThreshold: Number(comp.totalComp || 0) >= threshold,
                verifiedBand: offer.comp_total_band,
            };
        } else {
            disclosed.currency = comp.currency || 'USD';
            if (allowedFields.includes('baseSalary')) disclosed.baseSalary = comp.baseSalary;
            if (allowedFields.includes('annualBonus')) disclosed.annualBonus = comp.annualBonus;
            if (allowedFields.includes('signingBonus')) disclosed.signingBonus = comp.signingBonus;
            if (allowedFields.includes('equityAnnual')) disclosed.equityAnnual = comp.equityAnnual;
            if (allowedFields.includes('totalComp')) disclosed.totalComp = comp.totalComp;
        }

        const accessedAt = new Date().toISOString();
        if (!isCandidateOwner) {
            db.prepare('UPDATE consent_grants SET views_used = views_used + 1 WHERE id = ?').run(grant.id);
        }
        db.prepare(
            `INSERT INTO consent_access_logs (id, grant_id, offer_id, accessor_user_id, accessor_email, accessor_company_name, fields_viewed_json, disclosure_mode, accessed_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
        ).run(
            newId('cal'),
            grant.id,
            offer.id,
            req.user.id,
            req.user.email,
            req.company?.name || 'Independent Verifier',
            JSON.stringify(allowedFields),
            grant.disclosure_mode,
            accessedAt
        );

        appendAuditLog(db, {
            eventType: 'CONSENT_COMPENSATION_ACCESSED',
            actorUserId: req.user.id,
            actorEmail: req.user.email,
            targetType: 'CONSENT_GRANT',
            targetId: grant.id,
            payload: {
                offerId: offer.id,
                disclosureMode: grant.disclosure_mode,
                fields: allowedFields,
            },
        });

        res.json({
            disclosed,
            remainingViews: Math.max(0, grant.max_views - (grant.views_used + (isCandidateOwner ? 0 : 1))),
            accessedAt,
        });
    });

    // ---------------- Fraud Reporting, Review, Disputes & Verified Blacklist ----------------
    app.get('/api/fraud-reports', requireAuth, (req, res) => {
        let reports;
        if (req.user.role === 'MODERATOR') {
            reports = db
                .prepare(
                    `SELECT fr.*, u.name AS reporter_name, u.email AS reporter_email
           FROM fraud_reports fr
           JOIN users u ON u.id = fr.reporter_user_id
           ORDER BY fr.created_at DESC`
                )
                .all();
        } else {
            reports = db
                .prepare(
                    `SELECT fr.*, u.name AS reporter_name, u.email AS reporter_email
           FROM fraud_reports fr
           JOIN users u ON u.id = fr.reporter_user_id
           WHERE fr.reporter_user_id = ?
              OR (fr.target_domain IS NOT NULL AND LOWER(fr.target_domain) = LOWER(?))
           ORDER BY fr.created_at DESC`
                )
                .all(req.user.id, req.company?.domain || '');
        }

        res.json({
            reports: reports.map((r) => ({
                ...r,
                evidenceMetadata: JSON.parse(r.evidence_metadata_json || '{}'),
            })),
        });
    });

    app.post('/api/fraud-reports', requireAuth, upload.single('evidenceFile'), (req, res) => {
        const body = req.body || {};
        const targetType = String(body.targetType || 'DOMAIN').toUpperCase();
        const targetIdentifier = String(body.targetIdentifier || '').trim();
        const targetName = String(body.targetName || targetIdentifier).trim();
        const targetDomain = String(body.targetDomain || '').trim().toLowerCase() || null;
        const category = String(body.category || 'FORGED_OFFER_LETTER').trim();
        const severity = String(body.severity || 'HIGH').toUpperCase();
        const description = String(body.description || '').trim();
        const evidenceSummary = String(body.evidenceSummary || '').trim();

        if (!targetIdentifier || !description || !evidenceSummary) {
            return res.status(400).json({
                error: 'Target identifier, incident description, and verifiable evidence summary are required',
            });
        }
        if (!['COMPANY', 'DOMAIN', 'RECRUITER', 'CANDIDATE', 'OFFER'].includes(targetType)) {
            return res.status(400).json({ error: 'Invalid targetType' });
        }
        if (!['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'].includes(severity)) {
            return res.status(400).json({ error: 'Invalid severity' });
        }

        let evidenceHash;
        let evidenceFileName = null;
        if (req.file) {
            evidenceHash = sha256Hex(req.file.buffer);
            evidenceFileName = req.file.originalname;
        } else if (body.evidenceText) {
            evidenceHash = sha256Hex(String(body.evidenceText));
            evidenceFileName = 'submitted_evidence_transcript.txt';
        } else {
            return res.status(400).json({
                error: 'Verifiable evidence attachment (file or raw email/header evidence text) is required for accountability',
            });
        }

        const reportId = newId('fr');
        const createdAt = new Date().toISOString();
        const metadata = {
            reporterRole: req.user.role,
            linkedScanId: body.linkedScanId || null,
            submittedAt: createdAt,
        };

        db.prepare(
            `INSERT INTO fraud_reports (
        id, reporter_user_id, target_type, target_identifier, target_name, target_domain,
        category, severity, description, linked_offer_id, evidence_file_name, evidence_file_hash,
        evidence_summary, evidence_metadata_json, status, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
        ).run(
            reportId,
            req.user.id,
            targetType,
            targetIdentifier,
            targetName,
            targetDomain,
            category,
            severity,
            description,
            body.linkedOfferId || null,
            evidenceFileName,
            evidenceHash,
            evidenceSummary,
            JSON.stringify(metadata),
            'UNDER_REVIEW',
            createdAt
        );

        appendAuditLog(db, {
            eventType: 'FRAUD_REPORT_FILED',
            actorUserId: req.user.id,
            actorEmail: req.user.email,
            targetType: 'FRAUD_REPORT',
            targetId: reportId,
            payload: {
                targetIdentifier,
                targetDomain,
                category,
                evidenceFileHash: evidenceHash,
            },
        });

        const created = db.prepare('SELECT * FROM fraud_reports WHERE id = ?').get(reportId);
        res.status(201).json({ report: created });
    });

    app.post('/api/fraud-reports/:id/review', requireRoles('MODERATOR'), (req, res) => {
        const { decision, reviewerNotes = '', addToBlacklist = true } = req.body || {};
        if (!['VERIFIED_FRAUD', 'DISMISSED'].includes(decision)) {
            return res.status(400).json({ error: 'Decision must be VERIFIED_FRAUD or DISMISSED' });
        }
        const report = db.prepare('SELECT * FROM fraud_reports WHERE id = ?').get(req.params.id);
        if (!report) return res.status(404).json({ error: 'Fraud report not found' });
        if (!report.evidence_file_hash) {
            return res.status(400).json({ error: 'Cannot verify fraud without a cryptographic evidence hash' });
        }

        const reviewedAt = new Date().toISOString();
        db.prepare(
            `UPDATE fraud_reports SET status = ?, reviewer_user_id = ?, reviewer_notes = ?, reviewed_at = ? WHERE id = ?`
        ).run(decision, req.user.id, String(reviewerNotes).trim(), reviewedAt, report.id);

        let blacklistEntry = null;
        if (decision === 'VERIFIED_FRAUD' && addToBlacklist) {
            const existingBl = db
                .prepare('SELECT * FROM blacklist_entries WHERE fraud_report_id = ?')
                .get(report.id);
            if (!existingBl) {
                const blId = newId('bl');
                db.prepare(
                    `INSERT INTO blacklist_entries (
            id, entity_type, entity_identifier, entity_name, domain, reason, category, severity,
            fraud_report_id, evidence_hash, evidence_summary, active, appeal_status, created_by_user_id, created_at, updated_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
                ).run(
                    blId,
                    report.target_type,
                    report.target_identifier,
                    report.target_name,
                    report.target_domain,
                    reviewerNotes || report.description,
                    report.category,
                    report.severity,
                    report.id,
                    report.evidence_file_hash,
                    report.evidence_summary,
                    1,
                    'NONE',
                    req.user.id,
                    reviewedAt,
                    reviewedAt
                );
                if (report.target_domain) {
                    db.prepare('UPDATE companies SET blacklisted = 1, verified = 0 WHERE LOWER(domain) = LOWER(?)').run(
                        report.target_domain
                    );
                }
                blacklistEntry = db.prepare('SELECT * FROM blacklist_entries WHERE id = ?').get(blId);
            }
        }

        appendAuditLog(db, {
            eventType: decision === 'VERIFIED_FRAUD' ? 'FRAUD_VERIFIED_BLACKLISTED' : 'FRAUD_REPORT_DISMISSED',
            actorUserId: req.user.id,
            actorEmail: req.user.email,
            targetType: 'FRAUD_REPORT',
            targetId: report.id,
            payload: {
                decision,
                evidenceHash: report.evidence_file_hash,
                blacklistId: blacklistEntry?.id || null,
            },
        });

        const updated = db.prepare('SELECT * FROM fraud_reports WHERE id = ?').get(report.id);
        res.json({ report: updated, blacklistEntry });
    });

    app.post('/api/fraud-reports/:id/dispute', requireAuth, (req, res) => {
        const { responseText } = req.body || {};
        if (!responseText) return res.status(400).json({ error: 'Dispute response text is required' });
        const report = db.prepare('SELECT * FROM fraud_reports WHERE id = ?').get(req.params.id);
        if (!report) return res.status(404).json({ error: 'Fraud report not found' });

        const matchesDomain =
            req.company?.domain &&
            report.target_domain &&
            req.company.domain.toLowerCase() === report.target_domain.toLowerCase();
        if (!matchesDomain && req.user.role !== 'MODERATOR') {
            return res.status(403).json({ error: 'Only the targeted entity or a moderator may submit a dispute' });
        }

        db.prepare('UPDATE fraud_reports SET entity_response = ?, status = ? WHERE id = ?').run(
            String(responseText).trim(),
            'DISPUTED',
            report.id
        );
        appendAuditLog(db, {
            eventType: 'FRAUD_REPORT_DISPUTED',
            actorUserId: req.user.id,
            actorEmail: req.user.email,
            targetType: 'FRAUD_REPORT',
            targetId: report.id,
            payload: { targetDomain: report.target_domain },
        });
        res.json({ report: db.prepare('SELECT * FROM fraud_reports WHERE id = ?').get(report.id) });
    });

    app.get('/api/blacklist', (req, res) => {
        const q = String(req.query.q || '').trim().toLowerCase();
        const includeInactive = req.query.includeInactive === 'true';
        let rows = db
            .prepare(
                includeInactive
                    ? 'SELECT * FROM blacklist_entries ORDER BY created_at DESC'
                    : 'SELECT * FROM blacklist_entries WHERE active = 1 ORDER BY created_at DESC'
            )
            .all();
        if (q) {
            rows = rows.filter(
                (r) =>
                    r.entity_name.toLowerCase().includes(q) ||
                    r.entity_identifier.toLowerCase().includes(q) ||
                    (r.domain || '').toLowerCase().includes(q) ||
                    r.category.toLowerCase().includes(q)
            );
        }
        res.json({ entries: rows.map((e) => ({ ...e, active: Boolean(e.active) })) });
    });

    app.post('/api/blacklist/:id/appeal', requireAuth, (req, res) => {
        const { appealNotes } = req.body || {};
        if (!appealNotes) return res.status(400).json({ error: 'Appeal notes & counter-evidence summary required' });
        const entry = db.prepare('SELECT * FROM blacklist_entries WHERE id = ?').get(req.params.id);
        if (!entry) return res.status(404).json({ error: 'Blacklist entry not found' });

        const updatedAt = new Date().toISOString();
        db.prepare(
            'UPDATE blacklist_entries SET appeal_status = ?, appeal_notes = ?, updated_at = ? WHERE id = ?'
        ).run('APPEAL_SUBMITTED', String(appealNotes).trim(), updatedAt, entry.id);

        appendAuditLog(db, {
            eventType: 'BLACKLIST_APPEAL_SUBMITTED',
            actorUserId: req.user.id,
            actorEmail: req.user.email,
            targetType: 'BLACKLIST',
            targetId: entry.id,
            payload: { domain: entry.domain },
        });
        res.json({ entry: db.prepare('SELECT * FROM blacklist_entries WHERE id = ?').get(entry.id) });
    });

    app.post('/api/blacklist/:id/resolve-appeal', requireRoles('MODERATOR'), (req, res) => {
        const { outcome, notes = '' } = req.body || {};
        if (!['UPHELD', 'OVERTURNED'].includes(outcome)) {
            return res.status(400).json({ error: 'Outcome must be UPHELD or OVERTURNED' });
        }
        const entry = db.prepare('SELECT * FROM blacklist_entries WHERE id = ?').get(req.params.id);
        if (!entry) return res.status(404).json({ error: 'Blacklist entry not found' });

        const updatedAt = new Date().toISOString();
        const active = outcome === 'OVERTURNED' ? 0 : 1;
        db.prepare(
            'UPDATE blacklist_entries SET active = ?, appeal_status = ?, appeal_notes = ?, updated_at = ? WHERE id = ?'
        ).run(active, outcome, String(notes || entry.appeal_notes || '').trim(), updatedAt, entry.id);

        if (outcome === 'OVERTURNED' && entry.domain) {
            db.prepare('UPDATE companies SET blacklisted = 0 WHERE LOWER(domain) = LOWER(?)').run(entry.domain);
        }

        appendAuditLog(db, {
            eventType: `BLACKLIST_APPEAL_${outcome}`,
            actorUserId: req.user.id,
            actorEmail: req.user.email,
            targetType: 'BLACKLIST',
            targetId: entry.id,
            payload: { outcome, active: Boolean(active) },
        });
        res.json({ entry: db.prepare('SELECT * FROM blacklist_entries WHERE id = ?').get(entry.id) });
    });

    // ---------------- Cryptographic Audit Ledger ----------------
    app.get('/api/audit-ledger', requireAuth, (_req, res) => {
        const integrity = verifyAuditLedgerIntegrity(db);
        const entries = db
            .prepare('SELECT * FROM audit_ledger ORDER BY id DESC LIMIT 60')
            .all()
            .map((row) => ({
                id: row.id,
                eventType: row.event_type,
                actorEmail: row.actor_email,
                targetType: row.target_type,
                targetId: row.target_id,
                payload: JSON.parse(row.payload_json || '{}'),
                prevHash: row.prev_hash,
                entryHash: row.entry_hash,
                createdAt: row.created_at,
            }));
        res.json({ integrity, entries });
    });

    // Serve built React frontend if present
    const distDir = path.resolve(process.cwd(), 'dist');
    if (fs.existsSync(distDir)) {
        app.use(express.static(distDir));
        app.get(/^(?!\/api).*/, (_req, res) => {
            res.sendFile(path.join(distDir, 'index.html'));
        });
    }

    return { app, db };
}

