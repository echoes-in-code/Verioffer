import crypto from 'node:crypto';
import {
    canonicalizeText,
    computeSimHash,
    encryptJson,
    generateEd25519KeyPair,
    generateOpaqueToken,
    hashPassword,
    sha256Hex,
    signCanonicalPayload,
} from './crypto.js';
import { appendAuditLog } from './db.js';
import { generateOfficialOfferPdfBuffer, inspectDocumentBuffer } from './pdfForensics.js';

export function computeCompBand(totalComp, currency = 'USD') {
    const n = Number(totalComp || 0);
    if (n <= 0) return 'Undisclosed';
    const low = Math.floor(n / 20000) * 20000;
    const high = low + 20000;
    return `${currency} ${low.toLocaleString('en-US')} - ${high.toLocaleString('en-US')}`;
}

export async function seedDatabaseIfEmpty(db) {
    const count = db.prepare('SELECT COUNT(*) AS c FROM users').get().c;
    if (count > 0) return;

    const now = new Date().toISOString();
    const daysAgo = (d) => new Date(Date.now() - d * 86400000).toISOString();
    const daysFromNow = (d) => new Date(Date.now() + d * 86400000).toISOString();

    // 1. Seed Companies with real Ed25519 Keypairs
    const companiesSeed = [
        {
            id: 'comp_novatech',
            name: 'NovaTech Systems',
            domain: 'novatech.io',
            verified: 1,
            verificationMethod: 'DNS TXT + Corporate PKI',
            industry: 'Cloud Infrastructure & AI',
            headquarters: 'San Francisco, CA',
            blacklisted: 0,
        },
        {
            id: 'comp_finledger',
            name: 'FinLedger Global',
            domain: 'finledger.com',
            verified: 1,
            verificationMethod: 'DNS TXT + Domain Email Attestation',
            industry: 'Enterprise Fintech',
            headquarters: 'New York, NY',
            blacklisted: 0,
        },
        {
            id: 'comp_apex_talent',
            name: 'Apex Phantom Staffing',
            domain: 'apex-phantom-hr.biz',
            verified: 0,
            verificationMethod: 'Unverified',
            industry: 'Staffing Agency',
            headquarters: 'Unknown',
            blacklisted: 1,
        },
    ];

    const companyKeyMap = {};
    const insertCompany = db.prepare(`
    INSERT INTO companies (id, name, domain, verified, verification_method, public_key_pem, private_key_encrypted, public_key_fingerprint, industry, headquarters, blacklisted, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);

    for (const c of companiesSeed) {
        const kp = generateEd25519KeyPair();
        const fp = sha256Hex(kp.publicKey).slice(0, 24).toUpperCase();
        companyKeyMap[c.id] = { ...c, publicKey: kp.publicKey, privateKey: kp.privateKey, fp };
        insertCompany.run(
            c.id,
            c.name,
            c.domain,
            c.verified,
            c.verificationMethod,
            kp.publicKey,
            encryptJson({ privateKey: kp.privateKey }),
            fp,
            c.industry,
            c.headquarters,
            c.blacklisted,
            daysAgo(30)
        );
    }

    // 2. Seed Users across all 4 roles
    const demoPasswordHash = hashPassword('VeriOffer#2026');
    const usersSeed = [
        {
            id: 'usr_cand_maya',
            email: 'maya.lin@candidate.dev',
            name: 'Maya Lin',
            role: 'CANDIDATE',
            companyId: null,
            domainVerified: 1,
            headline: 'Senior Distributed Systems Engineer',
        },
        {
            id: 'usr_cand_arjun',
            email: 'arjun.mehta@candidate.dev',
            name: 'Arjun Mehta',
            role: 'CANDIDATE',
            companyId: null,
            domainVerified: 1,
            headline: 'Staff Security Engineer',
        },
        {
            id: 'usr_hr_elena',
            email: 'elena.rostova@novatech.io',
            name: 'Elena Rostova',
            role: 'HR_PROFESSIONAL',
            companyId: 'comp_novatech',
            domainVerified: 1,
            headline: 'Principal Talent Partner @ NovaTech Systems',
        },
        {
            id: 'usr_admin_marcus',
            email: 'marcus.vance@finledger.com',
            name: 'Marcus Vance',
            role: 'COMPANY_ADMIN',
            companyId: 'comp_finledger',
            domainVerified: 1,
            headline: 'VP People Operations @ FinLedger Global',
        },
        {
            id: 'usr_mod_trust',
            email: 'trust.ops@verioffer.org',
            name: 'Priya Nair (Trust & Safety)',
            role: 'MODERATOR',
            companyId: null,
            domainVerified: 1,
            headline: 'Lead Fraud Investigator & Blacklist Arbiter',
        },
    ];

    const insertUser = db.prepare(`
    INSERT INTO users (id, email, name, password_hash, role, company_id, domain_verified, headline, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);
    for (const u of usersSeed) {
        insertUser.run(
            u.id,
            u.email,
            u.name,
            demoPasswordHash,
            u.role,
            u.companyId,
            u.domainVerified,
            u.headline,
            daysAgo(25)
        );
    }

    // 3. Seed Official Signed Offers (real PDFs + Ed25519 signatures!)
    const insertOffer = db.prepare(`
    INSERT INTO offers (
      id, verification_code, offer_ref_code, company_id, company_name, issuer_domain,
      issued_by_user_id, uploaded_by_user_id, candidate_email, candidate_name, role_title,
      department, location, employment_type, start_date, expires_at, comp_encrypted,
      comp_currency, comp_total_band, file_name, file_hash, content_hash, sim_hash,
      extracted_text, forensics_json, signature_b64, source_type, verification_status,
      authenticity_score, detection_summary_json, offer_lifecycle_status, issued_at, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);

    const offer1Comp = {
        currency: 'USD',
        baseSalary: 195000,
        annualBonus: 25000,
        signingBonus: 20000,
        equityAnnual: 55000,
        totalComp: 295000,
    };
    const offer1IssuedAt = daysAgo(7);
    const offer1Payload = {
        verificationCode: 'VO-2026-9A4C-11F208',
        offerRefCode: 'NT-ENG-2026-441',
        companyId: 'comp_novatech',
        issuerDomain: 'novatech.io',
        candidateEmail: 'maya.lin@candidate.dev',
        roleTitle: 'Senior Distributed Systems Engineer',
        totalComp: offer1Comp.totalComp,
        currency: offer1Comp.currency,
        issuedAt: offer1IssuedAt,
    };
    const offer1Sig = signCanonicalPayload(companyKeyMap.comp_novatech.privateKey, offer1Payload);
    const offer1Row = {
        id: 'off_novatech_maya',
        verification_code: offer1Payload.verificationCode,
        offer_ref_code: offer1Payload.offerRefCode,
        candidate_name: 'Maya Lin',
        candidate_email: 'maya.lin@candidate.dev',
        role_title: offer1Payload.roleTitle,
        department: 'Core Infrastructure',
        location: 'San Francisco, CA (Hybrid)',
        employment_type: 'Full-Time',
        start_date: daysFromNow(30).slice(0, 10),
        expires_at: daysFromNow(14),
        issued_at: offer1IssuedAt,
    };
    const offer1Pdf = await generateOfficialOfferPdfBuffer(
        offer1Row,
        {
            name: 'NovaTech Systems',
            domain: 'novatech.io',
            public_key_fingerprint: companyKeyMap.comp_novatech.fp,
        },
        offer1Comp,
        offer1Sig
    );
    const offer1Inspect = inspectDocumentBuffer(offer1Pdf, 'NovaTech_Offer_MayaLin.pdf', 'application/pdf');

    insertOffer.run(
        offer1Row.id,
        offer1Row.verification_code,
        offer1Row.offer_ref_code,
        'comp_novatech',
        'NovaTech Systems',
        'novatech.io',
        'usr_hr_elena',
        null,
        offer1Row.candidate_email,
        offer1Row.candidate_name,
        offer1Row.role_title,
        offer1Row.department,
        offer1Row.location,
        offer1Row.employment_type,
        offer1Row.start_date,
        offer1Row.expires_at,
        encryptJson(offer1Comp),
        'USD',
        computeCompBand(offer1Comp.totalComp, 'USD'),
        'NovaTech_Offer_MayaLin.pdf',
        offer1Inspect.fileHash,
        offer1Inspect.contentHash,
        offer1Inspect.simHash,
        offer1Inspect.extractedText,
        JSON.stringify(offer1Inspect.forensics),
        offer1Sig,
        'COMPANY_ISSUED',
        'VERIFIED',
        99,
        JSON.stringify([
            {
                layer: 'CRYPTOGRAPHIC_LEDGER',
                code: 'ED25519_SIGNATURE_VALID',
                severity: 'INFO',
                passed: true,
                title: 'Issued Directly With Ed25519 Signature',
                detail: 'Signed by NovaTech Systems verified corporate key.',
            },
        ]),
        'ACTIVE',
        offer1IssuedAt,
        offer1IssuedAt
    );

    // Offer 2: FinLedger offer for Arjun
    const offer2Comp = {
        currency: 'USD',
        baseSalary: 210000,
        annualBonus: 30000,
        signingBonus: 15000,
        equityAnnual: 45000,
        totalComp: 300000,
    };
    const offer2IssuedAt = daysAgo(4);
    const offer2Payload = {
        verificationCode: 'VO-2026-7B1E-882C10',
        offerRefCode: 'FL-SEC-2026-109',
        companyId: 'comp_finledger',
        issuerDomain: 'finledger.com',
        candidateEmail: 'arjun.mehta@candidate.dev',
        roleTitle: 'Staff Security Architect',
        totalComp: offer2Comp.totalComp,
        currency: offer2Comp.currency,
        issuedAt: offer2IssuedAt,
    };
    const offer2Sig = signCanonicalPayload(companyKeyMap.comp_finledger.privateKey, offer2Payload);
    const offer2Row = {
        id: 'off_finledger_arjun',
        verification_code: offer2Payload.verificationCode,
        offer_ref_code: offer2Payload.offerRefCode,
        candidate_name: 'Arjun Mehta',
        candidate_email: 'arjun.mehta@candidate.dev',
        role_title: offer2Payload.roleTitle,
        department: 'Platform Trust & Security',
        location: 'New York, NY (Hybrid)',
        employment_type: 'Full-Time',
        start_date: daysFromNow(45).slice(0, 10),
        expires_at: daysFromNow(21),
        issued_at: offer2IssuedAt,
    };
    const offer2Pdf = await generateOfficialOfferPdfBuffer(
        offer2Row,
        {
            name: 'FinLedger Global',
            domain: 'finledger.com',
            public_key_fingerprint: companyKeyMap.comp_finledger.fp,
        },
        offer2Comp,
        offer2Sig
    );
    const offer2Inspect = inspectDocumentBuffer(offer2Pdf, 'FinLedger_Offer_ArjunMehta.pdf', 'application/pdf');

    insertOffer.run(
        offer2Row.id,
        offer2Row.verification_code,
        offer2Row.offer_ref_code,
        'comp_finledger',
        'FinLedger Global',
        'finledger.com',
        'usr_admin_marcus',
        null,
        offer2Row.candidate_email,
        offer2Row.candidate_name,
        offer2Row.role_title,
        offer2Row.department,
        offer2Row.location,
        offer2Row.employment_type,
        offer2Row.start_date,
        offer2Row.expires_at,
        encryptJson(offer2Comp),
        'USD',
        computeCompBand(offer2Comp.totalComp, 'USD'),
        'FinLedger_Offer_ArjunMehta.pdf',
        offer2Inspect.fileHash,
        offer2Inspect.contentHash,
        offer2Inspect.simHash,
        offer2Inspect.extractedText,
        JSON.stringify(offer2Inspect.forensics),
        offer2Sig,
        'COMPANY_ISSUED',
        'VERIFIED',
        99,
        JSON.stringify([
            {
                layer: 'CRYPTOGRAPHIC_LEDGER',
                code: 'ED25519_SIGNATURE_VALID',
                severity: 'INFO',
                passed: true,
                title: 'Issued Directly With Ed25519 Signature',
                detail: 'Signed by FinLedger Global verified corporate key.',
            },
        ]),
        'ACTIVE',
        offer2IssuedAt,
        offer2IssuedAt
    );

    // Offer 3: Detected Fake Offer from Blacklisted Domain (for immediate visibility in Detection Lab)
    const fakeText =
        'Congratulations! Apex Phantom Staffing offers you Principal AI Consultant at $280,000 USD base salary. Please pay $450 background onboarding deposit to activate laptop shipment.';
    const fakeComp = {
        currency: 'USD',
        baseSalary: 280000,
        annualBonus: 0,
        signingBonus: 0,
        equityAnnual: 0,
        totalComp: 280000,
    };
    insertOffer.run(
        'off_fake_apex',
        'VO-2026-FAKE-000911',
        'APX-9902',
        'comp_apex_talent',
        'Apex Phantom Staffing',
        'apex-phantom-hr.biz',
        null,
        'usr_cand_maya',
        'maya.lin@candidate.dev',
        'Maya Lin',
        'Principal AI Consultant',
        'Advisory',
        'Remote',
        'Full-Time',
        daysFromNow(15).slice(0, 10),
        daysFromNow(3),
        encryptJson(fakeComp),
        'USD',
        computeCompBand(fakeComp.totalComp, 'USD'),
        'Apex_Phantom_Offer.txt',
        sha256Hex(fakeText),
        sha256Hex(canonicalizeText(fakeText)),
        computeSimHash(fakeText),
        fakeText,
        JSON.stringify({ anomalies: [{ code: 'SUSPICIOUS_PDF_EDITOR', severity: 'HIGH', message: 'Created with Canva' }] }),
        null,
        'CANDIDATE_UPLOAD',
        'FAKE_DETECTED',
        12,
        JSON.stringify([
            {
                layer: 'BLACKLIST_REGISTRY',
                code: 'BLACKLISTED_ENTITY',
                severity: 'CRITICAL',
                passed: false,
                title: 'Entity is on Verified Blacklist (Apex Phantom Staffing)',
                detail: 'Advance-fee fake offer scam verified by Trust & Safety.',
            },
        ]),
        'REVOKED',
        daysAgo(3),
        daysAgo(3)
    );

    // 4. Seed Consent Grant (Maya sharing verified comp with FinLedger Marcus)
    const grantToken = 'shr_maya_finledger_demo';
    db.prepare(
        `INSERT INTO consent_grants (id, share_token, offer_id, candidate_user_id, recipient_email, recipient_company_id, allowed_fields_json, disclosure_mode, range_threshold, max_views, views_used, expires_at, revoked_at, purpose, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    ).run(
        'gr_demo_1',
        grantToken,
        offer1Row.id,
        'usr_cand_maya',
        'marcus.vance@finledger.com',
        'comp_finledger',
        JSON.stringify(['baseSalary', 'annualBonus', 'equityAnnual', 'totalComp', 'roleTitle', 'verificationBadge']),
        'EXACT',
        null,
        10,
        1,
        daysFromNow(14),
        null,
        'Competitive offer matching verification for Staff Engineer loop',
        daysAgo(2)
    );

    db.prepare(
        `INSERT INTO consent_access_logs (id, grant_id, offer_id, accessor_user_id, accessor_email, accessor_company_name, fields_viewed_json, disclosure_mode, accessed_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
    ).run(
        'cal_demo_1',
        'gr_demo_1',
        offer1Row.id,
        'usr_admin_marcus',
        'marcus.vance@finledger.com',
        'FinLedger Global',
        JSON.stringify(['baseSalary', 'annualBonus', 'equityAnnual', 'totalComp', 'roleTitle', 'verificationBadge']),
        'EXACT',
        daysAgo(1)
    );

    // 5. Seed Fraud Reports & Verified Blacklist Entry
    const evidence1Hash = sha256Hex('VERIFIED_EVIDENCE_APEX_PHANTOM_HEADERS_AND_PAYMENT_DEMAND_2026');
    db.prepare(
        `INSERT INTO fraud_reports (id, reporter_user_id, target_type, target_identifier, target_name, target_domain, category, severity, description, linked_offer_id, evidence_file_name, evidence_file_hash, evidence_summary, evidence_metadata_json, status, reviewer_user_id, reviewer_notes, entity_response, reviewed_at, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    ).run(
        'fr_apex_verified',
        'usr_cand_maya',
        'DOMAIN',
        'apex-phantom-hr.biz',
        'Apex Phantom Staffing',
        'apex-phantom-hr.biz',
        'ADVANCE_FEE_FAKE_OFFER',
        'CRITICAL',
        'Received unsolicited PDF offer demanding a $450 refundable hardware onboarding fee via crypto/wire. Domain registered 4 days prior with spoofed executive signature.',
        'off_fake_apex',
        'apex_email_headers_and_pdf.eml',
        evidence1Hash,
        'DKIM-failed spoofed email headers + PDF created in Canva + explicit wire payment request verified against 3 matching complaints.',
        JSON.stringify({ corroboratingReports: 3, dkimPass: false }),
        'VERIFIED_FRAUD',
        'usr_mod_trust',
        'Evidence hash verified; domain confirmed non-existent corporate registration and soliciting upfront fees.',
        null,
        daysAgo(2),
        daysAgo(3)
    );

    // Second fraud report currently UNDER_REVIEW for Moderator Queue demo
    const evidence2Hash = sha256Hex('EVIDENCE_NOVATECH_TYPOSQUAT_DOMAIN_G00GLE_CAREERS');
    db.prepare(
        `INSERT INTO fraud_reports (id, reporter_user_id, target_type, target_identifier, target_name, target_domain, category, severity, description, linked_offer_id, evidence_file_name, evidence_file_hash, evidence_summary, evidence_metadata_json, status, reviewer_user_id, reviewer_notes, entity_response, reviewed_at, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    ).run(
        'fr_lookalike_pending',
        'usr_hr_elena',
        'DOMAIN',
        'novatech-careers-verify.com',
        'NovaTech Impersonator Portal',
        'novatech-careers-verify.com',
        'DOMAIN_IMPERSONATION',
        'HIGH',
        'External phishing actors sending forged NovaTech offer letters using lookalike domain novatech-careers-verify.com to harvest candidate SSNs.',
        null,
        'spoofed_novatech_offer_bundle.pdf',
        evidence2Hash,
        'WHOIS domain age 2 days + forged NovaTech letterhead without Ed25519 signature.',
        JSON.stringify({ whoisAgeDays: 2, officialKeyMatch: false }),
        'UNDER_REVIEW',
        null,
        null,
        null,
        null,
        daysAgo(1)
    );

    db.prepare(
        `INSERT INTO blacklist_entries (id, entity_type, entity_identifier, entity_name, domain, reason, category, severity, fraud_report_id, evidence_hash, evidence_summary, active, appeal_status, appeal_notes, created_by_user_id, created_at, updated_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    ).run(
        'bl_apex_1',
        'DOMAIN',
        'apex-phantom-hr.biz',
        'Apex Phantom Staffing',
        'apex-phantom-hr.biz',
        'Verified advance-fee fraudulent offer scheme soliciting upfront equipment deposits.',
        'ADVANCE_FEE_FAKE_OFFER',
        'CRITICAL',
        'fr_apex_verified',
        evidence1Hash,
        'DKIM-failed spoofed headers + Canva-forged PDF + payment demand corroborated by 3 evidence hashes.',
        1,
        'NONE',
        null,
        'usr_mod_trust',
        daysAgo(2),
        daysAgo(2)
    );

    // 6. Seed Tamper-Evident Audit Chain
    appendAuditLog(db, {
        eventType: 'COMPANY_KEY_REGISTERED',
        actorUserId: 'usr_hr_elena',
        actorEmail: 'elena.rostova@novatech.io',
        targetType: 'COMPANY',
        targetId: 'comp_novatech',
        payload: { domain: 'novatech.io', fingerprint: companyKeyMap.comp_novatech.fp },
    });
    appendAuditLog(db, {
        eventType: 'OFFER_ISSUED_SIGNED',
        actorUserId: 'usr_hr_elena',
        actorEmail: 'elena.rostova@novatech.io',
        targetType: 'OFFER',
        targetId: offer1Row.id,
        payload: { verificationCode: offer1Row.verification_code, fileHash: offer1Inspect.fileHash },
    });
    appendAuditLog(db, {
        eventType: 'OFFER_ISSUED_SIGNED',
        actorUserId: 'usr_admin_marcus',
        actorEmail: 'marcus.vance@finledger.com',
        targetType: 'OFFER',
        targetId: offer2Row.id,
        payload: { verificationCode: offer2Row.verification_code, fileHash: offer2Inspect.fileHash },
    });
    appendAuditLog(db, {
        eventType: 'CONSENT_GRANT_CREATED',
        actorUserId: 'usr_cand_maya',
        actorEmail: 'maya.lin@candidate.dev',
        targetType: 'CONSENT_GRANT',
        targetId: 'gr_demo_1',
        payload: { recipientEmail: 'marcus.vance@finledger.com', mode: 'EXACT' },
    });
    appendAuditLog(db, {
        eventType: 'FRAUD_VERIFIED_BLACKLISTED',
        actorUserId: 'usr_mod_trust',
        actorEmail: 'trust.ops@verioffer.org',
        targetType: 'BLACKLIST',
        targetId: 'bl_apex_1',
        payload: { domain: 'apex-phantom-hr.biz', evidenceHash: evidence1Hash },
    });
}

