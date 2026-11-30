import {
    computeJaccardSimilarity,
    decryptJson,
    hammingDistanceHex,
    verifyCanonicalSignature,
} from './crypto.js';

const FREE_EMAIL_DOMAINS = new Set([
    'gmail.com',
    'yahoo.com',
    'outlook.com',
    'hotmail.com',
    'live.com',
    'aol.com',
    'icloud.com',
    'proton.me',
    'protonmail.com',
    'yandex.com',
    'mail.com',
]);

/* ── Social-engineering / scam content patterns ── */
const SCAM_PATTERNS = [
    { re: /pay\s*(?:a\s+)?\$?\d+.*(?:deposit|fee|charge)/i, label: 'Upfront payment / deposit demand' },
    { re: /(?:wire|bank)\s*transfer/i, label: 'Wire transfer request' },
    { re: /(?:ssn|social\s*security\s*(?:number)?)\s*(?:within|before|by|asap)/i, label: 'Urgent SSN request' },
    { re: /(?:confirm|verify|provide)\s*(?:your\s+)?(?:bank\s*account|routing\s*number|ssn)/i, label: 'Sensitive data solicitation' },
    { re: /(?:urgent|immediately|within\s*24\s*hours?).*(?:confirm|respond|reply)/i, label: 'Artificial urgency pressure' },
    { re: /(?:background\s*(?:check|onboarding)\s*(?:deposit|fee))/i, label: 'Background check fee scam' },
    { re: /(?:activate\s*(?:laptop|equipment)\s*shipment)/i, label: 'Equipment shipment fee scam' },
    { re: /(?:training\s*fee|certification\s*fee|onboarding\s*fee)/i, label: 'Training / certification fee scam' },
];

function levenshtein(a, b) {
    const m = a.length;
    const n = b.length;
    const dp = Array.from({ length: m + 1 }, () => new Array(n + 1).fill(0));
    for (let i = 0; i <= m; i++) dp[i][0] = i;
    for (let j = 0; j <= n; j++) dp[0][j] = j;
    for (let i = 1; i <= m; i++) {
        for (let j = 1; j <= n; j++) {
            const cost = a[i - 1] === b[j - 1] ? 0 : 1;
            dp[i][j] = Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost);
        }
    }
    return dp[m][n];
}

function normalizeHomoglyphs(domain) {
    return String(domain || '')
        .toLowerCase()
        .trim()
        .replace(/0/g, 'o')
        .replace(/1/g, 'l')
        .replace(/3/g, 'e')
        .replace(/5/g, 's')
        .replace(/rn/g, 'm');
}

export function extractDomainFromEmail(email) {
    const parts = String(email || '').trim().toLowerCase().split('@');
    return parts.length === 2 ? parts[1] : '';
}

export function runOfferDetection(db, docInspection, metadata = {}) {
    const findings = [];
    const matchedOfferIds = new Set();
    let score = 70; // Baseline before verification boosts or risk deductions
    let hasFakeSignal = false;
    let hasDuplicateSignal = false;
    let cryptographicVerified = false;
    let hasBlacklistMatch = false;
    let hasSpoofedDomain = false;
    let hasScamContent = false;

    const issuerDomain = String(metadata.issuerDomain || '').toLowerCase().trim();
    const companyName = String(metadata.companyName || '').trim();
    const candidateEmail = String(metadata.candidateEmail || '').toLowerCase().trim();
    const offerRefCode = String(metadata.offerRefCode || '').trim();
    const recruiterEmail = String(metadata.recruiterEmail || '').toLowerCase().trim();
    const verificationCode = String(
        metadata.verificationCode || docInspection.embeddedVerificationCode || ''
    )
        .toUpperCase()
        .trim();

    // 1. Check Blacklist Registry
    const activeBlacklist = db.prepare('SELECT * FROM blacklist_entries WHERE active = 1').all();
    const blacklistMatches = activeBlacklist.filter((b) => {
        const bDom = (b.domain || '').toLowerCase();
        const bId = (b.entity_identifier || '').toLowerCase();
        const bName = (b.entity_name || '').toLowerCase();
        return (
            (issuerDomain && (bDom === issuerDomain || bId === issuerDomain)) ||
            (candidateEmail && bId === candidateEmail) ||
            (companyName && bName && bName === companyName.toLowerCase())
        );
    });

    if (blacklistMatches.length > 0) {
        hasFakeSignal = true;
        hasBlacklistMatch = true;
        score -= 60;
        for (const bm of blacklistMatches) {
            findings.push({
                layer: 'BLACKLIST_REGISTRY',
                code: 'BLACKLISTED_ENTITY',
                severity: 'CRITICAL',
                passed: false,
                title: `Entity is on Verified Blacklist (${bm.entity_name})`,
                detail: `${bm.category}: ${bm.reason} (Evidence SHA-256: ${bm.evidence_hash.slice(0, 16)}...)`,
            });
        }
    } else {
        findings.push({
            layer: 'BLACKLIST_REGISTRY',
            code: 'NOT_BLACKLISTED',
            severity: 'INFO',
            passed: true,
            title: 'No Active Blacklist Match',
            detail: 'Issuer domain, company name, and candidate identifier have no verified blacklist entries.',
        });
    }

    // 2. Domain & Company Verification + Typosquatting Detection
    const verifiedCompanies = db.prepare('SELECT * FROM companies WHERE verified = 1').all();
    const exactCompany = issuerDomain
        ? verifiedCompanies.find((c) => c.domain.toLowerCase() === issuerDomain)
        : null;

    if (issuerDomain && FREE_EMAIL_DOMAINS.has(issuerDomain)) {
        hasFakeSignal = true;
        score -= 35;
        findings.push({
            layer: 'DOMAIN_TRUST',
            code: 'UNVERIFIED_WEBMAIL_DOMAIN',
            severity: 'HIGH',
            passed: false,
            title: 'Offer Originated From Free Webmail Domain',
            detail: `Domain "${issuerDomain}" is a consumer webmail provider rather than a verified corporate domain.`,
        });
    } else if (exactCompany) {
        score += 12;
        findings.push({
            layer: 'DOMAIN_TRUST',
            code: 'VERIFIED_CORPORATE_DOMAIN',
            severity: 'INFO',
            passed: true,
            title: `Verified Corporate Domain (${exactCompany.name})`,
            detail: `Domain "${issuerDomain}" is verified via ${exactCompany.verification_method || 'DNS TXT + Key Registry'}.`,
        });
    } else if (issuerDomain) {
        // Check typosquatting against verified domains
        let spoofTarget = null;
        const normInput = normalizeHomoglyphs(issuerDomain.split('.')[0]);
        for (const vc of verifiedCompanies) {
            const vcBase = vc.domain.toLowerCase().split('.')[0];
            const normVc = normalizeHomoglyphs(vcBase);
            if (issuerDomain !== vc.domain.toLowerCase()) {
                const dist = levenshtein(normInput, normVc);
                if (
                    dist <= 2 ||
                    normInput.includes(`${normVc}-`) ||
                    normInput.includes(`-${normVc}`) ||
                    (companyName &&
                        vc.name.toLowerCase().includes(companyName.toLowerCase()) &&
                        issuerDomain !== vc.domain.toLowerCase())
                ) {
                    spoofTarget = vc;
                    break;
                }
            }
        }
        if (spoofTarget) {
            hasFakeSignal = true;
            hasSpoofedDomain = true;
            score -= 45;
            findings.push({
                layer: 'DOMAIN_TRUST',
                code: 'LOOKALIKE_SPOOFED_DOMAIN',
                severity: 'CRITICAL',
                passed: false,
                title: `Lookalike / Spoofed Domain Suspected (Impersonating ${spoofTarget.domain})`,
                detail: `Domain "${issuerDomain}" closely resembles verified company domain "${spoofTarget.domain}".`,
            });
        } else {
            score -= 10;
            findings.push({
                layer: 'DOMAIN_TRUST',
                code: 'UNREGISTERED_COMPANY_DOMAIN',
                severity: 'MEDIUM',
                passed: false,
                title: 'Unverified Issuing Company Domain',
                detail: `Domain "${issuerDomain}" has not completed corporate cryptographic key registration.`,
            });
        }
    }

    // 2b. Recruiter Email Domain Cross-Check
    if (recruiterEmail && issuerDomain) {
        const recruiterDomain = extractDomainFromEmail(recruiterEmail);
        if (recruiterDomain && recruiterDomain !== issuerDomain) {
            score -= 15;
            findings.push({
                layer: 'DOMAIN_TRUST',
                code: 'RECRUITER_DOMAIN_MISMATCH',
                severity: 'HIGH',
                passed: false,
                title: 'Recruiter Email Domain Does Not Match Issuer',
                detail: `Recruiter email domain "${recruiterDomain}" differs from the stated issuer domain "${issuerDomain}".`,
            });
        }
    }

    // 3. Cryptographic Signature & Official Ledger Verification
    let officialOffer = null;
    if (verificationCode) {
        officialOffer = db
            .prepare("SELECT * FROM offers WHERE verification_code = ? AND source_type = 'COMPANY_ISSUED'")
            .get(verificationCode);
    }

    if (officialOffer && officialOffer.id !== metadata.excludeOfferId) {
        const issuingCo = officialOffer.company_id
            ? db.prepare('SELECT * FROM companies WHERE id = ?').get(officialOffer.company_id)
            : null;
        let sigValid = false;
        if (issuingCo && officialOffer.signature_b64) {
            const comp = decryptJson(officialOffer.comp_encrypted) || {};
            const signPayload = {
                verificationCode: officialOffer.verification_code,
                offerRefCode: officialOffer.offer_ref_code,
                companyId: officialOffer.company_id,
                issuerDomain: officialOffer.issuer_domain,
                candidateEmail: officialOffer.candidate_email,
                roleTitle: officialOffer.role_title,
                totalComp: comp.totalComp,
                currency: comp.currency,
                issuedAt: officialOffer.issued_at,
            };
            sigValid = verifyCanonicalSignature(issuingCo.public_key_pem, signPayload, officialOffer.signature_b64);
        }

        const fileExactMatch = officialOffer.file_hash && officialOffer.file_hash === docInspection.fileHash;
        const contentExactMatch =
            officialOffer.content_hash && officialOffer.content_hash === docInspection.contentHash;
        const textSim =
            docInspection.extractedText && officialOffer.extracted_text
                ? computeJaccardSimilarity(docInspection.extractedText, officialOffer.extracted_text)
                : 0;
        const candidateMismatch =
            candidateEmail && officialOffer.candidate_email.toLowerCase() !== candidateEmail;

        if (candidateMismatch) {
            hasFakeSignal = true;
            hasDuplicateSignal = true;
            matchedOfferIds.add(officialOffer.id);
            score -= 50;
            findings.push({
                layer: 'CRYPTOGRAPHIC_LEDGER',
                code: 'VERIFICATION_CODE_IDENTITY_MISMATCH',
                severity: 'CRITICAL',
                passed: false,
                title: 'Verification Code Belongs to a Different Candidate',
                detail: `Code ${verificationCode} was issued by ${officialOffer.company_name} to a different candidate email.`,
            });
        } else if (sigValid && (fileExactMatch || contentExactMatch || textSim >= 0.92)) {
            cryptographicVerified = true;
            score = Math.max(score, 95);
            findings.push({
                layer: 'CRYPTOGRAPHIC_LEDGER',
                code: 'ED25519_SIGNATURE_VALID',
                severity: 'INFO',
                passed: true,
                title: 'Ed25519 Cryptographic Signature & Content Hash Verified',
                detail: `Matches official ledger record ${verificationCode} signed by ${officialOffer.company_name}.`,
            });
        } else if (sigValid && docInspection.extractedText && officialOffer.extracted_text && textSim < 0.92) {
            hasFakeSignal = true;
            matchedOfferIds.add(officialOffer.id);
            score -= 55;
            findings.push({
                layer: 'CRYPTOGRAPHIC_LEDGER',
                code: 'TAMPERED_OFFICIAL_OFFER',
                severity: 'CRITICAL',
                passed: false,
                title: 'Official Offer Letter Appears Altered Post-Issuance',
                detail: `Document references valid code ${verificationCode}, but content similarity is only ${Math.round(
                    textSim * 100
                )}% compared to the signed original (possible salary/date/terms tampering).`,
            });
        }
    } else if (verificationCode) {
        // Unknown verification code — deduct score but do NOT set hasFakeSignal.
        // An unknown code could mean the offer wasn't issued through VeriOffer.
        score -= 20;
        findings.push({
            layer: 'CRYPTOGRAPHIC_LEDGER',
            code: 'UNKNOWN_VERIFICATION_CODE',
            severity: 'HIGH',
            passed: false,
            title: 'Verification Code Not Found on Official Ledger',
            detail: `Document embeds or cites "${verificationCode}", which does not exist in the VeriOffer issuance registry.`,
        });
    } else {
        findings.push({
            layer: 'CRYPTOGRAPHIC_LEDGER',
            code: 'UNSIGNED_EXTERNAL_OFFER',
            severity: 'LOW',
            passed: true,
            title: 'External Offer (No Embedded VeriOffer Signature)',
            detail: 'Offer was not issued natively through VeriOffer; relying on forensic, duplicate, and domain checks.',
        });
    }

    // 4. Exact & Near-Duplicate Detection across existing offers
    const allOffers = db.prepare('SELECT * FROM offers').all();
    let duplicateFoundInScan = false;

    for (const existing of allOffers) {
        if (existing.id === metadata.excludeOfferId) continue;
        // Skip comparing against the exact official offer if it was just verified for the rightful candidate
        if (officialOffer && existing.id === officialOffer.id && cryptographicVerified) continue;

        const sameCandidate =
            candidateEmail && existing.candidate_email.toLowerCase() === candidateEmail;

        // 4a. Exact binary file hash match
        if (existing.file_hash && existing.file_hash === docInspection.fileHash) {
            hasDuplicateSignal = true;
            duplicateFoundInScan = true;
            matchedOfferIds.add(existing.id);
            score -= sameCandidate ? 20 : 45;
            findings.push({
                layer: 'DEDUPLICATION_ENGINE',
                code: sameCandidate ? 'EXACT_DUPLICATE_FILE' : 'CROSS_CANDIDATE_FILE_DUPLICATE',
                severity: sameCandidate ? 'MEDIUM' : 'CRITICAL',
                passed: false,
                title: sameCandidate
                    ? 'Exact Duplicate File Already Uploaded'
                    : 'Exact Same Offer File Found Under Another Candidate',
                detail: `SHA-256 hash (${docInspection.fileHash.slice(0, 14)}...) matches existing offer ${existing.verification_code} (${existing.company_name}).`,
            });
            continue;
        }

        // 4b. Exact canonical content hash match
        if (existing.content_hash && existing.content_hash === docInspection.contentHash) {
            hasDuplicateSignal = true;
            duplicateFoundInScan = true;
            matchedOfferIds.add(existing.id);
            score -= sameCandidate ? 20 : 40;
            findings.push({
                layer: 'DEDUPLICATION_ENGINE',
                code: 'CANONICAL_CONTENT_DUPLICATE',
                severity: sameCandidate ? 'MEDIUM' : 'HIGH',
                passed: false,
                title: 'Identical Normalized Document Content Detected',
                detail: `Normalized text matches ${existing.verification_code} despite file re-save or metadata changes.`,
            });
            continue;
        }

        // 4c. Reference code collision
        if (
            offerRefCode &&
            existing.offer_ref_code &&
            offerRefCode.toLowerCase() === existing.offer_ref_code.toLowerCase() &&
            (!issuerDomain || existing.issuer_domain.toLowerCase() === issuerDomain)
        ) {
            hasDuplicateSignal = true;
            duplicateFoundInScan = true;
            matchedOfferIds.add(existing.id);
            score -= 35;
            findings.push({
                layer: 'DEDUPLICATION_ENGINE',
                code: 'DUPLICATE_OFFER_REFERENCE',
                severity: 'HIGH',
                passed: false,
                title: 'Duplicate Offer Reference Number',
                detail: `Reference code "${offerRefCode}" is already assigned to offer ${existing.verification_code}.`,
            });
        }

        // 4d. Fuzzy SimHash + Jaccard Shingle Near-Duplicate Check
        if (
            docInspection.extractedText &&
            existing.extracted_text &&
            docInspection.extractedText.length >= 40 &&
            existing.extracted_text.length >= 40
        ) {
            const hamming = hammingDistanceHex(docInspection.simHash, existing.sim_hash);
            const jaccard = computeJaccardSimilarity(docInspection.extractedText, existing.extracted_text);
            if (jaccard >= 0.45 || (hamming <= 12 && jaccard >= 0.32)) {
                hasDuplicateSignal = true;
                duplicateFoundInScan = true;
                matchedOfferIds.add(existing.id);
                score -= sameCandidate ? 25 : 42;
                findings.push({
                    layer: 'DEDUPLICATION_ENGINE',
                    code: 'NEAR_DUPLICATE_MODIFIED_TEMPLATE',
                    severity: 'HIGH',
                    passed: false,
                    title: `Near-Duplicate Offer Letter Detected (${Math.round(jaccard * 100)}% Text Overlap)`,
                    detail: `SimHash distance ${hamming}/64 and ${Math.round(
                        jaccard * 100
                    )}% shingle overlap with ${existing.verification_code} (${existing.company_name}). Likely a cloned or selectively edited offer letter.`,
                });
            }
        }
    }

    if (!duplicateFoundInScan) {
        score += 10;
        findings.push({
            layer: 'DEDUPLICATION_ENGINE',
            code: 'NO_DUPLICATES_FOUND',
            severity: 'INFO',
            passed: true,
            title: 'Unique Fingerprint (No Binary or Fuzzy Duplicates)',
            detail: 'SHA-256, canonical content hash, SimHash, and reference code checks found no conflicting duplicates.',
        });
    }

    // 5. PDF Forensics & Structural Checks
    const pdfAnomalies = docInspection.forensics?.anomalies || [];
    if (pdfAnomalies.length > 0) {
        for (const anom of pdfAnomalies) {
            score -= anom.severity === 'HIGH' ? 25 : 15;
            if (anom.severity === 'HIGH') hasFakeSignal = true;
            findings.push({
                layer: 'PDF_FORENSICS',
                code: anom.code,
                severity: anom.severity,
                passed: false,
                title: `PDF Structural Anomaly: ${anom.code.replace(/_/g, ' ')}`,
                detail: anom.message,
            });
        }
    } else {
        score += 8;
        findings.push({
            layer: 'PDF_FORENSICS',
            code: 'CLEAN_DOCUMENT_METADATA',
            severity: 'INFO',
            passed: true,
            title: 'Document Structure & Metadata Clean',
            detail: docInspection.isPdf
                ? `PDF v${docInspection.pdfVersion} has consistent timestamps, single %%EOF marker, and no suspicious editor signatures.`
                : 'Plain/structured document passed structural checks.',
        });
    }

    // 6. Compensation Sanity Check
    const baseSalary = Number(metadata.baseSalary || 0);
    const totalComp = Number(metadata.totalComp || 0);
    if (totalComp > 0 && (baseSalary < 0 || totalComp > 3000000)) {
        score -= 15;
        findings.push({
            layer: 'COMPENSATION_SANITY',
            code: 'OUTLIER_COMPENSATION_FIGURES',
            severity: 'MEDIUM',
            passed: false,
            title: 'Unusual Compensation Outlier Detected',
            detail: 'Reported compensation exceeds standard automated verification thresholds and requires HR confirmation.',
        });
    }

    // 7. Salary Consistency Check against Official Offer Record
    if (officialOffer && officialOffer.id !== metadata.excludeOfferId && !cryptographicVerified) {
        const officialComp = decryptJson(officialOffer.comp_encrypted) || {};
        const submittedBase = Number(metadata.baseSalary || 0);
        const submittedTotal = Number(metadata.totalComp || 0);

        if (submittedBase > 0 && officialComp.baseSalary) {
            const baseDiff = Math.abs(submittedBase - officialComp.baseSalary);
            const basePct = officialComp.baseSalary > 0 ? (baseDiff / officialComp.baseSalary) * 100 : 0;
            if (basePct > 5) {
                hasFakeSignal = true;
                score -= 40;
                findings.push({
                    layer: 'SALARY_CONSISTENCY',
                    code: 'SALARY_MISMATCH',
                    severity: 'CRITICAL',
                    passed: false,
                    title: 'Salary Does Not Match Official Record',
                    detail: `Submitted base salary $${submittedBase.toLocaleString()} differs from the official record by ${Math.round(basePct)}%. Official record: $${officialComp.baseSalary.toLocaleString()}.`,
                });
            }
        }
        if (submittedTotal > 0 && officialComp.totalComp) {
            const totalDiff = Math.abs(submittedTotal - officialComp.totalComp);
            const totalPct = officialComp.totalComp > 0 ? (totalDiff / officialComp.totalComp) * 100 : 0;
            if (totalPct > 5 && !findings.some(f => f.code === 'SALARY_MISMATCH')) {
                hasFakeSignal = true;
                score -= 35;
                findings.push({
                    layer: 'SALARY_CONSISTENCY',
                    code: 'TOTAL_COMP_MISMATCH',
                    severity: 'CRITICAL',
                    passed: false,
                    title: 'Total Compensation Does Not Match Official Record',
                    detail: `Submitted total comp $${submittedTotal.toLocaleString()} differs from the official record by ${Math.round(totalPct)}%. Official record: $${officialComp.totalComp.toLocaleString()}.`,
                });
            }
        }
        if (submittedBase > 0 && officialComp.baseSalary && !findings.some(f => f.layer === 'SALARY_CONSISTENCY')) {
            findings.push({
                layer: 'SALARY_CONSISTENCY',
                code: 'SALARY_CONSISTENT',
                severity: 'INFO',
                passed: true,
                title: 'Compensation Matches Official Record',
                detail: 'Submitted salary figures are consistent with the original verified offer record.',
            });
        }
    }

    // 8. Social Engineering / Scam Content Detection
    const docText = docInspection.extractedText || metadata.documentText || '';
    const detectedScams = [];
    for (const pat of SCAM_PATTERNS) {
        if (pat.re.test(docText)) {
            detectedScams.push(pat.label);
        }
    }
    if (detectedScams.length > 0) {
        hasScamContent = true;
        hasFakeSignal = true;
        score -= Math.min(detectedScams.length * 15, 45);
        findings.push({
            layer: 'CONTENT_ANALYSIS',
            code: 'SOCIAL_ENGINEERING_CONTENT',
            severity: 'CRITICAL',
            passed: false,
            title: `Scam / Social Engineering Language Detected (${detectedScams.length} Pattern${detectedScams.length > 1 ? 's' : ''})`,
            detail: `Detected: ${detectedScams.join('; ')}. Legitimate employers never request upfront payments, SSNs, or bank details through offer letters.`,
        });
    } else {
        findings.push({
            layer: 'CONTENT_ANALYSIS',
            code: 'NO_SCAM_PATTERNS',
            severity: 'INFO',
            passed: true,
            title: 'No Social Engineering Patterns Found',
            detail: 'Document text does not contain known scam patterns such as payment demands, wire transfers, or urgent SSN requests.',
        });
    }

    // ── Final Verdict Computation ──
    const clampedScore = Math.max(0, Math.min(100, Math.round(score)));

    let verdict = 'VERIFIED';
    if (hasBlacklistMatch || (hasSpoofedDomain && hasScamContent) || (hasFakeSignal && clampedScore < 30)) {
        verdict = 'FRAUD_DETECTED';
    } else if (hasFakeSignal || clampedScore < 45) {
        verdict = 'FAKE_DETECTED';
    } else if (hasDuplicateSignal) {
        verdict = 'DUPLICATE_DETECTED';
    } else if (!cryptographicVerified && clampedScore < 65) {
        verdict = 'SUSPICIOUS';
    } else if (!cryptographicVerified && !exactCompany && clampedScore < 80) {
        verdict = 'UNVERIFIED';
    }

    // ── Recommended Actions ──
    const recommendedActions = [];
    if (verdict === 'FRAUD_DETECTED' || verdict === 'FAKE_DETECTED') {
        recommendedActions.push('Do NOT accept or act on this offer letter.');
        recommendedActions.push('Report this document to VeriOffer\'s Trust & Safety team via the Fraud Reports section.');
        if (hasBlacklistMatch) {
            recommendedActions.push('This entity is on the verified fraud blacklist. Do not share personal information.');
        }
        if (hasSpoofedDomain) {
            recommendedActions.push('Verify the recruiter\'s identity by contacting the company directly through their official website.');
        }
        if (hasScamContent) {
            recommendedActions.push('Never pay upfront fees, share SSN, or provide bank details to recruiters before formal onboarding.');
        }
        if (findings.some(f => f.code === 'SALARY_MISMATCH' || f.code === 'TOTAL_COMP_MISMATCH')) {
            recommendedActions.push('Salary figures in this document differ from the official record — possible tampering.');
        }
    } else if (verdict === 'SUSPICIOUS' || verdict === 'DUPLICATE_DETECTED') {
        recommendedActions.push('Exercise caution. Verify the offer details directly with the hiring company\'s HR department.');
        recommendedActions.push('Ask the recruiter to provide a VeriOffer verification code for cryptographic validation.');
        if (hasDuplicateSignal) {
            recommendedActions.push('This document is similar to another offer in the system — confirm it was intended for you.');
        }
    } else if (verdict === 'UNVERIFIED') {
        recommendedActions.push('This offer could not be automatically verified. This does NOT mean it is fraudulent.');
        recommendedActions.push('Ask your recruiter to issue the offer through VeriOffer for cryptographic verification.');
        recommendedActions.push('Independently verify the company\'s existence and recruiter identity.');
    } else if (verdict === 'VERIFIED') {
        recommendedActions.push('This offer has been cryptographically verified as authentic.');
        recommendedActions.push('You can safely share verification results using the Consent Vault.');
    }

    const verifiedAt = new Date().toISOString();

    return {
        authenticityScore: clampedScore,
        verdict,
        cryptographicVerified,
        findings,
        matchedOfferIds: Array.from(matchedOfferIds),
        recommendedActions,
        verifiedAt,
    };
}
