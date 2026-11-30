import zlib from 'node:zlib';
import PDFDocument from 'pdfkit';
import { canonicalizeText, computeSimHash, sha256Hex } from './crypto.js';

const SUSPICIOUS_PRODUCERS = [
    'canva',
    'photoshop',
    'gimp',
    'ilovepdf',
    'sejda',
    'smallpdf',
    'pdf24',
    'foxit phantom',
    'nitro pdf',
    'inkscape',
    'figma',
];

function decodePdfLiteralString(str) {
    const unescaped = str
        .replace(/\\([0-7]{1,3})/g, (_, oct) => String.fromCharCode(parseInt(oct, 8)))
        .replace(/\\n/g, '\n')
        .replace(/\\r/g, '\r')
        .replace(/\\t/g, '\t')
        .replace(/\\\(/g, '(')
        .replace(/\\\)/g, ')')
        .replace(/\\\\/g, '\\');

    // Handle UTF-16BE BOM inside literal strings
    if (unescaped.length >= 2 && unescaped.charCodeAt(0) === 0xfe && unescaped.charCodeAt(1) === 0xff) {
        let out = '';
        for (let i = 2; i + 1 < unescaped.length; i += 2) {
            out += String.fromCharCode((unescaped.charCodeAt(i) << 8) | unescaped.charCodeAt(i + 1));
        }
        return out;
    }
    return unescaped;
}

function decodePdfHexString(hex) {
    const clean = hex.replace(/\s+/g, '');
    if (!clean || clean.length % 2 !== 0) return '';
    try {
        const buf = Buffer.from(clean, 'hex');
        // Check UTF-16BE BOM
        if (buf.length >= 2 && buf[0] === 0xfe && buf[1] === 0xff) {
            let out = '';
            for (let i = 2; i + 1 < buf.length; i += 2) {
                out += String.fromCharCode((buf[i] << 8) | buf[i + 1]);
            }
            return out;
        }
        return buf.toString('utf8');
    } catch {
        return '';
    }
}

function extractTextOperators(chunk) {
    const lines = [];
    let currentLine = '';

    // Tokenize text drawing operators and positioning operators that signify line breaks
    const opRegex =
        /\(([^()\\]*(?:\\.[^()\\]*)*)\)\s*(Tj|'|")|<([0-9a-fA-F\s]+)>\s*Tj|\[([^\]]+)\]\s*TJ|\b(T\*|Td|TD|ET)\b/g;
    let m;
    while ((m = opRegex.exec(chunk)) !== null) {
        if (m[1] !== undefined) {
            const text = decodePdfLiteralString(m[1]);
            if (m[2] === "'" || m[2] === '"') {
                if (currentLine.trim()) lines.push(currentLine.trim());
                currentLine = text;
            } else {
                currentLine += (currentLine && !currentLine.endsWith(' ') && !text.startsWith(' ') ? ' ' : '') + text;
            }
        } else if (m[3] !== undefined) {
            const decoded = decodePdfHexString(m[3]);
            if (decoded.trim()) {
                currentLine += (currentLine && !currentLine.endsWith(' ') ? ' ' : '') + decoded;
            }
        } else if (m[4] !== undefined) {
            const inner = m[4];
            const tokenRegex = /\(([^()\\]*(?:\\.[^()\\]*)*)\)|<([0-9a-fA-F\s]+)>/g;
            let pm;
            let seg = '';
            while ((pm = tokenRegex.exec(inner)) !== null) {
                if (pm[1] !== undefined) seg += decodePdfLiteralString(pm[1]);
                else if (pm[2] !== undefined) seg += decodePdfHexString(pm[2]);
            }
            if (seg.trim()) {
                currentLine += (currentLine && !currentLine.endsWith(' ') && !seg.startsWith(' ') ? ' ' : '') + seg;
            }
        } else if (m[5]) {
            if (currentLine.trim()) {
                lines.push(currentLine.trim());
                currentLine = '';
            }
        }
    }
    if (currentLine.trim()) lines.push(currentLine.trim());
    return lines.join('\n');
}

function parsePdfDate(raw) {
    if (!raw) return null;
    const m = String(raw).match(/D:(\d{4})(\d{2})?(\d{2})?(\d{2})?(\d{2})?(\d{2})?/);
    if (!m) return null;
    const [, y, mo = '01', d = '01', h = '00', mi = '00', s = '00'] = m;
    const dt = new Date(Date.UTC(+y, +mo - 1, +d, +h, +mi, +s));
    return Number.isNaN(dt.getTime()) ? null : dt.toISOString();
}

function extractInfoField(rawLatin, key) {
    const litRegex = new RegExp(`/${key}\\s*\\(([^()\\\\]*(?:\\\\.[^()\\\\]*)*)\\)`, 'i');
    const lm = rawLatin.match(litRegex);
    if (lm) return decodePdfLiteralString(lm[1]).trim();

    const hexRegex = new RegExp(`/${key}\\s*<([0-9a-fA-F\\s]+)>`, 'i');
    const hm = rawLatin.match(hexRegex);
    if (hm) return decodePdfHexString(hm[1]).replace(/\0/g, '').trim() || null;

    return null;
}

function parseMoneyAmount(rawNum, suffix = '') {
    if (!rawNum) return 0;
    const cleaned = String(rawNum).replace(/,/g, '').trim();
    const num = Number(cleaned);
    if (!Number.isFinite(num) || num <= 0) return 0;
    if (/^k$/i.test(suffix)) return Math.round(num * 1000);
    return Math.round(num);
}

function detectCurrency(snippet = '') {
    const s = snippet.toUpperCase();
    if (s.includes('INR') || snippet.includes('₹')) return 'INR';
    if (s.includes('EUR') || snippet.includes('€')) return 'EUR';
    if (s.includes('GBP') || snippet.includes('£')) return 'GBP';
    if (s.includes('CAD')) return 'CAD';
    if (s.includes('AUD')) return 'AUD';
    if (s.includes('SGD')) return 'SGD';
    return 'USD';
}

export function extractOfferFields(text = '', forensics = {}) {
    const raw = String(text || '');
    const normalizedLines = raw
        .split(/\r?\n/)
        .map((l) => l.replace(/\s+/g, ' ').trim())
        .filter(Boolean);
    const singleLine = normalizedLines.join('\n');

    // 1. Verification Code (VO-YYYY-XXXX-XXXXXX or explicit label)
    const voMatch = `${raw} ${forensics.keywords || ''} ${forensics.subject || ''}`.match(
        /\bVO-\d{4}-[A-F0-9]{4}-[A-F0-9]{6}\b/i
    );
    const labeledCodeMatch = singleLine.match(
        /(?:Verification\s*Code|VeriOffer\s*Code)\s*[:\-]\s*([A-Z0-9\-]{6,32})/i
    );
    const verificationCode = voMatch
        ? voMatch[0].toUpperCase()
        : labeledCodeMatch
            ? labeledCodeMatch[1].toUpperCase()
            : '';

    // 2. Offer Reference ID
    let offerRefCode = '';
    const refLabelMatch = singleLine.match(
        /(?:Offer\s*Reference(?:\s*(?:ID|Code|No|Number))?|Reference\s*(?:ID|Code|No|Number)|Offer\s*ID|Ref\s*(?:ID|Code|No)?)\s*[:\-#]\s*([A-Z0-9][A-Z0-9\-_/]{2,30})/i
    );
    if (refLabelMatch && !/^VO-\d{4}-/i.test(refLabelMatch[1])) {
        offerRefCode = refLabelMatch[1].trim();
    } else {
        const refTokenMatch = singleLine.match(/\b([A-Z]{2,5}(?:-[A-Z0-9]{2,6}){1,3})\b/);
        if (refTokenMatch && !/^VO-\d{4}-/i.test(refTokenMatch[1])) {
            offerRefCode = refTokenMatch[1];
        }
    }

    // 3. Emails (distinguish Candidate Email vs Recruiter / Sender Email)
    const candidateEmailMatch = singleLine.match(
        /(?:Candidate\s*Email|Applicant\s*Email)\s*[:\-]\s*([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})/i
    );
    const candidateEmail = candidateEmailMatch ? candidateEmailMatch[1].toLowerCase() : '';

    const recruiterEmailMatch = singleLine.match(
        /(?:Recruiter\s*Email|HR\s*Email|HR\s*Contact|From|Sender|Issued\s*By|Contact\s*Email|Reply-To)\s*[:\-]\s*(?:[^<\n]*<)?([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})>?/i
    );
    let recruiterEmail = recruiterEmailMatch ? recruiterEmailMatch[1].toLowerCase() : '';
    if (!recruiterEmail) {
        const allEmails = singleLine.match(/[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g) || [];
        const nonCandidate = allEmails.find((e) => e.toLowerCase() !== candidateEmail);
        if (nonCandidate) recruiterEmail = nonCandidate.toLowerCase();
    }

    // 4. Issuer Domain
    const domainMatch = singleLine.match(
        /(?:Verified\s*Corporate\s*Domain|Issuer\s*Domain|Company\s*Domain|Domain|Website)\s*[:\-]\s*(?:https?:\/\/)?(?:www\.)?([a-z0-9.-]+\.[a-z]{2,})/i
    );
    let issuerDomain = domainMatch ? domainMatch[1].toLowerCase() : '';
    if (!issuerDomain && recruiterEmail && recruiterEmail.includes('@')) {
        issuerDomain = recruiterEmail.split('@')[1].toLowerCase();
    }
    if (!issuerDomain) {
        const urlMatch = singleLine.match(/https?:\/\/(?:www\.)?([a-z0-9.-]+\.[a-z]{2,})/i);
        if (urlMatch) issuerDomain = urlMatch[1].toLowerCase();
    }

    // 5. Company Name
    let companyName = '';
    const companyLabelMatch = singleLine.match(
        /(?:Company\s*Name|Company|Employer|Organization|Issued\s*By)\s*[:\-]\s*([^\n,;]+)/i
    );
    if (companyLabelMatch) {
        companyName = companyLabelMatch[1]
            .replace(/\b(?:OFFICIAL|EMPLOYMENT|OFFER|LETTER)\b.*$/i, '')
            .trim();
    }
    if (!companyName) {
        const headerCompanyMatch = singleLine.match(
            /^([A-Z][A-Za-z0-9&.,' \-]{2,50}?)\s+(?:Verified\s+Corporate\s+Domain|OFFICIAL\s+EMPLOYMENT\s+OFFER\s+LETTER)/im
        );
        if (headerCompanyMatch) companyName = headerCompanyMatch[1].trim();
    }
    if (!companyName) {
        const proseCompanyMatch = singleLine.match(
            /(?:Welcome\s+to|on\s+behalf\s+of|Congratulations!\s+)([A-Z][A-Za-z0-9&.,' \-]{2,45}?)(?=\s+(?:is\s+(?:pleased|delighted)|offers\s+you|Verified|OFFICIAL|,|\.|\n|$))/i
        );
        if (proseCompanyMatch) companyName = proseCompanyMatch[1].trim();
    }
    if (!companyName) {
        const delightedMatch = singleLine.match(
            /([A-Z][A-Za-z0-9&.,' \-]{2,45}?)\s+(?:is\s+(?:pleased|delighted|excited)\s+to\s+(?:offer|extend)|offers\s+you)\b/
        );
        if (delightedMatch) {
            companyName = delightedMatch[1].replace(/^Dear\s+[^,]+,\s*/i, '').trim();
        }
    }
    if (!companyName && forensics.author) {
        companyName = forensics.author.replace(/\s+Talent Acquisition$/i, '').trim();
    }

    // 6. Candidate Name
    let candidateName = '';
    const candLabelMatch = singleLine.match(
        /(?:Candidate\s*Name|Candidate|Applicant\s*Name|Prepared\s*For|Employee\s*Name)\s*[:\-]\s*([A-Za-z][A-Za-z .'-]{1,50}?)(?=\s+(?:Candidate\s*Email|Role|Offer|Position|$)|\n|$)/i
    );
    if (candLabelMatch) {
        candidateName = candLabelMatch[1].trim();
    } else {
        const dearMatch = singleLine.match(/\bDear\s+([A-Z][a-z]+(?:\s+[A-Z][a-z]+){0,2})\s*,/);
        if (dearMatch && !/^(?:Candidate|Applicant|Sir|Madam|Friend)$/i.test(dearMatch[1])) {
            candidateName = dearMatch[1].trim();
        }
    }

    // 7. Job Role / Title
    let roleTitle = '';
    const roleLabelMatch = singleLine.match(
        /(?:Role\s*Title|Job\s*Role|Job\s*Title|Position\s*Title|Position|Role)\s*[:\-]\s*([^\n]+?)(?=\s+(?:Department|Location|Employment|Base\s*Salary|Salary|Start\s*Date|$)|\n|$)/i
    );
    if (roleLabelMatch) {
        roleTitle = roleLabelMatch[1].trim();
    } else {
        const roleProseMatch = singleLine.match(
            /(?:offers\s+you(?:\s+the\s+position\s+of|\s+a\s+position\s+as)?|position\s+of|role\s+of)\s+([A-Z][A-Za-z0-9/& ,.-]{2,55}?)(?=\s+(?:at\b|with\b|in\b|starting\b|base\b|for\b|\$|USD|INR|EUR|GBP|\.|,|\n|$))/i
        );
        if (roleProseMatch) roleTitle = roleProseMatch[1].trim();
    }

    // 8. Salary / Compensation figures (excluding deposit/fee demands)
    const moneyPattern = '(?:USD|INR|EUR|GBP|CAD|AUD|SGD|\\$|₹|€|£)?\\s*([0-9][0-9,]*(?:\\.\\d{1,2})?)\\s*(k|K)?';
    let currency = 'USD';
    let baseSalary = 0;
    let annualBonus = 0;
    let signingBonus = 0;
    let equityAnnual = 0;
    let totalComp = 0;

    const baseMatch = singleLine.match(
        new RegExp(`(?:Base\\s*Salary|Annual\\s*Base\\s*Salary|Base\\s*Pay|Fixed\\s*Salary)\\s*[:\\-]\\s*${moneyPattern}`, 'i')
    );
    if (baseMatch) {
        baseSalary = parseMoneyAmount(baseMatch[1], baseMatch[2]);
        currency = detectCurrency(baseMatch[0]);
    } else {
        const inlineBaseMatch = singleLine.match(
            new RegExp(`(?:at|salary\\s+of|compensation\\s+of)\\s+((?:USD|INR|EUR|GBP|\\$|₹|€|£)\\s*[0-9][0-9,]*(?:\\.\\d{1,2})?\\s*(?:k|K)?)(?:\\s*(?:USD|INR|EUR|GBP))?(?!\\s*(?:deposit|fee|charge|onboarding\\s+deposit|shipping))`, 'i')
        );
        if (inlineBaseMatch) {
            const numMatch = inlineBaseMatch[1].match(/([0-9][0-9,]*(?:\.\d{1,2})?)\s*(k|K)?/);
            if (numMatch) {
                baseSalary = parseMoneyAmount(numMatch[1], numMatch[2]);
                currency = detectCurrency(inlineBaseMatch[0]);
            }
        }
    }

    const totalMatch = singleLine.match(
        new RegExp(`(?:Total\\s*(?:Annualized\\s*)?Compensation|Total\\s*Comp|Total\\s*CTC|Annual\\s*Package|CTC)\\s*[:\\-]\\s*${moneyPattern}`, 'i')
    );
    if (totalMatch) {
        totalComp = parseMoneyAmount(totalMatch[1], totalMatch[2]);
        if (currency === 'USD') currency = detectCurrency(totalMatch[0]);
    }

    const bonusMatch = singleLine.match(
        new RegExp(`(?:Annual\\s*(?:Performance\\s*)?Bonus|Target\\s*Bonus)\\s*[:\\-]\\s*${moneyPattern}`, 'i')
    );
    if (bonusMatch) annualBonus = parseMoneyAmount(bonusMatch[1], bonusMatch[2]);

    const signMatch = singleLine.match(
        new RegExp(`(?:Signing\\s*Bonus|Sign-on\\s*Bonus)\\s*[:\\-]\\s*${moneyPattern}`, 'i')
    );
    if (signMatch) signingBonus = parseMoneyAmount(signMatch[1], signMatch[2]);

    const eqMatch = singleLine.match(
        new RegExp(`(?:Equity\\s*(?:\\/\\s*RSU)?(?:\\s*Value)?(?:\\s*\\(Annualized\\))?|RSU(?:\\s*\\/\\s*Yr)?)\\s*[:\\-]\\s*${moneyPattern}`, 'i')
    );
    if (eqMatch) equityAnnual = parseMoneyAmount(eqMatch[1], eqMatch[2]);

    if (!baseSalary && totalComp) baseSalary = totalComp;
    if (!totalComp && baseSalary) totalComp = baseSalary + annualBonus + signingBonus + equityAnnual;

    // 9. Embedded Digital Signature
    const sigMatch = singleLine.match(
        /(?:Ed25519\s*Signature|Digital\s*Signature)\s*[:\-]\s*([A-Za-z0-9+/=]{20,})/i
    );
    const signatureB64 = sigMatch ? sigMatch[1].trim() : '';

    return {
        companyName,
        recruiterEmail,
        issuerDomain,
        candidateName,
        candidateEmail,
        roleTitle,
        offerRefCode,
        verificationCode,
        currency,
        baseSalary,
        annualBonus,
        signingBonus,
        equityAnnual,
        totalComp,
        signatureB64,
    };
}

export function inspectDocumentBuffer(buffer, filename = 'offer.pdf', mimeType = 'application/pdf') {
    const fileHash = sha256Hex(buffer);
    const rawLatin = buffer.toString('latin1');
    const isPdf = rawLatin.startsWith('%PDF-') || filename.toLowerCase().endsWith('.pdf');

    if (!isPdf) {
        const text = buffer.toString('utf8');
        const normalizedText = canonicalizeText(text);
        const extractedFields = extractOfferFields(text);
        return {
            fileHash,
            fileSize: buffer.length,
            mimeType,
            isPdf: false,
            extractedText: text.slice(0, 20000),
            extractedFields,
            contentHash: sha256Hex(normalizedText || fileHash),
            simHash: computeSimHash(text),
            embeddedVerificationCode: extractedFields.verificationCode || null,
            forensics: {
                eofCount: 0,
                producer: null,
                creator: null,
                creationDate: null,
                modDate: null,
                hasJavaScript: false,
                suspiciousProducer: null,
                modifiedAfterCreation: false,
                incrementalUpdates: 0,
                anomalies: [],
            },
        };
    }

    const versionMatch = rawLatin.match(/^%PDF-(\d\.\d)/);
    const eofCount = (rawLatin.match(/%%EOF/g) || []).length;
    const producer = extractInfoField(rawLatin, 'Producer');
    const creator = extractInfoField(rawLatin, 'Creator');
    const author = extractInfoField(rawLatin, 'Author');
    const title = extractInfoField(rawLatin, 'Title');
    const subject = extractInfoField(rawLatin, 'Subject');
    const keywords = extractInfoField(rawLatin, 'Keywords');
    const creationDate = parsePdfDate(extractInfoField(rawLatin, 'CreationDate'));
    const modDate = parsePdfDate(extractInfoField(rawLatin, 'ModDate'));
    const hasJavaScript = /\/JavaScript\b|\/JS\b/i.test(rawLatin);

    // Extract text from uncompressed & FlateDecode streams
    const textParts = [];
    const streamRegex = /stream(?:\r\n|\n|\r)([\s\S]*?)endstream/g;
    let sm;
    while ((sm = streamRegex.exec(rawLatin)) !== null) {
        const trimmed = sm[1].replace(/(?:\r\n|\n|\r)$/, '');
        const rawStreamBytes = Buffer.from(trimmed, 'latin1');
        let decoded = '';
        try {
            decoded = zlib.inflateSync(rawStreamBytes).toString('latin1');
        } catch {
            try {
                decoded = zlib.unzipSync(rawStreamBytes).toString('latin1');
            } catch {
                decoded = trimmed;
            }
        }
        const opText = extractTextOperators(decoded);
        if (opText.trim()) textParts.push(opText);
    }

    // Also grab readable strings from metadata/uncompressed sections
    const metaBlob = [subject, keywords, author].filter(Boolean).join('\n');
    const combinedText = [textParts.join('\n'), metaBlob].filter(Boolean).join('\n').trim();
    const fallbackPrintable =
        combinedText.length >= 20
            ? combinedText
            : rawLatin
                .replace(/[^\x20-\x7E\n]/g, ' ')
                .replace(/\s+/g, ' ')
                .slice(0, 8000);

    const anomalies = [];
    const producerLower = `${producer || ''} ${creator || ''}`.toLowerCase();
    const matchedSuspicious = SUSPICIOUS_PRODUCERS.find((p) => producerLower.includes(p)) || null;
    if (matchedSuspicious) {
        anomalies.push({
            code: 'SUSPICIOUS_PDF_EDITOR',
            severity: 'HIGH',
            message: `PDF metadata indicates editing/creation via consumer image or PDF manipulation tool (${matchedSuspicious}).`,
        });
    }

    let modifiedAfterCreation = false;
    if (creationDate && modDate) {
        const diffMs = new Date(modDate).getTime() - new Date(creationDate).getTime();
        if (diffMs > 120 * 1000) {
            modifiedAfterCreation = true;
            anomalies.push({
                code: 'POST_ISSUANCE_MODIFICATION',
                severity: 'MEDIUM',
                message: `PDF ModDate (${modDate}) is significantly later than CreationDate (${creationDate}), indicating post-generation edits.`,
            });
        }
    }

    if (eofCount > 1) {
        anomalies.push({
            code: 'INCREMENTAL_PDF_UPDATES',
            severity: 'MEDIUM',
            message: `PDF contains ${eofCount} %%EOF markers (incremental updates), often seen when an issued offer is reopened and altered.`,
        });
    }

    if (hasJavaScript) {
        anomalies.push({
            code: 'EMBEDDED_PDF_SCRIPT',
            severity: 'HIGH',
            message: 'PDF contains embedded /JavaScript actions, which is abnormal for standard HR offer letters.',
        });
    }

    const forensics = {
        eofCount,
        producer,
        creator,
        author,
        title,
        subject,
        keywords,
        creationDate,
        modDate,
        hasJavaScript,
        suspiciousProducer: matchedSuspicious,
        modifiedAfterCreation,
        incrementalUpdates: Math.max(0, eofCount - 1),
        anomalies,
    };

    const extractedFields = extractOfferFields(fallbackPrintable, forensics);
    const normalized = canonicalizeText(fallbackPrintable);

    return {
        fileHash,
        fileSize: buffer.length,
        mimeType: 'application/pdf',
        isPdf: true,
        pdfVersion: versionMatch ? versionMatch[1] : 'unknown',
        extractedText: fallbackPrintable.slice(0, 20000),
        extractedFields,
        contentHash: sha256Hex(normalized || fileHash),
        simHash: computeSimHash(fallbackPrintable),
        embeddedVerificationCode: extractedFields.verificationCode || null,
        forensics,
    };
}

export function generateOfficialOfferPdfBuffer(offer, company, comp, signature) {
    return new Promise((resolve, reject) => {
        const doc = new PDFDocument({
            size: 'A4',
            margin: 56,
            info: {
                Title: `Official Offer Letter - ${offer.verification_code}`,
                Author: `${company.name} Talent Acquisition`,
                Subject: `VeriOffer Signed Offer ${offer.verification_code}`,
                Keywords: `VeriOffer ${offer.verification_code} ${company.domain}`,
                Creator: 'VeriOffer Cryptographic Issuance Engine v1.0',
                Producer: 'VeriOffer Ledger Authority',
                CreationDate: new Date(offer.issued_at || Date.now()),
                ModDate: new Date(offer.issued_at || Date.now()),
            },
        });
        const chunks = [];
        doc.on('data', (c) => chunks.push(c));
        doc.on('end', () => resolve(Buffer.concat(chunks)));
        doc.on('error', reject);

        doc.fontSize(20).fillColor('#0f172a').text(company.name, { align: 'left' });
        doc.fontSize(10).fillColor('#475569').text(`Verified Corporate Domain: ${company.domain}`);
        doc.moveDown(0.5);
        doc.moveTo(56, doc.y).lineTo(539, doc.y).strokeColor('#cbd5e1').stroke();
        doc.moveDown(1.2);

        doc.fontSize(16).fillColor('#0f172a').text('OFFICIAL EMPLOYMENT OFFER LETTER');
        doc.moveDown(0.6);
        doc.fontSize(10).fillColor('#334155').text(`Verification Code: ${offer.verification_code}`);
        doc.text(`Offer Reference: ${offer.offer_ref_code}`);
        doc.text(`Issued Date: ${new Date(offer.issued_at).toISOString().slice(0, 10)}`);
        doc.text(`Candidate Name: ${offer.candidate_name}`);
        doc.text(`Candidate Email: ${offer.candidate_email}`);
        doc.moveDown(1);

        doc.fontSize(12).fillColor('#0f172a').text('Position & Employment Terms');
        doc.moveDown(0.4);
        doc.fontSize(10).fillColor('#334155');
        doc.text(`Role Title: ${offer.role_title}`);
        doc.text(`Department: ${offer.department || 'Engineering'}`);
        doc.text(`Location: ${offer.location || 'Remote / Hybrid'}`);
        doc.text(`Employment Type: ${offer.employment_type || 'Full-Time'}`);
        doc.text(`Start Date: ${offer.start_date || 'TBD'}`);
        doc.text(`Offer Expiration: ${offer.expires_at ? offer.expires_at.slice(0, 10) : '30 Days'}`);
        doc.moveDown(1);

        doc.fontSize(12).fillColor('#0f172a').text('Compensation Summary');
        doc.moveDown(0.4);
        doc.fontSize(10).fillColor('#334155');
        const currency = comp.currency || 'USD';
        doc.text(`Base Salary: ${currency} ${Number(comp.baseSalary || 0).toLocaleString('en-US')} / year`);
        doc.text(`Annual Performance Bonus: ${currency} ${Number(comp.annualBonus || 0).toLocaleString('en-US')}`);
        doc.text(`Signing Bonus: ${currency} ${Number(comp.signingBonus || 0).toLocaleString('en-US')}`);
        doc.text(`Equity / RSU Value (Annualized): ${currency} ${Number(comp.equityAnnual || 0).toLocaleString('en-US')}`);
        doc.fontSize(11).fillColor('#0f172a').text(
            `Total Annualized Compensation: ${currency} ${Number(comp.totalComp || 0).toLocaleString('en-US')}`
        );
        doc.moveDown(1.4);

        doc.fontSize(10).fillColor('#475569').text(
            'This offer letter is cryptographically signed by the issuing company using an Ed25519 key registered on the VeriOffer Trust Ledger. Any alteration to the text or numbers invalidates the digital signature.'
        );
        doc.moveDown(0.8);
        doc.fontSize(8).fillColor('#64748b').text(`Issuer Public Key Fingerprint: ${company.public_key_fingerprint}`);
        doc.text(`Ed25519 Signature: ${signature}`);

        doc.end();
    });
}
