import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { sha256Hex } from './crypto.js';

const DEFAULT_DB_PATH = path.resolve(process.cwd(), 'data', 'verioffer.sqlite');

export function createDatabase(dbPath = process.env.VERIOFFER_DB_PATH || DEFAULT_DB_PATH) {
    if (dbPath !== ':memory:') {
        fs.mkdirSync(path.dirname(dbPath), { recursive: true });
    }
    const db = new DatabaseSync(dbPath);
    db.exec('PRAGMA journal_mode = WAL;');
    db.exec('PRAGMA foreign_keys = ON;');

    db.exec(`
    CREATE TABLE IF NOT EXISTS companies (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      domain TEXT NOT NULL UNIQUE,
      verified INTEGER NOT NULL DEFAULT 0,
      verification_method TEXT,
      public_key_pem TEXT NOT NULL,
      private_key_encrypted TEXT NOT NULL,
      public_key_fingerprint TEXT NOT NULL,
      industry TEXT,
      headquarters TEXT,
      blacklisted INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS users (
      id TEXT PRIMARY KEY,
      email TEXT NOT NULL UNIQUE,
      name TEXT NOT NULL,
      password_hash TEXT NOT NULL,
      role TEXT NOT NULL CHECK(role IN ('CANDIDATE','HR_PROFESSIONAL','COMPANY_ADMIN','MODERATOR')),
      company_id TEXT REFERENCES companies(id),
      domain_verified INTEGER NOT NULL DEFAULT 0,
      headline TEXT,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS offers (
      id TEXT PRIMARY KEY,
      verification_code TEXT NOT NULL UNIQUE,
      offer_ref_code TEXT NOT NULL,
      company_id TEXT REFERENCES companies(id),
      company_name TEXT NOT NULL,
      issuer_domain TEXT NOT NULL,
      recruiter_email TEXT,
      issued_by_user_id TEXT REFERENCES users(id),
      uploaded_by_user_id TEXT REFERENCES users(id),
      candidate_email TEXT NOT NULL,
      candidate_name TEXT NOT NULL,
      role_title TEXT NOT NULL,
      department TEXT,
      location TEXT,
      employment_type TEXT,
      start_date TEXT,
      expires_at TEXT,
      comp_encrypted TEXT NOT NULL,
      comp_currency TEXT NOT NULL DEFAULT 'USD',
      comp_total_band TEXT,
      file_name TEXT,
      file_hash TEXT,
      content_hash TEXT,
      sim_hash TEXT,
      extracted_text TEXT,
      forensics_json TEXT,
      signature_b64 TEXT,
      source_type TEXT NOT NULL CHECK(source_type IN ('COMPANY_ISSUED','CANDIDATE_UPLOAD')),
      verification_status TEXT NOT NULL CHECK(verification_status IN ('VERIFIED','SUSPICIOUS','DUPLICATE_DETECTED','FAKE_DETECTED','FRAUD_DETECTED','UNVERIFIED','PENDING')),
      authenticity_score INTEGER NOT NULL,
      detection_summary_json TEXT,
      offer_lifecycle_status TEXT NOT NULL DEFAULT 'ACTIVE' CHECK(offer_lifecycle_status IN ('ACTIVE','ACCEPTED','DECLINED','REVOKED')),
      issued_at TEXT NOT NULL,
      created_at TEXT NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_offers_file_hash ON offers(file_hash);
    CREATE INDEX IF NOT EXISTS idx_offers_content_hash ON offers(content_hash);
    CREATE INDEX IF NOT EXISTS idx_offers_candidate_email ON offers(candidate_email);
    CREATE INDEX IF NOT EXISTS idx_offers_ref_company ON offers(offer_ref_code, issuer_domain);

    CREATE TABLE IF NOT EXISTS verification_scans (
      id TEXT PRIMARY KEY,
      offer_id TEXT REFERENCES offers(id),
      scanned_by_user_id TEXT REFERENCES users(id),
      file_name TEXT,
      file_hash TEXT NOT NULL,
      content_hash TEXT NOT NULL,
      sim_hash TEXT NOT NULL,
      authenticity_score INTEGER NOT NULL,
      verdict TEXT NOT NULL,
      findings_json TEXT NOT NULL,
      matched_offer_ids_json TEXT NOT NULL,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS consent_grants (
      id TEXT PRIMARY KEY,
      share_token TEXT NOT NULL UNIQUE,
      offer_id TEXT NOT NULL REFERENCES offers(id) ON DELETE CASCADE,
      candidate_user_id TEXT NOT NULL REFERENCES users(id),
      recipient_email TEXT,
      recipient_company_id TEXT REFERENCES companies(id),
      allowed_fields_json TEXT NOT NULL,
      disclosure_mode TEXT NOT NULL DEFAULT 'EXACT' CHECK(disclosure_mode IN ('EXACT','RANGE_PROOF')),
      range_threshold INTEGER,
      max_views INTEGER NOT NULL DEFAULT 5,
      views_used INTEGER NOT NULL DEFAULT 0,
      expires_at TEXT NOT NULL,
      revoked_at TEXT,
      purpose TEXT,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS consent_access_logs (
      id TEXT PRIMARY KEY,
      grant_id TEXT NOT NULL REFERENCES consent_grants(id) ON DELETE CASCADE,
      offer_id TEXT NOT NULL REFERENCES offers(id) ON DELETE CASCADE,
      accessor_user_id TEXT REFERENCES users(id),
      accessor_email TEXT NOT NULL,
      accessor_company_name TEXT,
      fields_viewed_json TEXT NOT NULL,
      disclosure_mode TEXT NOT NULL,
      accessed_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS fraud_reports (
      id TEXT PRIMARY KEY,
      reporter_user_id TEXT NOT NULL REFERENCES users(id),
      target_type TEXT NOT NULL CHECK(target_type IN ('COMPANY','DOMAIN','RECRUITER','CANDIDATE','OFFER')),
      target_identifier TEXT NOT NULL,
      target_name TEXT NOT NULL,
      target_domain TEXT,
      category TEXT NOT NULL,
      severity TEXT NOT NULL CHECK(severity IN ('LOW','MEDIUM','HIGH','CRITICAL')),
      description TEXT NOT NULL,
      linked_offer_id TEXT REFERENCES offers(id),
      evidence_file_name TEXT,
      evidence_file_hash TEXT NOT NULL,
      evidence_summary TEXT NOT NULL,
      evidence_metadata_json TEXT,
      status TEXT NOT NULL DEFAULT 'SUBMITTED' CHECK(status IN ('SUBMITTED','UNDER_REVIEW','VERIFIED_FRAUD','DISMISSED','DISPUTED')),
      reviewer_user_id TEXT REFERENCES users(id),
      reviewer_notes TEXT,
      entity_response TEXT,
      reviewed_at TEXT,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS blacklist_entries (
      id TEXT PRIMARY KEY,
      entity_type TEXT NOT NULL,
      entity_identifier TEXT NOT NULL,
      entity_name TEXT NOT NULL,
      domain TEXT,
      reason TEXT NOT NULL,
      category TEXT NOT NULL,
      severity TEXT NOT NULL,
      fraud_report_id TEXT NOT NULL REFERENCES fraud_reports(id),
      evidence_hash TEXT NOT NULL,
      evidence_summary TEXT NOT NULL,
      active INTEGER NOT NULL DEFAULT 1,
      appeal_status TEXT NOT NULL DEFAULT 'NONE' CHECK(appeal_status IN ('NONE','APPEAL_SUBMITTED','UPHELD','OVERTURNED')),
      appeal_notes TEXT,
      created_by_user_id TEXT REFERENCES users(id),
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS audit_ledger (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      event_type TEXT NOT NULL,
      actor_user_id TEXT,
      actor_email TEXT,
      target_type TEXT NOT NULL,
      target_id TEXT NOT NULL,
      payload_json TEXT NOT NULL,
      prev_hash TEXT NOT NULL,
      entry_hash TEXT NOT NULL,
      created_at TEXT NOT NULL
    );
  `);

    const offersSchema = db
        .prepare("SELECT sql FROM sqlite_master WHERE type='table' AND name='offers'")
        .get();
    if (offersSchema?.sql && (!offersSchema.sql.includes("'UNVERIFIED'") || !offersSchema.sql.includes('recruiter_email'))) {
        const cols = db.prepare('PRAGMA table_info(offers)').all().map((c) => c.name);
        const hasRecruiterEmail = cols.includes('recruiter_email');
        db.exec('PRAGMA foreign_keys = OFF;');
        db.exec('BEGIN TRANSACTION;');
        try {
            db.exec(`
                CREATE TABLE offers_migrated (
                  id TEXT PRIMARY KEY,
                  verification_code TEXT NOT NULL UNIQUE,
                  offer_ref_code TEXT NOT NULL,
                  company_id TEXT REFERENCES companies(id),
                  company_name TEXT NOT NULL,
                  issuer_domain TEXT NOT NULL,
                  recruiter_email TEXT,
                  issued_by_user_id TEXT REFERENCES users(id),
                  uploaded_by_user_id TEXT REFERENCES users(id),
                  candidate_email TEXT NOT NULL,
                  candidate_name TEXT NOT NULL,
                  role_title TEXT NOT NULL,
                  department TEXT,
                  location TEXT,
                  employment_type TEXT,
                  start_date TEXT,
                  expires_at TEXT,
                  comp_encrypted TEXT NOT NULL,
                  comp_currency TEXT NOT NULL DEFAULT 'USD',
                  comp_total_band TEXT,
                  file_name TEXT,
                  file_hash TEXT,
                  content_hash TEXT,
                  sim_hash TEXT,
                  extracted_text TEXT,
                  forensics_json TEXT,
                  signature_b64 TEXT,
                  source_type TEXT NOT NULL CHECK(source_type IN ('COMPANY_ISSUED','CANDIDATE_UPLOAD')),
                  verification_status TEXT NOT NULL CHECK(verification_status IN ('VERIFIED','SUSPICIOUS','DUPLICATE_DETECTED','FAKE_DETECTED','FRAUD_DETECTED','UNVERIFIED','PENDING')),
                  authenticity_score INTEGER NOT NULL,
                  detection_summary_json TEXT,
                  offer_lifecycle_status TEXT NOT NULL DEFAULT 'ACTIVE' CHECK(offer_lifecycle_status IN ('ACTIVE','ACCEPTED','DECLINED','REVOKED')),
                  issued_at TEXT NOT NULL,
                  created_at TEXT NOT NULL
                );
                INSERT INTO offers_migrated (
                  id, verification_code, offer_ref_code, company_id, company_name, issuer_domain, recruiter_email,
                  issued_by_user_id, uploaded_by_user_id, candidate_email, candidate_name, role_title,
                  department, location, employment_type, start_date, expires_at, comp_encrypted,
                  comp_currency, comp_total_band, file_name, file_hash, content_hash, sim_hash,
                  extracted_text, forensics_json, signature_b64, source_type, verification_status,
                  authenticity_score, detection_summary_json, offer_lifecycle_status, issued_at, created_at
                )
                SELECT
                  id, verification_code, offer_ref_code, company_id, company_name, issuer_domain,
                  ${hasRecruiterEmail ? 'recruiter_email' : 'NULL'},
                  issued_by_user_id, uploaded_by_user_id, candidate_email, candidate_name, role_title,
                  department, location, employment_type, start_date, expires_at, comp_encrypted,
                  comp_currency, comp_total_band, file_name, file_hash, content_hash, sim_hash,
                  extracted_text, forensics_json, signature_b64, source_type, verification_status,
                  authenticity_score, detection_summary_json, offer_lifecycle_status, issued_at, created_at
                FROM offers;
                DROP TABLE offers;
                ALTER TABLE offers_migrated RENAME TO offers;
                CREATE INDEX IF NOT EXISTS idx_offers_file_hash ON offers(file_hash);
                CREATE INDEX IF NOT EXISTS idx_offers_content_hash ON offers(content_hash);
                CREATE INDEX IF NOT EXISTS idx_offers_candidate_email ON offers(candidate_email);
                CREATE INDEX IF NOT EXISTS idx_offers_ref_company ON offers(offer_ref_code, issuer_domain);
            `);
            db.exec('COMMIT;');
        } catch (err) {
            db.exec('ROLLBACK;');
            throw err;
        } finally {
            db.exec('PRAGMA foreign_keys = ON;');
        }
    }

    return db;
}

export function appendAuditLog(db, { eventType, actorUserId = null, actorEmail = null, targetType, targetId, payload = {} }) {
    const lastRow = db.prepare('SELECT entry_hash FROM audit_ledger ORDER BY id DESC LIMIT 1').get();
    const prevHash = lastRow ? lastRow.entry_hash : '0'.repeat(64);
    const createdAt = new Date().toISOString();
    const payloadJson = JSON.stringify(payload);
    const entryHash = sha256Hex(
        `${prevHash}|${eventType}|${actorUserId || ''}|${actorEmail || ''}|${targetType}|${targetId}|${payloadJson}|${createdAt}`
    );
    const res = db
        .prepare(
            `INSERT INTO audit_ledger (event_type, actor_user_id, actor_email, target_type, target_id, payload_json, prev_hash, entry_hash, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
        )
        .run(eventType, actorUserId, actorEmail, targetType, targetId, payloadJson, prevHash, entryHash, createdAt);
    return { id: res.lastInsertRowid, prevHash, entryHash, createdAt };
}

export function verifyAuditLedgerIntegrity(db) {
    const rows = db.prepare('SELECT * FROM audit_ledger ORDER BY id ASC').all();
    let expectedPrev = '0'.repeat(64);
    for (const row of rows) {
        if (row.prev_hash !== expectedPrev) {
            return {
                valid: false,
                totalEntries: rows.length,
                brokenAtId: row.id,
                reason: `Previous hash mismatch at entry #${row.id}`,
            };
        }
        const recomputed = sha256Hex(
            `${row.prev_hash}|${row.event_type}|${row.actor_user_id || ''}|${row.actor_email || ''}|${row.target_type}|${row.target_id}|${row.payload_json}|${row.created_at}`
        );
        if (recomputed !== row.entry_hash) {
            return {
                valid: false,
                totalEntries: rows.length,
                brokenAtId: row.id,
                reason: `Entry hash tampered at entry #${row.id}`,
            };
        }
        expectedPrev = row.entry_hash;
    }
    return {
        valid: true,
        totalEntries: rows.length,
        headHash: expectedPrev,
    };
}

