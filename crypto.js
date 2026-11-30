import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const DATA_DIR = path.resolve(process.cwd(), 'data');
const KEY_FILE = path.join(DATA_DIR, '.keys.json');

function loadOrCreateKeys() {
    if (process.env.VERIOFFER_MASTER_KEY && process.env.VERIOFFER_TOKEN_SECRET) {
        return {
            masterKeyHex: crypto.createHash('sha256').update(process.env.VERIOFFER_MASTER_KEY).digest('hex'),
            tokenSecretHex: crypto.createHash('sha256').update(process.env.VERIOFFER_TOKEN_SECRET).digest('hex'),
        };
    }
    fs.mkdirSync(DATA_DIR, { recursive: true });
    if (fs.existsSync(KEY_FILE)) {
        return JSON.parse(fs.readFileSync(KEY_FILE, 'utf8'));
    }
    const keys = {
        masterKeyHex: crypto.randomBytes(32).toString('hex'),
        tokenSecretHex: crypto.randomBytes(32).toString('hex'),
    };
    fs.writeFileSync(KEY_FILE, JSON.stringify(keys, null, 2), { mode: 0o600 });
    return keys;
}

const KEYS = loadOrCreateKeys();
const MASTER_KEY = Buffer.from(KEYS.masterKeyHex, 'hex');
const TOKEN_SECRET = Buffer.from(KEYS.tokenSecretHex, 'hex');

export function sha256Hex(input) {
    return crypto.createHash('sha256').update(input).digest('hex');
}

export function hashPassword(password) {
    const salt = crypto.randomBytes(16).toString('hex');
    const derived = crypto.scryptSync(password, salt, 64).toString('hex');
    return `${salt}:${derived}`;
}

export function verifyPassword(password, stored) {
    const [salt, expectedHex] = String(stored || '').split(':');
    if (!salt || !expectedHex) return false;
    const derived = crypto.scryptSync(password, salt, 64);
    const expected = Buffer.from(expectedHex, 'hex');
    if (derived.length !== expected.length) return false;
    return crypto.timingSafeEqual(derived, expected);
}

export function encryptJson(value) {
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', MASTER_KEY, iv);
    const plaintext = JSON.stringify(value);
    const encrypted = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
    const tag = cipher.getAuthTag();
    return `${iv.toString('base64')}.${tag.toString('base64')}.${encrypted.toString('base64')}`;
}

export function decryptJson(payload) {
    if (!payload) return null;
    const parts = String(payload).split('.');
    if (parts.length !== 3) return null;
    const [ivB64, tagB64, dataB64] = parts;
    const decipher = crypto.createDecipheriv(
        'aes-256-gcm',
        MASTER_KEY,
        Buffer.from(ivB64, 'base64')
    );
    decipher.setAuthTag(Buffer.from(tagB64, 'base64'));
    const decrypted = Buffer.concat([
        decipher.update(Buffer.from(dataB64, 'base64')),
        decipher.final(),
    ]);
    return JSON.parse(decrypted.toString('utf8'));
}

export function createSessionToken(payload, ttlSeconds = 60 * 60 * 24) {
    const now = Math.floor(Date.now() / 1000);
    const body = { ...payload, iat: now, exp: now + ttlSeconds };
    const encoded = Buffer.from(JSON.stringify(body)).toString('base64url');
    const sig = crypto.createHmac('sha256', TOKEN_SECRET).update(encoded).digest('base64url');
    return `${encoded}.${sig}`;
}

export function verifySessionToken(token) {
    if (!token || typeof token !== 'string') return null;
    const parts = token.split('.');
    if (parts.length !== 2) return null;
    const [encoded, sig] = parts;
    const expectedSig = crypto
        .createHmac('sha256', TOKEN_SECRET)
        .update(encoded)
        .digest('base64url');
    const sigBuf = Buffer.from(sig);
    const expBuf = Buffer.from(expectedSig);
    if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
        return null;
    }
    try {
        const data = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf8'));
        if (!data.exp || data.exp < Math.floor(Date.now() / 1000)) return null;
        return data;
    } catch {
        return null;
    }
}

export function generateEd25519KeyPair() {
    const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519', {
        publicKeyEncoding: { type: 'spki', format: 'pem' },
        privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    });
    return { publicKey, privateKey };
}

export function canonicalJson(obj) {
    if (obj === null || typeof obj !== 'object') return JSON.stringify(obj);
    if (Array.isArray(obj)) return `[${obj.map(canonicalJson).join(',')}]`;
    const keys = Object.keys(obj).sort();
    return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(obj[k])}`).join(',')}}`;
}

export function signCanonicalPayload(privateKeyPem, payloadObj) {
    const message = Buffer.from(canonicalJson(payloadObj), 'utf8');
    return crypto.sign(null, message, privateKeyPem).toString('base64');
}

export function verifyCanonicalSignature(publicKeyPem, payloadObj, signatureB64) {
    try {
        const message = Buffer.from(canonicalJson(payloadObj), 'utf8');
        return crypto.verify(null, message, publicKeyPem, Buffer.from(signatureB64, 'base64'));
    } catch {
        return false;
    }
}

export function generateVerificationCode() {
    const year = new Date().getFullYear();
    const part1 = crypto.randomBytes(2).toString('hex').toUpperCase();
    const part2 = crypto.randomBytes(3).toString('hex').toUpperCase();
    return `VO-${year}-${part1}-${part2}`;
}

export function generateOpaqueToken(prefix = 'tok') {
    return `${prefix}_${crypto.randomBytes(18).toString('base64url')}`;
}

export function canonicalizeText(text) {
    return String(text || '')
        .toLowerCase()
        .replace(/[\r\n\t]+/g, ' ')
        .replace(/[^a-z0-9\s.$@/-]/g, ' ')
        .replace(/\s+/g, ' ')
        .trim();
}

export function extractShingles(text, size = 3) {
    const norm = canonicalizeText(text);
    const words = norm.split(' ').filter(Boolean);
    if (words.length === 0) return new Set();
    if (words.length <= size) return new Set([words.join(' ')]);
    const shingles = new Set();
    for (let i = 0; i <= words.length - size; i++) {
        shingles.add(words.slice(i, i + size).join(' '));
    }
    return shingles;
}

export function computeSimHash(text) {
    const shingles = extractShingles(text, 3);
    if (shingles.size === 0) return '0000000000000000';
    const weights = new Array(64).fill(0);
    for (const s of shingles) {
        const digest = crypto.createHash('sha256').update(s).digest();
        for (let bit = 0; bit < 64; bit++) {
            const byteIdx = Math.floor(bit / 8);
            const bitIdx = bit % 8;
            const isSet = (digest[byteIdx] & (1 << bitIdx)) !== 0;
            weights[bit] += isSet ? 1 : -1;
        }
    }
    let out = 0n;
    for (let bit = 0; bit < 64; bit++) {
        if (weights[bit] >= 0) {
            out |= 1n << BigInt(bit);
        }
    }
    return out.toString(16).padStart(16, '0');
}

export function hammingDistanceHex(hexA, hexB) {
    if (!hexA || !hexB) return 64;
    let x = BigInt('0x' + hexA) ^ BigInt('0x' + hexB);
    let dist = 0;
    while (x > 0n) {
        dist += Number(x & 1n);
        x >>= 1n;
    }
    return dist;
}

export function computeJaccardSimilarity(textA, textB) {
    const setA = extractShingles(textA, 3);
    const setB = extractShingles(textB, 3);
    if (setA.size === 0 || setB.size === 0) return 0;
    let intersection = 0;
    for (const item of setA) {
        if (setB.has(item)) intersection++;
    }
    const union = setA.size + setB.size - intersection;
    return union === 0 ? 0 : intersection / union;
}

