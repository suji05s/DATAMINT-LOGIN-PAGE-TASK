import 'dotenv/config';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import bcrypt from 'bcryptjs';
import express, { type NextFunction, type Request, type Response } from 'express';
import jwt from 'jsonwebtoken';

type UserRole = 'admin' | 'member';
type AuthProvider = 'password' | 'google' | 'password+google';

interface UserRow {
  id: string;
  name: string;
  email: string;
  password_hash: string;
  role: UserRole;
  auth_provider: AuthProvider;
  google_uid: string | null;
  created_at: string;
}

interface ResourceRow {
  id: string;
  user_id: string;
  title: string;
  category: 'Credential' | 'Endpoint' | 'Policy' | 'Note';
  content: string;
  created_at: string;
}

interface AuthEventRow {
  id: string;
  user_id: string;
  event_type: 'REGISTER' | 'LOGIN_SUCCESS' | 'LOGIN_FAILED' | 'GOOGLE_LOGIN' | 'TOKEN_REFRESH' | 'LOGOUT';
  ip_address: string;
  user_agent: string;
  detail: string;
  created_at: string;
}

interface VerifiedClaims extends jwt.JwtPayload {
  sub: string;
  email: string;
  name: string;
  role: UserRole;
  jti: string;
  iat: number;
  exp: number;
}

interface FirebaseIdClaims extends jwt.JwtPayload {
  sub: string;
  email?: string;
  email_verified?: boolean;
  name?: string;
}

interface AuthenticatedRequest extends Request {
  auth?: {
    user: {
      id: string;
      name: string;
      email: string;
      role: UserRole;
      authProvider: AuthProvider;
      createdAt: string;
    };
    claims: VerifiedClaims;
    token: string;
  };
}

const PORT = Number(process.env.PORT) || 3000;
const BCRYPT_ROUNDS = 12;
const JWT_TTL_SECONDS = 15 * 60;
const JWT_SIGNING_KEY =
  process.env.JWT_SECRET && process.env.JWT_SECRET.trim().length >= 32
    ? process.env.JWT_SECRET.trim()
    : crypto.randomBytes(32).toString('hex');

const DUMMY_BCRYPT_HASH = bcrypt.hashSync(crypto.randomBytes(24).toString('hex'), BCRYPT_ROUNDS);

function loadFirebaseProjectId(): string | null {
  try {
    const configPath = path.resolve(process.cwd(), 'firebase-applet-config.json');
    if (!fs.existsSync(configPath)) return null;
    const parsed = JSON.parse(fs.readFileSync(configPath, 'utf8')) as { projectId?: unknown };
    return typeof parsed.projectId === 'string' && parsed.projectId.length > 0 ? parsed.projectId : null;
  } catch {
    return null;
  }
}

const FIREBASE_PROJECT_ID = loadFirebaseProjectId();
const FIREBASE_CERTS_URL =
  'https://www.googleapis.com/robot/v1/metadata/x509/securetoken@system.gserviceaccount.com';

let cachedCerts: { certs: Record<string, string>; expiresAtMs: number } | null = null;

async function getFirebasePublicCerts(forceRefresh = false): Promise<Record<string, string>> {
  const now = Date.now();
  if (!forceRefresh && cachedCerts && cachedCerts.expiresAtMs > now) {
    return cachedCerts.certs;
  }

  const response = await fetch(FIREBASE_CERTS_URL);
  if (!response.ok) {
    throw new Error(`Unable to fetch Google public certificates (${response.status}).`);
  }

  const certs = (await response.json()) as Record<string, string>;
  const cacheControl = response.headers.get('cache-control') || '';
  const maxAgeMatch = cacheControl.match(/max-age=(\d+)/i);
  const maxAgeSec = maxAgeMatch ? Number(maxAgeMatch[1]) : 3600;
  cachedCerts = {
    certs,
    expiresAtMs: now + Math.max(60, maxAgeSec) * 1000,
  };
  return certs;
}

async function verifyFirebaseIdToken(idToken: string): Promise<FirebaseIdClaims> {
  if (!FIREBASE_PROJECT_ID) {
    throw new Error('Google sign-in is not configured on this server.');
  }

  const decoded = jwt.decode(idToken, { complete: true });
  const kid = decoded && typeof decoded === 'object' ? decoded.header?.kid : undefined;
  if (typeof kid !== 'string' || !kid) {
    throw new Error('Google ID token is missing key identifier.');
  }

  let certs = await getFirebasePublicCerts(false);
  if (!certs[kid]) {
    certs = await getFirebasePublicCerts(true);
  }
  const certPem = certs[kid];
  if (!certPem) {
    throw new Error('Unable to match Google ID token signing key.');
  }

  const verified = jwt.verify(idToken, certPem, {
    algorithms: ['RS256'],
    audience: FIREBASE_PROJECT_ID,
    issuer: `https://securetoken.google.com/${FIREBASE_PROJECT_ID}`,
  }) as FirebaseIdClaims;

  if (!verified.sub || typeof verified.sub !== 'string') {
    throw new Error('Google ID token is missing subject identifier.');
  }
  if (!verified.email || verified.email_verified !== true) {
    throw new Error('Google account must have a verified email address.');
  }

  return verified;
}

const DATA_DIR = path.resolve(process.cwd(), 'data');
fs.mkdirSync(DATA_DIR, { recursive: true });
const DB_PATH = path.join(DATA_DIR, 'auth.db');

const db = new DatabaseSync(DB_PATH);
db.exec(`
  PRAGMA journal_mode = WAL;
  PRAGMA foreign_keys = ON;

  CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    email TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL,
    auth_provider TEXT NOT NULL DEFAULT 'password',
    google_uid TEXT,
    created_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS revoked_tokens (
    jti TEXT PRIMARY KEY,
    expires_at INTEGER NOT NULL
  );

  CREATE TABLE IF NOT EXISTS resources (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    title TEXT NOT NULL,
    category TEXT NOT NULL,
    content TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS auth_events (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    ip_address TEXT NOT NULL,
    user_agent TEXT NOT NULL,
    detail TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
  );
`);

const userColumns = db.prepare('PRAGMA table_info(users)').all() as Array<{ name: string }>;
const existingColumnNames = new Set(userColumns.map((col) => col.name));
if (!existingColumnNames.has('auth_provider')) {
  db.exec("ALTER TABLE users ADD COLUMN auth_provider TEXT NOT NULL DEFAULT 'password'");
}
if (!existingColumnNames.has('google_uid')) {
  db.exec('ALTER TABLE users ADD COLUMN google_uid TEXT');
}
db.exec('CREATE UNIQUE INDEX IF NOT EXISTS idx_users_google_uid ON users(google_uid) WHERE google_uid IS NOT NULL');

const stmtCountUsers = db.prepare('SELECT COUNT(*) AS count FROM users');
const stmtFindUserByEmail = db.prepare(
  'SELECT id, name, email, password_hash, role, auth_provider, google_uid, created_at FROM users WHERE email = ?'
);
const stmtFindUserByGoogleUid = db.prepare(
  'SELECT id, name, email, password_hash, role, auth_provider, google_uid, created_at FROM users WHERE google_uid = ?'
);
const stmtFindUserById = db.prepare(
  'SELECT id, name, email, role, auth_provider, created_at FROM users WHERE id = ?'
);
const stmtInsertUser = db.prepare(
  'INSERT INTO users (id, name, email, password_hash, role, auth_provider, google_uid, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)'
);
const stmtLinkGoogleUser = db.prepare(
  'UPDATE users SET google_uid = ?, auth_provider = ?, name = ? WHERE id = ?'
);
const stmtIsTokenRevoked = db.prepare('SELECT jti FROM revoked_tokens WHERE jti = ?');
const stmtRevokeToken = db.prepare('INSERT OR IGNORE INTO revoked_tokens (jti, expires_at) VALUES (?, ?)');
const stmtPruneRevoked = db.prepare('DELETE FROM revoked_tokens WHERE expires_at < ?');
const stmtInsertEvent = db.prepare(
  'INSERT INTO auth_events (id, user_id, event_type, ip_address, user_agent, detail, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)'
);
const stmtListEvents = db.prepare(
  'SELECT id, user_id, event_type, ip_address, user_agent, detail, created_at FROM auth_events WHERE user_id = ? ORDER BY created_at DESC LIMIT 30'
);
const stmtListResources = db.prepare(
  'SELECT id, user_id, title, category, content, created_at FROM resources WHERE user_id = ? ORDER BY created_at DESC'
);
const stmtInsertResource = db.prepare(
  'INSERT INTO resources (id, user_id, title, category, content, created_at) VALUES (?, ?, ?, ?, ?, ?)'
);
const stmtDeleteResource = db.prepare('DELETE FROM resources WHERE id = ? AND user_id = ?');

const EMAIL_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
const ALLOWED_CATEGORIES = new Set(['Credential', 'Endpoint', 'Policy', 'Note']);

interface RateBucket {
  count: number;
  resetAt: number;
}
const authRateLimiter = new Map<string, RateBucket>();

function checkRateLimit(key: string, maxRequests = 15, windowMs = 15 * 60 * 1000): { allowed: boolean; retryAfterSec: number } {
  const now = Date.now();
  const existing = authRateLimiter.get(key);
  if (!existing || existing.resetAt <= now) {
    authRateLimiter.set(key, { count: 1, resetAt: now + windowMs });
    return { allowed: true, retryAfterSec: 0 };
  }
  if (existing.count >= maxRequests) {
    return { allowed: false, retryAfterSec: Math.max(1, Math.ceil((existing.resetAt - now) / 1000)) };
  }
  existing.count += 1;
  return { allowed: true, retryAfterSec: 0 };
}

function getClientIp(req: Request): string {
  const forwarded = req.headers['x-forwarded-for'];
  if (typeof forwarded === 'string' && forwarded.length > 0) {
    return forwarded.split(',')[0].trim().slice(0, 64);
  }
  return (req.ip || req.socket.remoteAddress || 'unknown').slice(0, 64);
}

function getUserAgent(req: Request): string {
  const ua = req.headers['user-agent'];
  return typeof ua === 'string' ? ua.slice(0, 140) : 'Unknown client';
}

function recordAuthEvent(
  userId: string,
  eventType: AuthEventRow['event_type'],
  req: Request,
  detail: string
): void {
  stmtInsertEvent.run(
    crypto.randomUUID(),
    userId,
    eventType,
    getClientIp(req),
    getUserAgent(req),
    detail,
    new Date().toISOString()
  );
}

function issueAccessToken(user: { id: string; name: string; email: string; role: UserRole }): {
  token: string;
  claims: VerifiedClaims;
} {
  const jti = crypto.randomUUID();
  const token = jwt.sign(
    {
      sub: user.id,
      email: user.email,
      name: user.name,
      role: user.role,
      jti,
    },
    JWT_SIGNING_KEY,
    {
      algorithm: 'HS256',
      expiresIn: JWT_TTL_SECONDS,
      issuer: 'keystone-auth',
    }
  );
  const claims = jwt.verify(token, JWT_SIGNING_KEY, {
    algorithms: ['HS256'],
    issuer: 'keystone-auth',
  }) as VerifiedClaims;
  return { token, claims };
}

function validatePasswordStrength(password: string): string | null {
  if (password.length < 8) {
    return 'Weak password. Please create a suitable password with at least 8 characters.';
  }
  if (password.length > 128) {
    return 'Password must be 128 characters or fewer.';
  }
  const categories = [
    /[A-Z]/.test(password),
    /[a-z]/.test(password),
    /[0-9]/.test(password),
    /[^A-Za-z0-9]/.test(password),
  ].filter(Boolean).length;
  if (categories < 3) {
    return 'Weak password. Please create a suitable password combining uppercase, lowercase, numbers, or symbols.';
  }
  return null;
}

function requireAuth(req: AuthenticatedRequest, res: Response, next: NextFunction): void {
  const authHeader = req.headers.authorization;
  if (typeof authHeader !== 'string' || !authHeader.startsWith('Bearer ')) {
    res.status(401).json({ error: 'Missing or malformed Authorization: Bearer token.' });
    return;
  }

  const token = authHeader.slice(7).trim();
  if (!token) {
    res.status(401).json({ error: 'Bearer token is empty.' });
    return;
  }

  let claims: VerifiedClaims;
  try {
    claims = jwt.verify(token, JWT_SIGNING_KEY, {
      algorithms: ['HS256'],
      issuer: 'keystone-auth',
    }) as VerifiedClaims;
  } catch (err) {
    const message = err instanceof jwt.TokenExpiredError ? 'Access token has expired.' : 'Invalid access token signature.';
    res.status(401).json({ error: message });
    return;
  }

  if (!claims.sub || !claims.jti) {
    res.status(401).json({ error: 'Token is missing required subject or identifier claims.' });
    return;
  }

  const nowSeconds = Math.floor(Date.now() / 1000);
  stmtPruneRevoked.run(nowSeconds);
  const revoked = stmtIsTokenRevoked.get(claims.jti) as { jti: string } | undefined;
  if (revoked) {
    res.status(401).json({ error: 'Access token has been revoked.' });
    return;
  }

  const user = stmtFindUserById.get(claims.sub) as
    | { id: string; name: string; email: string; role: UserRole; auth_provider: AuthProvider; created_at: string }
    | undefined;
  if (!user) {
    res.status(401).json({ error: 'Account associated with this token no longer exists.' });
    return;
  }

  req.auth = {
    user: {
      id: user.id,
      name: user.name,
      email: user.email,
      role: user.role,
      authProvider: user.auth_provider,
      createdAt: user.created_at,
    },
    claims,
    token,
  };
  next();
}

async function startServer(): Promise<void> {
  const app = express();
  app.set('trust proxy', 1);
  app.disable('x-powered-by');
  app.use(express.json({ limit: '64kb' }));

  app.use('/api', (_req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    res.setHeader('Cache-Control', 'no-store');
    next();
  });

  app.get('/api/health', (_req, res) => {
    res.json({
      ok: true,
      algorithm: 'HS256',
      hash: 'bcrypt',
      googleSignInEnabled: Boolean(FIREBASE_PROJECT_ID),
    });
  });

  app.post('/api/auth/register', async (req, res) => {
    try {
      const ip = getClientIp(req);
      const rate = checkRateLimit(`register:${ip}`, 12);
      if (!rate.allowed) {
        res.setHeader('Retry-After', String(rate.retryAfterSec));
        res.status(429).json({ error: 'Too many registration attempts. Please try again later.' });
        return;
      }

      const rawName = req.body?.name;
      const rawEmail = req.body?.email;
      const rawPassword = req.body?.password;

      if (typeof rawName !== 'string' || typeof rawEmail !== 'string' || typeof rawPassword !== 'string') {
        res.status(400).json({ error: 'Name, email, and password are required.' });
        return;
      }

      const name = rawName.trim();
      const email = rawEmail.trim().toLowerCase();

      if (name.length < 2 || name.length > 80) {
        res.status(400).json({ error: 'Full name must be between 2 and 80 characters.' });
        return;
      }
      if (email.length > 254 || !EMAIL_PATTERN.test(email)) {
        res.status(400).json({ error: 'Please enter a valid email address.' });
        return;
      }

      const passwordError = validatePasswordStrength(rawPassword);
      if (passwordError) {
        res.status(400).json({ error: passwordError });
        return;
      }

      const existing = stmtFindUserByEmail.get(email) as UserRow | undefined;
      if (existing) {
        res.status(409).json({ error: 'An account with this email address already exists.' });
        return;
      }

      const passwordHash = await bcrypt.hash(rawPassword, BCRYPT_ROUNDS);
      const countRow = stmtCountUsers.get() as { count: number };
      const role: UserRole = countRow.count === 0 ? 'admin' : 'member';
      const userId = crypto.randomUUID();
      const createdAt = new Date().toISOString();

      stmtInsertUser.run(userId, name, email, passwordHash, role, 'password', null, createdAt);
      stmtInsertResource.run(
        crypto.randomUUID(),
        userId,
        'Production JWT Verification Policy',
        'Policy',
        'Enforce HS256 algorithm allowlist, 15-minute access token TTL, and immediate JTI revocation on logout.',
        createdAt
      );
      recordAuthEvent(userId, 'REGISTER', req, `Account created with ${role} role and bcrypt cost ${BCRYPT_ROUNDS}`);

      const user = { id: userId, name, email, role, authProvider: 'password' as AuthProvider, createdAt };
      const { token, claims } = issueAccessToken(user);

      res.status(201).json({
        token,
        expiresIn: JWT_TTL_SECONDS,
        user,
        claims,
      });
    } catch (error) {
      console.error('Registration error:', error);
      res.status(500).json({ error: 'Unable to complete registration right now.' });
    }
  });

  app.post('/api/auth/login', async (req, res) => {
    try {
      const ip = getClientIp(req);
      const rawEmail = req.body?.email;
      const rawPassword = req.body?.password;

      if (typeof rawEmail !== 'string' || typeof rawPassword !== 'string') {
        res.status(400).json({ error: 'Email and password are required.' });
        return;
      }

      const email = rawEmail.trim().toLowerCase();
      if (!email || rawPassword.length === 0 || rawPassword.length > 128) {
        res.status(400).json({ error: 'Email and password are required.' });
        return;
      }

      const rate = checkRateLimit(`login:${ip}:${email}`, 10);
      if (!rate.allowed) {
        res.setHeader('Retry-After', String(rate.retryAfterSec));
        res.status(429).json({ error: 'Too many sign-in attempts. Wait before trying again.' });
        return;
      }

      const row = stmtFindUserByEmail.get(email) as UserRow | undefined;
      const hasPasswordHash = Boolean(row && row.password_hash && row.password_hash.length >= 20);
      const hashToCheck = hasPasswordHash ? row!.password_hash : DUMMY_BCRYPT_HASH;
      const passwordMatches = await bcrypt.compare(rawPassword, hashToCheck);

      if (!row || !hasPasswordHash || !passwordMatches) {
        if (row) {
          recordAuthEvent(row.id, 'LOGIN_FAILED', req, 'Rejected invalid password attempt');
        }
        res.status(401).json({ error: 'Invalid email or password.' });
        return;
      }

      const user = {
        id: row.id,
        name: row.name,
        email: row.email,
        role: row.role,
        authProvider: row.auth_provider,
        createdAt: row.created_at,
      };
      const { token, claims } = issueAccessToken(user);
      recordAuthEvent(user.id, 'LOGIN_SUCCESS', req, `Issued JWT ${claims.jti.slice(0, 8)}`);

      res.json({
        token,
        expiresIn: JWT_TTL_SECONDS,
        user,
        claims,
      });
    } catch (error) {
      console.error('Login error:', error);
      res.status(500).json({ error: 'Unable to sign in right now.' });
    }
  });

  app.post('/api/auth/google', async (req, res) => {
    try {
      const ip = getClientIp(req);
      const rate = checkRateLimit(`google:${ip}`, 15);
      if (!rate.allowed) {
        res.setHeader('Retry-After', String(rate.retryAfterSec));
        res.status(429).json({ error: 'Too many Google sign-in attempts. Wait before trying again.' });
        return;
      }

      const rawIdToken = req.body?.idToken;
      if (typeof rawIdToken !== 'string' || rawIdToken.length === 0 || rawIdToken.length > 8192) {
        res.status(400).json({ error: 'A valid Google ID token is required.' });
        return;
      }

      let googleClaims: FirebaseIdClaims;
      try {
        googleClaims = await verifyFirebaseIdToken(rawIdToken);
      } catch (err) {
        const message = err instanceof Error ? err.message : 'Invalid Google ID token.';
        res.status(401).json({ error: message });
        return;
      }

      const email = googleClaims.email!.trim().toLowerCase();
      const displayName =
        typeof googleClaims.name === 'string' && googleClaims.name.trim().length >= 2
          ? googleClaims.name.trim().slice(0, 80)
          : email.split('@')[0].slice(0, 80);

      let row = stmtFindUserByGoogleUid.get(googleClaims.sub) as UserRow | undefined;
      if (!row) {
        row = stmtFindUserByEmail.get(email) as UserRow | undefined;
      }

      let user: {
        id: string;
        name: string;
        email: string;
        role: UserRole;
        authProvider: AuthProvider;
        createdAt: string;
      };

      if (row) {
        const nextProvider: AuthProvider =
          row.password_hash && row.password_hash.length >= 20 ? 'password+google' : 'google';
        const nextName = row.name || displayName;
        stmtLinkGoogleUser.run(googleClaims.sub, nextProvider, nextName, row.id);
        user = {
          id: row.id,
          name: nextName,
          email: row.email,
          role: row.role,
          authProvider: nextProvider,
          createdAt: row.created_at,
        };
      } else {
        const countRow = stmtCountUsers.get() as { count: number };
        const role: UserRole = countRow.count === 0 ? 'admin' : 'member';
        const userId = crypto.randomUUID();
        const createdAt = new Date().toISOString();
        stmtInsertUser.run(userId, displayName, email, '', role, 'google', googleClaims.sub, createdAt);
        stmtInsertResource.run(
          crypto.randomUUID(),
          userId,
          'Google Sign-In Token Policy',
          'Policy',
          'Verified Google ID tokens (RS256) are exchanged server-side for scoped Keystone HS256 Bearer JWTs.',
          createdAt
        );
        user = {
          id: userId,
          name: displayName,
          email,
          role,
          authProvider: 'google',
          createdAt,
        };
      }

      const { token, claims } = issueAccessToken(user);
      recordAuthEvent(user.id, 'GOOGLE_LOGIN', req, `Verified Google identity and issued JWT ${claims.jti.slice(0, 8)}`);

      res.json({
        token,
        expiresIn: JWT_TTL_SECONDS,
        user,
        claims,
      });
    } catch (error) {
      console.error('Google login error:', error);
      res.status(500).json({ error: 'Unable to complete Google sign-in right now.' });
    }
  });

  app.post('/api/auth/refresh', requireAuth, (req: AuthenticatedRequest, res) => {
    const auth = req.auth!;
    stmtRevokeToken.run(auth.claims.jti, auth.claims.exp);
    const { token, claims } = issueAccessToken(auth.user);
    recordAuthEvent(auth.user.id, 'TOKEN_REFRESH', req, `Rotated JWT ${auth.claims.jti.slice(0, 8)} to ${claims.jti.slice(0, 8)}`);

    res.json({
      token,
      expiresIn: JWT_TTL_SECONDS,
      user: auth.user,
      claims,
    });
  });

  app.post('/api/auth/logout', requireAuth, (req: AuthenticatedRequest, res) => {
    const auth = req.auth!;
    stmtRevokeToken.run(auth.claims.jti, auth.claims.exp);
    recordAuthEvent(auth.user.id, 'LOGOUT', req, `Revoked JWT ${auth.claims.jti.slice(0, 8)}`);
    res.json({ ok: true, revokedJti: auth.claims.jti });
  });

  app.get('/api/auth/me', requireAuth, (req: AuthenticatedRequest, res) => {
    const auth = req.auth!;
    res.json({
      user: auth.user,
      claims: auth.claims,
    });
  });

  app.get('/api/auth/events', requireAuth, (req: AuthenticatedRequest, res) => {
    const auth = req.auth!;
    const rows = stmtListEvents.all(auth.user.id) as unknown as AuthEventRow[];
    res.json({
      events: rows.map((row) => ({
        id: row.id,
        eventType: row.event_type,
        ipAddress: row.ip_address,
        userAgent: row.user_agent,
        detail: row.detail,
        createdAt: row.created_at,
      })),
    });
  });

  app.get('/api/protected/resources', requireAuth, (req: AuthenticatedRequest, res) => {
    const auth = req.auth!;
    const rows = stmtListResources.all(auth.user.id) as unknown as ResourceRow[];
    res.json({
      resources: rows.map((row) => ({
        id: row.id,
        userId: row.user_id,
        title: row.title,
        category: row.category,
        content: row.content,
        createdAt: row.created_at,
      })),
    });
  });

  app.post('/api/protected/resources', requireAuth, (req: AuthenticatedRequest, res) => {
    const auth = req.auth!;
    const rawTitle = req.body?.title;
    const rawCategory = req.body?.category;
    const rawContent = req.body?.content;

    if (typeof rawTitle !== 'string' || typeof rawCategory !== 'string' || typeof rawContent !== 'string') {
      res.status(400).json({ error: 'Title, category, and content are required.' });
      return;
    }

    const title = rawTitle.trim();
    const content = rawContent.trim();
    if (title.length < 2 || title.length > 100) {
      res.status(400).json({ error: 'Title must be between 2 and 100 characters.' });
      return;
    }
    if (!ALLOWED_CATEGORIES.has(rawCategory)) {
      res.status(400).json({ error: 'Category must be Credential, Endpoint, Policy, or Note.' });
      return;
    }
    if (content.length < 2 || content.length > 1000) {
      res.status(400).json({ error: 'Content must be between 2 and 1000 characters.' });
      return;
    }

    const id = crypto.randomUUID();
    const createdAt = new Date().toISOString();
    stmtInsertResource.run(id, auth.user.id, title, rawCategory, content, createdAt);

    res.status(201).json({
      resource: {
        id,
        userId: auth.user.id,
        title,
        category: rawCategory,
        content,
        createdAt,
      },
    });
  });

  app.delete('/api/protected/resources/:id', requireAuth, (req: AuthenticatedRequest, res) => {
    const auth = req.auth!;
    const resourceId = req.params.id;
    if (typeof resourceId !== 'string' || resourceId.length === 0) {
      res.status(400).json({ error: 'Resource ID is required.' });
      return;
    }
    const result = stmtDeleteResource.run(resourceId, auth.user.id);
    if (result.changes === 0) {
      res.status(404).json({ error: 'Resource not found or access denied.' });
      return;
    }
    res.json({ ok: true, deletedId: resourceId });
  });

  app.use('/api', (_req, res) => {
    res.status(404).json({ error: 'API endpoint not found.' });
  });

  if (process.env.NODE_ENV === 'production') {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  } else {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`Keystone Auth server listening on http://0.0.0.0:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});
