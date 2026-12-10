import { neon } from '@neondatabase/serverless';
import {
  createHash,
  randomBytes,
  scrypt as scryptCallback,
  timingSafeEqual
} from 'node:crypto';
import { promisify } from 'node:util';

const scrypt = promisify(scryptCallback);
const SESSION_COOKIE = 'subjreg_session';
const SESSION_TTL_SECONDS = 60 * 60 * 24 * 30;

function json(statusCode, body, headers = {}) {
  return new Response(JSON.stringify(body), {
    status: statusCode,
    headers: { 'content-type': 'application/json; charset=utf-8', ...headers }
  });
}

function sessionCookie(value, secure) {
  return `${SESSION_COOKIE}=${value}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${SESSION_TTL_SECONDS}${secure ? '; Secure' : ''}`;
}

function clearSessionCookie(secure) {
  return `${SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0${secure ? '; Secure' : ''}`;
}

function cookieValue(request, name) {
  const header = request.headers.get('cookie') || '';
  const item = header.split(';').map(part => part.trim()).find(part => part.startsWith(`${name}=`));
  return item ? item.slice(name.length + 1) : '';
}

function accountKey(account) {
  return [account.program, account.year, account.block, account.id]
    .map(value => String(value || '').trim().toUpperCase())
    .join('|');
}

function publicAccount(account) {
  return {
    id: account.id,
    name: account.name,
    program: account.program,
    year: account.year,
    block: account.block,
    enrolled: account.enrolled,
    waitlist: account.waitlist,
    events: account.events
  };
}

function isValidAccount(account) {
  return account &&
    typeof account.id === 'string' &&
    /^\d{2}-[A-Z]{2}-\d{4}$/.test(account.id) &&
    typeof account.name === 'string' &&
    account.name.trim().length >= 2 &&
    typeof account.program === 'string' &&
    ['BSIT', 'BSCS', 'BSIS', 'Other'].includes(account.program) &&
    typeof account.year === 'string' &&
    ['I', 'II', 'III', 'IV'].includes(account.year) &&
    typeof account.block === 'string' &&
    ['A', 'B', 'C', 'D'].includes(account.block) &&
    Array.isArray(account.enrolled) &&
    account.enrolled.every(id => Number.isInteger(id)) &&
    Array.isArray(account.waitlist) &&
    account.waitlist.every(id => Number.isInteger(id)) &&
    Array.isArray(account.events) &&
    account.events.length <= 1000 &&
    account.events.every(event =>
      event &&
      Number.isInteger(event.id) &&
      typeof event.date === 'string' &&
      /^\d{4}-\d{2}-\d{2}$/.test(event.date) &&
      typeof event.title === 'string' &&
      event.title.length <= 60 &&
      typeof event.time === 'string'
    );
}

async function passwordHash(password, salt) {
  return (await scrypt(password, salt, 64)).toString('hex');
}

function tokenHash(token) {
  return createHash('sha256').update(token).digest('hex');
}

async function createSession(sql, key, secure) {
  const token = randomBytes(32).toString('base64url');
  await sql`
    INSERT INTO app_sessions (token_hash, account_key, expires_at)
    VALUES (${tokenHash(token)}, ${key}, NOW() + (${SESSION_TTL_SECONDS} * INTERVAL '1 second'))
  `;
  return sessionCookie(token, secure);
}

async function authenticatedAccount(sql, request) {
  const token = cookieValue(request, SESSION_COOKIE);
  if (!token) return null;
  const rows = await sql`
    SELECT a.account_key, a.password_salt, a.password_hash, a.account_data
    FROM app_sessions s
    JOIN app_accounts a ON a.account_key = s.account_key
    WHERE s.token_hash = ${tokenHash(token)} AND s.expires_at > NOW()
    LIMIT 1
  `;
  return rows[0] || null;
}

async function ensureSchema(sql) {
  await sql`
    CREATE TABLE IF NOT EXISTS app_accounts (
      account_key TEXT PRIMARY KEY,
      password_salt TEXT NOT NULL,
      password_hash TEXT NOT NULL,
      account_data JSONB NOT NULL,
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )
  `;
  await sql`
    CREATE TABLE IF NOT EXISTS app_sessions (
      token_hash TEXT PRIMARY KEY,
      account_key TEXT NOT NULL REFERENCES app_accounts(account_key) ON DELETE CASCADE,
      expires_at TIMESTAMPTZ NOT NULL
    )
  `;
  await sql`CREATE INDEX IF NOT EXISTS app_sessions_expires_at_idx ON app_sessions(expires_at)`;
}

export default async function handler(request) {
  const secure = new URL(request.url).protocol === 'https:';
  if (request.method !== 'POST') return json(405, { error: 'Method not allowed.' }, { allow: 'POST' });
  const databaseUrl = process.env.NETLIFY_DATABASE_URL || process.env.DATABASE_URL;
  if (!databaseUrl) {
    return json(503, { error: 'Set NETLIFY_DATABASE_URL or DATABASE_URL in Netlify environment variables.' });
  }

  let body;
  try {
    body = await request.json();
  } catch {
    return json(400, { error: 'Invalid request body.' });
  }

  const { action } = body || {};
  const sql = neon(databaseUrl);

  try {
    await ensureSchema(sql);

    if (action === 'register') {
      const { account, password } = body;
      if (!isValidAccount(account) || typeof password !== 'string' || password.length < 6 || password.length > 200) {
        return json(400, { error: 'Please check the account details and password.' });
      }

      const key = accountKey(account);
      const salt = randomBytes(16).toString('hex');
      const hash = await passwordHash(password, salt);
      try {
        await sql`
          INSERT INTO app_accounts (account_key, password_salt, password_hash, account_data)
          VALUES (${key}, ${salt}, ${hash}, ${JSON.stringify(publicAccount(account))}::jsonb)
        `;
      } catch (error) {
        if (error.code === '23505') {
          return json(409, { code: 'ACCOUNT_EXISTS', error: 'An account already exists for this student ID and block.' });
        }
        throw error;
      }

      const cookie = await createSession(sql, key, secure);
      return json(200, { account: publicAccount(account) }, { 'set-cookie': cookie });
    }

    if (action === 'login') {
      const { id, program, year, block, password } = body;
      if (typeof id !== 'string' || typeof password !== 'string' ||
          !['BSIT', 'BSCS', 'BSIS', 'Other'].includes(program) ||
          !['I', 'II', 'III', 'IV'].includes(year) ||
          !['A', 'B', 'C', 'D'].includes(block)) {
        return json(400, { error: 'Please check the student ID, program, year, and block.' });
      }
      const key = [program, year, block, id.toUpperCase()].join('|');
      const rows = await sql`
        SELECT account_key, password_salt, password_hash, account_data
        FROM app_accounts WHERE account_key = ${key} LIMIT 1
      `;
      const account = rows[0];
      if (!account) return json(404, { code: 'ACCOUNT_NOT_FOUND', error: 'No cloud account was found for these details.' });
      const actual = Buffer.from(await passwordHash(password, account.password_salt), 'hex');
      const expected = Buffer.from(account.password_hash, 'hex');
      if (actual.length !== expected.length || !timingSafeEqual(actual, expected)) {
        return json(401, { code: 'INVALID_PASSWORD', error: 'That password does not match this account.' });
      }

      await sql`DELETE FROM app_sessions WHERE expires_at <= NOW()`;
      const cookie = await createSession(sql, account.account_key, secure);
      return json(200, { account: account.account_data }, { 'set-cookie': cookie });
    }

    if (action === 'save') {
      const session = await authenticatedAccount(sql, request);
      if (!session) return json(401, { code: 'SESSION_EXPIRED', error: 'Please log in again to sync your data.' });
      const { account } = body;
      if (!isValidAccount(account) || accountKey(account) !== session.account_key) {
        return json(400, { error: 'The account data is invalid.' });
      }
      await sql`
        UPDATE app_accounts
        SET account_data = ${JSON.stringify(publicAccount(account))}::jsonb, updated_at = NOW()
        WHERE account_key = ${session.account_key}
      `;
      return json(200, { ok: true });
    }

    if (action === 'delete') {
      const session = await authenticatedAccount(sql, request);
      if (!session) return json(401, { code: 'SESSION_EXPIRED', error: 'Please log in again.' });
      const { password } = body;
      if (typeof password !== 'string') return json(400, { error: 'Enter your password to confirm.' });
      const actual = Buffer.from(await passwordHash(password, session.password_salt), 'hex');
      const expected = Buffer.from(session.password_hash, 'hex');
      if (actual.length !== expected.length || !timingSafeEqual(actual, expected)) {
        return json(401, { code: 'INVALID_PASSWORD', error: 'That password is not correct.' });
      }
      await sql`DELETE FROM app_accounts WHERE account_key = ${session.account_key}`;
      return json(200, { ok: true }, { 'set-cookie': clearSessionCookie(secure) });
    }

    if (action === 'logout') {
      const token = cookieValue(request, SESSION_COOKIE);
      if (token) await sql`DELETE FROM app_sessions WHERE token_hash = ${tokenHash(token)}`;
      return json(200, { ok: true }, { 'set-cookie': clearSessionCookie(secure) });
    }

    return json(400, { error: 'Unknown action.' });
  } catch (error) {
    console.error('Netlify database request failed:', error);
    return json(500, { error: 'The database request failed. Please try again.' });
  }
}
