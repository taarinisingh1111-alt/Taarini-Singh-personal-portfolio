import express from 'express';
import crypto from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  getDb,
  verifyDbConnection,
  authenticateAdminPassword,
  updateAdminPassword,
  createContactEntry,
  updateContactEmailStatus,
  listContactEntries,
  getContactEntryById,
  updateContactEntry,
  deleteContactEntry,
  saveGmailCredentials,
  getGmailCredentials,
  getPublicGmailCredentialsSummary,
  clearGmailCredentials,
} from './db.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const SESSION_TTL_MS = 2 * 60 * 60 * 1000;
const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

function sanitizeHeaderValue(value) {
  return String(value ?? '').replace(/[\r\n]+/g, ' ').trim();
}

function validateContactInput(body) {
  if (!body || typeof body !== 'object') {
    return { error: 'Invalid request payload.' };
  }
  const name = typeof body.name === 'string' ? body.name.trim() : '';
  const email = typeof body.email === 'string' ? body.email.trim() : '';
  const subject = typeof body.subject === 'string' ? body.subject.trim() : '';
  const message = typeof body.message === 'string' ? body.message.trim() : '';

  if (!name || name.length > 120) {
    return { error: 'Full name is required (max 120 characters).' };
  }
  if (!email || email.length > 160 || !EMAIL_REGEX.test(email)) {
    return { error: 'A valid email address is required.' };
  }
  if (!subject || subject.length > 200) {
    return { error: 'Subject is required (max 200 characters).' };
  }
  if (!message || message.length > 4000) {
    return { error: 'Message is required (max 4000 characters).' };
  }

  return { data: { name, email, subject, message } };
}

export async function testLiveGmailConnection(credentials, fetchFn = globalThis.fetch) {
  const checkedAt = new Date().toISOString();
  if (!credentials || !credentials.access_token) {
    return {
      connected: false,
      live: false,
      httpStatus: null,
      email: credentials?.email || null,
      reason: 'No Gmail credentials stored in database. Sign in with Google to connect.',
      checkedAt,
    };
  }

  try {
    const response = await fetchFn('https://gmail.googleapis.com/gmail/v1/users/me/profile', {
      method: 'GET',
      headers: {
        Authorization: `Bearer ${credentials.access_token}`,
      },
    });

    const payload = await response.json().catch(() => ({}));
    if (!response.ok) {
      const apiMsg = payload?.error?.message || `HTTP ${response.status}`;
      return {
        connected: false,
        live: false,
        httpStatus: response.status,
        email: credentials.email || null,
        reason:
          response.status === 401
            ? `Access token rejected or expired (${apiMsg}). Re-authenticate with Google.`
            : `Gmail API check failed (${apiMsg}).`,
        checkedAt,
      };
    }

    return {
      connected: true,
      live: true,
      httpStatus: response.status,
      email: payload.emailAddress || credentials.email || null,
      messagesTotal: payload.messagesTotal ?? null,
      threadsTotal: payload.threadsTotal ?? null,
      historyId: payload.historyId ?? null,
      reason: 'Live Gmail API connection verified.',
      checkedAt,
    };
  } catch (err) {
    return {
      connected: false,
      live: false,
      httpStatus: null,
      email: credentials.email || null,
      reason: `Network error checking Gmail API: ${err.message}`,
      checkedAt,
    };
  }
}

export async function sendGmailMessage(
  { accessToken, to, subject, bodyText, replyTo },
  fetchFn = globalThis.fetch
) {
  if (!accessToken) {
    return { sent: false, error: 'No Gmail access token stored in database.' };
  }

  const safeTo = sanitizeHeaderValue(to);
  const safeSubject = sanitizeHeaderValue(subject);
  const safeReplyTo = replyTo ? sanitizeHeaderValue(replyTo) : '';

  const headers = [
    `To: ${safeTo}`,
    ...(safeReplyTo ? [`Reply-To: ${safeReplyTo}`] : []),
    `Subject: =?UTF-8?B?${Buffer.from(safeSubject, 'utf-8').toString('base64')}?=`,
    'MIME-Version: 1.0',
    'Content-Type: text/plain; charset="UTF-8"',
    'Content-Transfer-Encoding: 8bit',
  ];

  const rawEmail = `${headers.join('\r\n')}\r\n\r\n${bodyText}`;
  const encodedMessage = Buffer.from(rawEmail, 'utf-8').toString('base64url');

  try {
    const response = await fetchFn('https://gmail.googleapis.com/gmail/v1/users/me/messages/send', {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${accessToken}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ raw: encodedMessage }),
    });

    const data = await response.json().catch(() => ({}));
    if (!response.ok) {
      const apiMsg = data?.error?.message || `HTTP ${response.status}`;
      return {
        sent: false,
        httpStatus: response.status,
        error: `Gmail send failed (${apiMsg})`,
      };
    }

    return {
      sent: true,
      httpStatus: response.status,
      messageId: data.id || null,
      threadId: data.threadId || null,
    };
  } catch (err) {
    return {
      sent: false,
      httpStatus: null,
      error: `Network error sending Gmail message: ${err.message}`,
    };
  }
}

export function createApp(options = {}) {
  const fetchFn = options.fetchImpl || globalThis.fetch;
  const sessionSecret =
    process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex');

  getDb();

  const app = express();
  app.use(express.json({ limit: '1mb' }));

  function signAdminToken() {
    const payload = {
      role: 'admin',
      iat: Date.now(),
      exp: Date.now() + SESSION_TTL_MS,
      nonce: crypto.randomBytes(8).toString('hex'),
    };
    const encoded = Buffer.from(JSON.stringify(payload), 'utf-8').toString('base64url');
    const sig = crypto
      .createHmac('sha256', sessionSecret)
      .update(encoded)
      .digest('base64url');
    return {
      token: `${encoded}.${sig}`,
      expiresAt: new Date(payload.exp).toISOString(),
    };
  }

  function verifyAdminToken(token) {
    if (!token || typeof token !== 'string' || !token.includes('.')) {
      return null;
    }
    const [encoded, sig] = token.split('.');
    if (!encoded || !sig) return null;

    const expectedSig = crypto
      .createHmac('sha256', sessionSecret)
      .update(encoded)
      .digest('base64url');

    const sigBuf = Buffer.from(sig, 'utf-8');
    const expectedBuf = Buffer.from(expectedSig, 'utf-8');
    if (sigBuf.length !== expectedBuf.length) return null;
    if (!crypto.timingSafeEqual(sigBuf, expectedBuf)) return null;

    try {
      const payload = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf-8'));
      if (payload.role !== 'admin' || typeof payload.exp !== 'number') return null;
      if (Date.now() > payload.exp) return null;
      return payload;
    } catch {
      return null;
    }
  }

  function requireAdminAuth(req, res, next) {
    const authHeader = req.headers.authorization || '';
    const match = /^Bearer\s+(.+)$/i.exec(authHeader);
    if (!match) {
      return res.status(401).json({ error: 'Authentication required.' });
    }
    const verified = verifyAdminToken(match[1].trim());
    if (!verified) {
      return res.status(401).json({ error: 'Invalid or expired admin session.' });
    }
    req.adminSession = verified;
    return next();
  }

  app.get('/api/health', (_req, res) => {
    try {
      const dbStatus = verifyDbConnection();
      return res.json({ ok: true, dbStatus });
    } catch (err) {
      return res.status(500).json({ ok: false, error: err.message });
    }
  });

  app.post('/api/contact', async (req, res) => {
    const validation = validateContactInput(req.body);
    if (validation.error) {
      return res.status(400).json({ error: validation.error });
    }

    const { name, email, subject, message } = validation.data;
    let entry = createContactEntry({
      name,
      email,
      subject,
      message,
      emailSent: false,
      emailStatus: 'Pending Gmail notification...',
    });

    const gmailCreds = getGmailCredentials();
    let emailSent = false;
    let emailStatus = 'Saved to database. Gmail is not connected yet.';

    if (gmailCreds && gmailCreds.access_token && gmailCreds.email) {
      const bodyText = [
        'New portfolio contact submission received:',
        '',
        `Entry ID: #${entry.id}`,
        `Name: ${name}`,
        `Email: ${email}`,
        `Subject: ${subject}`,
        `Submitted At: ${entry.createdAt}`,
        '',
        'Message:',
        message,
      ].join('\n');

      const sendResult = await sendGmailMessage(
        {
          accessToken: gmailCreds.access_token,
          to: gmailCreds.email,
          replyTo: email,
          subject: `[Portfolio Contact] ${subject}`,
          bodyText,
        },
        fetchFn
      );

      if (sendResult.sent) {
        emailSent = true;
        emailStatus = `Email delivered to ${gmailCreds.email} (Message ID: ${sendResult.messageId})`;
      } else {
        emailSent = false;
        emailStatus = `Saved to database. ${sendResult.error}`;
      }
    }

    entry = updateContactEmailStatus(entry.id, { emailSent, emailStatus });
    return res.status(201).json({
      ok: true,
      entry,
      emailSent,
      emailStatus,
    });
  });

  app.post('/api/admin/login', async (req, res) => {
    const password = typeof req.body?.password === 'string' ? req.body.password : '';
    if (!password) {
      return res.status(400).json({ error: 'Password is required.' });
    }

    const isValid = authenticateAdminPassword(password);
    if (!isValid) {
      return res.status(401).json({ error: 'Incorrect admin password.' });
    }

    const session = signAdminToken();
    const dbStatus = verifyDbConnection();
    const gmailCreds = getGmailCredentials();
    const liveStatus = await testLiveGmailConnection(gmailCreds, fetchFn);

    return res.json({
      ok: true,
      token: session.token,
      expiresAt: session.expiresAt,
      dbStatus,
      credentials: getPublicGmailCredentialsSummary(),
      liveStatus,
    });
  });

  app.post('/api/admin/password', requireAdminAuth, (req, res) => {
    const currentPassword =
      typeof req.body?.currentPassword === 'string' ? req.body.currentPassword : '';
    const newPassword =
      typeof req.body?.newPassword === 'string' ? req.body.newPassword : '';

    if (!authenticateAdminPassword(currentPassword)) {
      return res.status(401).json({ error: 'Current password is incorrect.' });
    }
    if (newPassword.length < 4 || newPassword.length > 128) {
      return res.status(400).json({ error: 'New password must be 4–128 characters.' });
    }

    const updated = updateAdminPassword(newPassword);
    return res.json({ ok: true, updatedAt: updated.updatedAt });
  });

  app.get('/api/admin/records', requireAdminAuth, (_req, res) => {
    const dbStatus = verifyDbConnection();
    const records = listContactEntries();
    return res.json({ ok: true, dbStatus, records });
  });

  app.put('/api/admin/records/:id', requireAdminAuth, (req, res) => {
    const id = Number(req.params.id);
    if (!Number.isInteger(id) || id <= 0) {
      return res.status(400).json({ error: 'Invalid record ID.' });
    }
    const validation = validateContactInput(req.body);
    if (validation.error) {
      return res.status(400).json({ error: validation.error });
    }

    const updated = updateContactEntry(id, validation.data);
    if (!updated) {
      return res.status(404).json({ error: 'Record not found.' });
    }
    return res.json({ ok: true, record: updated });
  });

  app.delete('/api/admin/records/:id', requireAdminAuth, (req, res) => {
    const id = Number(req.params.id);
    if (!Number.isInteger(id) || id <= 0) {
      return res.status(400).json({ error: 'Invalid record ID.' });
    }

    const existing = getContactEntryById(id);
    if (!existing) {
      return res.status(404).json({ error: 'Record not found.' });
    }
    deleteContactEntry(id);
    return res.json({ ok: true, deletedId: id });
  });

  app.get('/api/admin/gmail/status', requireAdminAuth, async (_req, res) => {
    const gmailCreds = getGmailCredentials();
    const liveStatus = await testLiveGmailConnection(gmailCreds, fetchFn);
    return res.json({
      ok: true,
      credentials: getPublicGmailCredentialsSummary(),
      liveStatus,
    });
  });

  app.post('/api/admin/gmail/connect', requireAdminAuth, async (req, res) => {
    const body = req.body || {};
    const accessToken = typeof body.accessToken === 'string' ? body.accessToken.trim() : '';
    const email = typeof body.email === 'string' ? body.email.trim() : '';
    const refreshToken =
      typeof body.refreshToken === 'string' && body.refreshToken.trim()
        ? body.refreshToken.trim()
        : null;
    const accessType =
      typeof body.accessType === 'string' && body.accessType.trim()
        ? body.accessType.trim()
        : 'offline';
    const scope = typeof body.scope === 'string' ? body.scope.trim() : '';
    const tokenType =
      typeof body.tokenType === 'string' && body.tokenType.trim()
        ? body.tokenType.trim()
        : 'Bearer';
    const expiresAt = typeof body.expiresAt === 'string' ? body.expiresAt.trim() : null;

    if (!accessToken) {
      return res.status(400).json({ error: 'Access token is required.' });
    }

    const liveStatus = await testLiveGmailConnection(
      { access_token: accessToken, email },
      fetchFn
    );

    if (!liveStatus.live) {
      return res.status(400).json({
        ok: false,
        error: liveStatus.reason,
        liveStatus,
      });
    }

    const verifiedEmail = liveStatus.email || email;
    const summary = saveGmailCredentials({
      email: verifiedEmail,
      accessToken,
      refreshToken,
      accessType,
      scope,
      tokenType,
      expiresAt,
    });

    return res.json({
      ok: true,
      credentials: summary,
      liveStatus,
    });
  });

  app.post('/api/admin/gmail/test-email', requireAdminAuth, async (_req, res) => {
    const gmailCreds = getGmailCredentials();
    if (!gmailCreds || !gmailCreds.access_token || !gmailCreds.email) {
      return res.status(400).json({
        ok: false,
        error: 'No Gmail credentials stored in database. Connect Gmail first.',
      });
    }

    const now = new Date().toISOString();
    const sendResult = await sendGmailMessage(
      {
        accessToken: gmailCreds.access_token,
        to: gmailCreds.email,
        subject: '[Portfolio Admin] Live Gmail Integration Test',
        bodyText: [
          'This is a live verification email from your Personal Portfolio Admin Console.',
          '',
          `Connected Account: ${gmailCreds.email}`,
          `Access Type: ${gmailCreds.access_type || 'offline'}`,
          `Sent At: ${now}`,
          '',
          'Your database and Gmail integration are verified and active.',
        ].join('\n'),
      },
      fetchFn
    );

    const liveStatus = await testLiveGmailConnection(gmailCreds, fetchFn);
    if (!sendResult.sent) {
      return res.status(502).json({
        ok: false,
        error: sendResult.error,
        sendResult,
        liveStatus,
      });
    }

    return res.json({
      ok: true,
      sendResult,
      liveStatus,
    });
  });

  app.post('/api/admin/gmail/disconnect', requireAdminAuth, (_req, res) => {
    clearGmailCredentials();
    return res.json({
      ok: true,
      credentials: getPublicGmailCredentialsSummary(),
      liveStatus: {
        connected: false,
        live: false,
        httpStatus: null,
        email: null,
        reason: 'Gmail disconnected and credentials removed from database.',
        checkedAt: new Date().toISOString(),
      },
    });
  });

  app.use('/public', express.static(path.join(__dirname, 'public')));

  app.get(['/', '/taariniportfolio.html'], (_req, res) => {
    res.sendFile(path.join(__dirname, 'taariniportfolio.html'));
  });

  return app;
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === __filename;
if (isMain) {
  const PORT = Number(process.env.PORT) || 3000;
  const HOST = '0.0.0.0';
  const app = createApp();
  app.listen(PORT, HOST, () => {
    console.log(`Server listening on http://${HOST}:${PORT}`);
  });
}
