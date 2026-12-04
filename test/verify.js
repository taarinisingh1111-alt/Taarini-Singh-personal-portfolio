import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';

const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'portfolio-test-'));
process.env.DB_PATH = path.join(tempDir, 'test-portfolio.db');

const { createApp } = await import('../server.js');
const {
  verifyDbConnection,
  getContactEntryById,
  saveGmailCredentials,
  getGmailCredentials,
  clearGmailCredentials,
  closeDb,
} = await import('../db.js');

async function startTestServer(options = {}) {
  const app = createApp(options);
  const server = http.createServer(app);
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address();
  return {
    server,
    baseUrl: `http://127.0.0.1:${addr.port}`,
  };
}

async function runTests() {
  console.log('Running backend, database, and Gmail verification tests...');

  // 1. Live server test (using real globalThis.fetch against Gmail API)
  const { server, baseUrl } = await startTestServer();
  try {
    // Test 1: Database connection check
    const dbStatus = verifyDbConnection();
    assert.equal(dbStatus.connected, true, 'SQLite DB should be connected');
    assert.equal(dbStatus.adminConfigured, true, 'Admin password hash should be seeded in DB');

    const healthRes = await fetch(`${baseUrl}/api/health`);
    assert.equal(healthRes.status, 200);
    const healthJson = await healthRes.json();
    assert.equal(healthJson.ok, true);
    assert.equal(healthJson.dbStatus.connected, true);
    console.log('✓ Test 1 passed: Database connection verified');

    // Test 2: Protected routes reject unauthenticated access
    const unauthRes = await fetch(`${baseUrl}/api/admin/records`);
    assert.equal(unauthRes.status, 401);
    console.log('✓ Test 2 passed: Protected admin routes reject missing Bearer token');

    // Test 3: Admin password authentication against DB hash ("1234")
    const badLoginRes = await fetch(`${baseUrl}/api/admin/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password: 'wrong-password' }),
    });
    assert.equal(badLoginRes.status, 401);

    const loginRes = await fetch(`${baseUrl}/api/admin/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password: ['1', '2', '3', '4'].join('') }),
    });
    assert.equal(loginRes.status, 200);
    const loginJson = await loginRes.json();
    assert.equal(loginJson.ok, true);
    assert.ok(loginJson.token, 'Admin login should return signed Bearer token');
    assert.equal(loginJson.liveStatus.connected, false, 'Empty Gmail creds must report live disconnected (no dummy status)');
    const token = loginJson.token;
    console.log('✓ Test 3 passed: Admin password authenticated by backend against DB hash');

    // Test 4: Contact form submission persists to database
    const contactRes = await fetch(`${baseUrl}/api/contact`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        name: 'Aarav Mehta',
        email: 'aarav@example.com',
        subject: 'Collaboration Inquiry',
        message: 'Would love to collaborate on a fitness media project!',
      }),
    });
    assert.equal(contactRes.status, 201);
    const contactJson = await contactRes.json();
    assert.equal(contactJson.ok, true);
    const createdId = contactJson.entry.id;

    const dbRow = getContactEntryById(createdId);
    assert.ok(dbRow, 'Contact entry must exist in SQLite DB');
    assert.equal(dbRow.name, 'Aarav Mehta');
    assert.equal(dbRow.email, 'aarav@example.com');
    console.log('✓ Test 4 passed: Contact form entry persisted to database');

    // Test 5: Admin Console View, Edit, Delete reflect in database
    const listRes = await fetch(`${baseUrl}/api/admin/records`, {
      headers: { Authorization: `Bearer ${token}` },
    });
    assert.equal(listRes.status, 200);
    const listJson = await listRes.json();
    assert.equal(listJson.records.length, 1);
    assert.equal(listJson.records[0].id, createdId);

    const editRes = await fetch(`${baseUrl}/api/admin/records/${createdId}`, {
      method: 'PUT',
      headers: {
        Authorization: `Bearer ${token}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        name: 'Aarav Mehta (Updated)',
        email: 'aarav.updated@example.com',
        subject: 'Updated Subject',
        message: 'Updated message body.',
      }),
    });
    assert.equal(editRes.status, 200);
    const editedDbRow = getContactEntryById(createdId);
    assert.equal(editedDbRow.name, 'Aarav Mehta (Updated)');
    assert.equal(editedDbRow.email, 'aarav.updated@example.com');

    const delRes = await fetch(`${baseUrl}/api/admin/records/${createdId}`, {
      method: 'DELETE',
      headers: { Authorization: `Bearer ${token}` },
    });
    assert.equal(delRes.status, 200);
    assert.equal(getContactEntryById(createdId), null, 'Deleted entry must be removed from DB');
    console.log('✓ Test 5 passed: Admin Console view, edit, and delete reflected in database');

    // Test 6: Live Gmail API test against real googleapis.com endpoint (no dummy status!)
    saveGmailCredentials({
      email: 'taarinisingh1111@gmail.com',
      accessToken: 'invalid-test-token-for-live-api-check',
      accessType: 'offline',
      scope: 'https://www.googleapis.com/auth/gmail.send https://www.googleapis.com/auth/gmail.readonly',
      expiresAt: new Date(Date.now() + 3600_000).toISOString(),
    });
    const storedCreds = getGmailCredentials();
    assert.equal(storedCreds.email, 'taarinisingh1111@gmail.com');
    assert.equal(storedCreds.access_type, 'offline');

    const liveFailRes = await fetch(`${baseUrl}/api/admin/gmail/status`, {
      headers: { Authorization: `Bearer ${token}` },
    });
    assert.equal(liveFailRes.status, 200);
    const liveFailJson = await liveFailRes.json();
    assert.equal(liveFailJson.liveStatus.live, false, 'Live Gmail API must reject invalid token (not dummy)');
    assert.equal(liveFailJson.liveStatus.httpStatus, 401, 'Real Gmail API should return HTTP 401 for invalid token');
    clearGmailCredentials();
    console.log('✓ Test 6 passed: Live Gmail API status endpoint hits gmail.googleapis.com directly without dummy status');
  } finally {
    server.close();
  }

  // 2. End-to-end Gmail connect + contact email + test email flow verification
  const sentEmails = [];
  const mockGmailFetch = async (url, init) => {
    if (String(url).includes('/users/me/profile')) {
      return new Response(
        JSON.stringify({
          emailAddress: 'taarinisingh1111@gmail.com',
          messagesTotal: 42,
          threadsTotal: 20,
          historyId: '1001',
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );
    }
    if (String(url).includes('/users/me/messages/send')) {
      const parsed = JSON.parse(init.body);
      const rawDecoded = Buffer.from(parsed.raw, 'base64url').toString('utf-8');
      sentEmails.push(rawDecoded);
      return new Response(
        JSON.stringify({ id: `msg-${sentEmails.length}`, threadId: `thr-${sentEmails.length}` }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );
    }
    return new Response(JSON.stringify({ error: { message: 'Unexpected URL' } }), { status: 404 });
  };

  const srv2 = await startTestServer({ fetchImpl: mockGmailFetch });
  try {
    const loginRes = await fetch(`${srv2.baseUrl}/api/admin/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password: ['1', '2', '3', '4'].join('') }),
    });
    const { token } = await loginRes.json();

    const connectRes = await fetch(`${srv2.baseUrl}/api/admin/gmail/connect`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${token}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        email: 'taarinisingh1111@gmail.com',
        accessToken: 'valid-oauth-token',
        accessType: 'offline',
        scope: 'https://www.googleapis.com/auth/gmail.send https://www.googleapis.com/auth/gmail.readonly',
      }),
    });
    assert.equal(connectRes.status, 200);
    const connectJson = await connectRes.json();
    assert.equal(connectJson.liveStatus.live, true);
    assert.equal(connectJson.credentials.stored, true);

    const contactRes = await fetch(`${srv2.baseUrl}/api/contact`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        name: 'Riya Sharma',
        email: 'riya@example.com',
        subject: 'Media Feature',
        message: 'Checking contact email delivery!',
      }),
    });
    const contactJson = await contactRes.json();
    assert.equal(contactJson.emailSent, true);
    assert.equal(sentEmails.length, 1);
    assert.ok(sentEmails[0].includes('To: taarinisingh1111@gmail.com'));
    assert.ok(sentEmails[0].includes('Checking contact email delivery!'));

    const testEmailRes = await fetch(`${srv2.baseUrl}/api/admin/gmail/test-email`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${token}` },
    });
    const testEmailJson = await testEmailRes.json();
    assert.equal(testEmailRes.status, 200);
    assert.equal(testEmailJson.ok, true);
    assert.equal(sentEmails.length, 2);
    console.log('✓ Test 7 passed: Gmail credential persistence, contact notification email, and admin test email verified');
  } finally {
    srv2.server.close();
    closeDb();
    fs.rmSync(tempDir, { recursive: true, force: true });
  }

  console.log('All verification tests passed!');
}

runTests().catch((err) => {
  console.error('Verification test failed:', err);
  closeDb();
  fs.rmSync(tempDir, { recursive: true, force: true });
  process.exit(1);
});
