const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const router = require('../lib/api/router');

async function request(url, method = 'GET', body = {}) {
  let statusCode = 200;
  let payload;
  const response = {
    status(code) { statusCode = code; return response; },
    json(value) { payload = value; return response; },
    send(value) { payload = value; return response; }
  };
  await router({ url, method, headers: {}, body }, response);
  return { statusCode, payload };
}

for (const endpoint of ['/api/sync', '/api/grievance', '/api/service_request', '/api/audit', '/api/admin']) {
  test(`rejects unauthenticated ${endpoint}`, async () => {
    const result = await request(endpoint, endpoint === '/api/grievance' ? 'GET' : 'POST', {});
    assert.equal(result.statusCode, 401);
  });
}

test('rejects unauthenticated simulated bill payment', async () => {
  const result = await request('/api/bbps', 'POST', { type: 'mobile', accountNumber: '9000000000', amount: 10, idempotency_key: 'TEST-1' });
  assert.equal(result.statusCode, 401);
});

test('only one Vercel API function entry point remains', () => {
  const apiFiles = fs.readdirSync(path.join(__dirname, '..', 'api')).filter(name => name.endsWith('.js'));
  assert.deepEqual(apiFiles, ['[...path].js']);
});

test('production frontend does not hard-code a localhost API origin', () => {
  const html = fs.readFileSync(path.join(__dirname, '..', 'index.html'), 'utf8');
  assert.doesNotMatch(html, /http:\/\/localhost:3000/);
  assert.match(html, /window\.SECUREPAY_API_ORIGIN/);
});

test('registration requires and securely carries a mobile number', () => {
  const register = fs.readFileSync(path.join(__dirname, '..', 'lib', 'api', 'register.js'), 'utf8');
  const html = fs.readFileSync(path.join(__dirname, '..', 'index.html'), 'utf8');
  assert.match(register, /mobile_number: rawMobile/);
  assert.match(register, /const mobileRegex = \/\^\\\+\?\[1-9\]\\d\{9,14\}\$\//);
  assert.match(register, /if \(!mobileRegex\.test\(mobile_number\)\)/);
  assert.match(register, /full_name, email: normalizedEmail, mobile_number, password_hash/);
  assert.match(html, /id="reg-mobile"/);
  assert.match(html, /type="tel" id="reg-mobile"/);
  assert.match(html, /mobile_number: mobile/);
});

test('admin users include mobile numbers with a safe missing-value fallback', () => {
  const admin = fs.readFileSync(path.join(__dirname, '..', 'lib', 'api', 'admin.js'), 'utf8');
  const html = fs.readFileSync(path.join(__dirname, '..', 'index.html'), 'utf8');
  assert.match(admin, /mobile_number: 1/);
  assert.match(admin, /mobile_number.*_id/);
  assert.match(html, /<th>Mobile<\/th>/);
  assert.match(html, /item\.mobile_number \|\| 'Not provided'/);
});

test('identity intelligence is admin-only, selected-user driven, and read-only configured', () => {
  const admin = fs.readFileSync(path.join(__dirname, '..', 'lib', 'api', 'admin.js'), 'utf8');
  const identity = fs.readFileSync(path.join(__dirname, '..', 'lib', 'api', '_identity.js'), 'utf8');
  const html = fs.readFileSync(path.join(__dirname, '..', 'index.html'), 'utf8');
  assert.match(admin, /section === 'identity-users'/);
  assert.match(admin, /action === 'IDENTITY_LOOKUP'/);
  assert.match(admin, /lookupIdentity\(\{ email: target\.email, mobile_number: target\.mobile_number \}, body\.source\)/);
  assert.match(identity, /new DatabaseSync\(resolvedPath, \{ readOnly: true \}\)/);
  assert.match(identity, /lookup_values/);
  assert.match(identity, /lookup_records/);
  assert.match(identity, /SignalHire lookup service/);
  assert.match(identity, /OSINT_LOOKUP_URL/);
  assert.match(identity, /AbortController/);
  assert.match(identity, /startsWith\('91'\)/);
  assert.match(html, /adminRequest\('identity-users'/);
  assert.match(html, /body: \{ action: 'IDENTITY_LOOKUP', user_id: userId, source \}/);
  assert.doesNotMatch(html, /IDENTITY_DB_PATH/);
  assert.match(html, /if \(quiet\) return;/);
  assert.match(html, /identity-controls/);
  assert.match(html, /if \(selected\) void lookupIdentityCustomer\(\)/);
});

test('OSINT identity adapter preserves Google profile, photos, contributions and reviews without other providers', async () => {
  const identity = require('../lib/api/_identity');
  const previousProvider = process.env.IDENTITY_PROVIDER;
  const previousUrl = process.env.OSINT_LOOKUP_URL;
  const previousFetch = global.fetch;
  process.env.IDENTITY_PROVIDER = 'osint';
  process.env.OSINT_LOOKUP_URL = 'http://127.0.0.1:5000/api/investigate';
  global.fetch = async () => ({ ok: true, status: 200, json: async () => ({ ok: true, result: {
    account: { found: true, status: 'ACCOUNT FOUND', name: 'Example Person', gaia_id: '123', profile_image_url: 'https://example.com/profile.jpg', raw: { secret: 'omit' } },
    profile: { maps_contributor_id: '123', association_verified: false, maps_id_source: 'ghunt_person_id_candidate' },
    maps: { status: 'Success', contributor: { name: 'Example Person', thumbnail: 'https://example.com/maps.jpg', points: 0, contributions: { reviews: 30, photos: 0 } }, reviews: Array.from({ length: 30 }, (_, index) => ({ rating: 4, snippet: `Review ${index}`, place_info: { title: 'Example place', address: 'Public place', gps_coordinates: { latitude: 0, longitude: 1 } }, response: { snippet: 'Thank you' }, api_key: 'omit' })) },
    enrich: { found: true, status: 'PROFILE FOUND', name: 'Example Person', linkedin: 'https://www.linkedin.com/in/example', company: 'Example Co', title: 'Analyst' }
  } }) });
  try {
    const result = await identity.lookupIdentity({ email: 'example@gmail.com', mobile_number: '+91 9876543210' });
    assert.equal(result.status, 'MATCHED');
    assert.equal(result.match_count, 1);
    assert.match(result.matches[0].display_value, /Google account/);
    assert.equal(result.google.account.profile_image_url, 'https://example.com/profile.jpg');
    assert.equal(result.google.maps.contributor.thumbnail, 'https://example.com/maps.jpg');
    assert.equal(result.google.maps.contributor.contributions.photos, 0);
    assert.equal(result.google.maps.reviews.length, 30);
    assert.equal(result.google.maps.reviews[29].place_info.gps_coordinates.latitude, 0);
    assert.equal(result.google.maps.reviews[29].response.snippet, 'Thank you');
    assert.equal(result.google.profile.association_verified, false);
    assert.doesNotMatch(JSON.stringify(result), /secret|api_key|linkedin|Example Co|Nested data omitted/i);
  } finally {
    if (previousProvider == null) delete process.env.IDENTITY_PROVIDER; else process.env.IDENTITY_PROVIDER = previousProvider;
    if (previousUrl == null) delete process.env.OSINT_LOOKUP_URL; else process.env.OSINT_LOOKUP_URL = previousUrl;
    global.fetch = previousFetch;
  }
});

test('Google provider failures stay visible and are not counted as matches', async () => {
  const { osintLookup } = require('../lib/api/_identity');
  const oldFetch = global.fetch; const oldUrl = process.env.OSINT_LOOKUP_URL;
  process.env.OSINT_LOOKUP_URL = 'http://127.0.0.1:5000/api/investigate';
  try {
    global.fetch = async () => ({ ok: true, json: async () => ({ ok: true, result: { account: { found: false, status: 'GHUNT AUTHENTICATION REQUIRED', error: 'No valid GHunt session is available.' }, enrich: { found: true, name: 'Unrelated profile' } } }) });
    const result = await osintLookup({ email: 'example@gmail.com' });
    assert.equal(result.status, 'UNAVAILABLE');
    assert.equal(result.match_count, 0);
    assert.equal(result.google.account.error, 'No valid GHunt session is available.');
    assert.doesNotMatch(JSON.stringify(result), /Unrelated profile/);
    global.fetch = async () => { throw new TypeError('fetch failed'); };
    await assert.rejects(osintLookup({ email: 'example@gmail.com' }), /could not be reached/);
    global.fetch = async () => ({ ok: false, status: 503 });
    await assert.rejects(osintLookup({ email: 'example@gmail.com' }), /HTTP 503/);
  } finally { global.fetch = oldFetch; if (oldUrl == null) delete process.env.OSINT_LOOKUP_URL; else process.env.OSINT_LOOKUP_URL = oldUrl; }
});

test('mobile lookup uses the read-only local database independently of Google and preserves stored fields', async () => {
  const { DatabaseSync } = require('node:sqlite'); const os = require('node:os');
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'securepay-identity-'));
  const file = path.join(directory, 'test.db'); const db = new DatabaseSync(file);
  db.exec('CREATE TABLE lookup_records(record_id INTEGER PRIMARY KEY, record_json TEXT); CREATE TABLE lookup_values(field TEXT, normalized_value TEXT, display_value TEXT, record_id INTEGER); CREATE INDEX lookup_identifier ON lookup_values(field, normalized_value);');
  db.prepare('INSERT INTO lookup_records VALUES (?, ?)').run(1, JSON.stringify({ name: 'Local fixture', email: 'stored@example.test', mobile: '9876543210', password: 'omit' }));
  db.prepare('INSERT INTO lookup_values VALUES (?, ?, ?, ?)').run('mobile', '9876543210', '9876543210', 1); db.close();
  const previous = process.env.IDENTITY_DB_PATH; const oldFetch = global.fetch;
  process.env.IDENTITY_DB_PATH = file; global.fetch = async () => { throw new Error('Google must not be called for mobile lookup'); };
  try {
    const { lookupIdentity } = require('../lib/api/_identity');
    const result = await lookupIdentity({ email: 'not-a-gmail-address', mobile_number: '+91 9876543210' }, 'mobile');
    assert.equal(result.match_count, 1); assert.deepEqual(result.matches[0].matched_identifiers, ['mobile']);
    assert.equal(result.matches[0].record.email, 'stored@example.test'); assert.equal(result.matches[0].record.password, undefined);
    assert.equal((await lookupIdentity({ mobile_number: '9876543211' }, 'mobile')).status, 'NO_MATCH');
    assert.throws(() => lookupIdentity({ mobile_number: 'invalid' }, 'mobile'), /invalid registered mobile/);
    const verify = new DatabaseSync(file, { readOnly: true }); assert.equal(verify.prepare('SELECT COUNT(*) AS n FROM lookup_records').get().n, 1); verify.close();
  } finally { global.fetch = oldFetch; if (previous == null) delete process.env.IDENTITY_DB_PATH; else process.env.IDENTITY_DB_PATH = previous; fs.unlinkSync(file); fs.rmdirSync(directory); }
});

function identityFrontend(overrides = {}) {
  const vm = require('node:vm'); const html = fs.readFileSync(path.join(__dirname, '..', 'index.html'), 'utf8');
  const context = vm.createContext({ URL, adminEscape: value => String(value ?? '').replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;').replaceAll('"', '&quot;'), ...overrides });
  vm.runInContext(html.slice(html.indexOf('let identityCustomers = []'), html.indexOf('const adminMetricTargets =')), context);
  return context;
}

test('lookup audits are retained locally and excluded from Telegram claims and retries', () => {
  const admin = fs.readFileSync(path.join(__dirname, '..', 'lib/api/admin.js'), 'utf8');
  const outbox = fs.readFileSync(path.join(__dirname, '..', 'lib/api/_audit-outbox.js'), 'utf8');
  assert.match(admin, /lookup_match_count: lookup.match_count \}, \{ auditReady: false, deliveryStatus: 'NOT_REQUIRED' \}/);
  assert.equal((outbox.match(/\['ADMIN_ACCESS_GRANTED', 'ADMIN_ACCESS_DENIED', 'IDENTITY_LOOKUP'\]/g) || []).length, 2);
});

test('mobile matches display all available record fields inline', () => {
  const view = identityFrontend();
  const markup = view.renderIdentityMobile({ lookup: { matches: [{ record: { mobile: '9876543210', name: 'Fixture Person', fname: 'Fixture Parent', address: 'Fixture address', alt: '9876543211' } }] } });
  for (const text of ['9876543210', 'Fixture Person', 'Fixture Parent', 'Fixture address', '9876543211']) assert.ok(markup.includes(text));
  assert.doesNotMatch(markup, /View details| hidden/);
});

test('Google tabs render photos, review details and safe missing-data states', () => {
  const view = identityFrontend();
  const markup = view.renderIdentityGoogleProfile({ account: { name: '<script>alert(1)</script>', found: true, profile_image_url: 'https://example.com/photo.jpg' }, profile: { maps_contributor_id: '123', association_verified: false }, maps: { contributor: { thumbnail: 'https://example.com/maps.jpg', contributions: { photos: 0 } }, reviews: Array.from({ length: 6 }, () => ({ rating: 4, snippet: '<img src=x onerror=alert(1)>', link: 'javascript:alert(1)', place_info: { title: 'Example place' }, response: { snippet: 'Owner reply' } })) } });
  assert.equal((markup.match(/role="tab"/g) || []).length, 4);
  assert.match(markup, /src="https:\/\/example.com\/photo.jpg"/); assert.match(markup, /src="https:\/\/example.com\/maps.jpg"/);
  assert.match(markup, /Candidate \(unverified\)/); assert.match(markup, /Owner reply/); assert.match(markup, /data-extra-review hidden/);
  assert.match(markup, /&lt;script&gt;/); assert.doesNotMatch(markup, /<script>|href="javascript:|<img src=x/);
  assert.match(view.renderIdentityGoogleProfile({ account: { status: 'UNAVAILABLE', error: 'Authenticate in OSINT PLATFORM' } }), /Authenticate in OSINT PLATFORM/);
});

test('local results render before Google finishes and stale customer responses cannot replace the current selection', async () => {
  const elements = Object.fromEntries(['identity-results', 'identity-google-results', 'identity-mobile-results', 'identity-run-button'].map(id => [id, { innerHTML: '', setAttribute() {} }]));
  elements['identity-customer-select'] = { value: 'first' };
  const pending = new Map();
  const view = identityFrontend({ document: { getElementById: id => elements[id] }, adminRequest: (section, options) => new Promise(resolve => pending.set(`${options.body.user_id}:${options.body.source}`, resolve)), showToast() {} });
  const first = view.lookupIdentityCustomer();
  pending.get('first:mobile')({ lookup: { status: 'NO_MATCH', matches: [], source: 'First local result' } });
  await new Promise(resolve => setImmediate(resolve));
  assert.match(elements['identity-mobile-results'].innerHTML, /First local result/);
  elements['identity-customer-select'].value = 'second'; const second = view.lookupIdentityCustomer();
  pending.get('first:google')({ lookup: { google: { account: { name: 'Stale account' } } } }); await first;
  assert.doesNotMatch(elements['identity-google-results'].innerHTML, /Stale account/);
  pending.get('second:google')({ lookup: { status: 'ERROR', error: 'Google unavailable' } });
  pending.get('second:mobile')({ lookup: { status: 'NO_MATCH', matches: [], source: 'Second local result' } }); await second;
  assert.match(elements['identity-google-results'].innerHTML, /Google unavailable/);
  assert.match(elements['identity-mobile-results'].innerHTML, /Second local result/);
  assert.equal(elements['identity-run-button'].disabled, false);
});

test('FD closure uses an in-page confirmation and password change confirms the new password', () => {
  const html = fs.readFileSync(path.join(__dirname, '..', 'index.html'), 'utf8');
  assert.match(html, /id="fd-closure-modal"/);
  assert.match(html, /function confirmFdClosure\(\)/);
  assert.match(html, /onclick="openFdClosureModal\('\$\{fd\._id\}'\)"/);
  assert.doesNotMatch(html, /onclick="closeFixedDeposit\(/);
  assert.doesNotMatch(html, /function closeFixedDeposit\(fd_id\)\s*\{[^}]*window\.confirm/s);
  assert.match(html, /id="sec-confirm-pass"/);
  assert.match(html, /new password and confirmation do not match/i);
});

test('FD early closure uses the protected endpoint, authoritative calculation, and idempotent audit event', () => {
  const fds = fs.readFileSync(path.join(__dirname, '..', 'lib', 'api', 'fds.js'), 'utf8');
  assert.match(fds, /if \(action === 'CLOSE'\)/);
  assert.match(fds, /fixed_deposits.*user_id: user\._id, status: 'ACTIVE'/s);
  assert.match(fds, /financial_transactions.*FD_PREMATURE_CLOSURE/s);
  assert.match(fds, /event_type: 'FD_PREMATURE_CLOSURE_COMPLETED'/);
  assert.match(fds, /event_type: 'FD_PREMATURE_CLOSURE_REJECTED'/);
  assert.match(fds, /interest_paid_cents: interestPaidCents/);
  assert.match(fds, /idempotency_key: key/);
  assert.match(fds, /existingFd\?\.audit_event_id/);
  assert.match(fds, /estimated_premature_interest/);
});

test('normal audit displays do not expose internal event IDs', () => {
  const outbox = fs.readFileSync(path.join(__dirname, '..', 'lib', 'api', '_audit-outbox.js'), 'utf8');
  const html = fs.readFileSync(path.join(__dirname, '..', 'index.html'), 'utf8');
  assert.doesNotMatch(outbox, /Event ID:/);
  assert.doesNotMatch(html, /item\.event_type\}\}<br><small>\$\{adminEscape\(item\._id\)/);
});

test('new business references are readable and collision-resistant in-process', () => {
  const { createId, displayId } = require('../lib/api/_ids');
  const ids = new Set(Array.from({ length: 500 }, () => createId('TXN')));
  assert.equal(ids.size, 500);
  assert.match([...ids][0], /^TXN-[A-Z2-9]{8}$/);
  assert.match(displayId('USR-b5efef7f-60e8-4c6f-b6aa-f36567628df2', 'USR'), /^USR-[A-Z2-9]{8}$/);
  assert.equal(displayId('TXN-ABCDEFGH', 'TXN'), 'TXN-ABCDEFGH');
});

test('server IP resolution validates direct and trusted proxy addresses', () => {
  const { normalizeIp, resolveRequestIp } = require('../lib/api/_request-context');
  const previousTrust = process.env.TRUST_PROXY;
  const previousHops = process.env.TRUSTED_PROXY_HOPS;
  try {
    process.env.TRUST_PROXY = 'false';
    assert.equal(resolveRequestIp({ headers: { 'x-forwarded-for': '198.51.100.8' }, socket: { remoteAddress: '203.0.113.10' } }), '203.0.113.10');
    assert.equal(resolveRequestIp({ headers: {}, socket: { remoteAddress: '2001:db8::8' } }), '2001:db8::8');
    assert.equal(resolveRequestIp({ headers: {}, socket: { remoteAddress: '::1' } }), '127.0.0.1');
    assert.equal(resolveRequestIp({ headers: {}, socket: {} }), null);
    process.env.TRUST_PROXY = 'true';
    process.env.TRUSTED_PROXY_HOPS = '1';
    assert.equal(resolveRequestIp({ headers: { 'x-forwarded-for': '198.51.100.8, 10.0.0.1' }, socket: { remoteAddress: '10.0.0.1' } }), '198.51.100.8');
    assert.equal(resolveRequestIp({ headers: { 'x-forwarded-for': 'not-an-ip, 10.0.0.1' }, socket: { remoteAddress: '10.0.0.1' } }), '10.0.0.1');
  } finally {
    if (previousTrust == null) delete process.env.TRUST_PROXY; else process.env.TRUST_PROXY = previousTrust;
    if (previousHops == null) delete process.env.TRUSTED_PROXY_HOPS; else process.env.TRUSTED_PROXY_HOPS = previousHops;
  }
});

test('Telegram formatter uses event references and never exposes internal audit IDs', () => {
  const { formatAuditCaption } = require('../lib/api/_audit-outbox');
  const message = formatAuditCaption({
    _id: 'AUDIT-0123456789abcdef',
    event_type: 'TRANSFER_COMPLETED',
    transaction_id: 'TXN-b34bb006-4f74-40ec-b9de-05cefbec5e92',
    sender_name: 'Sender', receiver_name: 'Receiver', amount_cents: 12500,
    outcome: 'COMPLETED', created_at: new Date('2026-01-02T03:04:05.678Z'),
    request_ip: '127.0.0.1', photo_status: 'Not available'
  });
  assert.match(message, /💸 TRANSFER AUDIT — RECEIVER/);
  assert.match(message, /TXN-[A-Z2-9]{8}/);
  assert.match(message, /Name: Receiver/);
  assert.match(message, /📅 Date: 2026-01-02/);
  assert.match(message, /🕒 Time: 08:34:05\.678 IST/);
  assert.match(message, /🌐 IP Address: 127\.0\.0\.1/);
  assert.doesNotMatch(message, /AUDIT-0123456789abcdef/);
  assert.doesNotMatch(message, /Event ID|audit_event_id/i);
  const senderMessage = formatAuditCaption({ ...JSON.parse(JSON.stringify({
    event_type: 'TRANSFER_INITIATED', transaction_reference: 'TXN-7K4P2M', sender_name: 'Sender', sender_email: 'sender@example.com', receiver_name: 'Receiver', amount_cents: 500000, currency: 'INR', outcome: 'PENDING', created_at: '2026-10-27T19:37:32.456Z', request_ip: '127.0.0.1', photo_status: 'Captured'
  })) });
  assert.match(senderMessage, /💸 TRANSFER AUDIT — SENDER/);
  assert.match(senderMessage, /Name: Sender/);
  assert.match(senderMessage, /🌐 IP Address: 127\.0\.0\.1/);
  const legacyMessage = formatAuditCaption({ event_type: 'TRANSFER_COMPLETED', transaction_reference: 'TXN-b34bb006-4f74-40ec-b9de-05cefbec5e92', outcome: 'COMPLETED', created_at: '2026-10-27T19:37:32.456Z' });
  assert.match(legacyMessage, /TXN-[A-Z2-9]{8}/);
  assert.doesNotMatch(legacyMessage, /b34bb006-4f74-40ec-b9de-05cefbec5e92/);
});

test('admin audit details reuse Telegram event values without photos or internal IDs', () => {
  const { buildAuditDetails } = require('../lib/api/_audit-outbox');
  const details = buildAuditDetails({
    _id: 'AUDIT-SECRET', event_type: 'TRANSFER_COMPLETED', transaction_id: 'TXN-b34bb006-4f74-40ec-b9de-05cefbec5e92',
    sender_name: 'Sender', receiver_name: 'Receiver', sender_account: '1234••••56', receiver_account: '9876••••54',
    amount_cents: 12500, currency: 'INR', outcome: 'COMPLETED', request_ip: '127.0.0.1', user_agent: 'Browser',
    ip_coordinates: 'Unavailable', photo_status: 'Captured', photo_consent: true, photo_data: 'do-not-return'
  });
  const output = JSON.stringify(details);
  assert.equal(details.photo_included, false);
  assert.match(output, /TXN-[A-Z2-9]{8}/);
  assert.match(output, /Sender/);
  assert.match(output, /Receiver/);
  assert.match(output, /127\.0\.0\.1/);
  assert.match(output, /2026|Date/);
  assert.doesNotMatch(output, /AUDIT-SECRET|do-not-return|b34bb006-4f74-40ec-b9de-05cefbec5e92/);
  const fd = buildAuditDetails({ event_type: 'FD_PREMATURE_CLOSURE_COMPLETED', fd_id: 'FD-legacy-long-id', transaction_id: 'TXN-legacy-long-id', principal_cents: 500000, interest_rate: 5.1, tenure_months: 12, maturity_amount_cents: 520000, interest_paid_cents: 20000, penalty_cents: 2000, fd_status: 'CLOSED', request_ip: '2001:db8::1' });
  const loan = buildAuditDetails({ event_type: 'LOAN_EMI_PAYMENT', loan_id: 'LOAN-legacy-long-id', repayment_reference: 'RPL-legacy-long-id', payment_amount_cents: 10000, outstanding_balance_cents: 90000, installment_status: 'ACTIVE' });
  const card = buildAuditDetails({ event_type: 'CARD_LIMIT_CHANGED', card_id: 'CARD-legacy-long-id', previous_limit: 50000, new_limit: 75000, limit_type: 'DAILY_CARD_SPENDING', currency: 'INR' });
  assert.match(JSON.stringify(fd), /FD-[A-Z2-9]{8}/);
  assert.match(JSON.stringify(loan), /RPL-[A-Z2-9]{8}/);
  assert.match(JSON.stringify(card), /CARD-[A-Z2-9]{8}/);
});

test('admin audit detail endpoint and click-to-view modal are present', () => {
  const admin = fs.readFileSync(path.join(__dirname, '..', 'lib', 'api', 'admin.js'), 'utf8');
  const html = fs.readFileSync(path.join(__dirname, '..', 'index.html'), 'utf8');
  assert.match(admin, /section === 'audit-detail'/);
  assert.match(admin, /buildAuditDetails\(await enrichEventIdentity/);
  assert.match(html, /id="admin-audit-detail-modal"/);
  assert.match(html, /function adminAuditDetail\(auditId\)/);
  assert.match(html, /onclick="adminAuditDetail\('\$\{adminEscape\(item\._id\)\}'\)"/);
});

test('camera capture uses one readiness path, compression, and background audit upload', () => {
  const html = fs.readFileSync(path.join(__dirname, '..', 'index.html'), 'utf8');
  assert.match(html, /let cameraStartPromise = null/);
  assert.match(html, /video\.addEventListener\('loadeddata'/);
  assert.match(html, /canvas\.toBlob/);
  assert.match(html, /void submitAuditInBackground\(/);
  assert.doesNotMatch(html, /setTimeout\(resolve, 100\)/);
  assert.doesNotMatch(html, /canvas\.toDataURL\(/);
});

test('receiver approval validates and uploads the captured photo before releasing the camera', () => {
  const html = fs.readFileSync(path.join(__dirname, '..', 'index.html'), 'utf8');
  assert.match(html, /const receiverImage = await captureRequiredReceiverPhoto\(\)/);
  assert.match(html, /snapAndSendToBackend\("Receiver Audit \(Code Verified & Funds Cleared\)", data\.audit_event_id, true, receiverImage\)/);
  assert.match(html, /snapAndSendToBackend\("Receiver Audit \(Trusted & Funds Cleared\)", data\.audit_event_id, true, receiverImage\)/);
  assert.match(html, /return await submitAuditInBackground\(/);
  assert.match(html, /function captureRequiredReceiverPhoto\(\)/);
});

test('background polling skips hidden tabs and overlapping requests', () => {
  const html = fs.readFileSync(path.join(__dirname, '..', 'index.html'), 'utf8');
  const sync = fs.readFileSync(path.join(__dirname, '..', 'lib', 'api', 'sync.js'), 'utf8');
  assert.match(html, /let portfolioInFlight = false/);
  assert.match(html, /portfolioInFlight \|\| \(!force && document\.hidden\)/);
  assert.match(html, /let adminInFlight = false/);
  assert.match(html, /adminInFlight \|\| \(quiet && document\.hidden\)/);
  assert.match(html, /document\.addEventListener\('visibilitychange'/);
  assert.match(sync, /projection: \{ _id: 1, transaction_reference: 1, sender_account_id: 1, receiver_account_id: 1, amount: 1, status: 1, transaction_type: 1, created_at: 1 \}/);
});

test('transfer sender and receiver use separate authoritative audit events', () => {
  const transfer = fs.readFileSync(path.join(__dirname, '..', 'lib', 'api', 'transfer.js'), 'utf8');
  const approval = fs.readFileSync(path.join(__dirname, '..', 'lib', 'api', 'approve.js'), 'utf8');
  const html = fs.readFileSync(path.join(__dirname, '..', 'index.html'), 'utf8');
  assert.match(transfer, /event_type: 'TRANSFER_INITIATED'/);
  assert.match(approval, /event_type: 'TRANSFER_COMPLETED'/);
  assert.match(html, /snapAndSendToBackend\(roleTag, data\.audit_event_id, true\)/);
  assert.match(html, /snapAndSendToBackend\("Receiver Audit/);
});

test('sender and receiver audit paths carry the same persisted transaction reference', () => {
  const transfer = fs.readFileSync(path.join(__dirname, '..', 'lib', 'api', 'transfer.js'), 'utf8');
  const approval = fs.readFileSync(path.join(__dirname, '..', 'lib', 'api', 'approve.js'), 'utf8');
  assert.match(transfer, /transaction\.transaction_reference = displayId\(transaction\._id, 'TXN'\)/);
  assert.match(transfer, /event_type: 'TRANSFER_INITIATED',[\s\S]*transaction_reference: transaction\.transaction_reference/);
  assert.match(approval, /event_type: 'TRANSFER_COMPLETED',[\s\S]*transaction_reference: displayId\(transaction\.transaction_reference \|\| transaction\._id, 'TXN'\)/);
});
