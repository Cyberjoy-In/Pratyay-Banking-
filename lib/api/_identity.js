const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { DatabaseSync } = require('node:sqlite');

const MAX_MATCHES = 10;
const SENSITIVE_KEY = /(password|passcode|secret|token|api[_-]?key|otp|cvv|cvc|pin|cookie|session|authorization|private[_-]?key)/i;
const LOOKUP_SQL = `
  SELECT lr.record_id, lv.display_value, lr.record_json
  FROM lookup_values AS lv
  JOIN lookup_records AS lr ON lr.record_id = lv.record_id
  WHERE lv.field = ? AND lv.normalized_value = ?
  LIMIT ?
`;
// The linked service waits for its providers and then fetches Maps reviews.
const OSINT_TIMEOUT_MS = 120_000;

function identityError(message, code = 'IDENTITY_LOOKUP_UNAVAILABLE') { const error = new Error(message); error.code = code; return error; }
function normalizeEmail(value) { return String(value || '').trim().toLowerCase(); }
function normalizeMobile(value) { let digits = String(value || '').trim().replace(/\D/g, ''); if (digits.length === 12 && digits.startsWith('91')) digits = digits.slice(2); return digits; }
function validEmail(value) { return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value); }
function validMobile(value) { return /^[1-9]\d{9}$/.test(value); }
function parseRecord(value) { try { return JSON.parse(String(value || '{}')); } catch { return { record_parse_status: 'Unavailable' }; } }
function sanitizeRecord(value, depth = 0) {
  if (depth > 3) return '[Nested data omitted]';
  if (Array.isArray(value)) return value.slice(0, 25).map(item => sanitizeRecord(item, depth + 1));
  if (value && typeof value === 'object') return Object.fromEntries(Object.entries(value).slice(0, 80).filter(([key]) => !SENSITIVE_KEY.test(key)).map(([key, item]) => [key, sanitizeRecord(item, depth + 1)]));
  if (typeof value === 'string') return value.length > 500 ? `${value.slice(0, 497)}...` : value;
  return value;
}
function validateIdentifiers({ email, mobile_number }) {
  const normalizedEmail = normalizeEmail(email); const normalizedMobile = normalizeMobile(mobile_number);
  if (!validEmail(normalizedEmail)) throw identityError('The selected customer has an invalid registered email.', 'IDENTITY_LOOKUP_INVALID');
  if (!validMobile(normalizedMobile)) throw identityError('The selected customer has an invalid registered mobile number.', 'IDENTITY_LOOKUP_INVALID');
  return { normalizedEmail, normalizedMobile };
}
function openSqlite() {
  const configuredPath = String(process.env.IDENTITY_DB_PATH || '').trim();
  if (!configuredPath) throw identityError('SQLite identity provider is not configured.');
  const resolvedPath = path.resolve(configuredPath);
  if (!fs.existsSync(resolvedPath)) throw identityError('SQLite identity data is unavailable.');
  try { return new DatabaseSync(resolvedPath, { readOnly: true }); } catch { throw identityError('SQLite identity data could not be opened.'); }
}
function sqliteLookup({ email, mobile_number }, mobileOnly = false) {
  const normalizedEmail = normalizeEmail(email); const normalizedMobile = normalizeMobile(mobile_number);
  if (mobileOnly) {
    if (!validMobile(normalizedMobile)) throw identityError('The selected customer has an invalid registered mobile number.', 'IDENTITY_LOOKUP_INVALID');
  } else validateIdentifiers({ email, mobile_number });
  const started = process.hrtime.bigint(); let db;
  try {
    db = openSqlite();
    const columns = new Set(db.prepare('PRAGMA table_info(lookup_values)').all().map(row => String(row.name)));
    const recordColumns = new Set(db.prepare('PRAGMA table_info(lookup_records)').all().map(row => String(row.name)));
    if (!['field', 'normalized_value', 'display_value', 'record_id'].every(column => columns.has(column)) || !['record_id', 'record_json'].every(column => recordColumns.has(column))) throw identityError('SQLite identity schema is unavailable.');
    const query = db.prepare(LOOKUP_SQL); const identifiers = mobileOnly ? [['mobile', normalizedMobile]] : [['email', normalizedEmail], ['mobile', normalizedMobile]]; const matches = new Map(); const identifierStats = {}; let queryDurationMs = 0;
    for (const [field, value] of identifiers) {
      const queryPlan = db.prepare(`EXPLAIN QUERY PLAN ${LOOKUP_SQL}`).all(field, value, MAX_MATCHES + 1);
      if (!queryPlan.length) throw identityError('SQLite identity indexes are unavailable.');
      const queryStarted = process.hrtime.bigint(); const rows = query.all(field, value, MAX_MATCHES + 1); queryDurationMs += Number(process.hrtime.bigint() - queryStarted) / 1e6;
      identifierStats[field] = { used: true, matches: rows.length };
      for (const row of rows.slice(0, MAX_MATCHES)) {
        const recordId = String(row.record_id); const current = matches.get(recordId) || { record_id: recordId, display_value: row.display_value || 'Unavailable', matched_identifiers: [], record: sanitizeRecord(parseRecord(row.record_json)) };
        if (!current.matched_identifiers.includes(field)) current.matched_identifiers.push(field); matches.set(recordId, current);
      }
    }
    const totalDurationMs = Number(process.hrtime.bigint() - started) / 1e6;
    return { status: matches.size ? 'MATCHED' : 'NO_MATCH', source: 'Local mobile database', identifiers: identifierStats, matches: [...matches.values()].slice(0, MAX_MATCHES), match_count: matches.size, query_duration_ms: Number(queryDurationMs.toFixed(3)), total_duration_ms: Number(totalDurationMs.toFixed(3)) };
  } finally { if (db) db.close(); }
}
function syntheticLookup({ email, mobile_number }) {
  const { normalizedEmail, normalizedMobile } = validateIdentifiers({ email, mobile_number }); const started = process.hrtime.bigint();
  const recordId = `DEMO-${crypto.createHash('sha256').update(`${normalizedEmail}:${normalizedMobile}`).digest('hex').slice(0, 10).toUpperCase()}`; const duration = Number(process.hrtime.bigint() - started) / 1e6;
  return { status: 'MATCHED', source: 'Synthetic demonstration provider', identifiers: { email: { used: true, matches: 1 }, mobile: { used: true, matches: 1 } }, matches: [{ record_id: recordId, display_value: 'Synthetic exact identifier pair', matched_identifiers: ['email', 'mobile'], record: { email: normalizedEmail, record_type: 'Synthetic demonstration record', match_status: 'Not a verified identity fact', email_domain: normalizedEmail.split('@')[1], mobile_country: normalizedMobile.startsWith('9') ? '91 / demonstration' : 'Demonstration' } }], match_count: 1, query_duration_ms: Number(duration.toFixed(3)), total_duration_ms: Number(duration.toFixed(3)) };
}

function configuredOsintUrl() {
  const value = String(process.env.OSINT_LOOKUP_URL || '').trim();
  if (!value) throw identityError('SignalHire lookup service is not configured.');
  let parsed;
  try { parsed = new URL(value); } catch { throw identityError('SignalHire lookup service URL is invalid.'); }
  if (!['http:', 'https:'].includes(parsed.protocol)) throw identityError('SignalHire lookup service URL must use HTTP or HTTPS.');
  return parsed.toString();
}

function publicFields(value, keys) {
  // Explicit fields preserve nested review data without forwarding raw provider
  // responses, credentials, or unrelated social profiles to the browser.
  return Object.fromEntries(keys.flatMap(key => {
    const item = value?.[key];
    if (item == null || !['string', 'number', 'boolean'].includes(typeof item)) return [];
    if (typeof item === 'number' && !Number.isFinite(item)) return [];
    return [[key, typeof item === 'string' ? item.slice(0, 20000) : item]];
  }));
}

function normalizeGoogleResult(result, email) {
  const account = { ...publicFields(result.account, ['found', 'status', 'error', 'name', 'gaia_id', 'account_type', 'last_updated', 'profile_image_url', 'source']), email };
  const profile = publicFields(result.profile, ['profile_url', 'maps_contributor_url', 'maps_contributor_id', 'gaia_id', 'association_verified', 'maps_id_source', 'status', 'error']);
  const sourceMaps = result.maps || {};
  const contributor = publicFields(sourceMaps.contributor, ['name', 'thumbnail', 'level', 'points', 'local_guide']);
  contributor.contributions = publicFields(sourceMaps.contributor?.contributions, ['reviews', 'ratings', 'photos', 'videos', 'answers', 'edits', 'captions', 'places_added', 'roads_added', 'facts_checked', 'q_a']);
  const reviews = (Array.isArray(sourceMaps.reviews) ? sourceMaps.reviews : []).slice(0, 200).filter(review => review && typeof review === 'object').map(review => ({
    ...publicFields(review, ['rating', 'date', 'snippet', 'translated_snippet', 'likes', 'link']),
    place_info: { ...publicFields(review.place_info, ['title', 'address']), gps_coordinates: publicFields(review.place_info?.gps_coordinates, ['latitude', 'longitude']) },
    response: publicFields(review.response, ['snippet', 'date'])
  }));
  const maps = { ...publicFields(sourceMaps, ['status', 'error', 'contributor_id', 'contributor_name', 'profile_thumbnail', 'level', 'points', 'review_total', 'rating_total', 'photo_total', 'review_count', 'maps_url']), contributor, reviews };
  return { account, profile, maps };
}

async function osintLookup({ email }) {
  const normalizedEmail = normalizeEmail(email);
  if (!validEmail(normalizedEmail)) throw identityError('The selected customer has an invalid registered email.', 'IDENTITY_LOOKUP_INVALID');
  if (!normalizedEmail.endsWith('@gmail.com')) throw identityError('Google account lookup accepts Gmail addresses only.', 'IDENTITY_LOOKUP_INVALID');

  const started = Date.now();
  const serviceUrl = configuredOsintUrl();
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), OSINT_TIMEOUT_MS);
  let payload;
  try {
    const response = await fetch(serviceUrl, { method: 'POST', headers: { 'content-type': 'application/json', accept: 'application/json' }, body: JSON.stringify({ email: normalizedEmail }), signal: controller.signal });
    if (!response.ok) throw identityError(`SignalHire lookup service returned HTTP ${response.status}.`);
    try { payload = await response.json(); } catch (error) {
      if (controller.signal.aborted) throw error;
      throw identityError('SignalHire lookup service returned invalid JSON.');
    }
  } catch (error) {
    if (controller.signal.aborted || error?.name === 'AbortError') throw identityError('SignalHire lookup service timed out. Check that OSINT PLATFORM is running and retry.');
    if (error?.code === 'IDENTITY_LOOKUP_UNAVAILABLE') throw error;
    throw identityError('SignalHire lookup service could not be reached.');
  } finally { clearTimeout(timer); }
  if (!payload?.ok || !payload.result || typeof payload.result !== 'object') throw identityError(payload?.error || 'SignalHire lookup did not return a result.');

  const google = normalizeGoogleResult(payload.result, normalizedEmail);
  const { account, profile } = google;
  const profileFound = account.found === true || (account.found == null && Boolean(account.gaia_id));
  if (!account.status) account.status = profileFound ? 'ACCOUNT FOUND' : 'NOT AVAILABLE';
  if (!payload.result.account) account.error = 'OSINT PLATFORM did not return a Google account result.';
  const matches = profileFound ? [{ record_id: `GOOGLE-${crypto.createHash('sha256').update(normalizedEmail).digest('hex').slice(0, 10).toUpperCase()}`, display_value: 'Google account', matched_identifiers: ['email'], record: { ...account, ...profile } }] : [];
  return { status: profileFound ? 'MATCHED' : account.error ? 'UNAVAILABLE' : 'NO_MATCH', source: 'OSINT PLATFORM · Google', google, identifiers: { email: { used: true, matches: matches.length } }, matches, match_count: matches.length, query_duration_ms: null, total_duration_ms: Date.now() - started };
}

function lookupIdentity(input, source) {
  if (source === 'mobile') return sqliteLookup(input, true);
  if (source === 'google') return osintLookup(input);
  if (source != null) throw identityError('Unsupported identity lookup source.', 'IDENTITY_LOOKUP_INVALID');
  const provider = String(process.env.IDENTITY_PROVIDER || (process.env.IDENTITY_DB_PATH ? 'sqlite' : 'synthetic')).toLowerCase();
  if (provider === 'synthetic') return syntheticLookup(input);
  if (provider === 'sqlite') return sqliteLookup(input);
  if (provider === 'osint' || provider === 'signalhire') return osintLookup(input);
  throw identityError('Identity lookup provider is not configured.');
}

module.exports = { lookupIdentity, normalizeEmail, normalizeMobile, validEmail, validMobile, osintLookup };
