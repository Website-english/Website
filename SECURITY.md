# Security & Privacy Guide — Speak English Today

This document covers the server-side Google Apps Script protections and account/operational security steps that cannot be configured inside this static GitHub Pages repository.

---

## 1. Google Apps Script Server-Side Hardening

The live site in [`index.html`](index.html) sends JSON payloads (`POST` with `Content-Type: text/plain`) to your Google Apps Script web app. Because the web app URL is public in the client code, **client-side checks alone are not sufficient** — paste the helper module below into your Google Apps Script project and wire `guardRequest(body)` / `validateIdFile(body.idFile)` / `safeCell(value)` into your `doPost(e)` handler.

### Ready-to-Paste Apps Script Security Module (`Security.gs`)

```javascript
// ============================================================================
// Security.gs — Server-side protections for Speak English Today Apps Script
// ============================================================================

const SEC = {
  MIN_SUBMIT_MS: 3000,               // Match client-side minimum form fill time
  MAX_ID_BYTES: 5 * 1024 * 1024,     // 5 MB decoded limit for uploaded I.D.
  MAX_FIELD_LEN: 500,                // Default max characters for short text fields
  MAX_LONG_FIELD_LEN: 2000,          // Max characters for topic / transcript fields
  ALLOWED_ID_MIME: [
    'image/jpeg',
    'image/png',
    'application/pdf'
  ],
  // Rate limits (sliding window via CacheService)
  FAIL_WINDOW_SEC: 900,              // 15-minute lockout window for bad codes
  MAX_CODE_FAILURES: 10,             // Max failed code checks per bucket in window
  GLOBAL_POST_WINDOW_SEC: 60,        // 1-minute window
  MAX_POSTS_PER_MINUTE: 60           // Burst ceiling across all POST traffic
};

/**
 * 1. Bot & abuse guard for form submissions (register, turnin, assessment).
 *    Returns { ok: true } or { ok: false, error: '...' }.
 */
function guardFormSubmission(body) {
  // Reject filled honeypot
  if (body && typeof body.hp === 'string' && body.hp.trim() !== '') {
    return { ok: false, error: 'rejected' };
  }

  // Reject instant/automated submissions
  if (body && typeof body.elapsedMs === 'number' && body.elapsedMs < SEC.MIN_SUBMIT_MS) {
    return { ok: false, error: 'too_fast' };
  }

  // Global burst rate limit using CacheService + LockService
  if (!consumeQuota_('global_post', SEC.MAX_POSTS_PER_MINUTE, SEC.GLOBAL_POST_WINDOW_SEC)) {
    return { ok: false, error: 'rate_limited' };
  }

  return { ok: true };
}

/**
 * 2. Failed-code throttling for 'training' and 'turnin' actions.
 *    Call isCodeThrottled(action) before checking codes, and
 *    recordCodeFailure(action) whenever a code does not match.
 */
function isCodeThrottled(action) {
  const cache = CacheService.getScriptCache();
  const key = 'fail_' + String(action || 'code');
  const count = Number(cache.get(key) || '0');
  return count >= SEC.MAX_CODE_FAILURES;
}

function recordCodeFailure(action) {
  const lock = LockService.getScriptLock();
  lock.waitLock(5000);
  try {
    const cache = CacheService.getScriptCache();
    const key = 'fail_' + String(action || 'code');
    const count = Number(cache.get(key) || '0') + 1;
    cache.put(key, String(count), SEC.FAIL_WINDOW_SEC);
  } finally {
    lock.releaseLock();
  }
}

/**
 * 3. Validate uploaded I.D. file (MIME type, magic bytes, decoded size, filename).
 *    Pass body.idFile (may be null/undefined if user typed ID number or chose email).
 *    Returns { ok: true, blob: Blob|null } or { ok: false, error: '...' }.
 */
function validateIdFile(idFile) {
  if (!idFile) return { ok: true, blob: null };

  const mime = String(idFile.type || '').toLowerCase();
  if (SEC.ALLOWED_ID_MIME.indexOf(mime) === -1) {
    return { ok: false, error: 'invalid_file_type' };
  }

  if (typeof idFile.data !== 'string' || !idFile.data.length) {
    return { ok: false, error: 'empty_file' };
  }

  // Quick base64 size check before decoding
  if (idFile.data.length > Math.ceil(SEC.MAX_ID_BYTES * 1.4)) {
    return { ok: false, error: 'file_too_large' };
  }

  let bytes;
  try {
    bytes = Utilities.base64Decode(idFile.data);
  } catch (err) {
    return { ok: false, error: 'invalid_base64' };
  }

  if (bytes.length === 0 || bytes.length > SEC.MAX_ID_BYTES) {
    return { ok: false, error: 'file_too_large' };
  }

  // Verify file magic bytes (do not trust client-supplied MIME alone)
  if (!matchesMagicBytes_(bytes, mime)) {
    return { ok: false, error: 'file_signature_mismatch' };
  }

  // Sanitize filename
  const rawName = String(idFile.name || 'id_upload');
  const safeName = rawName.replace(/[^a-zA-Z0-9._-]/g, '_').slice(0, 80);
  const blob = Utilities.newBlob(bytes, mime, safeName);

  return { ok: true, blob: blob };
}

/**
 * 4. Prevent Google Sheets formula injection & cap string length.
 *    Use safeCell(val) on EVERY user-supplied string before appendRow().
 */
function safeCell(value, maxLen) {
  const limit = maxLen || SEC.MAX_FIELD_LEN;
  let s = String(value == null ? '' : value).trim().slice(0, limit);
  if (/^[=+\-@\t\r]/.test(s)) {
    s = "'" + s;
  }
  return s;
}

// --- Internal helpers ---

function consumeQuota_(bucket, maxCount, windowSec) {
  const lock = LockService.getScriptLock();
  lock.waitLock(5000);
  try {
    const cache = CacheService.getScriptCache();
    const count = Number(cache.get(bucket) || '0');
    if (count >= maxCount) return false;
    cache.put(bucket, String(count + 1), windowSec);
    return true;
  } finally {
    lock.releaseLock();
  }
}

function matchesMagicBytes_(bytes, mime) {
  // Signed byte helper (Apps Script returns -128..127)
  const b = function(i) { return (bytes[i] + 256) % 256; };
  if (bytes.length < 4) return false;

  if (mime === 'image/jpeg') {
    return b(0) === 0xFF && b(1) === 0xD8 && b(2) === 0xFF;
  }
  if (mime === 'image/png') {
    return b(0) === 0x89 && b(1) === 0x50 && b(2) === 0x4E && b(3) === 0x47;
  }
  if (mime === 'application/pdf') {
    // "%PDF"
    return b(0) === 0x25 && b(1) === 0x50 && b(2) === 0x44 && b(3) === 0x46;
  }
  return false;
}
```

### Example Integration in `doPost(e)`

```javascript
function doPost(e) {
  const body = JSON.parse(e.postData.contents || '{}');
  const action = body.action || 'assessment';

  // Apply bot + burst protection on form submissions
  if (action === 'register' || action === 'turnin' || action === 'assessment') {
    const g = guardFormSubmission(body);
    if (!g.ok) return jsonOut_({ ok: false, error: g.error });
  }

  // Throttle repeated wrong-code attempts on training & turnin
  if (action === 'training' || action === 'turnin') {
    if (isCodeThrottled(action)) {
      return jsonOut_({ ok: false, error: 'rate_limited' });
    }
    // ... check code against private Google Sheet ...
    // If invalid:
    //   recordCodeFailure(action);
    //   return jsonOut_({ ok: false, error: 'code' });
  }

  // Validate I.D. upload on registration
  if (action === 'register') {
    const idCheck = validateIdFile(body.idFile);
    if (!idCheck.ok) return jsonOut_({ ok: false, error: idCheck.error });
    // Save idCheck.blob to a private Drive folder owned solely by Dr. Ray.
    // Wrap all fields written to Sheets with safeCell(body.first), etc.
  }

  // ... existing handling ...
}

function jsonOut_(obj) {
  return ContentService
    .createTextOutput(JSON.stringify(obj))
    .setMimeType(ContentService.MimeType.JSON);
}
```

---

## 2. Owner Security & Privacy Checklist

### Hosting & GitHub
- [ ] **Enforce HTTPS on GitHub Pages:** In GitHub → *Settings → Pages*, verify that **Enforce HTTPS** is checked for `speakenglish-today.com` so I.D. uploads and codes are never sent over plain HTTP.
- [ ] **GitHub 2FA:** Enable two-factor authentication (authenticator app or passkey) on every GitHub account with write access to `Website-english/Website`.
- [ ] **Collaborators & Pages CMS:** Restrict repository write access and Pages CMS login strictly to trusted administrators. Anyone with write access to `index.html` or `content/*.json` controls the live website.

### Google Accounts, Sheets & Drive
- [ ] **Google 2FA:** Enable 2-Step Verification on both `speakenglishtoday.ray@gmail.com` and `speakenglishtoday8@gmail.com`.
- [ ] **Restrict I.D. & Registration Storage:** Set the Google Sheet (registrations, student codes, training codes) and the Google Drive folder holding uploaded I.D. files to **Restricted — Only Dr. Ray**. Never use "Anyone with the link".
- [ ] **Training Materials Access:** Where possible, share training files with enrolled students' specific Google accounts (or rotate links periodically) rather than leaving them as permanent "Anyone with the link" URLs.
- [ ] **High-Entropy Codes:** Generate Student Codes and Training Verification Codes randomly with at least 8 alphanumeric characters (e.g., `K7QX-M2PD`, ~40+ bits of entropy). Avoid sequential numbers, names, or short words.

### Thailand PDPA (B.E. 2562) Compliance Notes
Because Registration collects government I.D. copies/numbers, home addresses, and serves youth aged **14–17**, Thailand's Personal Data Protection Act (PDPA) applies:
- [ ] **Parental / Guardian Consent:** For learners under age 20 (minors under Thai law / PDPA Section 20), ensure verifiable parental or legal guardian consent is obtained and recorded before processing registration or I.D. documents.
- [ ] **Data Minimization & Retention Policy:** Only collect the minimum I.D. details required to verify enrollment. Define and follow a schedule to **delete uploaded I.D. photos/PDFs and emailed copies** once identity verification is complete.
- [ ] **Avoid Unencrypted Email for I.D.s When Possible:** Encourage students to use the HTTPS Registration form upload rather than emailing government I.D. photos to `speakenglishtoday8@gmail.com`, and purge emailed I.D. attachments promptly after verification.
- [ ] **Privacy Notice:** Publish a short English/Thai privacy notice (e.g., linked from Registration) stating what data is collected, why it is used, how long it is kept, and how students/parents can request deletion (`speakenglishtoday.ray@gmail.com`).
