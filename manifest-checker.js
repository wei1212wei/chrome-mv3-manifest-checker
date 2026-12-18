/**
 * Chrome Web Store Manifest V3 Rejection & "Yellow Argon" Checker Engine
 * Pure ES module with zero dependencies — shared by index.html and node --test.
 */

export const PERMISSION_JUSTIFICATIONS = {
  activeTab: 'Used strictly when the user clicks the extension icon to interact with the currently active tab without requesting persistent access to browsing history or all websites.',
  storage: 'Used exclusively to persist user preferences and optional Pro license status locally via chrome.storage.local.',
  scripting: 'Used only after explicit user invocation (via activeTab) to inject local bundled scripts into the active page.',
  clipboardWrite: 'Used solely when the user clicks Copy to place generated output onto the clipboard.',
  contextMenus: 'Used to register right-click shortcut actions initiated explicitly by the user.',
  sidePanel: 'Used to render the extension workspace inside Chrome Side Panel.'
};

export const SAMPLE_RISKY_MANIFEST = {
  manifest_version: 3,
  name: 'My Super Utility Extension',
  version: '1.0.0',
  description: 'A tool.',
  permissions: ['tabs', 'activeTab', 'storage', 'webRequest'],
  host_permissions: ['<all_urls>'],
  content_security_policy: {
    extension_pages: "script-src 'self' https://cdn.jsdelivr.net; object-src 'self'"
  }
};

export function auditManifest(rawInput) {
  let manifest;
  if (typeof rawInput === 'string') {
    try {
      manifest = JSON.parse(rawInput);
    } catch (err) {
      return {
        validJson: false,
        score: 0,
        grade: 'ERROR',
        issues: [{ severity: 'critical', code: 'INVALID_JSON', message: `Invalid JSON: ${err.message}`, fix: 'Fix JSON syntax errors (trailing commas or missing quotes).' }],
        justifications: [],
        fixedManifest: null
      };
    }
  } else if (rawInput && typeof rawInput === 'object') {
    manifest = rawInput;
  } else {
    return { validJson: false, score: 0, grade: 'ERROR', issues: [], justifications: [], fixedManifest: null };
  }

  const issues = [];
  let score = 100;
  const fixed = JSON.parse(JSON.stringify(manifest));

  // 1. manifest_version
  if (manifest.manifest_version !== 3) {
    score -= 35;
    issues.push({
      severity: 'critical',
      code: 'MV2_DEPRECATED',
      message: `manifest_version is ${manifest.manifest_version ?? 'missing'} (Chrome Web Store requires Manifest V3).`,
      fix: 'Set "manifest_version": 3 and migrate background scripts to a service_worker.'
    });
    fixed.manifest_version = 3;
  }

  // 2. Basic metadata
  if (!manifest.name || String(manifest.name).trim().length < 2) {
    score -= 10;
    issues.push({ severity: 'critical', code: 'MISSING_NAME', message: 'Missing or too short "name".', fix: 'Provide a clear extension name (2–45 chars).' });
  }
  if (!manifest.version || !/^\d+(\.\d+){0,3}$/.test(String(manifest.version))) {
    score -= 10;
    issues.push({ severity: 'critical', code: 'BAD_VERSION', message: 'Missing or invalid "version" format.', fix: 'Use 1 to 4 dot-separated integers like "1.0.0".' });
  }
  const desc = String(manifest.description || '').trim();
  if (desc.length < 15) {
    score -= 8;
    issues.push({
      severity: 'warning',
      code: 'SHORT_DESCRIPTION',
      message: `Description is too short (${desc.length} chars) — CWS requires a clear single-purpose summary.`,
      fix: 'Write a concise single-purpose description (25–132 chars) aligned with every declared permission.'
    });
  } else if (desc.length > 132) {
    score -= 6;
    issues.push({
      severity: 'warning',
      code: 'LONG_DESCRIPTION',
      message: `Description exceeds 132 chars (${desc.length} chars) and may fail CWS upload validation.`,
      fix: 'Trim manifest.json "description" to <= 132 characters.'
    });
  }

  // 3. Permissions & Yellow Argon checks
  const perms = Array.isArray(manifest.permissions) ? manifest.permissions : [];
  if (perms.includes('tabs') && perms.includes('activeTab')) {
    score -= 22;
    issues.push({
      severity: 'critical',
      code: 'YELLOW_ARGON_TABS_OVERLAP',
      message: 'Declares both "tabs" and "activeTab" — #1 trigger for Chrome Web Store "Yellow Argon" unused/broad permission rejection.',
      fix: 'Remove "tabs" and keep only "activeTab" unless you genuinely read URLs across background tabs.'
    });
    fixed.permissions = (fixed.permissions || []).filter((p) => p !== 'tabs');
  } else if (perms.includes('tabs')) {
    score -= 12;
    issues.push({
      severity: 'warning',
      code: 'BROAD_TABS_PERM',
      message: 'Requests broad "tabs" permission (triggers manual review and Yellow Argon scrutiny).',
      fix: 'Replace "tabs" with "activeTab" whenever user-click activation is sufficient.'
    });
  }

  if (perms.includes('webRequestBlocking')) {
    score -= 25;
    issues.push({
      severity: 'critical',
      code: 'MV3_WEBREQUEST_BLOCKING',
      message: '"webRequestBlocking" is restricted in Manifest V3 for non-enterprise extensions.',
      fix: 'Migrate blocking rules to "declarativeNetRequest".'
    });
  }

  // 4. Broad host_permissions
  const hosts = Array.isArray(manifest.host_permissions) ? manifest.host_permissions : [];
  const hasAllUrls = hosts.some((h) => h === '<all_urls>' || h === '*://*/*' || h === 'http://*/*' || h === 'https://*/*');
  if (hasAllUrls) {
    score -= 24;
    issues.push({
      severity: 'critical',
      code: 'BROAD_HOST_PERMISSIONS',
      message: 'Requests "<all_urls>" or "*://*/*" in host_permissions — major manual review delay and rejection risk.',
      fix: 'Scope host_permissions strictly to exact API origins (e.g., "https://api.gumroad.com/*") or use "activeTab".'
    });
    fixed.host_permissions = hosts.filter((h) => !['<all_urls>', '*://*/*', 'http://*/*', 'https://*/*'].includes(h));
    if (fixed.host_permissions.length === 0) delete fixed.host_permissions;
  }

  // 5. Remote code / CSP hazards
  const cspRaw = typeof manifest.content_security_policy === 'string'
    ? manifest.content_security_policy
    : (manifest.content_security_policy?.extension_pages || '');
  if (/https?:\/\/|unsafe-eval|unsafe-inline/i.test(cspRaw)) {
    score -= 25;
    issues.push({
      severity: 'critical',
      code: 'MV3_REMOTE_CODE_CSP',
      message: 'Content Security Policy references external URLs, unsafe-eval, or unsafe-inline — strictly banned in Manifest V3.',
      fix: 'Bundle all JS/CSS locally inside your ZIP and remove remote origins / unsafe-eval from CSP.'
    });
    if (fixed.content_security_policy) {
      fixed.content_security_policy = { extension_pages: "script-src 'self'; object-src 'self'" };
    }
  }

  // 6. Missing icons check
  if (!manifest.icons || !manifest.icons['128']) {
    score -= 6;
    issues.push({
      severity: 'info',
      code: 'MISSING_ICON_128',
      message: 'Missing "icons.128" entry — Chrome Web Store requires a 128x128 PNG icon.',
      fix: 'Add "icons": { "16": "icons/16.png", "48": "icons/48.png", "128": "icons/128.png" }.'
    });
  }

  score = Math.max(0, Math.min(100, score));
  const grade = score >= 90 ? 'READY' : score >= 70 ? 'REVIEW_RISK' : 'HIGH_REJECTION_RISK';

  // Generate CWS Privacy Tab justifications for declared permissions
  const justifications = perms.map((p) => ({
    permission: p,
    text: PERMISSION_JUSTIFICATIONS[p] || `Strictly required for the core user-facing feature described in the Chrome Web Store listing; no unrelated user data is collected or transmitted.`
  }));
  if (hosts.length > 0 && !hasAllUrls) {
    justifications.push({
      permission: `host_permissions (${hosts.join(', ')})`,
      text: `Scoped strictly to ${hosts.join(', ')} to perform explicit user-triggered requests (such as optional license verification) with zero background browsing surveillance.`
    });
  }

  return {
    validJson: true,
    score,
    grade,
    issues,
    justifications,
    fixedManifest: fixed
  };
}
