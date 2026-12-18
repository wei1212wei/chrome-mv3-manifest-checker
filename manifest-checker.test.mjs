import test from 'node:test';
import assert from 'node:assert/strict';
import { SAMPLE_RISKY_MANIFEST, auditManifest } from './manifest-checker.js';

test('auditManifest catches Yellow Argon tabs overlap, <all_urls>, and remote CSP in risky sample', () => {
  const res = auditManifest(SAMPLE_RISKY_MANIFEST);
  assert.equal(res.validJson, true);
  assert.equal(res.grade, 'HIGH_REJECTION_RISK');
  const codes = res.issues.map((i) => i.code);
  assert.ok(codes.includes('YELLOW_ARGON_TABS_OVERLAP'));
  assert.ok(codes.includes('BROAD_HOST_PERMISSIONS'));
  assert.ok(codes.includes('MV3_REMOTE_CODE_CSP'));
  assert.ok(!res.fixedManifest.permissions.includes('tabs'));
  assert.equal(res.fixedManifest.host_permissions, undefined);
});

test('auditManifest scores a clean minimal MV3 manifest as READY (100)', () => {
  const clean = {
    manifest_version: 3,
    name: 'Local-First Utility',
    version: '1.0.0',
    description: 'Privacy-first Chrome extension that formats developer bug reports locally.',
    permissions: ['activeTab', 'storage'],
    host_permissions: ['https://api.gumroad.com/*'],
    icons: { '128': 'icons/128.png' }
  };
  const res = auditManifest(clean);
  assert.equal(res.score, 100);
  assert.equal(res.grade, 'READY');
  assert.equal(res.issues.length, 0);
  assert.equal(res.justifications.length, 3);
});

test('auditManifest reports invalid JSON cleanly without throwing', () => {
  const res = auditManifest('{ broken json');
  assert.equal(res.validJson, false);
  assert.equal(res.issues[0].code, 'INVALID_JSON');
});
