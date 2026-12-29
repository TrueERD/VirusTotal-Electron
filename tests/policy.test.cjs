'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { EventEmitter } = require('node:events');
const { pages, isSite, isReport, browserLink, frameAllowed, shortcut } = require('../src/policy.cjs');
const { guardSite, restrictSession, preferences } = require('../src/security.cjs');

test('all shortcuts target the official HTTPS web application', () => {
  for (const url of Object.values(pages)) {
    assert.ok(isSite(url));
    assert.equal(browserLink(url), url);
    assert.equal(frameAllowed(url, true), true);
  }
  assert.ok(isSite('https://www.virustotal.com:443/gui/sign-in'));
  assert.ok(isSite(pages.search + '?query=a%20b#top'));
});

test('reject other protocols, host lookalikes, credentials and nonstandard ports', () => {
  for (const target of [
    'http://www.virustotal.com/gui/', 'https://www.virustotal.com.evil.example/gui/',
    'https://www.virustotal.com@evil.example', 'https://user@www.virustotal.com/gui/',
    'https://www.virustotal.com:8443/gui/', 'file:///local', 'data:text/plain,abc',
    'blob:https://www.virustotal.com/id', 'javascript:void(0)', 'about:blank', 'desktop://app/index.html',
    'https://www.virustotal.com\\@other.example', 'https://www.virustotal.com./gui/',
    'https://www.virustotal.com/gui/\n', 'mailto:test@example.org', '//www.virustotal.com', null, 123
  ]) {
    assert.equal(isSite(target), false, String(target));
    assert.equal(browserLink(target), null, String(target));
  }
});

test('external help links are narrowly scoped and never hosted as the main document', () => {
  const docs = 'https://docs.virustotal.com/docs/searching';
  assert.equal(browserLink(docs), docs);
  assert.equal(isSite(docs), false);
  assert.equal(browserLink('https://cloud.google.com/terms'), 'https://cloud.google.com/terms');
  assert.equal(browserLink('https://cloud.google.com/other'), null);
  assert.equal(browserLink('https://www.virustotal.com/api/v3/'), null);
  assert.equal(browserLink('https://other.example/'), null);
  assert.ok(frameAllowed('about:blank', false));
  assert.ok(!frameAllowed('desktop://app/index.html', false));
});

test('only report routes allow PDF export', () => {
  for (const type of ['file', 'ip-address', 'url', 'domain']) {
    assert.ok(isReport('https://www.virustotal.com/gui/' + type + '/id/details'));
  }
  for (const other of [pages.url, pages.search, pages.file, 'https://example.org/gui/file/id',
    'https://www.virustotal.com/gui/sign-in', 'https://www.virustotal.com/gui/file/']) {
    assert.equal(isReport(other), false);
  }
});

test('keyboard commands use physical codes and leave normal editing intact', () => {
  const key = { type: 'keyDown', control: true, code: 'KeyF', key: 'а' };
  assert.equal(shortcut(key), 'find');
  assert.equal(shortcut({ ...key, code: 'KeyP' }), 'pdf');
  assert.equal(shortcut({ ...key, code: 'KeyR', shift: true }), 'refresh');
  assert.equal(shortcut({ ...key, type: 'keyUp' }), undefined);
  assert.equal(shortcut({ ...key, code: 'KeyV' }), undefined);
  assert.equal(shortcut({ ...key, alt: true }), undefined);
  assert.equal(shortcut({ ...key, isComposing: true }), undefined);
  assert.equal(shortcut({ type: 'keyDown', alt: true, code: 'ArrowLeft' }), 'back');
});

test('remote renderer has no preload or Node privileges and permissions fail closed', () => {
  assert.ok(preferences.sandbox && preferences.webSecurity && preferences.contextIsolation);
  assert.ok(!preferences.nodeIntegration && !preferences.preload && !preferences.webviewTag);
  const session = new EventEmitter();
  for (const name of ['PermissionCheck', 'PermissionRequest', 'DevicePermission', 'DisplayMediaRequest']) {
    session['set' + name + 'Handler'] = fn => { session[name] = fn; };
  }
  restrictSession(session);
  assert.equal(session.PermissionCheck(), false);
  assert.equal(session.DevicePermission(), false);
  let allowed, display, canceled = false;
  session.PermissionRequest(null, 'media', result => { allowed = result; });
  session.DisplayMediaRequest({}, result => { display = result; });
  session.emit('will-download', { preventDefault: () => { canceled = true; } });
  assert.equal(allowed, false);
  assert.deepEqual(display, {});
  assert.ok(canceled);
});

test('block external main navigations, redirects, popup POST and secondary windows', async () => {
  const site = new EventEmitter();
  let popup, before;
  site.setWindowOpenHandler = fn => { popup = fn; };
  site.session = { webRequest: { onBeforeRequest: fn => { before = fn; } } };
  const visits = [], blocked = [];
  guardSite(site, url => visits.push(url), url => blocked.push(url));
  const other = 'https://example.org/';
  for (const type of ['will-frame-navigate', 'will-redirect']) {
    let prevented = false;
    site.emit(type, { url: other, isMainFrame: true, preventDefault: () => { prevented = true; } });
    assert.ok(prevented);
  }
  let result;
  before({ url: other, resourceType: 'mainFrame' }, r => { result = r; });
  assert.equal(result.cancel, true);
  for (const details of [{ url: pages.url }, { url: pages.file, postBody: {} }, { url: other }]) {
    assert.equal(popup(details).action, 'deny');
  }
  await new Promise(resolve => setImmediate(resolve));
  assert.deepEqual(visits, [pages.url]);
  assert.deepEqual(blocked, [other, other, null, other]);
});
