'use strict';

// Opt-in UI integration test. The browser has a fresh profile and no test
// hooks are included in the distributable. Never submit a form or choose a file.
const { app, BrowserWindow, dialog, shell } = require('electron');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const { createServer } = require('node:net');
const os = require('node:os');
const path = require('node:path');
const { setTimeout: delay } = require('node:timers/promises');
const { pages } = require('../src/policy.cjs');
const { start } = require('../src/main.cjs');

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'vt-ui-'));
app.setPath('userData', tmp);
const emptyFile = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';

async function check(label, probe, timeout = 20000) {
  const until = Date.now() + timeout;
  while (Date.now() < until) {
    if (await probe()) {
      console.log('PASS', label);
      return;
    }
    await delay(200);
  }
  throw new Error('Timed out: ' + label);
}

// The public site uses nested web components. Look only at visible controls
// and labels in open shadow roots, without reading any form values.
function controls(action) {
  const all = [];
  function walk(root) {
    for (const element of root.querySelectorAll('*')) {
      if (element.shadowRoot) walk(element.shadowRoot);
      all.push(element);
    }
  }
  walk(document);
  const shown = all.filter(e => e.getBoundingClientRect().width && !e.disabled);
  const buttons = shown.filter(e => e.matches('button'));
  const inputs = shown.filter(e => e.matches('input:not([readonly])'));
  switch (action) {
    case 'file':
      return all.some(e => e.matches('input[type=file]:enabled')) &&
        buttons.some(e => /choose file|выбрать файл/i.test(e.innerText));
    case 'url': return inputs.some(e => /^https?:\/\//i.test(e.placeholder));
    case 'search': return inputs.some(e => /hashes|хеши|хэши/i.test(e.placeholder));
    case 'login': return inputs.some(e => e.type === 'password') &&
      inputs.some(e => ['email', 'text'].includes(e.type));
    case 'report':
      return shown.some(e => /^(Undetected|Не обнаружено)$/i.test(e.innerText?.trim())) &&
        shown.some(e => /^(Detection|Обнаружение)$/i.test(e.innerText?.trim()));
    default: {
      const link = shown.find(e => e.matches('a[href]') &&
        (new URL(e.href, location.href).pathname === action ||
          (action === '/gui/sign-in' && e.getAttribute('href') === '/sign-in')));
      if (!link) return false;
      link.click();
      return true;
    }
  }
}

async function run() {
  const prompts = [], opened = [];
  const pdf = path.join(tmp, 'report.pdf');
  // Exercise Electron's real renderer and disk export, with deterministic
  // user choices. Never launch another browser or overwrite an existing file.
  dialog.showMessageBox = async (_window, options) => {
    prompts.push(options.detail);
    return { response: 0 };
  };
  dialog.showSaveDialog = async () => ({ canceled: false, filePath: pdf });
  shell.openExternal = async url => { opened.push(url); };

  const { win, view, site } = await start('smoke');
  const ui = code => win.webContents.executeJavaScript(code);
  const cmd = action => ui('desktop.command(' + JSON.stringify(action) + ')');
  const inspect = action => site.executeJavaScript(
    '(' + controls + ')(' + JSON.stringify(action) + ')', action.startsWith('/'));
  const click = async pathname => {
    await delay(450); // Let the site's asynchronous history updates settle.
    assert.equal(await inspect(pathname), true, pathname);
  };
  const tab = name => check('rendered ' + name, () =>
    site.getURL() === pages[name] && view.getVisible() && inspect(name));

  await tab('file');
  assert.ok(await site.executeJavaScript(
    'typeof require === "undefined" && typeof process === "undefined" && typeof desktop === "undefined"'
  ));
  await check('compositor painted the site', async () => {
    try {
      const image = await site.capturePage();
      return !image.isEmpty() && image.toPNG().length > 5000;
    } catch (error) {
      if (error.message !== 'UnknownVizError') throw error;
      return false; // The document may be ready before the first compositor frame.
    }
  });
  console.log('PASS visible content, no Node or desktop bridge');
  for (const name of ['url', 'search', 'file']) {
    await click(new URL(pages[name]).pathname);
    await tab(name);
  }
  await click('/gui/sign-in');
  await check('sign-in form without credentials', () => site.getURL().endsWith('/gui/sign-in') && inspect('login'));
  await delay(600);
  await cmd('back');
  await tab('file');
  await delay(600);
  await cmd('forward');
  await check('forward to sign-in form', () => site.getURL().endsWith('/gui/sign-in') && inspect('login'));
  await delay(600);
  await cmd('back');
  await tab('file');
  await cmd('find');
  await ui('desktop.command("query", "VirusTotal")');
  await check('find in page', () => ui('!document.querySelector("#findbar").hidden && /[1-9]/.test(document.querySelector("#count").textContent)'));
  await cmd('closeFind');
  await cmd('larger');
  await check('zoom in', () => site.getZoomFactor() > 1);
  await cmd('reset');
  await check('reset zoom', () => Math.abs(site.getZoomFactor() - 1) < 0.01);
  await cmd('browser');
  await check('handoff to browser stub', () => opened[0] === pages.file);

  const popup = url => site.executeJavaScript('void window.open(' + JSON.stringify(url) + ')', true);
  await popup('https://example.org/');
  await check('unknown popup blocked', () => ui('document.querySelector("#host").textContent.includes("заблокирована")'));
  await popup('https://docs.virustotal.com/docs/searching');
  await check('help link asks for permission', () => prompts.includes('https://docs.virustotal.com/docs/searching'));
  assert.equal(opened.length, 1);
  await popup(pages.url);
  await tab('url');
  assert.equal(BrowserWindow.getAllWindows().length, 1);
  console.log('PASS internal popup reused this window');

  // Open the existing public report directly. No search submission or rescan.
  await site.loadURL('https://www.virustotal.com/gui/file/' + emptyFile + '/detection');
  await check('public empty-file report and vendor table', () => inspect('report'));
  await cmd('pdf');
  await check('PDF saved to temporary directory', () => fs.existsSync(pdf) && fs.statSync(pdf).size > 5000);
  assert.equal(fs.readFileSync(pdf).subarray(0, 5).toString(), '%PDF-');
  if (process.env.VT_SMOKE_ARTIFACTS === '1') {
    fs.mkdirSync('dist', { recursive: true });
    fs.copyFileSync(pdf, 'dist/smoke.pdf');
    fs.writeFileSync('dist/report.png', (await site.capturePage()).toPNG());
  }
  // Fail connections in this disposable partition only. No system proxy
  // changes, TLS exceptions or remote hosts are involved in the outage.
  const offline = createServer(socket => socket.destroy());
  await new Promise(resolve => offline.listen(0, '127.0.0.1', resolve));
  try {
    await site.session.setProxy({ mode: 'fixed_servers', proxyRules: '127.0.0.1:' + offline.address().port });
    await site.session.closeAllConnections();
    await cmd('refresh');
    await check('offline recovery screen', () => ui('!document.querySelector("#error").hidden'));
    if (process.env.VT_SMOKE_ARTIFACTS === '1') {
      fs.writeFileSync('dist/offline.png', (await win.webContents.capturePage()).toPNG());
    }
  } finally {
    await site.session.setProxy({ mode: 'system' });
    offline.close();
  }
  await ui('document.querySelector("#error [data-action=reload]").click()');
  await check('retry restored the same report', () => view.getVisible() && site.getURL().includes(emptyFile) && inspect('report'));
}

const timeout = setTimeout(() => app.exit(2), 120000);
run().then(() => {
  clearTimeout(timeout);
  app.exit(0);
}).catch(error => {
  console.error(error.message);
  app.exit(1);
});
