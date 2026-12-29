'use strict';

const { app, Menu, protocol, session } = require('electron');
const { readFile } = require('node:fs/promises');
const path = require('node:path');
const { createWindow } = require('./window.cjs');
const { restrictSession } = require('./security.cjs');

app.enableSandbox();
app.setAppUserModelId('TrueERD.VirusTotalDesktop');
protocol.registerSchemesAsPrivileged([
  { scheme: 'desktop', privileges: { standard: true, secure: true } }
]);

// Expose exactly the three public UI resources, never arbitrary local paths.
const files = new Map([
  ['index.html', 'text/html'], ['ui.css', 'text/css'], ['ui.js', 'text/javascript']
]);

async function localResource(request) {
  const file = new URL(request.url).pathname.slice(1);
  if (!files.has(file) || request.url !== 'desktop://app/' + file) {
    return new Response(null, { status: 404 });
  }
  return new Response(await readFile(path.join(__dirname, file)), {
    headers: {
      'Content-Type': files.get(file) + '; charset=utf-8',
      'X-Content-Type-Options': 'nosniff',
      'Content-Security-Policy': "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
    }
  });
}

app.on('window-all-closed', () => app.quit());

async function start(partition = 'persist:virustotal') {
  await app.whenReady();
  Menu.setApplicationMenu(null);
  restrictSession(session.defaultSession);
  protocol.handle('desktop', localResource);
  return createWindow(session.fromPartition(partition));
}

if (require.main === module) {
  if (!app.requestSingleInstanceLock()) {
    app.quit();
  } else {
    start().then(({ win }) => {
      app.on('second-instance', () => {
        if (win.isDestroyed()) return;
        if (win.isMinimized()) win.restore();
        win.show();
        win.focus();
      });
    });
  }
}

module.exports = { start };
