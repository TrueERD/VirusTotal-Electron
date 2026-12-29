'use strict';

const { isSite, frameAllowed } = require('./policy.cjs');

const preferences = Object.freeze({
  sandbox: true,
  nodeIntegration: false,
  nodeIntegrationInSubFrames: false,
  nodeIntegrationInWorker: false,
  contextIsolation: true,
  webSecurity: true,
  allowRunningInsecureContent: false,
  webviewTag: false,
  navigateOnDragDrop: false,
  spellcheck: false,
  devTools: false
});

function restrictSession(session, onDownload) {
  session.setPermissionCheckHandler(() => false);
  session.setPermissionRequestHandler((_contents, _permission, respond) => respond(false));
  session.setDevicePermissionHandler(() => false);
  session.setDisplayMediaRequestHandler((_request, respond) => respond({}));
  session.on('will-download', event => {
    event.preventDefault();
    onDownload?.();
  });
}

function guardSite(site, follow, blocked) {
  // Apply the same rules to client navigations and HTTP redirects. A second
  // check covers programmatic navigation and history restoration.
  const guard = event => {
    if (frameAllowed(event.url, event.isMainFrame)) return;
    event.preventDefault();
    if (event.isMainFrame) blocked(event.url);
  };
  site.on('will-frame-navigate', guard);
  site.on('will-redirect', guard);
  site.session.webRequest.onBeforeRequest((request, respond) => {
    respond({ cancel: request.resourceType === 'mainFrame' && !isSite(request.url) });
  });
  site.setWindowOpenHandler(({ url, postBody }) => {
    if (!postBody && isSite(url)) setImmediate(() => follow(url));
    else setImmediate(() => blocked(postBody ? null : url));
    return { action: 'deny' };
  });
}

module.exports = { preferences, restrictSession, guardSite };
