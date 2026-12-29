'use strict';

const origin = 'https://www.virustotal.com';
const pages = Object.freeze({
  file: origin + '/gui/home/upload',
  url: origin + '/gui/home/url',
  search: origin + '/gui/home/search'
});
const helpHosts = new Set([
  'docs.virustotal.com', 'support.virustotal.com', 'blog.virustotal.com',
  'releases.virustotal.com', 'ai.virustotal.com', 'www.virustotal.com', 'virustotal.com'
]);

function parseHttps(value) {
  if (typeof value !== 'string' || /[\s\\\x00-\x1f\x7f]/.test(value)) return null;
  try {
    const url = new URL(value);
    if (url.protocol !== 'https:' || url.username || url.password || url.port) return null;
    return url;
  } catch {
    return null;
  }
}

function isSite(value) {
  return parseHttps(value)?.origin === origin;
}

function isReport(value) {
  return isSite(value) && /^\/gui\/(file|url|ip-address|domain)\/[^/]+/.test(new URL(value).pathname);
}

// Only these web pages may be handed to the system browser. Never forward a
// raw target from a report, a custom protocol, or a request with credentials.
function browserLink(value) {
  const url = parseHttps(value);
  if (!url) return null;
  if (url.hostname === 'cloud.google.com' && /^\/terms(?:\/|$)/.test(url.pathname)) return url.href;
  if (!helpHosts.has(url.hostname)) return null;
  if (url.origin === origin && !url.pathname.startsWith('/gui/')) return null;
  return url.href;
}

function frameAllowed(url, main) {
  if (main) return isSite(url);
  return url === 'about:blank' || url === 'about:srcdoc' || !!parseHttps(url);
}

function shortcut(input) {
  if (input.type !== 'keyDown' || input.isComposing || input.meta) return;
  if (input.alt && !input.control && !input.shift) {
    return { ArrowLeft: 'back', ArrowRight: 'forward', Home: 'file' }[input.code];
  }
  if (input.alt) return;
  if (input.control) {
    if (input.shift && input.code === 'KeyR') return 'refresh';
    if (input.shift && input.code !== 'Equal') return;
    return {
      Digit1: 'file', Digit2: 'url', Digit3: 'search', KeyR: 'reload', KeyF: 'find', KeyP: 'pdf',
      Equal: 'larger', Minus: 'smaller', Digit0: 'reset', NumpadAdd: 'larger',
      NumpadSubtract: 'smaller', Numpad0: 'reset'
    }[input.code];
  }
  if (input.code === 'F5') return input.shift ? 'refresh' : 'reload';
  if (input.code === 'Escape') return 'closeFind';
}

module.exports = { pages, isSite, isReport, browserLink, frameAllowed, shortcut };
