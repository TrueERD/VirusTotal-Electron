'use strict';

const {
  app, BrowserWindow, WebContentsView, Menu, clipboard, dialog, shell
} = require('electron');
const path = require('node:path');
const { writeFile } = require('node:fs/promises');
const { preferences, guardSite, restrictSession } = require('./security.cjs');
const { configureRun } = require('./win-r.cjs');
const { pages, isSite, isReport, browserLink, shortcut } = require('./policy.cjs');

const local = 'desktop://app/index.html';
const title = 'VirusTotal Desktop';
const barHeight = 48;
const findHeight = 48;

async function createWindow(profile) {
  const win = new BrowserWindow({
    title, width: 1300, height: 900, minWidth: 800, minHeight: 560,
    show: false, backgroundColor: '#171725',
    titleBarStyle: 'hidden',
    titleBarOverlay: { color: '#101321', symbolColor: '#c6d3ee', height: barHeight - 1 },
    webPreferences: { ...preferences, preload: path.join(__dirname, 'preload.cjs') }
  });
  const chrome = win.webContents;
  const view = new WebContentsView({ webPreferences: { ...preferences, session: profile } });
  const site = view.webContents;
  const history = site.navigationHistory;
  const state = { loading: true, ready: false, error: '', finding: false, matches: '' };
  let destination = pages.file;
  let findId, timer;
  let prompting = false;
  let disposing = false;
  const closed = () => disposing || win.isDestroyed() || site.isDestroyed();
  const current = () => state.ready && isSite(site.getURL()) ? site.getURL() : destination;

  function layout() {
    const [width, height] = win.getContentSize();
    const y = barHeight + (state.finding ? findHeight : 0);
    view.setBounds({ x: 0, y, width, height: Math.max(0, height - y) });
  }

  function render() {
    if (closed()) return;
    view.setVisible(state.ready);
    chrome.send('state', {
      ...state, back: history.canGoBack(), forward: history.canGoForward(),
      canOpen: !!browserLink(current())
    });
  }

  function notify(message) {
    if (!closed()) chrome.send('notice', message);
  }

  function setFind(visible) {
    state.finding = visible && state.ready;
    state.matches = '';
    findId = undefined;
    if (!state.finding && !site.isCrashed()) site.stopFindInPage('clearSelection');
    layout();
    render();
    if (state.finding) {
      chrome.focus();
      chrome.send('focus-search');
    } else if (state.ready) site.focus();
  }

  function failed(reason) {
    if (closed()) return;
    clearTimeout(timer);
    Object.assign(state, { loading: false, ready: false, error: reason });
    if (state.finding) setFind(false);
    chrome.focus();
    render();
  }

  function load(url) {
    if (closed() || !isSite(url)) return;
    destination = url;
    // Error details come from did-fail-load. Aborts are normal on fast navigation.
    site.loadURL(url).catch(err => {
      if (err.errno !== -3 && err.code !== 'ERR_ABORTED' && destination === url && !state.error) {
        failed('ERR_FAILED');
      }
    });
  }

  async function external(url, confirm) {
    if (closed() || prompting) return;
    const target = browserLink(url);
    if (!target) return notify('Сторонняя ссылка заблокирована');
    prompting = true;
    try {
      if (confirm) {
        const answer = await dialog.showMessageBox(win, {
          type: 'question', buttons: ['Отмена', 'Открыть'], defaultId: 0, cancelId: 0,
          title, message: 'Открыть ссылку в браузере?', detail: target
        });
        if (answer.response !== 1 || closed()) return;
      }
      await shell.openExternal(target);
    } catch {
      notify('Не удалось открыть браузер');
    } finally {
      prompting = false;
    }
  }

  async function saveReport() {
    if (prompting) return;
    const url = site.getURL();
    if (!state.ready || !isReport(url)) return notify('Сначала открой отчёт');
    prompting = true;
    try {
      const { canceled, filePath } = await dialog.showSaveDialog(win, {
        title: 'Сохранить открытый отчёт',
        defaultPath: 'VirusTotal-report.pdf',
        filters: [{ name: 'PDF', extensions: ['pdf'] }]
      });
      if (canceled || !filePath || closed()) return;
      if (path.extname(filePath).toLowerCase() !== '.pdf') return notify('Выбери расширение .pdf');
      if (site.getURL() !== url || !state.ready) return notify('Страница изменилась');
      const pdf = await site.printToPDF({ printBackground: true, pageSize: 'A3', scale: 0.55 });
      if (closed() || site.getURL() !== url || !state.ready) return notify('Страница изменилась');
      await writeFile(filePath, pdf);
      notify('PDF сохранён');
    } catch {
      notify('Не удалось сохранить PDF');
    } finally {
      prompting = false;
    }
  }

  function menu() {
    const entry = (label, action, accelerator, enabled = true) => ({
      label, accelerator, enabled, click: () => command(action)
    });
    Menu.buildFromTemplate([
      entry('Файл', 'file', 'Ctrl+1'), entry('URL', 'url', 'Ctrl+2'),
      entry('Поиск', 'search', 'Ctrl+3'), { type: 'separator' },
      entry('Найти на странице', 'find', 'Ctrl+F', state.ready),
      entry('Сохранить отчёт в PDF…', 'pdf', 'Ctrl+P', state.ready && isReport(current())),
      entry('Увеличить', 'larger', 'Ctrl+Plus'),
      entry('Масштаб ' + Math.round(site.getZoomFactor() * 100) + ' % · Сбросить', 'reset', 'Ctrl+0'),
      entry('Уменьшить', 'smaller', 'Ctrl+-'),
      entry('Обновить без кеша', 'refresh', 'Ctrl+Shift+R'), { type: 'separator' },
      { label: 'Запуск через Win+R…', enabled: app.isPackaged && process.platform === 'win32',
        click: () => void configureRun(win, dialog) },
      entry('О приложении и данных', 'about')
    ]).popup({ window: win });
  }

  function command(action, value) {
    if (closed() || typeof action !== 'string') return;
    if (Object.hasOwn(pages, action)) return load(pages[action]);
    switch (action) {
      case 'back': if (history.canGoBack()) history.goBack(); break;
      case 'forward': if (history.canGoForward()) history.goForward(); break;
      case 'reload':
      case 'refresh':
        if (!state.ready) load(destination);
        else if (action === 'refresh') site.reloadIgnoringCache();
        else site.reload();
        break;
      case 'copy':
        if (state.ready && isSite(site.getURL())) {
          clipboard.writeText(site.getURL());
          notify('Ссылка скопирована');
        }
        break;
      case 'browser': void external(current(), false); break;
      case 'pdf': void saveReport(); break;
      case 'menu': menu(); break;
      case 'larger':
      case 'smaller':
      case 'reset': {
        const step = action === 'larger' ? 0.1 : -0.1;
        const factor = action === 'reset' ? 1 : Math.max(0.5, Math.min(2, site.getZoomFactor() + step));
        site.setZoomFactor(factor);
        notify('Масштаб ' + Math.round(factor * 100) + ' %');
        break;
      }
      case 'find': if (state.ready) setFind(true); break;
      case 'closeFind': if (state.finding) setFind(false); break;
      case 'query':
      case 'prev':
      case 'next':
        if (!state.finding || typeof value !== 'string' || value.length > 512) break;
        if (!value) {
          site.stopFindInPage('clearSelection');
          findId = undefined;
          state.matches = '';
          render();
        } else {
          findId = site.findInPage(value, { forward: action !== 'prev', findNext: action === 'query' });
        }
        break;
      case 'about':
        void dialog.showMessageBox(win, {
          title, type: 'info', message: title + '  ' + app.getVersion(),
          detail: 'Неофициальная оболочка для www.virustotal.com. Проверки проводит VirusTotal.\n\n' +
            'Сайт может делиться файлами и запросами с сообществом. Не отправляй личные или секретные данные.\n\n' +
            'Профиль сайта хранится на этом компьютере отдельно от браузера. Для выхода используй меню аккаунта VirusTotal.'
        });
        break;
    }
  }

  // Only the top frame of the local toolbar can send desktop commands.
  chrome.ipc.on('command', (event, action, value) => {
    if (event.senderFrame === chrome.mainFrame && event.senderFrame.url === local) command(action, value);
  });
  chrome.setWindowOpenHandler(() => ({ action: 'deny' }));
  chrome.on('will-frame-navigate', event => event.preventDefault());
  chrome.on('will-redirect', event => event.preventDefault());
  for (const contents of [chrome, site]) {
    contents.on('before-input-event', (event, input) => {
      const action = shortcut(input);
      if (!action || (action === 'closeFind' && !state.finding)) return;
      event.preventDefault();
      command(action);
    });
  }
  restrictSession(profile, () => notify('Скачивание заблокировано'));
  guardSite(site, load, url => void external(url, true));

  site.on('found-in-page', (_event, result) => {
    if (state.finding && result.requestId === findId) {
      state.matches = result.activeMatchOrdinal + ' / ' + result.matches;
      render();
    }
  });
  site.on('did-start-navigation', event => {
    if (closed() || !event.isMainFrame || event.isSameDocument || !isSite(event.url)) return;
    destination = event.url;
    state.loading = true;
    state.error = '';
    if (state.finding) setFind(false);
    clearTimeout(timer);
    timer = setTimeout(() => {
      if (!closed() && !state.ready) {
        site.stop();
        failed('ERR_TIMED_OUT');
      }
    }, 35000);
    render();
  });
  site.on('did-navigate', (_event, url, status) => {
    if (!isSite(url)) return;
    destination = url;
    if (status >= 400) return failed('HTTP ' + status);
    state.ready = true;
    state.error = '';
    render();
    if (!closed()) site.focus();
  });
  site.on('did-navigate-in-page', (_event, url, main) => {
    if (!main || !isSite(url)) return;
    destination = url;
    render();
  });
  site.on('did-stop-loading', () => {
    clearTimeout(timer);
    state.loading = false;
    render();
  });
  site.on('did-fail-load', (_event, code, name, url, main) => {
    if (main && code !== -3 && isSite(url)) failed(name || 'ERR_FAILED');
  });
  site.on('render-process-gone', () => failed('RENDERER_STOPPED'));
  site.on('context-menu', (_event, params) => {
    const items = [];
    if (params.isEditable && params.editFlags.canCut) items.push({ label: 'Вырезать', click: () => site.cut() });
    if (params.editFlags.canCopy) items.push({ label: 'Копировать', click: () => site.copy() });
    if (params.isEditable) items.push({ label: 'Вставить', click: () => site.paste() });
    if (isSite(params.linkURL)) {
      items.push({ label: 'Копировать ссылку', click: () => clipboard.writeText(params.linkURL) });
    }
    if (items.length) Menu.buildFromTemplate(items).popup({ window: win });
  });
  win.on('app-command', (_event, action) => {
    if (action === 'browser-backward') command('back');
    if (action === 'browser-forward') command('forward');
  });
  win.on('resize', layout);
  win.on('closed', () => {
    disposing = true;
    clearTimeout(timer);
    if (!site.isDestroyed()) site.close();
  });
  win.contentView.addChildView(view);
  view.setVisible(false);
  view.setBackgroundColor('#171725');
  layout();
  await chrome.loadURL(local);
  win.show();
  load(pages.file);
  return { win, site, view };
}

module.exports = { createWindow };
