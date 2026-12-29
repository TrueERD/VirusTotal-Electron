'use strict';

const { execFile } = require('node:child_process');
const { readFile } = require('node:fs/promises');
const path = require('node:path');
const { promisify } = require('node:util');

async function appPath(action, name = '', exe = process.execPath) {
  const command = await readFile(path.join(__dirname, 'app-paths.ps1'), 'utf8');
  const powershell = path.join(process.env.SystemRoot, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
  const { stdout } = await promisify(execFile)(powershell,
    ['-NoLogo', '-NoProfile', '-NonInteractive', '-Command', command], {
      windowsHide: true, timeout: 15000,
      env: { ...process.env, VT_DESKTOP_ACTION: action, VT_DESKTOP_NAME: name, VT_DESKTOP_PATH: exe }
    });
  const [status, alias] = stdout.trim().split(' ');
  if (status === 'unavailable') throw new Error('No alias available');
  if (!['vt', 'virustotal', 'vt-desktop'].includes(alias)) throw new Error('Unknown alias');
  return { status, alias };
}

// Invoked exclusively by a native menu item. There is no registration IPC.
async function configureRun(win, dialog) {
  const title = 'Запуск через Win+R';
  try {
    const { status, alias } = await appPath('inspect');
    const enabled = status === 'enabled';
    const { response } = await dialog.showMessageBox(win, {
      title, type: 'question', buttons: ['Отмена', enabled ? 'Отключить' : 'Включить'],
      defaultId: 0, cancelId: 0,
      message: (enabled ? 'Отключить' : 'Включить') + ' команду «' + alias + '»?',
      detail: enabled
        ? 'Приложение останется на компьютере. Удалится только команда для этой копии.'
        : 'Команда будет доступна только тебе. Перед переносом приложения отключи её.\n\n' + process.execPath
    });
    if (response !== 1 || win.isDestroyed()) return;
    const result = await appPath(enabled ? 'disable' : 'enable', alias);
    if (result.status !== (enabled ? 'disabled' : 'enabled') || result.alias !== alias) {
      throw new Error('Unexpected registration state');
    }
    await dialog.showMessageBox(win, {
      title, type: 'info',
      message: enabled ? 'Команда отключена' : 'Нажми Win+R, введи ' + alias + ' и нажми Enter.'
    });
  } catch {
    if (!win.isDestroyed()) await dialog.showMessageBox(win, {
      title, type: 'error', message: 'Не удалось настроить команду',
      detail: 'Возможно, имена заняты или Windows запрещает изменение настроек. Приложение можно запустить через EXE.'
    });
  }
}

module.exports = { appPath, configureRun };
