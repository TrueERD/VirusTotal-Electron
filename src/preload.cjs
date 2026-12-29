'use strict';

const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('desktop', {
  command: (name, value) => ipcRenderer.send('command', name, value),
  onState: fn => ipcRenderer.on('state', (_event, state) => fn(state)),
  onNotice: fn => ipcRenderer.on('notice', (_event, message) => fn(message)),
  onFind: fn => ipcRenderer.on('focus-search', () => fn())
});
