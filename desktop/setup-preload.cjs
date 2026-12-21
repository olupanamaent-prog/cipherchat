const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('cipherSetup', {
  getInfo: () => ipcRenderer.invoke('setup:get'),
  save: (url) => ipcRenderer.invoke('setup:save', url),
});
