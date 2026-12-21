const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('cipherDesktop', {
  changeServer: () => ipcRenderer.send('desktop:change-server'),
});
