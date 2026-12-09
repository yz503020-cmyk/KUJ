const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('electronAPI', {
  getAutoLaunch: () => ipcRenderer.invoke('get-auto-launch'),
  setAutoLaunch: (enabled) => ipcRenderer.invoke('set-auto-launch', !!enabled),
  openAdminWindow: () => ipcRenderer.invoke('open-admin-window'),
  ymGetConfig: () => ipcRenderer.invoke('ym-get-config'),
  ymSetConfig: (data) => ipcRenderer.invoke('ym-set-config', data),
  ymCall: (req) => ipcRenderer.invoke('ym-call', req),
  ymUploadText: (req) => ipcRenderer.invoke('ym-upload-text', req),
  remoteGet: () => ipcRenderer.invoke('remote-get'),
  remoteEnsure: () => ipcRenderer.invoke('remote-ensure'),
  remoteSet: (data) => ipcRenderer.invoke('remote-set', data),
  remoteRevealPassword: () => ipcRenderer.invoke('remote-reveal-password'),
  remoteQr: (text) => ipcRenderer.invoke('remote-qr', String(text || '')),
  onRemoteState: (cb) => ipcRenderer.on('remote-state', (e, st) => cb(st)),
  mediaMirrorRead: () => ipcRenderer.invoke('media-mirror-read'),
  mediaMirrorSync: (key, value) => ipcRenderer.invoke('media-mirror-sync', String(key), value === undefined ? null : value),
  configExport: (includeSecrets) => ipcRenderer.invoke('config-export', !!includeSecrets),
  configImport: (data) => ipcRenderer.invoke('config-import', data),
  configReset: () => ipcRenderer.invoke('config-reset'),
  mediaMirrorEnsure: (key, value) => ipcRenderer.invoke('media-mirror-ensure', String(key), value === undefined ? null : value),
  mediaMirrorSyncNow: (key, value) => ipcRenderer.sendSync('media-mirror-sync-now', String(key), value === undefined ? null : value),
  flushStorage: () => ipcRenderer.invoke('flush-storage'),
  lockAllowFs: () => ipcRenderer.send('lock-allow-fs'),
  lockSet: (enabled) => ipcRenderer.invoke('lock-set', !!enabled),
  onLockRequest: (cb) => ipcRenderer.on('lock-request', (e, action) => cb(action)),
  lockResult: (ok, action) => ipcRenderer.send('lock-result', !!ok, String(action)),
  openExternal: (url) => ipcRenderer.invoke('open-external', String(url || '')),
  // סיסמת הניהול המקומית: עותק מוצפן (להצגה בלבד) נשמר בתהליך הראשי
  secStore: (pw) => ipcRenderer.invoke('sec-store', pw == null ? '' : String(pw)),
  secReveal: () => ipcRenderer.invoke('sec-reveal'),
  // שאלות אבטחה לשחזור סיסמה
  qaGet: () => ipcRenderer.invoke('qa-get'),
  qaSet: (items) => ipcRenderer.invoke('qa-set', items),
  qaVerify: (answers) => ipcRenderer.invoke('qa-verify', answers),
  // שינוי בהגדרות: מעדכן את התמונה שהצופים מרחוק מקבלים
  viewRefresh: () => ipcRenderer.send('view-refresh')
});
