const { app, BrowserWindow, Menu, ipcMain, shell, safeStorage, session, powerSaveBlocker, powerMonitor } = require('electron');
const path = require('path');
const fs = require('fs');
const { createRemoteServer } = require('./remote-server');

// פותח קישור חיצוני (http/https/mailto) בדפדפן ברירת המחדל של המחשב ולא בחלון התוכנה
function isExternalUrl(url) {
  return /^(https?:|mailto:)/i.test(url || '');
}

let mainWindow = null;

/* ----- התאוששות מקריסה או מתקיעה של חלון -----
   אם תהליך הדף קורס (למשל מחוסר זיכרון אחרי ימים של פעילות), טוענים אותו מחדש אחרי 3 שניות.
   אם הדף לא מגיב 60 שניות ברצף, מאלצים טעינה מחדש. */
function watchRenderer(win, onDead) {
  const wc = win.webContents; let hangTimer = null;
  wc.on('render-process-gone', (e, details) => {
    if (details && details.reason === 'clean-exit') return;
    if (onDead) { onDead(); return; }
    setTimeout(() => { try { if (!win.isDestroyed()) wc.reload(); } catch (x) {} }, 3000);
  });
  win.on('unresponsive', () => {
    clearTimeout(hangTimer);
    hangTimer = setTimeout(() => {
      try {
        if (win.isDestroyed()) return;
        if (onDead) { onDead(); return; }
        wc.forcefullyCrashRenderer();      // render-process-gone יטען את הדף מחדש
      } catch (x) {}
    }, 60000);
  });
  win.on('responsive', () => { clearTimeout(hangTimer); hangTimer = null; });
  win.on('closed', () => clearTimeout(hangTimer));
}

/* ----- מניעת פתיחה כפולה -----
   אם התוכנה כבר פתוחה (למשל עלתה אוטומטית ומישהו לחץ עליה שוב), העותק השני נסגר מיד
   והחלון הקיים עולה לקדמת המסך. כך אין שני עותקים שכותבים לאותם נתונים ומתחרים על הפורט. */
const gotSingleLock = app.requestSingleInstanceLock();
if (!gotSingleLock) {
  app.quit();
} else {
  app.on('second-instance', () => {
    const w = mainWindow && !mainWindow.isDestroyed() ? mainWindow : null;
    if (!w) return;
    try { if (w.isMinimized()) { w.__allowMin = false; w.restore(); } w.show(); w.focus(); } catch (e) {}
  });
}

/* ----- נעילת סגירה/מזעור בסיסמה -----
   הסיסמה נבדקת בחלון הלוח (אותה סיסמת אבטחה של ההגדרות). מצב הנעילה נשמר בקובץ כדי שיחול כבר בעלייה. */
let appQuitting = false;
const windowLock = { enabled: false };
function lockPath() { return path.join(app.getPath('userData'), 'window-lock.json'); }
try { windowLock.enabled = !!JSON.parse(fs.readFileSync(lockPath(), 'utf8')).enabled; } catch (e) { /* אין קובץ */ }
ipcMain.handle('lock-set', (event, enabled) => {
  windowLock.enabled = !!enabled;
  try { fs.writeFileSync(lockPath(), JSON.stringify({ enabled: windowLock.enabled }), 'utf8'); } catch (e) {}
  return true;
});
function askUnlock(win, action) {
  if (win.__lockAsking) return;
  const wc = win.webContents;
  if (wc.isLoading() || wc.isCrashed()) { performLockAction(win, action); return; }   // הדף לא זמין: לא נועלים את המשתמש בחוץ
  win.__lockAsking = true;
  try { win.show(); win.focus(); } catch (e) {}
  wc.send('lock-request', action);
  win.__lockTimer = setTimeout(() => { win.__lockAsking = false; }, 120000);
}
// יציאה ממסך מלא אחרי אישור סיסמה (גם מסך מלא רגיל וגם מסך מלא של הדף)
function allowFullscreenExit(win) {
  win.__allowFs = true; win.__wantFs = false;
  setTimeout(() => { win.__allowFs = false; }, 4000);
  try { if (win.isFullScreen()) win.setFullScreen(false); } catch (e) {}
  try { win.webContents.executeJavaScript('document.fullscreenElement && document.exitFullscreen && document.exitFullscreen()', true).catch(() => {}); } catch (e) {}
}
ipcMain.on('lock-allow-fs', (event) => {
  const win = BrowserWindow.fromWebContents(event.sender);
  if (!win) return;
  win.__allowFs = true; win.__wantFs = false;
  setTimeout(() => { win.__allowFs = false; }, 4000);
});
function performLockAction(win, action) {
  clearTimeout(win.__lockTimer); win.__lockAsking = false;
  if (win.isDestroyed()) return;
  if (action === 'close') { win.__allowClose = true; win.close(); }
  else if (action === 'fullscreen') { allowFullscreenExit(win); }
  else { win.__allowMin = true; win.minimize(); }
}
ipcMain.on('lock-result', (event, ok, action) => {
  const win = BrowserWindow.fromWebContents(event.sender);
  if (!win) return;
  if (ok) performLockAction(win, String(action));
  else { clearTimeout(win.__lockTimer); win.__lockAsking = false; }
});

/* ----- חלון תצוגה נסתר (לצפייה מרחוק) -----
   המתפללים מקבלים תמונה של חלון נסתר נפרד שמריץ את הלוח, ולא של החלון הראשי. כך הם תמיד רואים רק
   את המסך הראשי והמסכים המתחלפים, גם כשהגבאי פתח את ממשק הניהול או שהתוכנה במסך מלא.
   החלון נוצר רק כשיש צופה, ונסגר אחרי דקה בלי בקשות. */
let viewWindow = null, viewLatest = null, viewLastReq = 0, viewTimer = null;
function destroyViewWindow() {
  if (viewTimer) { clearInterval(viewTimer); viewTimer = null; }
  if (viewWindow && !viewWindow.isDestroyed()) viewWindow.destroy();
  viewWindow = null; viewLatest = null;
}
function ensureViewWindow() {
  let w = 1280, h = 720;
  if (mainWindow && !mainWindow.isDestroyed()) {
    const [cw, ch] = mainWindow.getContentSize();
    if (cw > 300 && ch > 200) { w = Math.min(cw, 1600); h = Math.round(w * ch / cw); }
  }
  if (viewWindow && !viewWindow.isDestroyed()) {
    const [vw, vh] = viewWindow.getContentSize();
    if (Math.abs(vw - w) > 40 || Math.abs(vh - h) > 40) viewWindow.setContentSize(w, h);
    return;
  }
  viewWindow = new BrowserWindow({
    width: w, height: h, useContentSize: true, show: false, frame: false, skipTaskbar: true,
    webPreferences: { offscreen: true, backgroundThrottling: false, nodeIntegration: false, contextIsolation: true, preload: path.join(__dirname, 'preload.js') }
  });
  viewWindow.webContents.setFrameRate(2);
  // מתעלמים מהציורים בזמן טעינה (גם בטעינה מחדש אחרי שינוי), כדי שמתפללים לא יקבלו מסך לבן:
  // עד שהלוח נטען ונצבע, הצופים ממשיכים לקבל את התמונה האחרונה התקינה
  let viewReady = false, readyTimer = null;
  viewWindow.webContents.on('did-start-loading', () => { viewReady = false; clearTimeout(readyTimer); });
  viewWindow.webContents.on('did-finish-load', () => { clearTimeout(readyTimer); readyTimer = setTimeout(() => { viewReady = true; }, 2500); });
  viewWindow.webContents.on('paint', (event, dirty, image) => { if (viewReady) viewLatest = image; });
  viewWindow.webContents.setWindowOpenHandler(() => ({ action: 'deny' }));
  viewWindow.on('closed', () => { viewWindow = null; viewLatest = null; });
  { const vw = viewWindow; watchRenderer(vw, () => { if (viewWindow === vw) destroyViewWindow(); }); }
  viewWindow.loadFile('index.html', { hash: 'preview' });
}
// החלון הנסתר טוען את ההגדרות פעם אחת, בפתיחה. אחרי כל שינוי (מהמחשב, מהטלפון או מהניהול מרחוק)
// טוענים אותו מחדש, כדי שהצופים יראו את המצב העדכני. כמה שינויים ברצף מאוחדים לטעינה אחת.
let viewRefreshTimer = null, viewRefreshFirst = 0;
function refreshViewWindow() {
  if (!viewWindow || viewWindow.isDestroyed()) return;          // אין צופים כרגע: בפתיחה הבאה ייטען מצב עדכני
  const now = Date.now();
  if (!viewRefreshFirst) viewRefreshFirst = now;
  clearTimeout(viewRefreshTimer);
  // מחכים 2 שניות של שקט, אבל לא יותר מ-10 שניות מהשינוי הראשון (גם בעריכה רצופה)
  const wait = Math.max(0, Math.min(2000, viewRefreshFirst + 10000 - now));
  viewRefreshTimer = setTimeout(() => {
    viewRefreshFirst = 0;
    try { if (viewWindow && !viewWindow.isDestroyed()) viewWindow.webContents.reload(); } catch (e) {}
  }, wait);
}
ipcMain.on('view-refresh', () => refreshViewWindow());

function getViewImage() {
  viewLastReq = Date.now();
  ensureViewWindow();
  if (!viewTimer) viewTimer = setInterval(() => { if (Date.now() - viewLastReq > 60000) destroyViewWindow(); }, 15000);
  return viewLatest;
}

function createWindow(opts) {
  opts = opts || {};
  const win = new BrowserWindow({
    width: 1600,
    height: 900,
    autoHideMenuBar: true,
    icon: path.join(__dirname, 'build', 'icon.ico'),
    webPreferences: {
      nodeIntegration: false,
      contextIsolation: true,
      preload: path.join(__dirname, 'preload.js')
    }
  });

  if (!opts.admin) {
    win.on('close', (e) => {
      flushStorage();
      if (!windowLock.enabled || win.__allowClose || appQuitting) return;
      e.preventDefault();
      askUnlock(win, 'close');
    });
    win.on('minimize', () => {
      if (win.__allowMin) { win.__allowMin = false; return; }
      if (!windowLock.enabled || appQuitting) return;
      setImmediate(() => { try { win.restore(); win.focus(); } catch (e) {} askUnlock(win, 'minimize'); });
    });
    // יציאה ממסך מלא שלא אושרה בסיסמה (למשל דרך תפריט המערכת): חוזרים למסך מלא ומבקשים סיסמה
    const wc = win.webContents;
    win.on('enter-full-screen', () => { win.__wantFs = true; });
    wc.on('enter-html-full-screen', () => { win.__htmlFs = true; win.__wantFs = true; });
    wc.on('did-start-loading', () => { win.__navigating = true; });
    wc.on('did-stop-loading', () => {
      setTimeout(() => { win.__navigating = false; }, 1500);
      // אחרי רענון הדף (למשל עדכון מרחוק) חוזרים למסך מלא, כשהנעילה פעילה
      if (windowLock.enabled && win.__wantFs && !win.isFullScreen()) {
        setTimeout(() => { try { wc.executeJavaScript('!document.fullscreenElement && document.documentElement.requestFullscreen && document.documentElement.requestFullscreen().catch(function(){})', true); } catch (e) {} }, 1500);
      }
    });
    const onLeaveFs = (kind) => {
      if (kind === 'html') win.__htmlFs = false;
      if (!windowLock.enabled || win.__allowFs || appQuitting || win.isDestroyed() || win.__navigating || wc.isLoading()) return;
      try {
        if (kind === 'native') win.setFullScreen(true);
        else wc.executeJavaScript('!document.fullscreenElement && document.documentElement.requestFullscreen().catch(function(){})', true);
      } catch (e) {}
      askUnlock(win, 'fullscreen');
    };
    win.on('leave-full-screen', () => onLeaveFs('native'));
    wc.on('leave-html-full-screen', () => onLeaveFs('html'));
    // כיבוי המחשב: לא חוסמים (אחרת Windows יציג שהתוכנה מעכבת את הכיבוי)
    ['query-session-end', 'session-end'].forEach(ev => { try { win.on(ev, () => { appQuitting = true; flushStorage(); }); } catch (e) {} });
  }
  if (!opts.admin) { mainWindow = win; win.on('closed', () => { if (mainWindow === win) mainWindow = null; destroyViewWindow(); }); }
  watchRenderer(win);
  Menu.setApplicationMenu(null);
  // חלון ניהול נוסף נפתח ישירות על ממשק הניהול (hash = admin)
  win.loadFile('index.html', opts.admin ? { hash: 'admin' } : undefined);

  // כל קישור חיצוני (למשל באודות המערכת) נפתח בדפדפן החיצוני, והחלון עצמו לא מנווט
  win.webContents.setWindowOpenHandler(({ url }) => {
    if (isExternalUrl(url)) shell.openExternal(url);
    return { action: 'deny' };
  });
  win.webContents.on('will-navigate', (event, url) => {
    if (isExternalUrl(url)) {
      event.preventDefault();
      shell.openExternal(url);
    }
  });

  // F11 to toggle fullscreen, Esc to exit
  win.webContents.on('before-input-event', (event, input) => {
    // נעילת יציאה ממסך מלא (F11 / Esc) כשהנעילה בסיסמה פעילה
    if (!opts.admin && windowLock.enabled && !win.__allowFs && (win.isFullScreen() || win.__htmlFs) && input.type === 'keyDown' && (input.key === 'F11' || input.key === 'Escape')) {
      event.preventDefault();
      if (input.key === 'Escape') {
        if (input.isAutoRepeat) return;
        // Esc סוגר קודם חלון פתוח (הודעה, עריכה וכו'). רק כשאין חלון פתוח מבקשים סיסמה ליציאה ממסך מלא.
        win.webContents.executeJavaScript('window.__escPressed ? window.__escPressed() : false', true)
          .then(handled => { if (!handled) askUnlock(win, 'fullscreen'); })
          .catch(() => askUnlock(win, 'fullscreen'));
        return;
      }
      askUnlock(win, 'fullscreen');
      return;
    }
    // מגיבים רק ללחיצה (לא לשחרור המקש ולא ללחיצה ארוכה שחוזרת), אחרת F11 מתחלף פעמיים
    if (input.type !== 'keyDown' || input.isAutoRepeat) return;
    if (input.key === 'F11') {
      event.preventDefault();
      win.setFullScreen(!win.isFullScreen());
      return;
    }
    if (input.key === 'Escape' && (win.isFullScreen() || win.__htmlFs)) {
      // Esc סוגר קודם חלון פתוח (הודעה, סיסמה, עריכה על המסך וכו'). רק כשאין חלון פתוח הוא יוצא ממסך מלא.
      event.preventDefault();
      const exitFs = () => {
        try { if (win.isFullScreen()) win.setFullScreen(false); } catch (e) {}
        try { win.webContents.executeJavaScript('document.fullscreenElement && document.exitFullscreen && document.exitFullscreen()', true).catch(() => {}); } catch (e) {}
      };
      win.webContents.executeJavaScript('window.__escPressed ? window.__escPressed() : false', true)
        .then(handled => { if (!handled) exitFs(); })
        .catch(exitFs);
    }
  });
  return win;
}

// הפעלה אוטומטית עם הדלקת המחשב: משתמש ב-API הטבעי של Electron, שמוסיף/מסיר את התוכנה
// מרשימת ה"הפעלה עם המערכת" של מערכת ההפעלה (ברג'יסטרי ב-Windows). כיוון שזהו קובץ
// portable (בלי תוכנת התקנה), ההפניה היא לנתיב ה-exe הנוכחי - אם הוא יועתק למיקום אחר,
// יש להפעיל את ההגדרה מחדש מתוך התוכנה.
// בקובץ הפעלה יחיד (portable) התוכנה רצה מתיקייה זמנית שנמחקת בסגירה, ולכן process.execPath
// מצביע על קובץ שלא יהיה קיים בהפעלה הבאה. הנתיב האמיתי של קובץ ה-EXE נמצא ב-PORTABLE_EXECUTABLE_FILE.
function launchExePath() {
  const p = process.env.PORTABLE_EXECUTABLE_FILE;
  return (p && fs.existsSync(p)) ? p : process.execPath;
}
ipcMain.handle('get-auto-launch', () => {
  return app.getLoginItemSettings({ path: launchExePath() }).openAtLogin;
});

ipcMain.handle('set-auto-launch', (event, enabled) => {
  const exe = launchExePath();
  // מנקים רישום ישן שהצביע על התיקייה הזמנית (מגרסאות קודמות)
  if (exe !== process.execPath) { try { app.setLoginItemSettings({ openAtLogin: false, path: process.execPath }); } catch (e) {} }
  app.setLoginItemSettings({
    openAtLogin: !!enabled,
    path: exe
  });
  return app.getLoginItemSettings({ path: exe }).openAtLogin;
});


/* ===================== חיבור לימות המשיח (call2all) =====================
   הסיסמה והטוקן נשמרים רק כאן (תהליך ראשי), מוצפנים במנגנון ההצפנה של מערכת ההפעלה
   (safeStorage / DPAPI ב-Windows), ולא נכתבים ל-localStorage ולא לקובצי הגיבוי של ההגדרות. */
const YM_BASE = 'https://www.call2all.co.il/ym/api/';
function ymConfigPath() { return path.join(app.getPath('userData'), 'ym-config.json'); }
function ymEnc(v) {
  if (!v) return '';
  if (safeStorage.isEncryptionAvailable()) return 'enc:' + safeStorage.encryptString(v).toString('base64');
  return 'b64:' + Buffer.from(v, 'utf8').toString('base64');
}
function ymDec(v) {
  if (!v) return '';
  try {
    if (v.startsWith('enc:')) return safeStorage.decryptString(Buffer.from(v.slice(4), 'base64'));
    if (v.startsWith('b64:')) return Buffer.from(v.slice(4), 'base64').toString('utf8');
  } catch (e) { /* פגום - מתעלמים */ }
  return '';
}
function ymReadConfig() {
  try {
    const raw = JSON.parse(fs.readFileSync(ymConfigPath(), 'utf8'));
    return { system: raw.system || '', password: ymDec(raw.password), token: ymDec(raw.token) };
  } catch (e) { return { system: '', password: '', token: '' }; }
}
function ymWriteConfig(c) {
  fs.writeFileSync(ymConfigPath(), JSON.stringify({ system: c.system || '', password: ymEnc(c.password), token: ymEnc(c.token) }), 'utf8');
}
// עם טוקן גישה (נדרש כשיש אימות דו-שלבי) משתמשים בו; אחרת: מספר מערכת:סיסמה
function ymAuthToken(c) {
  if (c.token) return c.token;
  if (c.system && c.password) return c.system + ':' + c.password;
  return '';
}

ipcMain.handle('ym-get-config', () => {
  const c = ymReadConfig();
  return { system: c.system, hasPassword: !!c.password, hasToken: !!c.token, encrypted: safeStorage.isEncryptionAvailable() };
});
// שדות סיסמה/טוקן ריקים = להשאיר את הקיימים; clear=true מוחק הכול
ipcMain.handle('ym-set-config', (event, data) => {
  data = data || {};
  if (data.clear) { try { fs.unlinkSync(ymConfigPath()); } catch (e) {} return true; }
  const cur = ymReadConfig();
  ymWriteConfig({
    system: String(data.system !== undefined ? data.system : cur.system).trim(),
    password: data.password ? String(data.password) : cur.password,
    token: data.token ? String(data.token) : cur.token
  });
  return true;
});

async function ymFetchJson(url, init) {
  const res = await fetch(url, Object.assign({ signal: AbortSignal.timeout(25000) }, init || {}));
  const text = await res.text();
  try { return JSON.parse(text); } catch (e) { return { responseStatus: 'ERROR', message: 'תגובה לא צפויה מהשרת (' + res.status + ')' }; }
}

// פעולת API רגילה (GET). params: אובייקט פשוט
ipcMain.handle('ym-call', async (event, req) => {
  try {
    const c = ymReadConfig();
    const token = ymAuthToken(c);
    if (!token) return { ok: false, message: 'לא הוזנו פרטי התחברות' };
    const qs = new URLSearchParams(Object.assign({ token }, (req && req.params) || {}));
    const data = await ymFetchJson(YM_BASE + encodeURIComponent(req.action) + '?' + qs.toString());
    return { ok: data && data.responseStatus === 'OK', data, message: data && (data.message || data.responseStatus) };
  } catch (e) { return { ok: false, message: 'שגיאת רשת: ' + (e && e.message ? e.message : e) }; }
});

// העלאת קובץ טקסט (ext.ini / .tts) באמצעות UploadFile (POST multipart) לנתיב כמו "ivr2:/7/1/ext.ini"
ipcMain.handle('ym-upload-text', async (event, req) => {
  try {
    const c = ymReadConfig();
    const token = ymAuthToken(c);
    if (!token) return { ok: false, message: 'לא הוזנו פרטי התחברות' };
    const form = new FormData();
    form.append('token', token);
    form.append('path', req.path);
    form.append('convertAudio', '0');
    form.append('file', new Blob([String(req.text || '')], { type: 'text/plain; charset=utf-8' }), String(req.path).split('/').pop());
    const data = await ymFetchJson(YM_BASE + 'UploadFile', { method: 'POST', body: form });
    return { ok: data && data.responseStatus === 'OK', data, message: data && (data.message || data.responseStatus) };
  } catch (e) { return { ok: false, message: 'שגיאת רשת: ' + (e && e.message ? e.message : e) }; }
});


/* ===================== סיסמת הניהול המקומית וקוד שחזור =====================
   בדיקת הסיסמה נעשית בחלון הלוח מול גיבוב (hash) בלבד. כאן נשמר רק עותק מוצפן (DPAPI) של הסיסמה,
   כדי שאפשר יהיה להציג אותה בכפתור "הצג" במחשב הלוח. קוד השחזור נוצר פעם אחת בכל התקנה,
   עובד פעם אחת בלבד (אחרי שימוש נוצר קוד חדש), ונשמר כגיבוב + עותק מוצפן להצגה. */
const crypto = require('crypto');
function secPath() { return path.join(app.getPath('userData'), 'local-security.json'); }
ipcMain.handle('sec-store', (event, pw) => {
  try {
    if (!pw) { try { fs.unlinkSync(secPath()); } catch (e) {} return true; }
    fs.writeFileSync(secPath(), JSON.stringify({ pw: ymEnc(String(pw)) }), 'utf8'); return true;
  } catch (e) { return false; }
});
ipcMain.handle('sec-reveal', () => { try { return ymDec(JSON.parse(fs.readFileSync(secPath(), 'utf8')).pw); } catch (e) { return ''; } });

/* ----- שאלות אבטחה לשחזור סיסמה -----
   המשתמש מגדיר עד שלוש שאלות ותשובות. התשובות נשמרות כגיבוב (scrypt) בלבד.
   ענה נכון על כולן: מוצגת סיסמת המערכת (העותק המוצפן שנשמר לתצוגה). 5 טעויות: נעילה ל-5 דקות. */
function qaPath() { return path.join(app.getPath('userData'), 'security-qa.json'); }
function normAns(a) { return String(a || '').trim().toLowerCase().replace(/[\s"'`\u05f3\u05f4.,;:!?\-_]/g, ''); }
function readQa() { try { const j = JSON.parse(fs.readFileSync(qaPath(), 'utf8')); return Array.isArray(j.items) ? j.items : []; } catch (e) { return []; } }
const qaFail = { count: 0, until: 0 };
ipcMain.handle('qa-get', () => readQa().map(x => x.q));
ipcMain.handle('qa-set', (event, items) => {
  try {
    if (!Array.isArray(items)) return { ok: false };
    const old = readQa(), out = [];
    for (const it of items.slice(0, 3)) {
      const q = String((it && it.q) || '').trim().slice(0, 200);
      if (!q) continue;
      if (it.a === null || it.a === undefined) { const o = old.find(x => x.q === q); if (!o) return { ok: false, message: 'חסרה תשובה לשאלה' }; out.push(o); continue; }
      const n = normAns(it.a);
      if (!n) return { ok: false, message: 'חסרה תשובה לשאלה' };
      const salt = crypto.randomBytes(16).toString('hex');
      out.push({ q, salt, hash: crypto.scryptSync(n, salt, 64).toString('hex') });
    }
    if (!out.length) { try { fs.unlinkSync(qaPath()); } catch (e) {} return { ok: true, count: 0 }; }
    fs.writeFileSync(qaPath(), JSON.stringify({ items: out }), 'utf8');
    return { ok: true, count: out.length };
  } catch (e) { return { ok: false }; }
});
ipcMain.handle('qa-verify', (event, answers) => {
  try {
    if (qaFail.until > Date.now()) return { ok: false, locked: true };
    const items = readQa();
    if (!items.length) return { ok: false, none: true };
    if (!Array.isArray(answers) || answers.length !== items.length) return { ok: false };
    const results = items.map((it, i) => {
      const x = crypto.scryptSync(normAns(answers[i]), it.salt, 64), y = Buffer.from(it.hash, 'hex');
      return x.length === y.length && crypto.timingSafeEqual(x, y);
    });
    if (results.every(Boolean)) {
      qaFail.count = 0;
      let pw = ''; try { pw = ymDec(JSON.parse(fs.readFileSync(secPath(), 'utf8')).pw); } catch (e) {}
      return { ok: true, password: pw };
    }
    qaFail.count++; if (qaFail.count >= 5) { qaFail.count = 0; qaFail.until = Date.now() + 5 * 60 * 1000; }
    return { ok: false };
  } catch (e) { return { ok: false }; }
});

/* ===================== גישה מרחוק (צפייה וניהול) ===================== */
/* ===================== שיקוף מדיה מהניהול מרחוק לדיסק =====================
   תמונות וקבצים שהועלו דרך הניהול מרחוק נשמרים גם כקבצים בתיקיית הנתונים של התוכנה (remote-media),
   וטעונים מחדש בכל הפעלה, כך שלא ייעלמו. כתיבה מקומית באותו מפתח מעדכנת את הקובץ (מושהה כדי לא לדרוס). */
const mediaLastRemote = new Map();
const mediaPending = new Map();
function mediaDir() { const d = path.join(app.getPath('userData'), 'remote-media'); try { fs.mkdirSync(d, { recursive: true }); } catch (e) {} return d; }
function mediaFile(key) { return path.join(mediaDir(), encodeURIComponent(String(key)).replace(/%/g, '_') + '.json'); }
function mediaSet(key, value, fromRemote) {
  try {
    const file = mediaFile(key);
    if (fromRemote) mediaLastRemote.set(key, Date.now());
    else if (Date.now() - (mediaLastRemote.get(key) || 0) < 20000) return false;   // מיד אחרי כתיבה מרחוק: לא דורסים
    if (value === null || value === undefined || value === '' || (Array.isArray(value) && !value.length)) { try { fs.unlinkSync(file); } catch (e) {} return true; }
    // כתיבה אטומית (קובץ זמני ואז שינוי שם), כדי שכיבוי פתאומי לא ישאיר קובץ חצוי
    const tmp = file + '.tmp';
    fs.writeFileSync(tmp, JSON.stringify({ key, value }), 'utf8');
    fs.renameSync(tmp, file);
    return true;
  } catch (e) { return false; }
}
function mediaClear() { try { fs.rmSync(path.join(app.getPath('userData'), 'remote-media'), { recursive: true, force: true }); } catch (e) {} }
ipcMain.handle('media-mirror-read', () => {
  const out = [];
  try {
    fs.readdirSync(mediaDir()).forEach(f => {
      if (!f.endsWith('.json')) return;
      try { const j = JSON.parse(fs.readFileSync(path.join(mediaDir(), f), 'utf8')); if (j && typeof j.key === 'string') out.push(j); } catch (e) { /* פגום */ }
    });
  } catch (e) {}
  return out;
});
ipcMain.handle('media-mirror-sync', (event, key, value) => mediaSet(String(key), value, false));
// כתיבה סינכרונית אחרונה בזמן סגירת העמוד (כדי לא לאבד שינוי שעוד לא נשמר)
ipcMain.on('media-mirror-sync-now', (event, key, value) => { event.returnValue = mediaSet(String(key), value, false); });
// שמירה ראשונית של מדיה שכבר קיימת בלוח ועדיין אין לה עותק בדיסק
ipcMain.handle('media-mirror-ensure', (event, key, value) => { try { if (fs.existsSync(mediaFile(String(key)))) return false; return mediaSet(String(key), value, false); } catch (e) { return false; } });
// כתיבה מיידית של מאגרי הנתונים של הדפדפן הפנימי (localStorage / IndexedDB) לדיסק
function flushStorage() { try { session.defaultSession.flushStorageData(); } catch (e) {} }
ipcMain.handle('flush-storage', () => { flushStorage(); return true; });
setInterval(flushStorage, 15000);

const remote = createRemoteServer({
  mirrorSet: mediaSet,
  mirrorClear: mediaClear,
  appDir: __dirname,
  userDataDir: app.getPath('userData'),
  getMainWindow: () => mainWindow,
  getViewImage: () => getViewImage(),
  onChanged: () => refreshViewWindow(),
  encrypt: (v) => ymEnc(v),
  decrypt: (v) => ymDec(v),
  onState: (st) => { if (mainWindow && !mainWindow.isDestroyed()) mainWindow.webContents.send('remote-state', st); }
});
ipcMain.handle('remote-get', () => remote.getState());
ipcMain.handle('remote-ensure', () => { remote.ensure().catch(() => {}); return true; });
ipcMain.handle('remote-set', (event, data) => remote.setConfig(data));
ipcMain.handle('remote-reveal-password', () => remote.getAdminPassword());
ipcMain.handle('remote-qr', (event, text) => remote.qr(text));

// גיבוי מלא: הגדרות הקו הטלפוני (ימות המשיח) והניהול מרחוק. סיסמאות נכללות רק אם התבקש במפורש
ipcMain.handle('config-export', (event, includeSecrets) => {
  const y = ymReadConfig();
  const ym = { system: y.system || '' };
  if (includeSecrets) { if (y.password) ym.password = y.password; if (y.token) ym.token = y.token; }
  let localPw = '';
  if (includeSecrets) { try { localPw = ymDec(JSON.parse(fs.readFileSync(secPath(), 'utf8')).pw); } catch (e) {} }
  return { ym, remote: remote.exportConfig(!!includeSecrets), localPassword: localPw || undefined };
});
ipcMain.handle('config-import', async (event, data) => {
  data = data || {};
  try {
    if (data.ym && typeof data.ym === 'object') {
      const cur = ymReadConfig();
      ymWriteConfig({ system: String(data.ym.system !== undefined ? data.ym.system : cur.system).trim(), password: data.ym.password ? String(data.ym.password) : cur.password, token: data.ym.token ? String(data.ym.token) : cur.token });
    }
    if (data.remote && typeof data.remote === 'object') await remote.importConfig(data.remote);
    return true;
  } catch (e) { return false; }
});
// איפוס כללי: מוחק גם את הגדרות הקו הטלפוני והניהול מרחוק ואת המדיה ששוקפה לדיסק
ipcMain.handle('config-reset', async () => {
  try { fs.unlinkSync(ymConfigPath()); } catch (e) {}
  try { fs.unlinkSync(secPath()); } catch (e) {}
  mediaClear();
  try { await remote.resetConfig(); } catch (e) {}
  return true;
});

// פתיחת חלון נוסף של התוכנה, ישירות בממשק הניהול, כך שאפשר לנהל בחלון אחד ולראות את התוצאה בחלון השני
ipcMain.handle('open-admin-window', () => {
  createWindow({ admin: true });
  return true;
});

// פתיחת קישור בדפדפן החיצוני (מגיע מהממשק, רק לכתובות http/https)
ipcMain.handle('open-external', (event, url) => {
  if (isExternalUrl(url)) { shell.openExternal(url); return true; }
  return false;
});

app.whenReady().then(() => {
  if (!gotSingleLock) return;
  // מונעים מ-Windows להרדים את המחשב כל עוד הלוח פתוח (אחרת המנהרה והגישה מרחוק מתנתקות)
  try { powerSaveBlocker.start('prevent-app-suspension'); } catch (e) {}
  createWindow();
  remote.init().catch(() => {});
  // אחרי יקיצה מהשינה או פתיחת נעילה, וכשהחלון סיים להיטען: מוודאים שהגישה מרחוק באמת עובדת
  const ens = () => { [3000, 15000].forEach(t => setTimeout(() => { remote.ensure().catch(() => {}); }, t)); };
  try { powerMonitor.on('resume', ens); powerMonitor.on('unlock-screen', ens); } catch (e) {}
  if (mainWindow) mainWindow.webContents.on('did-finish-load', () => { setTimeout(() => { remote.ensure().catch(() => {}); }, 1500); });
  app.on('activate', () => {
    if (BrowserWindow.getAllWindows().length === 0) createWindow();
  });
});

app.on('before-quit', () => { appQuitting = true; flushStorage(); destroyViewWindow(); remote.shutdown().catch(() => {}); });

app.on('window-all-closed', () => {
  if (process.platform !== 'darwin') app.quit();
});
