/* ===================== גישה מרחוק: צפייה וניהול =====================
   שרת HTTP קטן שרץ במחשב של בית הכנסת (אין צורך בשרת חיצוני או בתשלום).
   - /view            צפייה במסך בזמן אמת, ללא סיסמה (תמונה מתרעננת של חלון הלוח)
   - /admin           ממשק הניהול המלא, מוגן בסיסמה (העתק של התוכנה שכותב את השינויים אל הלוח)
   גישה מחוץ לרשת המקומית: אפשרות להפעיל מנהרת Cloudflare (חינמית) או להזין כתובת ציבורית משלכם. */
const http = require('http');
const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const zlib = require('zlib');
const { spawn, execFile } = require('child_process');
const QRCode = require('qrcode');

const DEFAULTS = { shulName: '', viewEnabled: false, adminEnabled: false, port: 8787, publicUrl: '', tunnelEnabled: false, tunnelTokenEnc: '', adminSalt: '', adminHash: '', adminPwEnc: '' };
const MIME = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.png': 'image/png', '.jpg': 'image/jpeg', '.jpeg': 'image/jpeg', '.svg': 'image/svg+xml', '.woff': 'font/woff', '.woff2': 'font/woff2', '.ttf': 'font/ttf', '.otf': 'font/otf', '.json': 'application/json', '.ico': 'image/x-icon', '.mp3': 'audio/mpeg', '.wav': 'audio/wav' };

function createRemoteServer(opts) {
  const { appDir, userDataDir, getMainWindow, getViewImage, onState, encrypt, decrypt, mirrorSet, mirrorClear, onChanged } = opts;
  const changed = () => { try { onChanged && onChanged(); } catch (e) { /* לא קריטי */ } };
  const cfgPath = path.join(userDataDir, 'remote-config.json');
  let cfg = Object.assign({}, DEFAULTS);
  let server = null, serverError = '', listeningPort = 0;
  const sessions = new Map();           // token -> expiry
  const failures = new Map();           // ip -> { count, until }
  let lastFrame = null, lastFrameAt = 0, framePromise = null;
  let reloadTimer = null;
  const tunnel = { proc: null, status: 'off', url: '', message: '', gen: 0, retryTimer: null, retryCount: 0, conns: new Set(), noConnChecks: 0, buf: '' };

  /* ---------- הגדרות ---------- */
  function load() { try { cfg = Object.assign({}, DEFAULTS, JSON.parse(fs.readFileSync(cfgPath, 'utf8'))); } catch (e) { cfg = Object.assign({}, DEFAULTS); } }
  function save() { try { fs.writeFileSync(cfgPath, JSON.stringify(cfg), 'utf8'); } catch (e) { /* לא קריטי */ } }
  function hashPassword(pw, salt) { return crypto.scryptSync(String(pw), salt, 64).toString('hex'); }
  function checkPassword(pw) {
    if (!cfg.adminHash || !cfg.adminSalt) return false;
    const a = Buffer.from(hashPassword(pw, cfg.adminSalt), 'hex'), b = Buffer.from(cfg.adminHash, 'hex');
    return a.length === b.length && crypto.timingSafeEqual(a, b);
  }

  function lanIps() {
    const out = [];
    const nets = os.networkInterfaces();
    Object.keys(nets).forEach(name => (nets[name] || []).forEach(n => {
      if (n.family === 'IPv4' && !n.internal && !/^169\.254\./.test(n.address)) out.push(n.address);
    }));
    out.sort((a, b) => (/^(192\.168|10\.|172\.(1[6-9]|2\d|3[01]))/.test(a) ? 0 : 1) - (/^(192\.168|10\.|172\.(1[6-9]|2\d|3[01]))/.test(b) ? 0 : 1));
    return out;
  }

  function baseUrls() {
    const urls = [];
    const pub = (cfg.publicUrl || '').trim().replace(/\/+$/, '');
    if (pub) urls.push({ kind: 'public', base: pub });
    if (tunnel.url) urls.push({ kind: 'tunnel', base: tunnel.url });
    lanIps().forEach(ip => urls.push({ kind: 'lan', base: `http://${ip}:${listeningPort || cfg.port}` }));
    return urls;
  }

  function getState() {
    const urls = baseUrls();
    const best = urls[0] || null;
    return {
      viewEnabled: !!cfg.viewEnabled, adminEnabled: !!cfg.adminEnabled, port: cfg.port, publicUrl: cfg.publicUrl || '', shulName: cfg.shulName || '',
      tunnelEnabled: !!cfg.tunnelEnabled, hasAdminPassword: !!cfg.adminHash,
      running: !!server && !serverError, error: serverError,
      tunnel: { status: tunnel.status, url: tunnel.url, message: tunnel.message },
      lanUrls: lanIps().map(ip => `http://${ip}:${listeningPort || cfg.port}`),
      viewUrl: best && cfg.viewEnabled ? best.base + '/app/?r=view' : '',
      adminUrl: best && cfg.adminEnabled ? best.base + '/app/?r=admin' : '',
      screenUrl: best && cfg.viewEnabled ? best.base + '/view' : '',
      adminFullUrl: best && cfg.adminEnabled ? best.base + '/admin' : '',
      // הכתובת ברשת המקומית שמוצגת מתחת לברקוד: אותו יעד שהברקוד פותח (האפליקציה), רק בכתובת המקומית
      viewUrlLan: lanIps().length && cfg.viewEnabled ? `http://${lanIps()[0]}:${listeningPort || cfg.port}/app/?r=view` : '',
      adminUrlLan: lanIps().length && cfg.adminEnabled ? `http://${lanIps()[0]}:${listeningPort || cfg.port}/app/?r=admin` : '',
      hasTunnelToken: !!cfg.tunnelTokenEnc
    };
  }
  function notify() { try { onState && onState(getState()); } catch (e) { /* ignore */ } }

  /* ---------- עזרים ---------- */
  function clientIp(req) { return (req.headers['cf-connecting-ip'] || req.headers['x-forwarded-for'] || req.socket.remoteAddress || '').toString().split(',')[0].trim(); }
  function parseCookies(req) {
    const out = {};
    (req.headers.cookie || '').split(';').forEach(p => { const i = p.indexOf('='); if (i > 0) out[p.slice(0, i).trim()] = decodeURIComponent(p.slice(i + 1).trim()); });
    return out;
  }
  function isAuthed(req) {
    const tok = parseCookies(req).luach_admin;
    if (!tok) return false;
    const exp = sessions.get(tok);
    if (!exp || exp < Date.now()) { sessions.delete(tok); return false; }
    return true;
  }
  function send(res, code, body, headers) {
    res.writeHead(code, Object.assign({ 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff' }, headers || {}));
    res.end(body);
  }
  // דחיסת gzip לדפים גדולים (ממשק הניהול המלא נטען הרבה יותר מהר)
  function sendZ(req, res, code, body, headers) {
    const buf = Buffer.isBuffer(body) ? body : Buffer.from(String(body), 'utf8');
    const ae = String((req && req.headers && req.headers['accept-encoding']) || '');
    if (buf.length > 1024 && /\bgzip\b/.test(ae)) {
      try { return send(res, code, zlib.gzipSync(buf, { level: 6 }), Object.assign({ 'Content-Encoding': 'gzip', 'Vary': 'Accept-Encoding' }, headers || {})); } catch (e) { /* ממשיכים בלי דחיסה */ }
    }
    return send(res, code, buf, headers);
  }
  function readBody(req, limit) {
    return new Promise((resolve, reject) => {
      const chunks = []; let size = 0;
      req.on('data', c => { size += c.length; if (size > limit) { reject(new Error('too large')); req.destroy(); return; } chunks.push(c); });
      req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
      req.on('error', reject);
    });
  }
  function win() { const w = getMainWindow && getMainWindow(); return (w && !w.isDestroyed()) ? w : null; }
  // הרצת קוד בחלון הלוח עם מגבלת זמן: אם הלוח תקוע או עסוק, הבקשה נכשלת בצורה מסודרת ולא נתקעת לנצח
  function execJs(w, code, ms) {
    return new Promise((resolve, reject) => {
      const t = setTimeout(() => reject(new Error('timeout')), ms || 10000);
      Promise.resolve().then(() => w.webContents.executeJavaScript(code)).then(v => { clearTimeout(t); resolve(v); }, e => { clearTimeout(t); reject(e); });
    });
  }

  // אחרי שינוי מרחוק: מרעננים את חלון הלוח כדי שיקרא את ההגדרות החדשות
  function scheduleHostReload() {
    clearTimeout(reloadTimer);
    reloadTimer = setTimeout(async () => {
      const w = win(); if (!w) return;
      // לא מרעננים בזמן שמישהו עורך הגדרות או מקליד סיסמה במחשב הלוח: מחכים שיסגור את החלון (בלי לאבד את מה שערך)
      try { if (await execJs(w, 'window.__remoteBusy ? window.__remoteBusy() : false')) { scheduleHostReload(); return; } } catch (e) { /* ממשיכים לרענון */ }
      // זוכרים אם הלוח היה במסך מלא, ואחרי הרענון מחזירים אותו אוטומטית
      let wasFs = false;
      try { wasFs = w.isFullScreen() || !!(await execJs(w, '!!document.fullscreenElement')); } catch (e) { try { wasFs = w.isFullScreen(); } catch (e2) { /* ignore */ } }
      if (wasFs) {
        w.webContents.once('did-finish-load', () => {
          const back = () => { try { if (!w.isDestroyed() && !w.isFullScreen()) w.setFullScreen(true); } catch (e) { /* ignore */ } };
          back(); setTimeout(back, 700); setTimeout(back, 2000);
        });
      }
      w.webContents.reload();
    }, 2500);
  }

  /* ---------- תמונת המסך (צפייה) ---------- */
  // תמונה של חלון התצוגה הנסתר (תמיד המסך הראשי והמסכים המתחלפים, לעולם לא ממשק הניהול)
  async function getFrame() {
    const now = Date.now();
    if (lastFrame && now - lastFrameAt < 900) return lastFrame;
    try {
      const img = getViewImage ? getViewImage() : null;
      if (!img || img.isEmpty()) return lastFrame;
      const size = img.getSize();
      const out = (size.width > 1280 ? img.resize({ width: 1280, quality: 'good' }) : img).toJPEG(74);
      lastFrame = out; lastFrameAt = Date.now();
      return out;
    } catch (e) { return lastFrame; }
  }

  const VIEW_HTML = `<!doctype html><html lang="he" dir="rtl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<title>הלוח הדיגיטלי - מסך הלוח</title><link rel="icon" href="/app/icon-192.png"><style>
html,body{margin:0;height:100%;background:#000;color:#e8d9b0;font-family:system-ui,Arial,sans-serif;overflow:hidden}
#wrap{position:fixed;inset:0;overflow:hidden}
img{position:absolute;left:50%;top:50%;object-fit:contain;display:block}
#st{position:fixed;top:8px;right:8px;background:rgba(0,0,0,.6);padding:4px 10px;border-radius:12px;font-size:13px;transition:opacity .6s}
.b{position:fixed;bottom:12px;background:rgba(0,0,0,.55);color:#fff;border:1px solid #888;border-radius:10px;padding:8px 14px;font-size:14px;cursor:pointer;transition:opacity .6s}
#fs{left:12px}#rt{left:110px}
body.idle .b,body.idle #st{opacity:0}
</style></head><body><div id="wrap"><img id="im" alt=""></div><div id="st">מתחבר...</div>
<button class="b" id="fs">מסך מלא</button><button class="b" id="rt">סיבוב</button>
<script>
var im=document.getElementById('im'),st=document.getElementById('st'),prev=null,fails=0,rot=false,k=new URLSearchParams(location.search).get('k')||'',idleT=null;
function fit(){var W=innerWidth,H=innerHeight;if(rot){im.style.width=H+'px';im.style.height=W+'px';im.style.transform='translate(-50%,-50%) rotate(90deg)';}else{im.style.width=W+'px';im.style.height=H+'px';im.style.transform='translate(-50%,-50%)';}}
addEventListener('resize',fit);fit();
document.getElementById('rt').onclick=function(){rot=!rot;fit();};
document.getElementById('fs').onclick=function(){var d=document.documentElement;if(document.fullscreenElement){document.exitFullscreen();}else if(d.requestFullscreen){d.requestFullscreen();}};
function wake(){document.body.classList.remove('idle');clearTimeout(idleT);idleT=setTimeout(function(){document.body.classList.add('idle');},4000);}
['mousemove','touchstart','click','keydown'].forEach(function(e){addEventListener(e,wake,{passive:true});});wake();
async function tick(){
  try{
    var r=await fetch('/frame?t='+Date.now()+(k?'&k='+encodeURIComponent(k):''),{cache:'no-store'});
    if(!r.ok) throw new Error(r.status);
    var b=await r.blob(); var u=URL.createObjectURL(b); im.src=u; if(prev) URL.revokeObjectURL(prev); prev=u;
    fails=0; st.textContent='חי · '+new Date().toLocaleTimeString('he-IL'); st.style.color='#9be59b';
  }catch(e){ fails++; st.textContent=fails>2?'אין חיבור, מנסה שוב...':'מתחבר...'; st.style.color='#ffb0b0'; wake(); }
  setTimeout(tick, fails?2500:1000);
}
tick();
</script></body></html>`;

  const LOGIN_HTML = (msg) => `<!doctype html><html lang="he" dir="rtl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>הלוח הדיגיטלי - ניהול</title><style>
body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#f3ebe1;font-family:system-ui,Arial,sans-serif}
.box{background:#fff;border:2px solid #d4af37;border-radius:14px;padding:28px 26px;width:min(92vw,340px);text-align:center;box-shadow:0 8px 30px rgba(0,0,0,.15)}
h1{margin:0 0 6px;color:#8a6a1f;font-size:22px}p{margin:0 0 16px;color:#666;font-size:14px}
input{width:100%;box-sizing:border-box;padding:11px;font-size:16px;border:1px solid #ccc;border-radius:8px}
button{margin-top:12px;width:100%;padding:11px;font-size:16px;background:#a07833;color:#fff;border:0;border-radius:8px;cursor:pointer}
.err{color:#b00020;margin-top:10px;min-height:20px;font-size:14px}
</style></head><body><form class="box" onsubmit="go(event)"><h1>ניהול הלוח הדיגיטלי</h1><p>הקלידו את סיסמת הניהול</p>
<input id="pw" type="password" autocomplete="current-password" autofocus><button type="submit">כניסה</button><div class="err" id="err">${msg || ''}</div></form>
<script>
async function go(e){e.preventDefault();var er=document.getElementById('err');er.textContent='';
 try{var r=await fetch('/admin/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({password:document.getElementById('pw').value})});
 var j=await r.json().catch(function(){return {}});
 if(r.ok){location.href='/admin';}else{er.textContent=j.message||'שגיאה';}}catch(x){er.textContent='שגיאת רשת';}}
</script></body></html>`;

  /* ---------- העתק הניהול (index.html עם שכבת סנכרון לאחסון של הלוח) ---------- */
  // הדף עצמו (index.html) זהה בכל כניסה, לכן הוא נדחס פעם אחת ונשמר בזיכרון, ונשלח עם ETag (בכניסה חוזרת הדפדפן
  // משתמש בעותק שלו). מה שמשתנה בכל כניסה - צילום ההגדרות משכבת הסנכרון - נשלח בנפרד בקובץ קטן (/admin/boot.js).
  let adminPageCache = null;
  function getAdminPage() {
    const file = path.join(appDir, 'index.html');
    const st = fs.statSync(file);
    const key = st.mtimeMs + ':' + st.size;
    if (adminPageCache && adminPageCache.key === key) return adminPageCache;
    let html = fs.readFileSync(file, 'utf8');
    // המסך הראשי מוסתר כבר מהשורה הראשונה (לא נטענות התמונות והמסגרות שלו); ממשק הניהול נפתח מיד
    const head = '<script src="/admin/boot.js"></script><style>body > *:not(#settings-modal):not(#notice-sched-modal):not(#day-ov-modal):not(#ui-dialog):not(#info-tip-global):not(script):not(style):not(datalist){display:none!important}</style>';
    if (/<head[^>]*>/i.test(html)) html = html.replace(/<head[^>]*>/i, m => m + head); else html = head + html;
    const raw = Buffer.from(html, 'utf8');
    adminPageCache = { key, etag: '"' + crypto.createHash('sha1').update(raw).digest('hex').slice(0, 20) + '"', raw, gz: zlib.gzipSync(raw, { level: 9 }) };
    return adminPageCache;
  }
  function serveAdminPage(req, res) {
    const pg = getAdminPage();
    const hdr = { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'private, no-cache', 'ETag': pg.etag, 'Vary': 'Accept-Encoding' };
    if (req.headers['if-none-match'] === pg.etag) { res.writeHead(304, Object.assign({ 'X-Content-Type-Options': 'nosniff' }, hdr)); return res.end(); }
    if (/\bgzip\b/.test(String(req.headers['accept-encoding'] || ''))) return send(res, 200, pg.gz, Object.assign({ 'Content-Encoding': 'gzip' }, hdr));
    return send(res, 200, pg.raw, hdr);
  }
  async function buildAdminBoot() {
    const w = win();
    let snap = {};
    if (w) {
      try { snap = JSON.parse(await execJs(w, 'JSON.stringify(Object.fromEntries(Object.entries(localStorage)))', 20000)); } catch (e) { snap = {}; }
    }
    Object.keys(snap).forEach(k => { if (k.startsWith('__')) delete snap[k]; });
    const prelude = `(function(){
  window.__REMOTE_ADMIN = true;
  var snap = ${JSON.stringify(snap).replace(/</g, '\\u003c')};
  try { localStorage.clear(); Object.keys(snap).forEach(function(k){ localStorage.setItem(k, snap[k]); }); } catch (e) {}
  var origSet = Storage.prototype.setItem, origRem = Storage.prototype.removeItem;
  var queue = [], timer = null;
  function flush() {
    timer = null; var ops = queue; queue = []; if (!ops.length) return;
    fetch('/admin/api/ls', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ ops: ops }) })
      .then(function (r) { if (r.status === 401) { alert('פג תוקף ההתחברות. יש להתחבר מחדש.'); location.reload(); } })
      .catch(function () {});
  }
  function push(op) { if (op.k.indexOf('__') === 0) return; queue.push(op); if (!timer) timer = setTimeout(flush, 500); }
  Storage.prototype.setItem = function (k, v) { origSet.call(this, k, v); if (this === localStorage) push({ k: String(k), v: String(v) }); };
  Storage.prototype.removeItem = function (k) { origRem.call(this, k); if (this === localStorage) push({ k: String(k), v: null }); };
  HTMLMediaElement.prototype.play = function () { return Promise.resolve(); };
  if (window.speechSynthesis) window.speechSynthesis.speak = function () {};
  window.addEventListener('beforeunload', function () { if (queue.length) { try { navigator.sendBeacon('/admin/api/ls', new Blob([JSON.stringify({ ops: queue })], { type: 'application/json' })); } catch (e) {} } });
})();`;
    return prelude;
  }

  /* ---------- קבצים סטטיים (assets בלבד) ---------- */
  function serveStatic(req, res, urlPath) {
    const rel = decodeURIComponent(urlPath).replace(/^\/+/, '');
    const full = path.normalize(path.join(appDir, rel));
    const allowedRoot = path.join(appDir, 'assets') + path.sep;
    if (!full.startsWith(allowedRoot)) return send(res, 404, 'Not found');
    fs.readFile(full, (err, data) => {
      if (err) return send(res, 404, 'Not found');
      send(res, 200, data, { 'Content-Type': MIME[path.extname(full).toLowerCase()] || 'application/octet-stream', 'Cache-Control': 'public, max-age=3600' });
    });
  }

  /* ---------- אפליקציית נייד (PWA) ---------- */
  const MOBILE_DIR = path.join(appDir, 'mobile');
  const tickets = new Map();            // כרטיס צפייה קצר-טווח (לדף המסך המלא של גבאי)
  function validTicket(k) { const e = k && tickets.get(k); if (!e) return false; if (e < Date.now()) { tickets.delete(k); return false; } return true; }
  // כניסות גבאי מהטלפון: נשמרות בקובץ (רק גיבוב של הטוקן) כדי שיישארו גם אחרי הפעלה מחדש של המחשב
  const msessions = new Map();          // sha256(טוקן) -> תפוגה (30 יום)
  const msPath = path.join(userDataDir, 'mobile-sessions.json');
  const tokHash = t => crypto.createHash('sha256').update(String(t)).digest('hex');
  function msLoad() { try { const o = JSON.parse(fs.readFileSync(msPath, 'utf8')); Object.keys(o).forEach(k => { if (o[k] > Date.now()) msessions.set(k, o[k]); }); } catch (e) { /* אין קובץ */ } }
  function msSave() { try { const o = {}; msessions.forEach((v, k) => { if (v > Date.now()) o[k] = v; }); fs.writeFileSync(msPath, JSON.stringify(o), 'utf8'); } catch (e) { /* לא קריטי */ } }
  function msClearAll() { msessions.clear(); tickets.clear(); msSave(); }
  let snapCache = null, snapAt = 0;
  const MOBILE_FILES = {
    '/app/': ['app.html', 'text/html; charset=utf-8'],
    '/app/manifest.webmanifest': ['manifest.webmanifest', 'application/manifest+json; charset=utf-8'],
    '/app/sw.js': ['sw.js', 'text/javascript; charset=utf-8'],
    '/app/jsqr.js': ['jsqr.js', 'text/javascript; charset=utf-8'],
    '/app/icon-192.png': ['icon-192.png', 'image/png'], '/app/icon-512.png': ['icon-512.png', 'image/png'], '/app/icon-maskable-512.png': ['icon-maskable-512.png', 'image/png']
  };
  const MOBILE_OPS = new Set(['noticeAdd', 'noticeUpdate', 'noticeDelete', 'messagesSet', 'prayersSet', 'lessonsSet', 'noticeLayoutSet', 'noticeImageSet', 'holidayNoticeAdd', 'holidayNoticeUpdate', 'holidayNoticeDelete', 'holidayPrayersSet', 'noticeScheduleSet', 'fontsSet', 'fontsInfo',
    'screenMainSet', 'screenAdd', 'screenUpdate', 'screenDelete', 'screenPanelAdd', 'screenPanelUpdate', 'screenPanelDelete', 'screenPanelImageAdd', 'screenPanelImageSet',
    'yahrzeitAdd', 'yahrzeitBulkAdd', 'yahrzeitDelete', 'yahrzeitOptions', 'dayOvMonth', 'dayOvDay', 'dayOvSet', 'dayOvDelete']);
  const READ_OPS = new Set(['fontsInfo', 'dayOvMonth', 'dayOvDay']);   // קריאה בלבד: לא מרעננים ולא מעדכנים את תמונת הצפייה
  function cors(h) { return Object.assign({ 'Access-Control-Allow-Origin': '*', 'Access-Control-Allow-Headers': 'Authorization, Content-Type', 'Access-Control-Allow-Methods': 'GET, POST, OPTIONS', 'Access-Control-Allow-Private-Network': 'true' }, h || {}); }
  function sendJson(res, code, obj) { send(res, code, JSON.stringify(obj), cors(Object.assign({ 'Content-Type': 'application/json; charset=utf-8' }, verHdr()))); }
  function mAuthed(req) {
    const h = req.headers.authorization || '';
    const t = h.startsWith('Bearer ') ? h.slice(7) : '';
    if (!t) return false;
    const k = tokHash(t), exp = msessions.get(k);
    if (!exp || exp < Date.now()) { if (msessions.delete(k)) msSave(); return false; }
    return true;
  }
  // מחכה שהדף של הלוח ייטען (למשל מיד אחרי הפעלת המחשב), כדי שהאפליקציה לא תקבל "הלוח לא זמין"
  function waitLoaded(w, ms) {
    return new Promise(resolve => {
      try { if (!w.webContents.isLoading()) return resolve(); } catch (e) { return resolve(); }
      const t = setTimeout(done, ms || 15000);
      function done() { clearTimeout(t); try { w.webContents.removeListener('did-finish-load', done); } catch (e) {} resolve(); }
      w.webContents.once('did-finish-load', done);
    });
  }
  async function getSnapshot() {
    if (snapCache && Date.now() - snapAt < 4000) return snapCache;
    const w = win(); if (!w) return snapCache;
    await waitLoaded(w);
    for (let i = 0; i < 4; i++) {
      try {
        const s = await execJs(w, 'window.__mobileSnapshot ? window.__mobileSnapshot() : null');
        if (s) { snapCache = s; snapAt = Date.now(); break; }
      } catch (e) { /* נשתמש בקודם */ }
      await new Promise(r => setTimeout(r, 1200));    // הדף עוד לא סיים לעלות: מנסים שוב
    }
    return snapCache;
  }
  // מספר גרסה של האפליקציה (טביעה של הקובץ). נשלח לטלפון, ואפליקציה פתוחה מגרסה אחרת טוענת את עצמה מחדש
  let appVer = '';
  try { appVer = crypto.createHash('sha1').update(fs.readFileSync(path.join(MOBILE_DIR, 'app.html'))).digest('hex').slice(0, 12); } catch (e) {}
  const verHdr = () => (appVer ? { 'X-App-Ver': appVer, 'Access-Control-Expose-Headers': 'X-App-Ver' } : {});
  function serveMobileFile(req, res, p) {
    const f = MOBILE_FILES[p]; if (!f) return false;
    fs.readFile(path.join(MOBILE_DIR, f[0]), (err, data) => {
      if (err) return send(res, 404, 'Not found');
      if (f[0] === 'app.html' && appVer) data = Buffer.from(data.toString('utf8').replace("var APP_VER = '__APP_VER__';", "var APP_VER = '" + appVer + "';"), 'utf8');
      if (/javascript|html|json/.test(f[1])) return sendZ(req, res, 200, data, { 'Content-Type': f[1], 'Cache-Control': 'no-cache' });
      send(res, 200, data, { 'Content-Type': f[1], 'Cache-Control': 'no-cache' });
    });
    return true;
  }
  async function handleMobileApi(req, res, p) {
    if (req.method === 'OPTIONS') { res.writeHead(204, cors()); return res.end(); }
    if (p === '/api/m/info') return sendJson(res, 200, { app: 'luach', v: 1, viewEnabled: !!cfg.viewEnabled, adminEnabled: !!cfg.adminEnabled, shul: cfg.shulName || '', ver: appVer });
    if (p === '/api/m/snapshot') {
      if (!cfg.viewEnabled && !(cfg.adminEnabled && mAuthed(req))) return sendJson(res, 403, { message: 'הצפייה מרחוק כבויה' });
      const s = await getSnapshot();
      if (!s) return sendJson(res, 503, { message: 'הלוח לא זמין כרגע' });
      const sOut = (cfg.shulName && typeof s === 'string' && s.charAt(0) === '{') ? '{"shul":' + JSON.stringify(cfg.shulName) + ',' + s.slice(1) : s;
      return sendZ(req, res, 200, sOut, cors(Object.assign({ 'Content-Type': 'application/json; charset=utf-8' }, verHdr())));   // דחוס (gzip) כשהדפדפן תומך; התוכן זהה
    }
    if (p === '/api/m/login' && req.method === 'POST') {
      if (!cfg.adminEnabled) return sendJson(res, 403, { message: 'הניהול מרחוק כבוי' });
      const ip = clientIp(req), f = failures.get(ip) || { count: 0, until: 0 };
      if (f.until > Date.now()) return sendJson(res, 429, { message: 'יותר מדי ניסיונות. נסו שוב בעוד כמה דקות.' });
      let body = {}; try { body = JSON.parse(await readBody(req, 4096)); } catch (e) { /* ריק */ }
      if (checkPassword(body.password || '')) {
        failures.delete(ip);
        const tok = crypto.randomBytes(32).toString('hex');
        msessions.set(tokHash(tok), Date.now() + 30 * 24 * 3600 * 1000); msSave();
        return sendJson(res, 200, { ok: true, token: tok });
      }
      f.count++; if (f.count >= 5) { f.until = Date.now() + 5 * 60 * 1000; f.count = 0; }
      failures.set(ip, f);
      return sendJson(res, 401, { message: 'סיסמה שגויה' });
    }
    if (p === '/api/m/logout' && req.method === 'POST') { const t = (req.headers.authorization || '').slice(7); if (t && msessions.delete(tokHash(t))) msSave(); return sendJson(res, 200, { ok: true }); }
    if (p.startsWith('/api/m/admin/')) {
      if (!cfg.adminEnabled) return sendJson(res, 403, { message: 'הניהול מרחוק כבוי' });
      if (!mAuthed(req)) return sendJson(res, 401, { message: 'לא מחובר' });
      const w = win();
      if (!w) return sendJson(res, 503, { message: 'חלון הלוח סגור' });
      if (p === '/api/m/admin/ticket') {
        const k = crypto.randomBytes(18).toString('hex'); tickets.set(k, Date.now() + 12 * 3600 * 1000);
        tickets.forEach((e, key) => { if (e < Date.now()) tickets.delete(key); });
        return sendJson(res, 200, { k });
      }
      if (p === '/api/m/admin/data') {
        await waitLoaded(w);
        let d; try { d = await execJs(w, 'window.__mobileAdminData()', 15000); } catch (e) { return sendJson(res, 503, { message: 'הלוח לא מגיב כרגע, נסו שוב בעוד רגע' }); }
        return sendZ(req, res, 200, d, cors(Object.assign({ 'Content-Type': 'application/json; charset=utf-8' }, verHdr())));
      }
      if (p === '/api/m/admin/op' && req.method === 'POST') {
        let body = {}; try { body = JSON.parse(await readBody(req, 30 * 1024 * 1024)); } catch (e) { return sendJson(res, 400, { message: 'בקשה לא תקינה' }); }
        if (!MOBILE_OPS.has(body.name)) return sendJson(res, 400, { message: 'פעולה לא מוכרת' });
        let r; try { r = await execJs(w, `window.__mobileOp(${JSON.stringify(body.name)}, ${JSON.stringify(JSON.stringify(body.args || {}))})`, 30000); } catch (e) { return sendJson(res, 503, { message: 'הלוח לא מגיב כרגע, נסו שוב בעוד רגע' }); }
        let out = {}; try { out = JSON.parse(r); } catch (e) { out = { ok: false, message: 'שגיאה' }; }
        if (out.ok && READ_OPS.has(body.name)) return sendJson(res, 200, out);
        if (out.ok) {
          snapCache = null;
          // מציירים מחדש בלוח רק את מה שהשתנה; רק אם זה לא אפשרי - רענון מלא (שמחכה שהמחשב יהיה פנוי)
          let applied = false;
          try { applied = !!(await execJs(w, `window.__remoteApplied ? window.__remoteApplied(${JSON.stringify(body.name)}) : false`)); } catch (e) { applied = false; }
          if (!applied) scheduleHostReload();
          changed();                            // גם התמונה לצופים מרחוק מתעדכנת
        }
        return sendJson(res, out.ok ? 200 : 400, out);
      }
    }
    return sendJson(res, 404, { message: 'Not found' });
  }

  /* ---------- ניתוב ---------- */
  async function handle(req, res) {
    try {
      const u = new URL(req.url, 'http://x');
      const p = u.pathname;

      if (p === '/' ) { res.writeHead(302, { Location: (cfg.viewEnabled || cfg.adminEnabled) ? '/app/' + (cfg.viewEnabled ? '' : '?r=admin') : '/view' }); return res.end(); }
      if (p.startsWith('/api/m/')) return await handleMobileApi(req, res, p);
      if (p === '/app') { res.writeHead(302, { Location: '/app/' + u.search }); return res.end(); }
      if (p.startsWith('/app/')) { if (!cfg.viewEnabled && !cfg.adminEnabled) return send(res, 404, 'כבוי'); if (serveMobileFile(req, res, p)) return; }
      if (p.startsWith('/assets/')) return serveStatic(req, res, p);

      if (p === '/view') {
        if (!cfg.viewEnabled && !validTicket(u.searchParams.get('k'))) return send(res, 404, 'הצפייה מרחוק כבויה');
        return send(res, 200, VIEW_HTML, { 'Content-Type': 'text/html; charset=utf-8' });
      }
      if (p === '/frame') {
        if (req.method === 'OPTIONS') { res.writeHead(204, cors()); return res.end(); }
        if (!cfg.viewEnabled && !validTicket(u.searchParams.get('k')) && !(cfg.adminEnabled && (isAuthed(req) || mAuthed(req)))) return send(res, 404, 'כבוי', cors());
        const f = await getFrame();
        if (!f) return send(res, 503, 'אין תמונה', cors());
        return send(res, 200, f, cors({ 'Content-Type': 'image/jpeg' }));
      }

      if (p.startsWith('/admin')) {
        if (!cfg.adminEnabled) return send(res, 404, 'הניהול מרחוק כבוי');
        if (p === '/admin/login' && req.method === 'POST') {
          const ip = clientIp(req), f = failures.get(ip) || { count: 0, until: 0 };
          if (f.until > Date.now()) return send(res, 429, JSON.stringify({ message: 'יותר מדי ניסיונות. נסו שוב בעוד כמה דקות.' }), { 'Content-Type': 'application/json' });
          let body = {}; try { body = JSON.parse(await readBody(req, 4096)); } catch (e) { /* ריק */ }
          if (checkPassword(body.password || '')) {
            failures.delete(ip);
            const tok = crypto.randomBytes(32).toString('hex');
            sessions.set(tok, Date.now() + 24 * 3600 * 1000);
            const secure = (req.headers['x-forwarded-proto'] === 'https') ? '; Secure' : '';
            return send(res, 200, JSON.stringify({ ok: true }), { 'Content-Type': 'application/json', 'Set-Cookie': `luach_admin=${tok}; HttpOnly; SameSite=Strict; Path=/; Max-Age=86400${secure}` });
          }
          f.count++; if (f.count >= 5) { f.until = Date.now() + 5 * 60 * 1000; f.count = 0; }
          failures.set(ip, f);
          return send(res, 401, JSON.stringify({ message: 'סיסמה שגויה' }), { 'Content-Type': 'application/json' });
        }
        if (p === '/admin/logout') {
          const tok = parseCookies(req).luach_admin; if (tok) sessions.delete(tok);
          return send(res, 200, LOGIN_HTML('התנתקתם בהצלחה'), { 'Content-Type': 'text/html; charset=utf-8', 'Set-Cookie': 'luach_admin=; Max-Age=0; Path=/' });
        }
        if (!isAuthed(req)) {
          if (p.startsWith('/admin/api/')) return send(res, 401, JSON.stringify({ message: 'לא מחובר' }), { 'Content-Type': 'application/json' });
          return send(res, 200, LOGIN_HTML(''), { 'Content-Type': 'text/html; charset=utf-8' });
        }
        if (p === '/admin' || p === '/admin/') return serveAdminPage(req, res);
        if (p === '/admin/boot.js') return sendZ(req, res, 200, await buildAdminBoot(), { 'Content-Type': 'text/javascript; charset=utf-8' });

        if (p === '/admin/api/ls' && req.method === 'POST') {
          const body = JSON.parse(await readBody(req, 200 * 1024 * 1024));
          const w = win();
          if (!w) return send(res, 503, JSON.stringify({ message: 'חלון הלוח סגור' }), { 'Content-Type': 'application/json' });
          const ops = Array.isArray(body.ops) ? body.ops : [];
          for (const op of ops) {
            if (!op || typeof op.k !== 'string' || op.k.startsWith('__')) continue;
            const code = op.v === null ? `localStorage.removeItem(${JSON.stringify(op.k)})` : `localStorage.setItem(${JSON.stringify(op.k)}, ${JSON.stringify(String(op.v))})`;
            await execJs(w, code, 15000);
          }
          if (ops.length) {
            // הגדרות מסוימות מצוירות בלוח בלי רענון מלא; כל שאר השינויים מרעננים את הלוח כמו קודם
            let applied = false;
            try { applied = !!(await execJs(w, `window.__lsApplied ? window.__lsApplied(${JSON.stringify(ops.map(o => o.k))}) : false`)); } catch (e) { applied = false; }
            if (!applied) scheduleHostReload();
            changed();
          }
          return send(res, 200, JSON.stringify({ ok: true }), { 'Content-Type': 'application/json' });
        }
        if (p === '/admin/api/db') {
          const w = win();
          if (!w) return send(res, 503, JSON.stringify({ message: 'חלון הלוח סגור' }), { 'Content-Type': 'application/json' });
          if (req.method === 'GET') {
            const key = u.searchParams.get('key') || '';
            const value = await execJs(w, `DashboardDB.getItem(${JSON.stringify(key)})`, 20000);
            return send(res, 200, JSON.stringify({ value: value === undefined ? null : value }), { 'Content-Type': 'application/json' });
          }
          if (req.method === 'POST') {
            const body = JSON.parse(await readBody(req, 200 * 1024 * 1024));
            if (typeof body.key !== 'string') return send(res, 400, '{}', { 'Content-Type': 'application/json' });
            if (body.clear === true) { await execJs(w, 'DashboardDB.clear()', 20000); try { mirrorClear && mirrorClear(); } catch (e) {} scheduleHostReload(); changed(); return send(res, 200, JSON.stringify({ ok: true }), { 'Content-Type': 'application/json' }); }
            await execJs(w, `DashboardDB.setItem(${JSON.stringify(body.key)}, ${JSON.stringify(body.value === undefined ? null : body.value)})`, 60000);
            // שיקוף לדיסק (בתיקיית הנתונים של התוכנה), כדי שהתמונה/הקובץ יישארו גם אחרי הפעלה מחדש
            try { mirrorSet && mirrorSet(body.key, body.value === undefined ? null : body.value, true); } catch (e) {}
            scheduleHostReload(); changed();
            return send(res, 200, JSON.stringify({ ok: true }), { 'Content-Type': 'application/json' });
          }
        }
        return send(res, 404, 'Not found');
      }
      return send(res, 404, 'Not found');
    } catch (e) {
      try { send(res, 500, 'שגיאה'); } catch (x) { /* ignore */ }
    }
  }

  /* ---------- הפעלה/כיבוי של השרת ---------- */
  function stopServer() {
    return new Promise(resolve => {
      if (!server) return resolve();
      const s = server; server = null; listeningPort = 0;
      s.close(() => resolve());
      if (s.closeAllConnections) s.closeAllConnections();
    });
  }
  // מאזינים גם ל-IPv6 וגם ל-IPv4 (כך שגם "localhost" בהגדרות המנהרה עובד תמיד); במחשב בלי IPv6 — רק IPv4
  function startServer(host) {
    host = host || '::';
    return new Promise(resolve => {
      serverError = '';
      const s = http.createServer(handle);
      s.on('error', e => {
        if (host === '::' && (e.code === 'EAFNOSUPPORT' || e.code === 'EADDRNOTAVAIL' || e.code === 'EINVAL')) { startServer('0.0.0.0').then(resolve); return; }
        serverError = e.code === 'EADDRINUSE' ? `הפורט ${cfg.port} תפוס. בחרו פורט אחר.` : ('שגיאת שרת: ' + e.message); server = null; listeningPort = 0; resolve();
      });
      s.listen({ port: cfg.port, host, ipv6Only: false }, () => { server = s; listeningPort = cfg.port; resolve(); });
    });
  }

  /* ---------- מנהרת Cloudflare (אופציונלי, חינמי, בלי חשבון) ----------
     הרכיב cloudflared.exe מורד מהמהדורה הרשמית ב-GitHub ונבדק לפני כל הרצה:
     1) טביעת SHA-256 של הקובץ מול הטביעה שמפורסמת באותה מהדורה (GitHub), ו/או
     2) חתימה דיגיטלית תקפה של Cloudflare (Authenticode של Windows).
     קובץ שלא עבר בדיקה נמחק ולא מורץ. אחרי בדיקה נשמרת הטביעה, ובכל הפעלה בודקים שהקובץ לא השתנה. */
  function cloudflaredPath() { return path.join(userDataDir, 'cloudflared.exe'); }
  function verifiedPath() { return path.join(userDataDir, 'cloudflared.verified.json'); }
  function sha256File(file) {
    return new Promise((resolve, reject) => {
      const h = crypto.createHash('sha256'), st = fs.createReadStream(file);
      st.on('data', d => h.update(d)); st.on('end', () => resolve(h.digest('hex'))); st.on('error', reject);
    });
  }
  function authenticodeOk(file) {
    return new Promise(resolve => {
      if (process.platform !== 'win32') return resolve(false);
      const ps = "$s = Get-AuthenticodeSignature -LiteralPath $env:LUACH_CF_EXE; [pscustomobject]@{ Status = [string]$s.Status; Subject = [string]$s.SignerCertificate.Subject } | ConvertTo-Json -Compress";
      execFile('powershell.exe', ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', ps],
        { windowsHide: true, timeout: 45000, env: Object.assign({}, process.env, { LUACH_CF_EXE: file }) },
        (err, stdout) => {
          if (err) return resolve(false);
          try { const j = JSON.parse(String(stdout).trim()); resolve(j.Status === 'Valid' && /cloudflare/i.test(j.Subject || '')); } catch (e) { resolve(false); }
        });
    });
  }
  async function latestRelease() {
    const r = await fetch('https://api.github.com/repos/cloudflare/cloudflared/releases/latest', { headers: { 'Accept': 'application/vnd.github+json', 'User-Agent': 'luach-digital' }, signal: AbortSignal.timeout(30000) });
    if (!r.ok) throw new Error('לא ניתן לבדוק את המהדורה הרשמית (' + r.status + ')');
    const j = await r.json();
    const asset = (j.assets || []).find(a => a.name === 'cloudflared-windows-amd64.exe');
    if (!asset) throw new Error('הרכיב לא נמצא במהדורה הרשמית');
    let sha = '';
    if (typeof asset.digest === 'string' && /^sha256:[a-f0-9]{64}$/i.test(asset.digest)) sha = asset.digest.slice(7).toLowerCase();
    if (!sha) { const m = /cloudflared-windows-amd64\.exe:\s*([a-f0-9]{64})/i.exec(j.body || ''); if (m) sha = m[1].toLowerCase(); }
    return { url: asset.browser_download_url, sha, tag: j.tag_name || '' };
  }
  function readVerified() { try { return JSON.parse(fs.readFileSync(verifiedPath(), 'utf8')); } catch (e) { return null; } }
  async function verifyFile(file, expectedSha) {
    const sha = await sha256File(file);
    if (expectedSha && sha !== expectedSha) return { ok: false, sha, reason: 'טביעת הקובץ לא תואמת למהדורה הרשמית' };
    const signed = await authenticodeOk(file);
    if (!signed && !expectedSha) return { ok: false, sha, reason: 'לא ניתן לאמת את הקובץ (אין חתימה תקפה של Cloudflare ואין טביעה רשמית להשוואה)' };
    return { ok: true, sha, signed };
  }
  async function ensureCloudflared() {
    const exe = cloudflaredPath();
    if (fs.existsSync(exe)) {
      tunnel.status = 'starting'; tunnel.message = 'בודק את רכיב המנהרה...'; notify();
      const rec = readVerified();
      if (rec && rec.sha) {
        if ((await sha256File(exe)) === rec.sha) return exe;               // לא השתנה מאז הבדיקה
      } else {
        // קובץ מגרסה קודמת של התוכנה (לפני הבדיקות): מאמתים לפי חתימה, אחרת מורידים מחדש
        const v = await verifyFile(exe, '');
        if (v.ok) { fs.writeFileSync(verifiedPath(), JSON.stringify({ sha: v.sha, signed: v.signed, at: Date.now() }), 'utf8'); return exe; }
      }
      try { fs.unlinkSync(exe); } catch (e) { /* ignore */ }
    }
    tunnel.status = 'downloading'; tunnel.message = 'מוריד את רכיב המנהרה הרשמי של Cloudflare (כ-55MB, פעם אחת)...'; notify();
    const rel = await latestRelease();
    const res = await fetch(rel.url, { signal: AbortSignal.timeout(10 * 60 * 1000) });
    if (!res.ok) throw new Error('ההורדה נכשלה (' + res.status + ')');
    const part = exe + '.part';
    fs.writeFileSync(part, Buffer.from(await res.arrayBuffer()));
    tunnel.message = 'בודק את הקובץ שהורד...'; notify();
    const v = await verifyFile(part, rel.sha);
    if (!v.ok) { try { fs.unlinkSync(part); } catch (e) {} throw new Error(v.reason); }
    fs.renameSync(part, exe);
    fs.writeFileSync(verifiedPath(), JSON.stringify({ sha: v.sha, signed: v.signed, tag: rel.tag, at: Date.now() }), 'utf8');
    return exe;
  }
  // התחברות מחדש אוטומטית כשהמנהרה נופלת: ההמתנה גדלה בהדרגה (10 שניות עד 5 דקות)
  const TUNNEL_RETRY_SEC = [10, 30, 60, 120, 300];
  function clearTunnelRetry() { if (tunnel.retryTimer) { clearTimeout(tunnel.retryTimer); tunnel.retryTimer = null; } }
  function scheduleTunnelRetry(reason) {
    clearTunnelRetry();
    if (!cfg.tunnelEnabled || !server || !(cfg.viewEnabled || cfg.adminEnabled)) return;
    const sec = TUNNEL_RETRY_SEC[Math.min(tunnel.retryCount, TUNNEL_RETRY_SEC.length - 1)];
    tunnel.retryCount++;
    tunnel.status = 'error';
    tunnel.message = (reason || 'המנהרה נסגרה.') + ' מנסה להתחבר מחדש בעוד ' + (sec >= 60 ? Math.round(sec / 60) + ' דקות' : sec + ' שניות') + '...';
    tunnel.retryTimer = setTimeout(() => {
      tunnel.retryTimer = null;
      if (!cfg.tunnelEnabled || !server || tunnel.proc || tunnel.starting) return;
      startTunnel(true).then(notify);
    }, sec * 1000);
  }
  function stopTunnel(keepRetry) {
    if (!keepRetry) { clearTunnelRetry(); tunnel.retryCount = 0; }
    tunnel.gen++;                                  // ביטול הפעלה שעדיין באמצע (למשל בזמן הורדה), כדי שלא ירוצו שתי מנהרות
    const p = tunnel.proc;
    tunnel.proc = null; tunnel.url = ''; tunnel.status = 'off'; tunnel.message = ''; tunnel.key = ''; tunnel.conns.clear(); tunnel.noConnChecks = 0; tunnel.buf = '';
    if (p) { try { p.kill(); } catch (e) { /* ignore */ } }
  }
  function tunnelToken() { try { return cfg.tunnelTokenEnc && decrypt ? decrypt(cfg.tunnelTokenEnc) : ''; } catch (e) { return ''; } }
  // מפתח שמזהה את תצורת המנהרה: משתנה רק כשהפורט או הטוקן משתנים
  function tunnelKey() { return (listeningPort || cfg.port) + '|' + crypto.createHash('sha256').update(tunnelToken()).digest('hex').slice(0, 12); }
  async function startTunnel(isRetry) {
    stopTunnel(!!isRetry);
    clearTunnelRetry();
    const gen = tunnel.gen;
    tunnel.starting = true;
    try { await startTunnelInner(gen); } finally { if (tunnel.gen === gen) tunnel.starting = false; }
  }
  async function startTunnelInner(gen) {
    if (process.platform !== 'win32') { tunnel.status = 'error'; tunnel.message = 'המנהרה נתמכת ב-Windows בלבד.'; return; }
    try {
      const exe = await ensureCloudflared();
      if (gen !== tunnel.gen) return;                                                              // הופעלה בינתיים מנהרה חדשה יותר
      if (!cfg.tunnelEnabled || !server) { tunnel.status = 'off'; tunnel.message = ''; return; }   // בוטל בזמן ההורדה
      const token = tunnelToken();
      tunnel.status = 'starting'; tunnel.message = token ? 'מתחבר למנהרה הקבועה...' : 'מקים מנהרה...'; notify();
      // מנהרה קבועה (חשבון Cloudflare חינמי): הטוקן מועבר במשתנה סביבה ולא בשורת הפקודה. הכתובת היא "הכתובת הציבורית הקבועה".
      const args = token ? ['tunnel', '--no-autoupdate', 'run'] : ['tunnel', '--url', `http://127.0.0.1:${listeningPort || cfg.port}`, '--no-autoupdate'];
      const env = token ? Object.assign({}, process.env, { TUNNEL_TOKEN: token }) : process.env;
      const proc = spawn(exe, args, { windowsHide: true, env });
      tunnel.proc = proc; tunnel.key = tunnelKey();
      const onData = d => {
        const txt = d.toString();
        // מעקב אחרי החיבורים הפעילים של המנהרה ל-Cloudflare (לבדיקת התקינות שרצה כל דקה)
        tunnel.buf = (tunnel.buf + txt).slice(-8192);
        const lines = tunnel.buf.split(/\r?\n/); tunnel.buf = lines.pop();
        for (const ln of lines) {
          const m = /connIndex=(\d+)/.exec(ln); const idx = m ? m[1] : '?';
          if (/Registered tunnel connection/i.test(ln) && !/Unregistered/i.test(ln)) tunnel.conns.add(idx);
          else if (/Unregistered tunnel connection|Connection terminated|Serve tunnel error|Retrying connection|failed to serve tunnel connection/i.test(ln)) tunnel.conns.delete(idx);
        }
        if (token) {
          if (/Registered tunnel connection|Connection [a-f0-9-]+ registered/i.test(txt) && tunnel.status !== 'running') { tunnel.status = 'running'; tunnel.url = ''; tunnel.message = ''; tunnel.retryCount = 0; notify(); }
          return;
        }
        const m = /https:\/\/[a-z0-9-]+\.trycloudflare\.com/i.exec(txt);
        if (m && tunnel.url !== m[0]) { tunnel.url = m[0]; tunnel.status = 'running'; tunnel.message = ''; tunnel.retryCount = 0; notify(); }
      };
      proc.stdout.on('data', onData); proc.stderr.on('data', onData);
      proc.on('error', () => { if (tunnel.proc === proc) { tunnel.proc = null; tunnel.url = ''; tunnel.key = ''; if (tunnel.status !== 'off') scheduleTunnelRetry('לא ניתן להפעיל את רכיב המנהרה.'); notify(); } });
      proc.on('exit', () => { if (tunnel.proc === proc) { tunnel.proc = null; tunnel.url = ''; tunnel.key = ''; if (tunnel.status !== 'off') scheduleTunnelRetry('המנהרה נסגרה.'); notify(); } });
    } catch (e) {
      if (gen !== tunnel.gen) return;
      scheduleTunnelRetry('לא ניתן להפעיל מנהרה: ' + (e && e.message ? e.message : e) + '.');
    }
  }

  // מפעיל מחדש רק מה שצריך: השרת - כשהפורט משתנה או כשמפעילים/מכבים; המנהרה - כשמפעילים/מכבים אותה,
  // כשהשרת הופעל מחדש, או כשהטוקן הקבוע השתנה. שינוי אחר (שם בית הכנסת, סיסמה...) לא משנה את כתובת המנהרה.
  async function apply() {
    const want = cfg.viewEnabled || cfg.adminEnabled;
    let restarted = false;
    if (!want) { await stopServer(); }
    else if (!server || listeningPort !== cfg.port) { await stopServer(); await startServer(); restarted = true; }
    const tunnelWanted = want && cfg.tunnelEnabled && !!server;
    if (!tunnelWanted) stopTunnel();
    else if (restarted || (!tunnel.proc && !tunnel.starting) || (tunnel.proc && tunnel.key !== tunnelKey())) startTunnel().then(notify);
    notify();
  }

  /* ---------- API ל-IPC ---------- */
  async function setConfig(data) {
    data = data || {};
    const next = Object.assign({}, cfg);
    if (data.viewEnabled !== undefined) next.viewEnabled = !!data.viewEnabled;
    if (data.adminEnabled !== undefined) next.adminEnabled = !!data.adminEnabled;
    if (data.port !== undefined) {
      const port = parseInt(data.port, 10);
      if (!(port >= 1024 && port <= 65535)) return { ok: false, message: 'הפורט חייב להיות בין 1024 ל-65535.' };
      next.port = port;
    }
    if (data.publicUrl !== undefined) {
      const pu = String(data.publicUrl || '').trim();
      if (pu && !/^https?:\/\/[^\s]+$/i.test(pu)) return { ok: false, message: 'הכתובת הציבורית חייבת להתחיל ב-http:// או https://' };
      next.publicUrl = pu;
    }
    if (data.tunnelEnabled !== undefined) next.tunnelEnabled = !!data.tunnelEnabled;
    if (data.tunnelToken === null) next.tunnelTokenEnc = '';
    else if (typeof data.tunnelToken === 'string' && data.tunnelToken.trim()) {
      const tk = data.tunnelToken.trim();
      if (!/^[A-Za-z0-9_\-=.+/]{40,}$/.test(tk)) return { ok: false, message: 'טוקן המנהרה הקבועה לא נראה תקין. העתיקו אותו בשלמותו מלוח הבקרה של Cloudflare.' };
      if (!encrypt) return { ok: false, message: 'לא ניתן לשמור את הטוקן במחשב הזה.' };
      next.tunnelTokenEnc = encrypt(tk);
    }
    if (next.tunnelTokenEnc && next.tunnelEnabled && !next.publicUrl) return { ok: false, message: 'במנהרה קבועה יש להזין גם את הכתובת הציבורית הקבועה שהגדרתם ב-Cloudflare.' };
    if (data.shulName !== undefined) next.shulName = String(data.shulName || '').trim().slice(0, 80);
    if (data.adminPassword) {
      if (String(data.adminPassword).length < 6) return { ok: false, message: 'הסיסמה חייבת להכיל לפחות 6 תווים.' };
      next.adminSalt = crypto.randomBytes(16).toString('hex');
      next.adminHash = hashPassword(data.adminPassword, next.adminSalt);
      next.adminPwEnc = encrypt ? encrypt(String(data.adminPassword)) : '';
      sessions.clear();
      msClearAll();                     // החלפת סיסמה מנתקת את כל הטלפונים והמחשבים שהיו מחוברים
    }
    if (next.adminEnabled && !next.adminHash) return { ok: false, message: 'כדי להפעיל ניהול מרחוק יש להגדיר סיסמה.' };
    cfg = next; save();
    await apply();
    const st = getState();
    return { ok: !st.error, message: st.error, state: st };
  }

  // ייצוא/יבוא/איפוס של הגדרות הניהול מרחוק (לגיבוי מלא ולאיפוס כללי)
  function exportConfig(includeSecrets) {
    const out = { viewEnabled: !!cfg.viewEnabled, adminEnabled: !!cfg.adminEnabled, port: cfg.port, publicUrl: cfg.publicUrl || '', shulName: cfg.shulName || '', tunnelEnabled: !!cfg.tunnelEnabled, hasAdminPassword: !!cfg.adminHash };
    if (includeSecrets) { const pw = getAdminPassword(); if (pw) out.adminPassword = pw; }
    return out;
  }
  async function importConfig(data) {
    data = data || {};
    const d = {};
    ['viewEnabled', 'adminEnabled', 'port', 'publicUrl', 'shulName', 'tunnelEnabled', 'adminPassword'].forEach(k => { if (data[k] !== undefined) d[k] = data[k]; });
    if (d.adminEnabled && !d.adminPassword && !cfg.adminHash) d.adminEnabled = false;   // בלי סיסמה אי אפשר להפעיל ניהול
    return await setConfig(d);
  }
  async function resetConfig() {
    cfg = Object.assign({}, DEFAULTS);
    try { fs.unlinkSync(cfgPath); } catch (e) { /* לא קיים */ }
    sessions.clear();
    msClearAll();
    await apply();
    return true;
  }

  async function qr(text) {
    const svg = await QRCode.toString(String(text || ''), { type: 'svg', margin: 1, width: 256, color: { dark: '#2a1d0a', light: '#ffffff' } });
    return 'data:image/svg+xml;base64,' + Buffer.from(svg, 'utf8').toString('base64');
  }

  // הסיסמה הנוכחית (מוצפנת בדיסק) להצגה בממשק הניהול המקומי בלבד
  function getAdminPassword() { try { return cfg.adminPwEnc && decrypt ? decrypt(cfg.adminPwEnc) : ''; } catch (e) { return ''; } }

  /* ---------- בדיקת תקינות כל דקה ----------
     1) השרת המקומי עונה? אם לא פעמיים ברצף — מפעילים אותו מחדש (וגם את המנהרה).
     2) למנהרה יש לפחות חיבור פעיל אחד ל-Cloudflare? אם אין חיבור פעמיים ברצף (2 דקות) — מפעילים אותה מחדש. */
  let watchTimer = null, serverFails = 0;
  function selfCheck() {
    return new Promise(resolve => {
      if (!server || !listeningPort) return resolve(false);
      const req = http.get({ host: '127.0.0.1', port: listeningPort, path: '/api/m/info', timeout: 8000 }, r => { r.resume(); resolve(r.statusCode === 200); });
      req.on('timeout', () => { req.destroy(); resolve(false); });
      req.on('error', () => resolve(false));
    });
  }
  async function watchdog() {
    if (!(cfg.viewEnabled || cfg.adminEnabled)) { serverFails = 0; return; }
    try {
      if (!(await selfCheck())) {
        if (++serverFails >= 2) {
          serverFails = 0;
          await stopServer(); await startServer();
          if (cfg.tunnelEnabled && server) startTunnel().then(notify);
          notify(); return;
        }
      } else serverFails = 0;
      if (cfg.tunnelEnabled && tunnel.proc && !tunnel.starting && (tunnel.status === 'running' || tunnel.status === 'starting')) {
        if (tunnel.conns.size === 0) {
          // אחרי שכבר התחברה: 2 דקות בלי חיבור; בזמן התחברות ראשונה נותנים לה עד 5 דקות
          if (++tunnel.noConnChecks >= (tunnel.status === 'running' ? 2 : 5)) { tunnel.noConnChecks = 0; startTunnel(true).then(notify); }
        } else tunnel.noConnChecks = 0;
      }
    } catch (e) { /* הבדיקה הבאה בעוד דקה */ }
  }
  function startWatchdog() { if (watchTimer) return; watchTimer = setInterval(watchdog, 30000); if (watchTimer.unref) watchTimer.unref(); }

  // מוודא שהשרת והמנהרה באמת פועלים (אם הוגדרו): מרים מחדש מה שלא עלה, בלי לגעת במה שכבר עובד.
  // רץ אחרי הפעלה, כשהחלון נטען, אחרי יקיצה של המחשב ובכל פתיחה של ההגדרות.
  let ensuring = false;
  async function ensure() {
    if (ensuring || !(cfg.viewEnabled || cfg.adminEnabled)) return;
    ensuring = true;
    try {
      if (!server) { await stopServer(); await startServer(); serverFails = 0; }
      if (cfg.tunnelEnabled && server && !tunnel.proc && !tunnel.starting) startTunnel(true).then(notify);
      notify();
    } catch (e) { /* הניסיון הבא */ } finally { ensuring = false; }
  }
  async function init() {
    load(); msLoad(); startWatchdog();
    if (cfg.viewEnabled || cfg.adminEnabled) await apply();
    [4000, 15000, 45000, 120000, 300000].forEach(t => { const h = setTimeout(() => { ensure(); }, t); if (h.unref) h.unref(); });
  }
  async function shutdown() { if (watchTimer) { clearInterval(watchTimer); watchTimer = null; } stopTunnel(); await stopServer(); }

  return { init, ensure, shutdown, getState, setConfig, qr, getAdminPassword, exportConfig, importConfig, resetConfig };
}

module.exports = { createRemoteServer };
