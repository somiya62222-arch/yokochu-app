// 教会員アプリ → Googleドライブ 自動バックアップ
// GitHub Actions から実行する。アプリを復号し、Googleドライブの指定フォルダへ
// 「読める形（data.json＋画像）」と「暗号化のままの複製（index.html＋files/）」を同期する。
// 差分は tools/drive-sync-state.json（パスのmd5とドライブのファイルID）で管理し、
// 変わったファイルだけ上げ直す。アプリから消えたファイルはドライブ側でゴミ箱へ移す。
//
// 必要な環境変数: APP_PW（アプリのパスワード）, GDRIVE_SA_KEY（サービスアカウントJSON全文）,
//                 GDRIVE_FOLDER_ID（バックアップ先フォルダのID）
// ローカル確認用: DRY_RUN=1 DATA_JSON=<data.json> IMG_DIR=<復号済み画像フォルダ> ENC_DIR=<暗号化filesフォルダ>
//                 INDEX_HTML=<index.html> REPO_DIR=<tools/等のあるフォルダ>
const fs = require('fs'), path = require('path'), crypto = require('crypto');

const DRY = !!process.env.DRY_RUN;
const ROOT = process.env.REPO_DIR || '.';
const sleep = ms => new Promise(r => setTimeout(r, ms));
const md5 = buf => crypto.createHash('md5').update(buf).digest('hex');

// ---------- アプリの復号 ----------
async function deriveKey(pw, salt) {
  const { subtle } = globalThis.crypto;
  const base = await subtle.importKey('raw', new TextEncoder().encode(pw), 'PBKDF2', false, ['deriveKey']);
  return subtle.deriveKey({ name: 'PBKDF2', salt, iterations: 600000, hash: 'SHA-256' }, base, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
}
async function decryptApp() {
  const html = fs.readFileSync(process.env.INDEX_HTML || path.join(ROOT, 'index.html'), 'utf8');
  const m = html.match(/const ENC="([^"]+)"/);
  if (!m) throw new Error('index.html から ENC が見つかりません');
  const raw = Buffer.from(m[1], 'base64');
  const salt = raw.subarray(0, 16), iv = raw.subarray(16, 28), ct = raw.subarray(28);
  const key = await deriveKey(process.env.APP_PW, salt);
  const pt = await globalThis.crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, ct);
  return { data: JSON.parse(new TextDecoder().decode(pt)), key, html: Buffer.from(html, 'utf8') };
}
async function decryptDoc(key, encJsonText) {
  const j = JSON.parse(encJsonText);
  const pt = await globalThis.crypto.subtle.decrypt({ name: 'AES-GCM', iv: Buffer.from(j.iv, 'base64') }, key, Buffer.from(j.ct, 'base64'));
  return JSON.parse(new TextDecoder().decode(pt)); // base64文字列の配列
}

// ---------- バックアップ対象の組み立て ----------
// 戻り値: Map<ドライブ上のパス, {buf, mime}>
async function buildDesired() {
  const files = new Map();
  const add = (p, buf, mime) => files.set(p, { buf, mime });
  if (DRY && process.env.DATA_JSON) {
    const data = JSON.parse(fs.readFileSync(process.env.DATA_JSON, 'utf8'));
    add('data.json', Buffer.from(JSON.stringify(data, null, 1), 'utf8'), 'application/json');
    if (process.env.INDEX_HTML) add('index.html', fs.readFileSync(process.env.INDEX_HTML), 'text/html');
    const imgDir = process.env.IMG_DIR, encDir = process.env.ENC_DIR;
    if (imgDir) for (const id of fs.readdirSync(imgDir).sort()) {
      const dir = path.join(imgDir, id); if (!fs.statSync(dir).isDirectory()) continue;
      for (const f of fs.readdirSync(dir).sort()) add(`images/${id}/${f}`, fs.readFileSync(path.join(dir, f)), 'image/jpeg');
    }
    if (encDir) for (const f of fs.readdirSync(encDir).sort()) if (f.endsWith('.json')) add(`encrypted/files/${f}`, fs.readFileSync(path.join(encDir, f)), 'application/json');
    return files;
  }
  const { data, key, html } = await decryptApp();
  add('data.json', Buffer.from(JSON.stringify(data, null, 1), 'utf8'), 'application/json');
  add('index.html', html, 'text/html');
  for (const f of ['index.tpl.html']) { const p = path.join(ROOT, f); if (fs.existsSync(p)) add(f, fs.readFileSync(p), 'text/html'); }
  const toolsDir = path.join(ROOT, 'tools');
  if (fs.existsSync(toolsDir)) for (const f of fs.readdirSync(toolsDir).sort()) if (/\.(js|html)$/.test(f)) add(`tools/${f}`, fs.readFileSync(path.join(toolsDir, f)), 'text/plain');
  const encDir = path.join(ROOT, 'files');
  const ids = fs.existsSync(encDir) ? fs.readdirSync(encDir).filter(f => f.endsWith('.json')).sort() : [];
  for (const f of ids) {
    const text = fs.readFileSync(path.join(encDir, f), 'utf8');
    add(`encrypted/files/${f}`, Buffer.from(text, 'utf8'), 'application/json');
    const id = f.replace(/\.json$/, '');
    const pages = await decryptDoc(key, text);
    pages.forEach((b64, i) => add(`images/${id}/${String(i + 1).padStart(2, '0')}.jpg`, Buffer.from(b64, 'base64'), 'image/jpeg'));
  }
  return files;
}

// ---------- Googleドライブ API ----------
async function getAccessToken() {
  const sa = JSON.parse(process.env.GDRIVE_SA_KEY);
  const now = Math.floor(Date.now() / 1000);
  const b64 = o => Buffer.from(JSON.stringify(o)).toString('base64url');
  const unsigned = `${b64({ alg: 'RS256', typ: 'JWT' })}.${b64({ iss: sa.client_email, scope: 'https://www.googleapis.com/auth/drive', aud: 'https://oauth2.googleapis.com/token', iat: now, exp: now + 3600 })}`;
  const sig = crypto.createSign('RSA-SHA256').update(unsigned).sign(sa.private_key, 'base64url');
  const res = await fetch('https://oauth2.googleapis.com/token', { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer', assertion: `${unsigned}.${sig}` }) });
  if (!res.ok) throw new Error('トークン取得に失敗: ' + res.status + ' ' + (await res.text()).slice(0, 200));
  return (await res.json()).access_token;
}
class Drive {
  constructor(token, rootId) { this.token = token; this.rootId = rootId; this.folderCache = new Map([['', rootId]]); }
  async api(url, opts = {}, tries = 3) {
    for (let i = 0; ; i++) {
      const res = await fetch(url, { ...opts, headers: { Authorization: 'Bearer ' + this.token, ...(opts.headers || {}) } });
      if ((res.status === 429 || res.status >= 500) && i < tries) { await sleep(1500 * (i + 1)); continue; }
      if (!res.ok) throw new Error(`Drive API ${res.status}: ${(await res.text()).slice(0, 200)}`);
      return res.status === 204 ? null : res.json();
    }
  }
  async ensureFolder(dirPath) {
    if (this.folderCache.has(dirPath)) return this.folderCache.get(dirPath);
    const parentPath = dirPath.includes('/') ? dirPath.slice(0, dirPath.lastIndexOf('/')) : '';
    const parentId = await this.ensureFolder(parentPath);
    const name = dirPath.slice(dirPath.lastIndexOf('/') + 1);
    const q = encodeURIComponent(`'${parentId}' in parents and name='${name.replace(/'/g, "\\'")}' and mimeType='application/vnd.google-apps.folder' and trashed=false`);
    const found = await this.api(`https://www.googleapis.com/drive/v3/files?q=${q}&fields=files(id,name)`);
    let id = found.files && found.files[0] && found.files[0].id;
    if (!id) {
      const created = await this.api('https://www.googleapis.com/drive/v3/files', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ name, mimeType: 'application/vnd.google-apps.folder', parents: [parentId] }) });
      id = created.id;
    }
    this.folderCache.set(dirPath, id);
    return id;
  }
  async uploadNew(parentId, name, buf, mime) {
    const boundary = 'bk' + crypto.randomBytes(8).toString('hex');
    const meta = Buffer.from(JSON.stringify({ name, parents: [parentId] }), 'utf8');
    const body = Buffer.concat([Buffer.from(`--${boundary}\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n`), meta, Buffer.from(`\r\n--${boundary}\r\nContent-Type: ${mime}\r\n\r\n`), buf, Buffer.from(`\r\n--${boundary}--`)]);
    const r = await this.api('https://www.googleapis.com/upload/drive/v3/files?uploadType=multipart&fields=id', { method: 'POST', headers: { 'Content-Type': `multipart/related; boundary=${boundary}` }, body });
    return r.id;
  }
  async update(id, buf, mime) {
    await this.api(`https://www.googleapis.com/upload/drive/v3/files/${id}?uploadType=media`, { method: 'PATCH', headers: { 'Content-Type': mime }, body: buf });
  }
  async trash(id) {
    await this.api(`https://www.googleapis.com/drive/v3/files/${id}`, { method: 'PATCH', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ trashed: true }) });
  }
}

// ---------- 本体 ----------
(async () => {
  const desired = await buildDesired();
  let total = 0; for (const { buf } of desired.values()) total += buf.length;
  console.log(`対象 ${desired.size} ファイル / ${(total / 1048576).toFixed(1)} MB`);
  const statePath = path.join(ROOT, 'tools', 'drive-sync-state.json');
  let state = { files: {} };
  if (fs.existsSync(statePath)) { try { state = JSON.parse(fs.readFileSync(statePath, 'utf8')); } catch (e) { /*壊れていたら作り直す*/ } }
  if (DRY) {
    let nNew = 0, nChg = 0;
    for (const [p, { buf }] of desired) { const h = md5(buf); if (!state.files[p]) nNew++; else if (state.files[p].md5 !== h) nChg++; }
    const gone = Object.keys(state.files).filter(p => !desired.has(p));
    console.log(`DRY_RUN: 新規 ${nNew} / 変更 ${nChg} / 削除 ${gone.length}`);
    for (const [p, { buf }] of [...desired.entries()].slice(0, 12)) console.log('  ', p, buf.length);
    return;
  }
  if (!process.env.APP_PW || !process.env.GDRIVE_SA_KEY || !process.env.GDRIVE_FOLDER_ID) throw new Error('環境変数 APP_PW / GDRIVE_SA_KEY / GDRIVE_FOLDER_ID が必要です');
  const token = await getAccessToken();
  const drive = new Drive(token, process.env.GDRIVE_FOLDER_ID);
  const next = { files: {} };
  let up = 0, skip = 0, del = 0;
  for (const [p, { buf, mime }] of desired) {
    const h = md5(buf), prev = state.files[p];
    const dirPath = p.includes('/') ? p.slice(0, p.lastIndexOf('/')) : '';
    const name = p.slice(p.lastIndexOf('/') + 1);
    if (prev && prev.md5 === h && prev.id) { next.files[p] = prev; skip++; continue; }
    const parentId = await drive.ensureFolder(dirPath);
    if (prev && prev.id) { await drive.update(prev.id, buf, mime); next.files[p] = { id: prev.id, md5: h }; }
    else { const id = await drive.uploadNew(parentId, name, buf, mime); next.files[p] = { id, md5: h }; }
    up++; await sleep(120);
  }
  for (const p of Object.keys(state.files)) if (!desired.has(p) && state.files[p].id) { await drive.trash(state.files[p].id); del++; await sleep(120); }
  next.updatedAt = new Date().toISOString();
  fs.writeFileSync(statePath, JSON.stringify(next, null, 1));
  console.log(`完了: アップロード ${up} / 変更なし ${skip} / 削除 ${del}`);
})().catch(e => { console.error('エラー:', e.message); process.exit(1); });
