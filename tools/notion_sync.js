#!/usr/bin/env node
// 教会員アプリ → Notion 自動バックアップ同期
// GitHub Actions で実行する。必要な環境変数:
//   APP_PW                アプリのパスワード (GitHub Secrets)
//   NOTION_TOKEN          Notion連携のシークレット (GitHub Secrets)
//   NOTION_PARENT_PAGE_ID 受け入れ先ページのID
// ローカル検証用: DRY_RUN=1 DATA_JSON=<path> IMG_DIR=<path>
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PAGES_BASE = 'https://somiya62222-arch.github.io/yokochu-app/';
const API = 'https://api.notion.com/v1';
const NV = '2022-06-28';
const DRY = !!process.env.DRY_RUN;
const PARENT = (process.env.NOTION_PARENT_PAGE_ID || '').replace(/-/g, '');
const STATE_PATH = path.join(__dirname, 'notion-sync-state.json');
const sleep = ms => new Promise(r => setTimeout(r, ms));

function jd(ds) {
  if (!ds) return '';
  const [y, m, d] = ds.split('-').map(Number);
  return `${y}年${m}月${d}日`;
}
function sha(s) { return crypto.createHash('sha256').update(s).digest('hex'); }

/* ---------- Notion API ---------- */
let lastCall = 0;
async function notion(method, url, body, isUpload) {
  if (DRY) {
    console.log(`[dry] ${method} ${url} ${body ? JSON.stringify(body).slice(0, 120) : ''}`);
    if (method === 'POST' && url.endsWith('/pages')) return { id: 'dry-page-' + Math.random().toString(36).slice(2, 9) };
    if (method === 'POST' && url.endsWith('/file_uploads')) return { id: 'dry-upload', upload_url: 'dry://upload' };
    if (method === 'GET') return { results: [], has_more: false };
    return {};
  }
  for (let attempt = 0; attempt < 4; attempt++) {
    const wait = Math.max(0, 340 - (Date.now() - lastCall));
    if (wait) await sleep(wait);
    lastCall = Date.now();
    const res = await fetch(url, {
      method,
      headers: isUpload ? { Authorization: `Bearer ${process.env.NOTION_TOKEN}`, 'Notion-Version': NV }
        : { Authorization: `Bearer ${process.env.NOTION_TOKEN}`, 'Notion-Version': NV, 'Content-Type': 'application/json' },
      body: isUpload ? body : (body ? JSON.stringify(body) : undefined),
    });
    if (res.ok) return res.json();
    if ((res.status === 429 || res.status >= 500) && attempt < 3) {
      const ra = Number(res.headers.get('retry-after')) || 0;
      await sleep(Math.max(ra * 1000, 1500 * (attempt + 1)));
      continue;
    }
    const t = await res.text();
    throw new Error(`Notion ${method} ${url} -> ${res.status}: ${t.slice(0, 300)}`);
  }
  throw new Error('Notion retry exhausted');
}
async function uploadImage(bytes, filename) {
  const up = await notion('POST', `${API}/file_uploads`, { filename, content_type: 'image/jpeg' });
  if (DRY) return up.id;
  const form = new FormData();
  form.append('file', new Blob([bytes], { type: 'image/jpeg' }), filename);
  await notion('POST', up.upload_url, form, true);
  return up.id;
}
async function listChildren(blockId) {
  const out = [];
  let cursor;
  do {
    const q = new URLSearchParams({ page_size: '100' });
    if (cursor) q.set('start_cursor', cursor);
    const r = await notion('GET', `${API}/blocks/${blockId}/children?${q}`);
    out.push(...r.results);
    cursor = r.has_more ? r.next_cursor : null;
  } while (cursor);
  return out;
}
async function createPage(parentId, title) {
  const r = await notion('POST', `${API}/pages`, {
    parent: { page_id: parentId },
    properties: { title: [{ type: 'text', text: { content: title } }] },
  });
  return r.id;
}

/* ---------- rich text / blocks ---------- */
function rt(text) {
  let s = String(text ?? '');
  if (!s) return [{ type: 'text', text: { content: '' } }];
  const out = [];
  while (s.length > 2000) { out.push({ type: 'text', text: { content: s.slice(0, 2000) } }); s = s.slice(2000); }
  out.push({ type: 'text', text: { content: s } });
  return out;
}
function toBlock(d, uploadId) {
  switch (d.kind) {
    case 'h1': return { object: 'block', type: 'heading_1', heading_1: { rich_text: rt(d.text) } };
    case 'h2': return { object: 'block', type: 'heading_2', heading_2: { rich_text: rt(d.text) } };
    case 'p': return { object: 'block', type: 'paragraph', paragraph: { rich_text: rt(d.text) } };
    case 'li': return { object: 'block', type: 'bulleted_list_item', bulleted_list_item: { rich_text: rt(d.text) } };
    case 'quote': return { object: 'block', type: 'quote', quote: { rich_text: rt(d.text) } };
    case 'link': return { object: 'block', type: 'bulleted_list_item', bulleted_list_item: { rich_text: [{ type: 'text', text: { content: d.text, link: { url: d.url } } }] } };
    case 'img': return { object: 'block', type: 'image', image: { type: 'file_upload', file_upload: { id: uploadId } } };
  }
  throw new Error('unknown block kind ' + d.kind);
}

/* ---------- app data ---------- */
async function deriveKey(pw, salt) {
  const subtle = crypto.webcrypto.subtle;
  const base = await subtle.importKey('raw', new TextEncoder().encode(pw), 'PBKDF2', false, ['deriveKey']);
  return subtle.deriveKey({ name: 'PBKDF2', salt, iterations: 600000, hash: 'SHA-256' }, base, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
}
async function decryptBuf(key, iv, ct) {
  const pt = await crypto.webcrypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, ct);
  return Buffer.from(pt);
}

let KEY = null;
const fileCache = {};
async function imageBytes(imgId, idx) {
  // returns Buffer of page idx (0-based) of the app file imgId
  if (process.env.IMG_DIR) {
    const dir = path.join(process.env.IMG_DIR, imgId);
    const files = fs.readdirSync(dir).sort();
    return fs.readFileSync(path.join(dir, files[idx]));
  }
  if (!fileCache[imgId]) {
    const r = await fetch(`${PAGES_BASE}files/${imgId}.json`);
    if (!r.ok) throw new Error(`fetch files/${imgId}.json -> ${r.status}`);
    const j = await r.json();
    const pt = await decryptBuf(KEY, Buffer.from(j.iv, 'base64'), Buffer.from(j.ct, 'base64'));
    fileCache[imgId] = JSON.parse(pt.toString('utf8')); // base64 strings
  }
  return Buffer.from(fileCache[imgId][idx], 'base64');
}
async function imageCount(imgId) {
  if (process.env.IMG_DIR) return fs.readdirSync(path.join(process.env.IMG_DIR, imgId)).length;
  await imageBytes(imgId, 0);
  return fileCache[imgId].length;
}
async function imgDescriptors(imgId) {
  if (!imgId) return [];
  const n = await imageCount(imgId);
  const out = [];
  for (let i = 0; i < n; i++) {
    const bytes = await imageBytes(imgId, i);
    out.push({ kind: 'img', imgId, idx: i, hash: sha(bytes) });
  }
  return out;
}

/* ---------- desired tree ---------- */
async function buildTree(d) {
  const cats = []; // {name, docs:[{key,title,blocks}]}
  const addCat = (name, docs) => cats.push({ name, docs });
  const P = text => ({ kind: 'p', text });
  const LI = text => ({ kind: 'li', text });

  addCat('週報', await Promise.all(d.BULLETINS.map(async b => ({
    key: `doc:bulletin:${b.img}`, title: `${jd(b.date)} 週報`,
    blocks: [LI(`日付：${jd(b.date)}`), ...(b.note ? [P(b.note)] : []), ...(await imgDescriptors(b.img))],
  }))));
  addCat('月間予定表', await Promise.all(d.MONTHLIES.map(async m => ({
    key: `doc:monthly:${m.img}`, title: `${m.y}年${m.m}月 月間予定表`,
    blocks: [...(await imgDescriptors(m.img))],
  }))));
  addCat('月報', await Promise.all(d.GEPPO.map(async g => ({
    key: `doc:geppo:${g.img}`, title: `${g.y}年${g.m}月号 月報`,
    blocks: [...(await imgDescriptors(g.img))],
  }))));
  addCat('配布物・掲示物', await Promise.all(d.HANDOUTS.map(async h => ({
    key: `doc:handout:${h.id}`, title: h.name,
    blocks: [LI(`分類：${h.cat || ''}`), LI(`発行元：${h.from || ''}`),
      ...(h.date ? [LI(`日付：${jd(h.date)}`)] : []), ...(h.until ? [LI(`掲載期限：${jd(h.until)}`)] : []),
      ...(h.sum ? [P(h.sum)] : []), ...(await imgDescriptors(h.img))],
  }))));
  addCat('教会学校', await Promise.all(d.CS.map(async c => ({
    key: `doc:cs:${c.id}`, title: c.name,
    blocks: [LI(`分類：${c.cat || ''}`), ...(c.date ? [LI(`日付：${jd(c.date)}`)] : []),
      ...(c.sum ? [P(c.sum)] : []), ...(await imgDescriptors(c.img))],
  }))));
  addCat('説教要約', await Promise.all(d.SERMONS.map(async s => {
    const praise = s.venue === 'praise';
    const title = praise ? `${jd(s.date)} YOKOHAMAプレイズ ${s.ref}` : `${jd(s.date)} ${s.title}`;
    const blocks = [LI(`日付：${jd(s.date)}`), LI(`説教者：${s.by || ''}`), LI(`聖書箇所：${s.ref || ''}`)];
    if (praise) blocks.push(LI('YOKOHAMAプレイズのメッセージ'));
    if (s.lead) blocks.push(P(`（${s.lead}）`));
    if (s.verseText) blocks.push({ kind: 'quote', text: `${s.verseText}（${s.verseRef || ''}）` });
    for (const para of s.body || []) if (para) blocks.push(P(para));
    if (s.zukai) {
      blocks.push({ kind: 'h2', text: `図解（${s.zukaiBy === 'Muse' ? 'Muse' : 'Gemini'}作成）` });
      blocks.push(...await imgDescriptors(s.zukai));
    }
    return { key: `doc:sermon:${s.id}`, title, blocks };
  })));
  addCat('資料', await Promise.all(d.SHIRYO.map(async r => ({
    key: `doc:shiryo:${r.id}`, title: r.name,
    blocks: [...(r.group ? [LI(`グループ：${r.group}`)] : []), ...(r.date ? [LI(`日付：${jd(r.date)}`)] : []),
      ...(await imgDescriptors(r.img))],
  }))));
  addCat('その他', d.OTHER.map(o => ({
    key: `doc:other:${o.id}`, title: o.name,
    blocks: (o.links || []).map(l => ({ kind: 'link', text: `${jd(l.date)} ${l.title}`, url: l.url })),
  })));
  addCat('PICKUP', await Promise.all(d.PICKUP.map(async p => ({
    key: `doc:pickup:${p.id}`, title: p.name,
    blocks: [LI(`グループ：${p.group || ''}`), ...(p.until ? [LI(`掲載期限：${jd(p.until)}`)] : []),
      ...(p.text ? [P(p.text)] : []), ...(await imgDescriptors(p.img))],
  }))));

  // 今週の予定 (WEEK) は親ページ直下の1ページ
  const w = d.WEEK;
  const wblocks = [];
  for (const it of w.items || []) {
    if (it.day) wblocks.push({ kind: 'h2', text: it.day });
    wblocks.push(LI(it.note ? `${it.what}（${it.note}）` : it.what));
  }
  const weekDoc = { key: 'doc:week', title: `今週の予定（${jd(w.from)}の週）`, blocks: wblocks };
  return { cats, weekDoc };
}

function docHash(doc) {
  return sha(JSON.stringify(doc.blocks.map(b => b.kind === 'img' ? { k: 'img', h: b.hash } : b)));
}

/* ---------- sync ---------- */
async function writeBlocks(pageId, doc) {
  const blocks = [];
  for (const d of doc.blocks) {
    if (d.kind === 'img') {
      const bytes = await imageBytes(d.imgId, d.idx);
      const upId = await uploadImage(bytes, `${doc.key.replace(/[^a-z0-9]+/gi, '_')}-${d.idx + 1}.jpg`);
      blocks.push(toBlock(d, upId));
    } else {
      blocks.push(toBlock(d));
    }
  }
  for (let i = 0; i < blocks.length; i += 100) {
    await notion('PATCH', `${API}/blocks/${pageId}/children`, { children: blocks.slice(i, i + 100) });
  }
}
async function clearBlocks(pageId) {
  const kids = await listChildren(pageId);
  for (const k of kids) {
    if (k.type === 'child_page') continue;
    await notion('DELETE', `${API}/blocks/${k.id}`);
  }
}

async function main() {
  if (!PARENT) throw new Error('NOTION_PARENT_PAGE_ID is not set');
  let data;
  if (process.env.DATA_JSON) {
    data = JSON.parse(fs.readFileSync(process.env.DATA_JSON, 'utf8'));
  } else {
    const html = await (await fetch(`${PAGES_BASE}index.html`)).text();
    const m = html.match(/const ENC="([^"]+)"/);
    if (!m) throw new Error('ENC not found in index.html');
    const raw = Buffer.from(m[1], 'base64');
    KEY = await deriveKey(process.env.APP_PW, raw.subarray(0, 16));
    const pt = await decryptBuf(KEY, raw.subarray(16, 28), raw.subarray(28));
    data = JSON.parse(pt.toString('utf8'));
  }

  const { cats, weekDoc } = await buildTree(data);
  let state = { nodes: {} };
  if (fs.existsSync(STATE_PATH)) state = JSON.parse(fs.readFileSync(STATE_PATH, 'utf8'));
  const seen = new Set();
  let created = 0, updated = 0, archived = 0;

  async function syncDoc(parentId, doc) {
    seen.add(doc.key);
    const h = docHash(doc);
    const cur = state.nodes[doc.key];
    if (!cur) {
      const pid = await createPage(parentId, doc.title);
      await writeBlocks(pid, doc);
      state.nodes[doc.key] = { pageId: pid, hash: h };
      created++;
    } else if (cur.hash !== h || cur.title !== doc.title) {
      if (cur.title !== doc.title) {
        await notion('PATCH', `${API}/pages/${cur.pageId}`, {
          properties: { title: [{ type: 'text', text: { content: doc.title } }] },
        });
      }
      if (cur.hash !== h) {
        await clearBlocks(cur.pageId);
        await writeBlocks(cur.pageId, doc);
      }
      state.nodes[doc.key] = { pageId: cur.pageId, hash: h, title: doc.title };
      updated++;
    }
  }

  // 親ページ直下: カテゴリページと「今週の予定」
  for (const cat of cats) {
    const ck = `cat:${cat.name}`;
    seen.add(ck);
    if (!state.nodes[ck]) {
      const pid = await createPage(PARENT, cat.name);
      state.nodes[ck] = { pageId: pid };
      created++;
    }
    const catPageId = state.nodes[ck].pageId;
    // 新しいページが上に来るよう、作成は古い順に行う
    const docsAsc = [...cat.docs].reverse();
    for (const doc of docsAsc) await syncDoc(catPageId, doc);
  }
  await syncDoc(PARENT, weekDoc);

  // アプリから消えた文書はアーカイブ
  for (const key of Object.keys(state.nodes)) {
    if (key.startsWith('doc:') && !seen.has(key)) {
      await notion('PATCH', `${API}/pages/${state.nodes[key].pageId}`, { archived: true });
      delete state.nodes[key];
      archived++;
    }
  }

  // 親ページ末尾の同期情報
  const today = new Date().toLocaleDateString('ja-JP', { timeZone: 'Asia/Tokyo', year: 'numeric', month: 'long', day: 'numeric' });
  const infoText = `教会員アプリの自動バックアップです。最終同期：${today}（週報${data.BULLETINS.length}件・説教要約${data.SERMONS.length}件・配布物${data.HANDOUTS.length}件など）`;
  const infoHash = sha(infoText);
  const prev = state.nodes['__parent__'];
  if (!prev || prev.hash !== infoHash) {
    if (prev && prev.blockIds) for (const bid of prev.blockIds) await notion('DELETE', `${API}/blocks/${bid}`);
    if (DRY) {
      state.nodes['__parent__'] = { blockIds: ['dry-info'], hash: infoHash };
    } else {
      await notion('PATCH', `${API}/blocks/${PARENT}/children`, { children: [toBlock({ kind: 'p', text: infoText })] });
      const kids = await listChildren(PARENT);
      const mine = kids.filter(k => k.type === 'paragraph');
      state.nodes['__parent__'] = { blockIds: mine.length ? [mine[mine.length - 1].id] : [], hash: infoHash };
    }
  }

  state.lastSync = new Date().toISOString();
  if (!DRY) fs.writeFileSync(STATE_PATH, JSON.stringify(state, null, 2));
  console.log(`done. created=${created} updated=${updated} archived=${archived}`);
}

main().catch(e => { console.error(e); process.exit(1); });
