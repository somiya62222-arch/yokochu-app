// Merge a publish request into data.json (run after decrypt.js, before build.js).
// Usage: node ci/merge_request.js <requestDir>
// requestDir/request.json: { "sermon": { ...entry... }, "image": "image.jpg" (optional, file in requestDir) }
// - The sermon entry is added to SERMONS, or replaces the entry with the same id.
// - If the entry has "zukai" and an image file is present, the image is copied to pages/<zukai>/zukai.jpg
//   so build.js encrypts it into files/<zukai>.json.
const fs = require('fs'), path = require('path');

const dir = process.argv[2];
if (!dir) { console.error('usage: node ci/merge_request.js <requestDir>'); process.exit(1); }
const req = JSON.parse(fs.readFileSync(path.join(dir, 'request.json'), 'utf8'));
const data = JSON.parse(fs.readFileSync('data.json', 'utf8'));

if (!req.sermon) {
  console.log('no sermon in request; nothing to merge (rebuild only)');
  process.exit(0);
}

const e = req.sermon;
const ix = data.SERMONS.findIndex(s => s.id === e.id);
if (ix >= 0) data.SERMONS[ix] = e; else data.SERMONS.push(e);
data.SERMONS.sort((a, b) => b.date.localeCompare(a.date));
console.log('sermon merged:', e.id, e.date, e.title);
if (e.zukai && req.image) {
  const src = path.join(dir, req.image);
  const dstDir = path.join('pages', e.zukai);
  fs.mkdirSync(dstDir, { recursive: true });
  fs.copyFileSync(src, path.join(dstDir, 'zukai.jpg'));
  console.log('image placed:', dstDir + '/zukai.jpg');
}

fs.writeFileSync('data.json', JSON.stringify(data, null, 1));
console.log('data.json updated; SERMONS =', data.SERMONS.length);
