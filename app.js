const $ = id => document.getElementById(id);
const el = (tag, cls = '', text = '') => { const e = document.createElement(tag); if (cls) e.className = cls; if (text !== '') e.textContent = text; return e; };

const BAD_EXT = ['apk','exe','bat','scr','zip','msi','cmd','vbs','jar','rar','ps1'];
const BAD_TLD = ['xyz','top','click','icu','vip','tk','ml','ga','cf','gq','buzz','rest'];
const SHORTENERS = ['bit.ly','tinyurl.com','s.id','t.co','cutt.ly','shorturl.at','rb.gy','is.gd','ow.ly'];
const SUFFIX2 = ['co.id','go.id','ac.id','or.id','web.id','my.id','sch.id','net.id','biz.id','co.uk','com.au','com.sg','com.my'];
const DANGER_SCHEME = ['javascript','data','vbscript','file'];
const BAIT = ['login','verif','update','secure','akun','account','password','otp','konfirmasi','hadiah'];
// Layanan berbagi file: domainnya sah, tapi isinya sering disalahgunakan (mis. APK berisi malware)
const SHARE_HOSTS = {
  'drive.google.com': 'Google Drive', 'drive.usercontent.google.com': 'Google Drive',
  'mediafire.com': 'MediaFire', 'dropbox.com': 'Dropbox', 'dropboxusercontent.com': 'Dropbox',
  't.me': 'Telegram', 'telegram.me': 'Telegram', 'telegra.ph': 'Telegra.ph',
  'mega.nz': 'MEGA', 'wetransfer.com': 'WeTransfer', 'we.tl': 'WeTransfer',
  '1drv.ms': 'OneDrive', 'onedrive.live.com': 'OneDrive', 'box.com': 'Box', 'sendspace.com': 'Sendspace' };
const BRANDS = { bca:['bca.co.id','klikbca.com'], bri:['bri.co.id'], mandiri:['bankmandiri.co.id'], bni:['bni.co.id'],
  dana:['dana.id'], ovo:['ovo.id'], gopay:['gopay.co.id','gojek.com'], shopee:['shopee.co.id'], tokopedia:['tokopedia.com'],
  jnt:['jet.co.id'], jne:['jne.co.id'], pajak:['pajak.go.id'], kemenkeu:['kemenkeu.go.id'], kominfo:['kominfo.go.id','komdigi.go.id'] };
const ST = {
  safe:   { label:'AMAN', text:'text-emerald-400', bg:'bg-emerald-500', border:'border-emerald-500/40', soft:'bg-emerald-500/10', desc:'Tidak ditemukan pola penipuan yang umum.' },
  warn:   { label:'MENCURIGAKAN', text:'text-amber-400', bg:'bg-amber-500', border:'border-amber-500/40', soft:'bg-amber-500/10', desc:'Ada tanda-tanda yang perlu diwaspadai. Periksa sebelum membuka.' },
  danger: { label:'BAHAYA TINGGI', text:'text-rose-400', bg:'bg-rose-500', border:'border-rose-500/40', soft:'bg-rose-500/10', desc:'Sangat mungkin penipuan. Jangan klik, jangan isi data apa pun.' } };
let lastReport = '';

const decodeSafe = s => { try { return decodeURIComponent(s); } catch { return s; } };
const defang = s => s.replace(/^http/i, 'hxxp').replace(/\./g, '[.]');

function splitHost(host) {
  const parts = host.split('.');
  const n = SUFFIX2.includes(parts.slice(-2).join('.')) && parts.length > 2 ? 2 : 1;
  const tld = parts.slice(-n).join('.');
  const domain = parts[parts.length - n - 1] || '';
  return { sub: parts.slice(0, Math.max(0, parts.length - n - 1)).join('.'), domain, tld, reg: domain ? domain + '.' + tld : host };
}

// Cocok hanya jika host sama persis atau subdomain sungguhan (akhiran ".domain")
const findShareService = host => {
  const d = Object.keys(SHARE_HOSTS).find(k => host === k || host.endsWith('.' + k));
  return d ? SHARE_HOSTS[d] : null;
};

function analyze(raw) {
  raw = String(raw).trim().slice(0, 2048);
  if (!raw) return null;
  const sm = /^([a-z][a-z0-9+-]*):(?!\d)/i.exec(raw);
  const scheme = sm ? sm[1].toLowerCase() : null;
  if (scheme && DANGER_SCHEME.includes(scheme)) return { type: 'danger-scheme', raw, scheme };
  if ((scheme && !['http','https'].includes(scheme)) || /\s/.test(raw)) return { type: 'text', raw };
  let url;
  try { url = new URL(scheme ? raw : 'http://' + raw); } catch { return { type: 'text', raw }; }
  const host = url.hostname.toLowerCase();
  const isIP = /^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.startsWith('[');
  if (!isIP && !host.includes('.')) return { type: 'text', raw };

  const f = []; let score = 0, forceDanger = false;
  // pts disimpan per temuan supaya lencana di UI dan skor total berasal dari sumber yang sama
  const hit = (pts, lvl, t, d) => { score += pts; f.push({ lvl, t, d, pts }); };
  const ok = (t, d) => f.push({ lvl: 'ok', t, d, pts: 0 });
  // note = peringatan kuning 0 poin: tidak mengubah skor, hanya menampilkan info
  const note = (t, d) => f.push({ lvl: 'warn', t, d, pts: 0, info: true });
  const p = isIP ? { sub: '', domain: host, tld: '', reg: host } : splitHost(host);
  const path = decodeSafe(url.pathname).toLowerCase();
  const ext = (path.match(/\.([a-z0-9]{2,4})\/?$/) || [])[1];

  if (url.protocol === 'http:') hit(20, 'warn', 'Tidak memakai HTTPS', scheme ? 'Koneksi tidak terenkripsi. Jangan pernah isi password/PIN di link http://.' : 'Protokol tidak ditulis, jadi dianggap http:// (tidak terenkripsi).');
  else ok('Memakai HTTPS', 'Koneksi terenkripsi. Tapi ingat, situs phishing juga bisa pakai HTTPS.');
  if (ext && BAD_EXT.includes(ext)) { forceDanger = true; hit(50, 'bad', `File berbahaya (.${ext})`, ext === 'apk' ? 'Link ini mengunduh aplikasi Android. Modus "undangan/resi/tagihan APK" dipakai untuk mencuri SMS OTP dan menguras rekening.' : 'Link ini langsung mengunduh file berisi program. Jangan dibuka.'); }
  if (BAD_TLD.includes(p.tld)) hit(25, 'warn', `Domain .${p.tld} sering disalahgunakan`, 'Ekstensi domain ini murah/gratis dan sering dipakai situs penipuan.');
  if (isIP) hit(40, 'bad', 'Memakai alamat IP, bukan nama domain', 'Situs resmi hampir selalu memakai nama domain. IP mentah sering dipakai untuk menyembunyikan identitas.');
  if (SHORTENERS.includes(host) || SHORTENERS.includes(p.reg)) hit(20, 'warn', 'Link pendek (shortener)', 'Tujuan akhirnya tersembunyi. Kamu tidak tahu akan dibawa ke mana sebelum diklik.');
  if (url.username || url.password) hit(45, 'bad', 'Trik karakter "@"', `Teks sebelum "@" diabaikan browser. Tujuan aslinya adalah ${host}.`);
  if (host.includes('xn--')) hit(35, 'bad', 'Huruf palsu (punycode/homograph)', 'Domain memakai huruf yang mirip (mis. huruf Kiril) agar terlihat seperti situs asli.');

  const labels = host.split(/[.-]/);
  for (const [kw, offs] of Object.entries(BRANDS)) {
    if (!labels.some(l => l === kw || (kw.length > 3 ? l.includes(kw) : l.startsWith(kw) || l.endsWith(kw)))) continue;
    if (offs.includes(p.reg)) ok(`Domain resmi ${kw.toUpperCase()}`, `${p.reg} terdaftar sebagai domain resmi.`);
    else hit(45, 'bad', `Menyamar sebagai ${kw.toUpperCase()}`, `Ada nama "${kw}" di link, tapi pemilik aslinya adalah ${p.reg}, bukan domain resmi (${offs.join(', ')}).`);
    break;
  }
  if ((host.match(/\./g) || []).length > 3) hit(15, 'warn', 'Subdomain berlapis-lapis', 'Penipu menumpuk subdomain supaya nama domain asli tidak kelihatan.');
  const bait = BAIT.find(w => (path + decodeSafe(url.search)).toLowerCase().includes(w));
  if (bait) hit(10, 'warn', `Kata pancingan "${bait}"`, 'Halaman phishing sering memakai kata seperti login/verifikasi agar kamu mengisi data.');
  if (url.port) hit(10, 'warn', `Port tidak biasa (:${url.port})`, 'Situs normal jarang memakai port khusus.');
  if (raw.length > 120) hit(10, 'warn', 'URL sangat panjang', 'URL panjang sering dipakai untuk menyembunyikan bagian berbahaya.');
  const share = isIP ? null : findShareService(host);
  if (share) note(`Layanan berbagi file (${share})`, `Domain ${share} sendiri aman, tapi siapa pun bisa mengunggah file ke sana, dan penipu sering menaruh APK atau file berbahaya di layanan seperti ini. Pastikan kamu kenal pengirimnya dan jangan pasang APK dari link yang tidak kamu minta.`);
  if (!f.some(x => x.lvl !== 'ok')) ok('Tidak ada pola berbahaya umum', 'Tetap pastikan kamu memang mengenal situs ini.');

  // sum = total poin mentah; score = skor akhir setelah aturan minimum/maksimum
  const sum = score;
  score = Math.min(100, forceDanger ? Math.max(score, 75) : score);
  let adj = '';
  if (score > sum) adj = 'file berbahaya otomatis dinaikkan ke minimum 75';
  else if (score < sum) adj = 'skor dibatasi maksimum 100';
  const status = forceDanger || score >= 60 ? 'danger' : score >= 25 ? 'warn' : 'safe';
  const order = { bad: 0, warn: 1, ok: 2 };
  return { type: 'url', raw, url, host, p, score, sum, adj, status, f: f.sort((a, b) => order[a.lvl] - order[b.lvl]) };
}

function buildReport(r) {
  const L = ['*Laporan Link & QR X-Ray*', 'Isi: ' + defang(r.raw)];
  if (r.type !== 'url') L.push(r.type === 'danger-scheme' ? `Status: BAHAYA (skema ${r.scheme}:)` : 'Status: Bukan tautan web');
  else {
    L.push(`Status: ${ST[r.status].label} (skor ${r.score}/100)`, 'Domain asli: ' + defang(r.p.reg), '', 'Temuan:');
    r.f.forEach(x => L.push((x.lvl === 'ok' ? '[OK] ' : '[!] ') + x.t + (x.pts > 0 ? ` (+${x.pts})` : x.info ? ' (info)' : '')));
    if (r.adj) L.push('', `Catatan: total poin ${r.sum}, skor akhir ${r.score} (${r.adj}).`);
  }
  L.push('', '(Link sengaja ditulis hxxp & [.] agar tidak terklik)');
  return L.join('\n');
}

const card = (extra = '') => el('div', 'card border border-zinc-800 rounded-2xl p-5 sm:p-6 ' + extra);
const heading = t => el('h3', 'text-xs font-mono uppercase tracking-widest text-zinc-500 mb-4', t);

function actions() {
  const w = el('div', 'grid sm:grid-cols-2 gap-2');
  const c = el('button', 'bg-zinc-800 hover:bg-zinc-700 border border-zinc-700 rounded-xl py-3 font-semibold transition', 'Salin Laporan Analisis');
  c.onclick = async () => {
    try { await navigator.clipboard.writeText(lastReport); }
    catch { const t = el('textarea'); t.value = lastReport; document.body.append(t); t.select(); document.execCommand('copy'); t.remove(); }
    c.textContent = 'Tersalin'; setTimeout(() => c.textContent = 'Salin Laporan Analisis', 2000);
  };
  const wa = el('a', 'text-center bg-emerald-600 hover:bg-emerald-500 rounded-xl py-3 font-semibold transition', 'Bagikan ke WhatsApp');
  wa.href = 'https://wa.me/?text=' + encodeURIComponent(lastReport); wa.target = '_blank'; wa.rel = 'noopener noreferrer';
  w.append(c, wa); return w;
}

function render(r) {
  const box = $('result'); box.replaceChildren(); box.classList.remove('hidden');
  lastReport = buildReport(r);
  if (r.type !== 'url') {
    const s = r.type === 'danger-scheme' ? ST.danger : ST.warn;
    const c = card(`${s.border} ${s.soft}`);
    c.append(el('p', `text-xs font-mono uppercase tracking-widest ${s.text}`, r.type === 'danger-scheme' ? 'Skema berbahaya' : 'Bukan tautan web'),
      el('h2', 'text-xl font-bold mt-1', r.type === 'danger-scheme' ? `Isi ini memakai skema "${r.scheme}:"` : 'Isi QR / teks ini bukan link http atau https'),
      el('p', 'text-sm text-zinc-300 mt-1', r.type === 'danger-scheme' ? 'Skema ini bisa menjalankan kode atau membuka file lokal. Jangan dibuka.' : 'Isinya ditampilkan apa adanya di bawah ini (aman, tidak dijalankan).'),
      el('pre', 'mt-4 bg-zinc-950 border border-zinc-800 rounded-xl p-4 text-xs font-mono whitespace-pre-wrap break-all text-zinc-300', r.raw));
    box.append(c, actions()); box.scrollIntoView({ behavior: 'smooth' }); return;
  }
  const s = ST[r.status];
  const sc = card(`${s.border} ${s.soft}`);
  const top = el('div', 'flex items-end justify-between gap-4 flex-wrap');
  const left = el('div'); const num = el('p', `text-6xl font-black leading-none ${s.text}`, String(r.score));
  num.append(el('span', 'text-xl text-zinc-500 font-semibold', ' / 100'));
  left.append(el('p', 'text-xs font-mono uppercase tracking-widest text-zinc-400 mb-2', 'Skor Risiko'), num);
  top.append(left, el('span', `px-4 py-2 rounded-lg text-sm font-extrabold tracking-wide text-zinc-950 ${s.bg}`, s.label));
  const bar = el('div', 'h-2.5 bg-zinc-800 rounded-full mt-5 overflow-hidden');
  const fill = el('div', `h-full ${s.bg} transition-all duration-1000 ease-out`); fill.style.width = '0%'; bar.append(fill);
  sc.append(top, bar, el('p', 'text-sm text-zinc-300 mt-4', s.desc));
  requestAnimationFrame(() => requestAnimationFrame(() => fill.style.width = r.score + '%'));

  const an = card(); an.append(heading('Anatomi URL'));
  const row = el('div', 'flex flex-wrap gap-2 font-mono text-sm');
  const u = r.url;
  [['Protokol', u.protocol + '//'], ['Subdomain', r.p.sub && r.p.sub + '.'], ['Domain Asli', r.p.domain, true],
   ['TLD', r.p.tld && '.' + r.p.tld], ['Port', u.port && ':' + u.port], ['Path', u.pathname !== '/' && u.pathname],
   ['Query', u.search], ['Fragment', u.hash]].forEach(([k, v, main]) => {
    if (!v) return;
    const b = el('div', `rounded-xl px-3 py-2 border max-w-full ${main ? s.border + ' ' + s.soft + ' ring-1 ring-inset ' + s.border : 'border-zinc-800 bg-zinc-950'}`);
    b.append(el('div', `text-[10px] uppercase tracking-widest font-sans ${main ? s.text : 'text-zinc-500'}`, k), el('div', main ? 'font-bold text-base text-white break-all' : 'text-zinc-300 break-all', v));
    row.append(b);
  });
  const note = el('p', 'text-sm text-zinc-400 mt-4 border-l-2 border-zinc-700 pl-3', 'Pemilik situs ditentukan oleh domain asli: ');
  note.append(el('span', `font-mono font-bold ${s.text}`, r.p.reg), document.createTextNode('. Subdomain dan path bisa dikarang bebas oleh penipu.'));
  an.append(row, note);

  const fl = card(); fl.append(heading('Temuan & Peringatan'));
  // Catatan transparansi kalau skor akhir berbeda dari total poin temuan
  if (r.adj) fl.append(el('p', 'text-xs font-mono text-zinc-500 -mt-2 mb-4', `Total poin temuan ${r.sum}, skor akhir ${r.score} (${r.adj}).`));
  const ul = el('ul', 'divide-y divide-zinc-800');
  const IC = { ok: ['\u2713', 'bg-emerald-500/15 text-emerald-400 border-emerald-500/30'], warn: ['!', 'bg-amber-500/15 text-amber-400 border-amber-500/30'], bad: ['!', 'bg-rose-500/15 text-rose-400 border-rose-500/30'] };
  r.f.forEach(x => {
    const li = el('li', 'flex gap-3 py-3 first:pt-0 last:pb-0'), d = el('div', 'flex-1 min-w-0');
    d.append(el('p', 'font-semibold text-sm', x.t), el('p', 'text-sm text-zinc-400 mt-0.5', x.d));
    li.append(el('span', `shrink-0 w-7 h-7 rounded-lg border grid place-items-center font-bold text-sm ${IC[x.lvl][1]}`, IC[x.lvl][0]), d);
    // Lencana: angka poin untuk temuan yang menambah skor, "info" untuk peringatan 0 poin
    if (x.pts > 0) li.append(el('span', `shrink-0 self-start px-2 py-0.5 rounded-md border font-mono text-xs font-bold ${IC[x.lvl][1]}`, `+${x.pts}`));
    else if (x.info) li.append(el('span', `shrink-0 self-start px-2 py-0.5 rounded-md border font-mono text-xs font-bold ${IC[x.lvl][1]}`, 'info'));
    ul.append(li);
  });
  fl.append(ul);
  box.append(sc, an, fl, actions());
  box.scrollIntoView({ behavior: 'smooth' });
}

const run = raw => { const r = analyze(raw); if (r) render(r); };

function setTab(qr) {
  $('paneUrl').classList.toggle('hidden', qr); $('paneQr').classList.toggle('hidden', !qr);
  const base = 'tab flex items-center justify-center gap-2 py-2.5 rounded-lg text-sm font-semibold transition ';
  const on = base + 'bg-zinc-800 text-white shadow ring-1 ring-zinc-700', off = base + 'text-zinc-400 hover:text-zinc-200';
  $('tabUrl').className = qr ? off : on; $('tabQr').className = qr ? on : off;
}

function qrMsg(text, ok) { const m = $('qrMsg'); m.className = 'text-sm mt-3 ' + (ok ? 'text-emerald-400' : 'text-rose-400'); m.textContent = text; }

function readQR(file) {
  if (typeof jsQR === 'undefined') return qrMsg('Library QR gagal dimuat. Cek koneksi internet.');
  if (!file || !file.type.startsWith('image/')) return qrMsg('File harus berupa gambar.');
  if (file.size > 5 * 1024 * 1024) return qrMsg('Ukuran gambar maksimal 5 MB.');
  const src = URL.createObjectURL(file), img = new Image();
  img.onload = () => {
    const k = Math.min(1, 1200 / Math.max(img.width, img.height));
    const cv = document.createElement('canvas'); cv.width = Math.round(img.width * k); cv.height = Math.round(img.height * k);
    const ctx = cv.getContext('2d'); ctx.drawImage(img, 0, 0, cv.width, cv.height);
    const code = jsQR(ctx.getImageData(0, 0, cv.width, cv.height).data, cv.width, cv.height, { inversionAttempts: 'attemptBoth' });
    URL.revokeObjectURL(src);
    if (!code || !code.data) return qrMsg('QR code tidak terbaca. Coba gambar yang lebih jelas atau dipotong rapi.');
    qrMsg('QR terbaca, isinya sedang dianalisis.', true);
    $('urlInput').value = code.data.slice(0, 2048);
    run(code.data);
  };
  img.onerror = () => { URL.revokeObjectURL(src); qrMsg('Gambar gagal dibuka.'); };
  img.src = src;
}

$('tabUrl').onclick = () => setTab(false);
$('tabQr').onclick = () => setTab(true);
$('scanBtn').onclick = () => run($('urlInput').value);
$('urlInput').addEventListener('keydown', e => { if (e.key === 'Enter') run(e.target.value); });
$('qrFile').addEventListener('change', e => { readQR(e.target.files[0]); e.target.value = ''; });
const drop = $('drop');
['dragenter', 'dragover'].forEach(ev => drop.addEventListener(ev, e => { e.preventDefault(); drop.classList.add('border-emerald-500'); }));
['dragleave', 'drop'].forEach(ev => drop.addEventListener(ev, e => { e.preventDefault(); drop.classList.remove('border-emerald-500'); }));
drop.addEventListener('drop', e => readQR(e.dataTransfer.files[0]));
document.addEventListener('paste', e => {
  const it = [...(e.clipboardData?.items || [])].find(i => i.type.startsWith('image/'));
  if (it) { e.preventDefault(); setTab(true); readQR(it.getAsFile()); }
});
document.querySelectorAll('.preset').forEach(b => b.onclick = () => { setTab(false); $('urlInput').value = b.dataset.p; run(b.dataset.p); });
setTab(false);