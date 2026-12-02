// ============================================================================
// Shelfmark — app.js
//
// APP_VERSION / APP_VERSION_DATE below are a DISPLAY LABEL ONLY (shown in the
// bottom-right version badge, visible even on the lock screen before unlock).
// They are SEPARATE from CACHE_VERSION in service-worker.js and do NOT sync
// automatically — bump both together on every deploy, or the badge and the
// actual cached build can silently drift apart. See CACHE_VERSION's comment
// in service-worker.js, and the deploy checklist in README.md.
// ============================================================================
const APP_VERSION = '1.90.1';
const APP_VERSION_DATE = '2026-12-01';

document.getElementById('versionBadge').textContent = 'v' + APP_VERSION + ' · ' + APP_VERSION_DATE;

// pdf.js — vendored locally under lib/ (no CDN dependency, same approach as
// the companion Family Health & Shield and Ledger apps). pdfjs-dist 4.x+
// only ships ES module builds, so it's loaded via dynamic import() rather
// than a <script> tag. Awaiting this promise at the point of use
// (renderPdfPage()) means it doesn't matter whether this script or the
// module finishes loading first. Worker vendored at lib/pdf.worker.min.mjs —
// must stay in lockstep with lib/pdf.min.mjs's package/version, and so must lib/wasm/
// (image decoders; see wasmUrl at getDocument below).
const pdfjsLibPromise = import('./lib/pdf.min.mjs').then(mod => {
  mod.GlobalWorkerOptions.workerSrc = 'lib/pdf.worker.min.mjs';
  return mod;
});

// ---- crypto / auth ---------------------------------------------------------
// v1.51.8: new passcodes and new encrypted exports use 600,000 rounds. Every
// stored record (the 'auth' record, every backup file) carries its OWN
// iteration count, so shelves and backups made before this keep opening with
// the count they were made with; nothing is migrated. LEGACY is what a backup
// with no `iterations` field at all was made with. MAX stops a crafted backup
// from freezing the tab with an absurd count (the field is read from the file).
const PBKDF2_ITERATIONS = 600000;
const PBKDF2_LEGACY_ITERATIONS = 250000;
const PBKDF2_MAX_ITERATIONS = 1000000;
// Returns a usable iteration count, or 0 if the value is not acceptable.
// undefined/null -> the legacy default; anything present must be a whole
// number from 1 to PBKDF2_MAX_ITERATIONS (strings, floats, NaN, 0, negatives,
// Infinity and huge values are all refused, not "fixed").
function safeIterations(v){
  if(v === undefined || v === null) return PBKDF2_LEGACY_ITERATIONS;
  return (typeof v === 'number' && Number.isInteger(v) && v >= 1 && v <= PBKDF2_MAX_ITERATIONS) ? v : 0;
}
let cryptoKey = null; // held only in memory for this session, never persisted

function randomBytes(n){ return crypto.getRandomValues(new Uint8Array(n)); }
function buf2b64(buf){
  // Do NOT spread the whole buffer into String.fromCharCode(...bytes) — that
  // passes one function argument per byte, and JS engines cap how many
  // arguments a call can take (tens of thousands, well below what a
  // multi-MB encrypted export — PDFs/images/audio, base64'd then
  // re-encrypted — needs). Past that cap it throws "Maximum call stack
  // size exceeded". Build the string in fixed-size chunks instead so it
  // works at any size.
  const bytes = new Uint8Array(buf);
  const CHUNK = 8192;
  let binary = '';
  for(let i = 0; i < bytes.length; i += CHUNK){
    binary += String.fromCharCode.apply(null, bytes.subarray(i, i + CHUNK));
  }
  return btoa(binary);
}
function b642buf(b64){ return Uint8Array.from(atob(b64), c=>c.charCodeAt(0)); }

async function deriveKey(passcode, salt, iterations){
  const enc = new TextEncoder().encode(passcode);
  const baseKey = await crypto.subtle.importKey('raw', enc, 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name:'PBKDF2', salt, iterations, hash:'SHA-256' },
    baseKey, { name:'AES-GCM', length:256 }, false, ['encrypt','decrypt']
  );
}
// `aad` (v1.51.13) is optional AES-GCM additional authenticated data. Nothing
// extra is stored: the same bytes must be supplied again to decrypt, or the tag
// check fails. Only item records use it (see "Item-id binding" below); the
// passcode verifier, prefs record and backup files are encrypted without it.
async function aesEncrypt(key, bytes, aad){
  const iv = randomBytes(12);
  const params = {name:'AES-GCM', iv};
  if(aad) params.additionalData = aad;
  const cipher = await crypto.subtle.encrypt(params, key, bytes);
  return { iv, cipher };
}
async function aesDecrypt(key, iv, cipher, aad){
  const params = {name:'AES-GCM', iv};
  if(aad) params.additionalData = aad;
  return crypto.subtle.decrypt(params, key, cipher);
}
async function encryptJSON(key, obj, aad){
  return aesEncrypt(key, new TextEncoder().encode(JSON.stringify(obj)), aad);
}
async function decryptJSON(key, iv, cipher, aad){
  const plain = await aesDecrypt(key, iv, cipher, aad);
  return JSON.parse(new TextDecoder().decode(plain));
}

// ---- Item-id binding (v1.51.13) ---------------------------------------------
// Each encrypted blob of an item record (metadata, content, draft) is sealed
// with AES-GCM additional data naming the record's id and which blob it is:
//     shelfmark:item:v1:<id>:<meta|content|draft>
// so a blob copied onto another record, or swapped into another slot, no
// longer decrypts. Threat: someone with write access to this browser's
// IndexedDB (not the passcode) rearranging records. It does not hide anything
// and changes no key.
// OLD DATA: blobs written before v1.51.13 have no such data. A record marks
// each blob it has bound with metaBound / contentBound / draftBound = true;
// no marker means "written the old way". The marker only chooses which way to
// try first (so a large old PDF is not decrypted twice on every open); the
// other way is still tried if the first fails. Old blobs pick up the binding
// when they are next written: metadata on a rename/progress/bookmark change,
// content on a note save, drafts on the next autosave, everything on a
// passcode set/remove. A large PDF or recording is not rewritten by ordinary
// use, so it stays in the old form until the passcode is changed.
const ITEM_BLOBS = {
  meta:    { iv:'metaIv',    cipher:'metaCipher',    bound:'metaBound' },
  content: { iv:'contentIv', cipher:'contentCipher', bound:'contentBound' },
  draft:   { iv:'draftIv',   cipher:'draftCipher',   bound:'draftBound' }
};
function itemAad(id, slot){ return new TextEncoder().encode('shelfmark:item:v1:' + id + ':' + slot); }
// Decrypt one blob of a raw item record. Returns the plaintext bytes.
async function openItemBlob(key, rec, slot){
  const f = ITEM_BLOBS[slot];
  const aad = itemAad(rec.id, slot);
  if(rec[f.bound]){
    // Written with the binding: it must verify against THIS record's id. No
    // fallback to the old way, so a blob moved onto another id is refused.
    return aesDecrypt(key, rec[f.iv], rec[f.cipher], aad);
  }
  try{ return await aesDecrypt(key, rec[f.iv], rec[f.cipher]); }
  catch(e){
    // Marker missing but the blob was bound (should not happen: a safety net so
    // a lost marker can never lock someone out of their own data).
    return aesDecrypt(key, rec[f.iv], rec[f.cipher], aad);
  }
}
async function openItemJSON(key, rec, slot){
  return JSON.parse(new TextDecoder().decode(await openItemBlob(key, rec, slot)));
}
// Encrypt bytes into one blob of `rec` (any record object with an id), bound
// to rec.id, and set the marker. Mutates rec.
async function sealItemBlob(key, rec, slot, bytes){
  const f = ITEM_BLOBS[slot];
  const { iv, cipher } = await aesEncrypt(key, bytes, itemAad(rec.id, slot));
  rec[f.iv] = iv; rec[f.cipher] = cipher; rec[f.bound] = true;
}
function sealItemJSON(key, rec, slot, obj){
  return sealItemBlob(key, rec, slot, new TextEncoder().encode(JSON.stringify(obj)));
}

function txSec(mode){ return db.transaction('security', mode).objectStore('security'); }
function getAuth(){ return new Promise(res=>{ const r = txSec('readonly').get('auth'); r.onsuccess=()=>res(r.result||null); r.onerror=()=>res(null); }); }
function putAuth(rec){ return idbWrite('security', st=>st.put(rec)); }

// Two storage modes, recorded in the 'auth' record:
//   'passcode' (default; older records have no `mode` field and are this) —
//       key = PBKDF2(passcode), only ever held in memory.
//   'device'   (v1.47.0, "no passcode") — a random non-extractable AES-256 key
//       is generated once and kept in IndexedDB next to the data, so the app
//       opens straight to the shelf. Everything is still AES-GCM encrypted at
//       rest, but anyone who can open this browser profile can open the shelf.
let authMode = 'passcode';
async function buildPasscodeAuth(passcode){
  const salt = randomBytes(16);
  const key = await deriveKey(passcode, salt, PBKDF2_ITERATIONS);
  const { iv, cipher } = await aesEncrypt(key, new TextEncoder().encode('shelfmark-ok'));
  return { key, rec:{ id:'auth', mode:'passcode', salt: buf2b64(salt), iterations: PBKDF2_ITERATIONS, verifierIv: buf2b64(iv), verifierCipher: buf2b64(cipher) } };
}
async function createPasscode(passcode){
  const { key, rec } = await buildPasscodeAuth(passcode);
  await putAuth(rec);
  cryptoKey = key;
  authMode = 'passcode'; refreshLockButtons();
}
async function buildDeviceAuth(){
  const key = await crypto.subtle.generateKey({ name:'AES-GCM', length:256 }, false, ['encrypt','decrypt']);
  return { key, rec:{ id:'auth', mode:'device', key } };
}
async function createDeviceKeyMode(){
  const { key, rec } = await buildDeviceAuth();
  await putAuth(rec); // rejects if this browser can't store a CryptoKey
  cryptoKey = key;
  authMode = 'device'; refreshLockButtons();
}
async function verifyPasscode(passcode){
  const auth = await getAuth();
  if(!auth || auth.mode === 'device') return false;
  try{
    const salt = b642buf(auth.salt);
    const iters = safeIterations(auth.iterations);
    if(!iters) return false;
    const key = await deriveKey(passcode, salt, iters);
    const plain = await aesDecrypt(key, b642buf(auth.verifierIv), b642buf(auth.verifierCipher));
    if(new TextDecoder().decode(plain) !== 'shelfmark-ok') return false;
    cryptoKey = key;
    return true;
  }catch(e){ return false; } // wrong passcode -> GCM tag check fails -> throws
}
async function wipeAllData(){
  // v1.51.6: also forget the linked notes folder. Its handle lives in a
  // separate IndexedDB ('shelfmark-ext'); leaving it behind let the old folder
  // resurface after "erase and start over" and re-sync on the next focus.
  try{ await extForget(); }catch(e){ /* never let this block the erase itself */ }
  db.close();
  // v1.52.2: "blocked" means another window still has the shelf open. That used to
  // count as done, so the page reloaded while the data was still there (and then
  // waited on the pending delete). Other windows now close themselves when they see
  // the delete (onversionchange), so a short wait is enough; if it is still blocked
  // we say so and do not reload. The delete stays queued and completes on its own.
  const outcome = await new Promise(res=>{
    const r = indexedDB.deleteDatabase('shelfmark');
    let timer = null;
    r.onsuccess = ()=>{ clearTimeout(timer); res('ok'); };
    r.onerror = ()=>{ clearTimeout(timer); res('error'); };
    r.onblocked = ()=>{ timer = setTimeout(()=>res('blocked'), WIPE_BLOCK_WAIT_MS); };
  });
  if(outcome === 'blocked'){
    alert('Not erased yet: another Shelfmark window is still open. Close it, then reload this page. The erase finishes as soon as the other window closes.');
    return;
  }
  reloadPage();
}
let WIPE_BLOCK_WAIT_MS = 5000;

// ---- lock screen wiring -----------------------------------------------------
async function initLockScreen(){
  const auth = await getAuth();
  const confirmInput = document.getElementById('passcodeConfirm');
  const skipBtn = document.getElementById('lockSkipBtn');
  if(skipBtn) skipBtn.style.display = auth ? 'none' : 'inline-block';
  if(auth && auth.mode === 'device'){
    if(auth.key){
      cryptoKey = auth.key;
      authMode = 'device'; refreshLockButtons();
      await unlockApp();
      return;
    }
    // Device-key mode but the browser handed back no key (storage partly
    // cleared, or an old browser) — nothing can be decrypted, so say so.
    document.getElementById('lockTitle').textContent = 'Device key unavailable';
    document.getElementById('lockSub').textContent = 'This shelf was saved without a passcode, but this browser no longer has its key, so it can\'t be opened. You can erase it below and start over, or restore from an encrypted export.';
    document.getElementById('passcodeInput').style.display = 'none';
    confirmInput.style.display = 'none';
    document.getElementById('lockBtn').style.display = 'none';
    document.querySelector('.lock-reset').textContent = 'Erase this shelf';
    return;
  }
  if(!auth){
    document.getElementById('lockTitle').textContent = 'Set a passcode';
    document.getElementById('lockSub').textContent = 'This encrypts everything you add to your shelf. There is no recovery — write it down somewhere safe. Prefer no lock? You can skip it below and change your mind any time (press Ctrl+K, then search "passcode").';
    confirmInput.style.display = 'block';
  } else {
    document.getElementById('lockTitle').textContent = 'Shelfmark is locked';
    document.getElementById('lockSub').textContent = 'Enter your passcode to open your shelf.';
    confirmInput.style.display = 'none';
  }
  document.getElementById('passcodeInput').focus();
}
async function onSkipPasscode(){
  const errEl = document.getElementById('lockError');
  errEl.textContent = '';
  if(!confirm('Use Shelfmark without a passcode?\n\nYour shelf will open straight away, with no lock screen. It is still stored encrypted, but anyone who can open this browser on this device can read it. You can set a passcode later from the command palette (Ctrl+K).')) return;
  try{
    await createDeviceKeyMode();
  }catch(err){
    errEl.textContent = "This browser can't store a device key — please set a passcode instead.";
    return;
  }
  await unlockApp();
}
async function onLockSubmit(){
  const pass = document.getElementById('passcodeInput').value;
  const errEl = document.getElementById('lockError');
  errEl.textContent = '';
  if(pass.length < 4){ errEl.textContent = 'Use at least 4 characters.'; return; }
  const auth = await getAuth();
  if(!auth){
    const confirm2 = document.getElementById('passcodeConfirm').value;
    if(pass !== confirm2){ errEl.textContent = "Passcodes don't match."; return; }
    await createPasscode(pass);
    await unlockApp();
  } else {
    const ok = await verifyPasscode(pass);
    if(!ok){ errEl.textContent = 'Incorrect passcode.'; document.getElementById('passcodeInput').value=''; return; }
    await unlockApp();
  }
}
document.addEventListener('keydown', e=>{
  if(e.key === 'Enter' && !document.getElementById('lockScreen').classList.contains('hidden')) onLockSubmit();
});
// Erase from inside the app (v1.48.2). In no-passcode mode there is no lock
// screen, so the lock screen's "Forgot passcode? Erase" link is never shown —
// this is the way to start over from the command palette / Passcode panel.
// ---- Shelf key info for the one-tap backup (v1.67.0) ----
// The shelf key is PBKDF2(passcode, salt, iterations). The salt and iteration count are not secret (they sit
// in the 'auth' record). A backup that carries them in its header and is sealed with the shelf key itself is
// an ordinary v2 .shelfmark file whose passphrase is the shelf passcode, so the existing import opens it
// unchanged. We only trust the record after it decrypts its own verifier with the key in memory, so a stale
// or mismatched record can never produce a backup nobody can open.
let shelfKdf = null;   // { salt: base64, iterations } or null (no passcode / not confirmed)
async function refreshShelfKdf(){
  shelfKdf = null;
  try{
    const a = await getAuth();
    if(!a || a.mode === 'device' || !a.salt || !cryptoKey) return;
    const it = safeIterations(a.iterations);
    if(!it || b642buf(a.salt).length !== 16) return;
    const plain = await aesDecrypt(cryptoKey, b642buf(a.verifierIv), b642buf(a.verifierCipher));
    if(new TextDecoder().decode(plain) !== 'shelfmark-ok') return;
    shelfKdf = { salt: a.salt, iterations: it };
  }catch(e){ shelfKdf = null; }
}
// Two steps (confirm + typing ERASE) because, unlike the lock-screen link, it
// is reachable while the shelf is open and there is no undo.
function eraseShelfFromApp(){
  if(!confirm('Erase this shelf?\n\nEvery item on this device will be permanently deleted, and Shelfmark will go back to its first-run setup. There is no undo. Export an encrypted backup first if you might want anything back.')) return;
  const typed = prompt('To confirm, type ERASE (capital letters):');
  if(typed === null) return;
  if(typed.trim() !== 'ERASE'){ alert('Not erased — you didn\'t type ERASE.'); return; }
  wipeAllData();
}
function onResetRequest(){
  if(confirm('This permanently erases everything on this shelf on this device. There is no undo. Continue?')){
    wipeAllData();
  }
}
async function unlockApp(){
  document.getElementById('lockScreen').classList.add('hidden');
  refreshShelfKdf().catch(()=>{});   // v1.67.0: lets the 💾 button back up with the shelf passcode, no typing
  const saved = await getPrefsDecrypted();
  if(saved) prefs = { ...prefs, ...saved };
  applyPrefs(prefs);
  restoreShelfViewPrefs();
  await ensureShelfId();
  render();
  (pendingOpen ? Promise.resolve() : applyStartPage()).then(()=>openPendingWindowTarget()).catch(()=>{}); // v1.59.1: open the chosen start page (default: stay on the Shelf); v1.84.0: or the tab this window was opened for
  startSyncPresence();
  // Best-effort: ask the browser to protect this origin's storage from
  // automatic eviction under disk pressure. Silent either way — some
  // browsers auto-grant based on site engagement, some prompt, some just
  // say no; none of that should block or interrupt using the app.
  if(navigator.storage && navigator.storage.persist){
    navigator.storage.persist().catch(()=>{});
  }
  startAutoLock();
}

// ---- Auto-lock and "Lock now" (v1.51.11) -----------------------------------
// Passcode mode only. Two independent rules, both editable in the "Passcode &
// lock" panel and stored (encrypted) in prefs:
//   * idle  — no tap / key / scroll for N minutes
//   * away  — the tab or app has been in the background for N minutes
// Either one locks the shelf. Locking = wait for queued writes (so a draft
// flush lands under the current key), drop `cryptoKey`, then RELOAD the page.
// The reload is deliberate: it throws away everything decrypted that lives in
// memory (open note, PDF pages, blob: URLs, audio, search results, undo slot)
// without having to track each one, and the normal boot path shows the lock
// screen. Not applied in no-passcode ("device") mode: there is no lock screen
// to return to, and the key sits in the browser anyway.
// Deliberately NOT locked while: sound is playing (a reload would cut it off;
// it locks on the next check after playback stops), or an export / import is
// running (autoLockHolds > 0).
const AUTOLOCK_IDLE_CHOICES = [0, 2, 5, 10, 30];   // minutes, 0 = never
const AUTOLOCK_AWAY_CHOICES = [0, 1, 5, 15];
const AUTOLOCK_CHECK_MS = 15000;
let autoLockStarted = false, lockingNow = false, autoLockHolds = 0;
let lastActivityAt = Date.now(), hiddenSince = null;
function autoLockMinutes(v, choices, dflt){
  const n = Number(v);
  return choices.includes(n) ? n : dflt;
}
// v1.83.1: the 🔒 buttons (shelf header, reader bar) exist only when a passcode is set
function refreshLockButtons(){
  const on = authMode === 'passcode';
  document.querySelectorAll('.lock-btn').forEach(el=>{ el.style.display = on ? (el.classList.contains('bmbtn') ? 'flex' : '') : 'none'; });
}
function autoLockActive(){ return authMode === 'passcode' && !!cryptoKey; }
function mediaIsPlaying(){
  try{
    if(shelfAudioEl && !shelfAudioEl.paused && !shelfAudioEl.ended) return true;
    return Array.from(document.querySelectorAll('audio')).some(a => !a.paused && !a.ended);
  }catch(e){ return false; }
}
// Wraps a long operation so the auto-lock will not fire in the middle of it.
async function holdAutoLock(fn){
  autoLockHolds++;
  try{ return await fn(); }
  finally{ autoLockHolds--; lastActivityAt = Date.now(); }
}
function reloadPage(){ location.reload(); }
async function lockNow(){
  if(lockingNow || !autoLockActive()) return false;
  lockingNow = true;
  // Cover the screen at once, then save what is mid-edit, then drop the key.
  document.getElementById('lockScreen').classList.remove('hidden');
  try{ if(document.activeElement && document.activeElement.blur) document.activeElement.blur(); }catch(e){}
  try{ flushDraftNow(); }catch(e){}
  let skSaved = null; try{ skSaved = skFlushNow(); }catch(e){}   // v1.85.0: handwriting still waiting for its autosave
  // Bounded wait: a stuck write must not keep the key in memory forever. The clipboard clear (v1.78.1) runs beside
  // the queued writes and is bounded to 1.5 s, so it can never delay the lock.
  const clipDone = Promise.race([clipClearForLock().catch(()=>{}), new Promise(r => setTimeout(r, 1500))]);
  await Promise.race([Promise.all([dbWriteQueue, clipDone, skSaved]), new Promise(r => setTimeout(r, 4000))]);
  syncPost({ t:'lock' });   // v1.84.0: locking one window locks them all
  cryptoKey = null;
  allowUnload = true;   // v1.83.0: the lock's own reload must not raise the "leave?" question (drafts are already kept)
  reloadPage();
  return true;
}
function autoLockTick(){
  if(!autoLockActive() || lockingNow) return;
  const now = Date.now();
  const idleMs = autoLockMinutes(prefs.autoLockIdleMin, AUTOLOCK_IDLE_CHOICES, 10) * 60000;
  const awayMs = autoLockMinutes(prefs.autoLockAwayMin, AUTOLOCK_AWAY_CHOICES, 5) * 60000;
  const idleDue = idleMs > 0 && now - lastActivityAt >= idleMs;
  const awayDue = awayMs > 0 && hiddenSince !== null && now - hiddenSince >= awayMs;
  if(!idleDue && !awayDue) return;
  if(autoLockHolds > 0 || mediaIsPlaying()) return; // due, but not now: the next check tries again
  lockNow();
}
function autoLockComeBack(){
  autoLockTick();                       // was it away / idle for too long?
  // If a lock was due but held back (sound still playing, or an export / import running),
  // the person is back and using the app, so the clocks restart here; the due state is NOT
  // kept for the next check. Only the timer path (autoLockTick) retries a held-back lock.
  if(!lockingNow){ hiddenSince = null; lastActivityAt = Date.now(); }
}
function startAutoLock(){
  lastActivityAt = Date.now();
  hiddenSince = document.hidden ? Date.now() : null;
  if(autoLockStarted) return;
  autoLockStarted = true;
  const bump = ()=>{ lastActivityAt = Date.now(); };
  for(const ev of ['pointerdown','keydown','wheel','touchstart','scroll','mousemove']){
    document.addEventListener(ev, bump, { capture:true, passive:true });
  }
  document.addEventListener('visibilitychange', ()=>{
    if(document.hidden){ if(hiddenSince === null) hiddenSince = Date.now(); }
    else autoLockComeBack();
  });
  window.addEventListener('pageshow', e=>{ if(e.persisted) autoLockComeBack(); }); // back/forward cache restore
  setInterval(autoLockTick, AUTOLOCK_CHECK_MS);
}
function setAutoLockPref(el){
  const which = el && el.dataset ? el.dataset.pref : '';
  if(which !== 'autoLockIdleMin' && which !== 'autoLockAwayMin') return;
  const choices = which === 'autoLockIdleMin' ? AUTOLOCK_IDLE_CHOICES : AUTOLOCK_AWAY_CHOICES;
  const n = Number(el.value);
  if(!choices.includes(n)) return;
  prefs[which] = n;
  putPrefs(prefs).catch(()=>{});
  lastActivityAt = Date.now(); // changing the setting counts as being here
}


// ---- Switching between passcode and no-passcode (v1.47.0) -------------------
// Every item, draft and the prefs record are encrypted with the current key, so
// changing mode means decrypting each with the old key and re-encrypting with
// the new one. All new ciphertext is built in memory first and then written in
// ONE IndexedDB transaction together with the new auth record — so if anything
// fails (wrong data, out of memory, quota) nothing on disk has changed, and the
// old passcode/key keeps working.
function getAllRawStrict(){
  return new Promise((res,rej)=>{ const r = tx('readonly').getAll(); r.onsuccess=()=>res(r.result||[]); r.onerror=()=>rej(r.error); });
}
// v1.52.5: reads the OLD records one at a time (by id) instead of loading the whole
// shelf first. The new ciphertext still has to be held until the single transaction below
// (that is what keeps the change all-or-nothing), but the old copy no longer sits in memory
// next to it. Measured in Node with fake-indexeddb (200 MB shelf, directional only): the read
// phase peaked at about 2.1x the shelf before and about 1.3x now; the overall peak did NOT
// change there, because the final single write transaction is what sets it in that environment.
// Not yet measured in a real browser. Making the write itself lighter would need a staged
// (batched) rewrite that keeps the all-or-nothing property; not done.
// The whole operation also holds off auto-lock so a background timer cannot fire mid-way.
function getAllKeysStrict(){
  return new Promise((res,rej)=>{ const r = tx('readonly').getAllKeys(); r.onsuccess=()=>res(r.result||[]); r.onerror=()=>rej(r.error); });
}
function getOneRawStrict(id){
  return new Promise((res,rej)=>{ const r = tx('readonly').get(id); r.onsuccess=()=>res(r.result); r.onerror=()=>rej(r.error); });
}
async function reencryptEverything(newKey, newAuthRec, onProgress){
  const oldKey = cryptoKey;
  return holdAutoLock(()=>serialized(async ()=>{
    const ids = await getAllKeysStrict();
    const prefsRec = await new Promise((res,rej)=>{ const r = txS('readonly').get('prefs'); r.onsuccess=()=>res(r.result||null); r.onerror=()=>rej(r.error); });
    const out = [];
    for(let i=0;i<ids.length;i++){
      const rec = await getOneRawStrict(ids[i]);
      if(!rec) continue; // removed since the key list was read (cannot happen while the queue is held)
      const n = { ...rec };
      for(const slot of Object.keys(ITEM_BLOBS)){
        if(!rec[ITEM_BLOBS[slot].cipher]) continue;
        // Opens old-style and bound blobs alike; always written back bound.
        const plain = await openItemBlob(oldKey, rec, slot);
        await sealItemBlob(newKey, n, slot, plain);
      }
      out.push(n);
      if(onProgress) onProgress(i+1, ids.length);
    }
    let newPrefs = null;
    if(prefsRec){
      const plain = await aesDecrypt(oldKey, prefsRec.iv, prefsRec.cipher);
      const enc = await aesEncrypt(newKey, plain);
      newPrefs = { id:'prefs', iv: enc.iv, cipher: enc.cipher };
    }
    await new Promise((res,rej)=>{
      const t = db.transaction(['items','settings','security'],'readwrite');
      const items = t.objectStore('items');
      out.forEach(r=>items.put(r));
      if(newPrefs) t.objectStore('settings').put(newPrefs);
      t.objectStore('security').put(newAuthRec);
      t.oncomplete = ()=>res();
      t.onerror = ()=>rej(t.error);
      t.onabort = ()=>rej(t.error || new Error('Write was aborted'));
    });
    cryptoKey = newKey;
    keyEpoch++;
    dropUndoSlot();
    refreshShelfKdf().catch(()=>{});   // the passcode changed: the shelf salt did too
  }));
}

// ---- Passcode & lock info panel (v1.47.1) -----------------------------------
// In-app explanation of the two storage modes so people can find out the lock
// is optional without reading the README. Reached from the command palette
// ("Passcode & lock: info and settings"); shows the CURRENT mode and offers
// the same switch actions as the palette's "Set/Remove passcode…" entries.
function openSecInfo(){
  const isDevice = authMode === 'device';
  document.getElementById('secInfoStatus').innerHTML = isDevice
    ? '<strong>Current mode: no passcode.</strong> Shelfmark opens straight to your shelf.'
    : '<strong>Current mode: passcode.</strong> Shelfmark asks for your passcode each time you open it.';
  const btn = document.getElementById('secInfoActionBtn');
  btn.textContent = isDevice ? 'Set a passcode\u2026' : 'Remove passcode\u2026';
  btn.onclick = ()=>{ closeSecInfo(); openAuthModal(isDevice ? 'set' : 'remove'); };
  const alSec = document.getElementById('autoLockSection');
  if(alSec){
    alSec.style.display = isDevice ? 'none' : '';
    document.getElementById('autoLockIdle').value = String(autoLockMinutes(prefs.autoLockIdleMin, AUTOLOCK_IDLE_CHOICES, 10));
    document.getElementById('autoLockAway').value = String(autoLockMinutes(prefs.autoLockAwayMin, AUTOLOCK_AWAY_CHOICES, 5));
  }
  document.getElementById('secInfoOverlay').style.display = 'flex';
}
function closeSecInfo(){ document.getElementById('secInfoOverlay').style.display = 'none'; }

// ---- App guide panel (v1.48.1) ----------------------------------------------
// One in-app place that explains the newer features so people don't have to
// find them in the README: Ctrl+K, the category index, the optional passcode.
// Reached from the command palette ("App guide: index, passcode & tips").
function openGuide(){ document.getElementById('guideOverlay').style.display = 'flex'; }
function closeGuide(){ document.getElementById('guideOverlay').style.display = 'none'; }

let authModalMode = null; // 'set' (device -> passcode) | 'remove' (passcode -> device)
function openAuthModal(mode){
  authModalMode = mode;
  const isSet = mode === 'set';
  document.getElementById('authTitle').textContent = isSet ? 'Set a passcode' : 'Remove passcode';
  document.getElementById('authNote').textContent = isSet
    ? 'Everything on your shelf will be re-encrypted with a key made from this passcode, and the lock screen will appear every time you open Shelfmark. There is no recovery — write it down somewhere safe.'
    : 'Your shelf will open without a lock screen. It stays encrypted on disk, but anyone who can open this browser on this device will be able to read it. Enter your current passcode to confirm.';
  document.getElementById('authPass1').placeholder = isSet ? 'New passcode' : 'Current passcode';
  document.getElementById('authPass2').style.display = isSet ? 'block' : 'none';
  document.getElementById('authPass1').value = '';
  document.getElementById('authPass2').value = '';
  document.getElementById('authError').textContent = '';
  clearPassHints();
  document.getElementById('authGoBtn').textContent = isSet ? 'Set passcode' : 'Remove passcode';
  document.getElementById('authOverlay').style.display = 'flex';
  setTimeout(()=>document.getElementById('authPass1').focus(), 0);
}
function closeAuthModal(){ document.getElementById('authOverlay').style.display = 'none'; authModalMode = null; }
async function doAuthChange(){
  const errEl = document.getElementById('authError');
  errEl.textContent = '';
  const p1 = document.getElementById('authPass1').value;
  const p2 = document.getElementById('authPass2').value;
  let newKey, newRec;
  try{
    if(authModalMode === 'set'){
      if(p1.length < 4){ errEl.textContent = 'Use at least 4 characters.'; return; }
      if(p1 !== p2){ errEl.textContent = "Passcodes don't match."; return; }
      const b = await buildPasscodeAuth(p1); newKey = b.key; newRec = b.rec;
    } else if(authModalMode === 'remove'){
      if(!(await verifyPasscode(p1))){ errEl.textContent = 'Incorrect passcode.'; return; }
      const b = await buildDeviceAuth(); newKey = b.key; newRec = b.rec;
    } else return;
  }catch(err){ errEl.textContent = 'Something went wrong: ' + (err && err.message || err); return; }

  const targetMode = authModalMode === 'set' ? 'passcode' : 'device';
  const busy = document.getElementById('busyOverlay');
  const busyText = document.getElementById('busyText');
  busyText.textContent = 'Re-encrypting your shelf\u2026';
  busy.style.display = 'flex';
  try{
    await reencryptEverything(newKey, newRec, (done,total)=>{ busyText.textContent = 'Re-encrypting your shelf\u2026 ' + done + ' / ' + total; });
    authMode = targetMode; refreshLockButtons();
    busy.style.display = 'none';
    closeAuthModal();
    alert(targetMode === 'passcode' ? 'Passcode set. You\'ll be asked for it next time you open Shelfmark.' : 'Passcode removed. Shelfmark will now open straight to your shelf.');
  }catch(err){
    busy.style.display = 'none';
    const quota = err && (err.name === 'QuotaExceededError');
    errEl.textContent = (quota ? 'Not enough storage space to re-encrypt. ' : 'Could not re-encrypt: ' + (err && err.message || err) + '. ') + 'Nothing was changed — your current setup still works.';
  }
}

// ---- IndexedDB --------------------------------------------------------------
const TYPE_COLOR = {pdf:'var(--pdf)', markdown:'var(--md)', image:'var(--img)', audio:'var(--audio)', sketch:'var(--sk)'};
const TYPE_LABEL = {pdf:'PDF', markdown:'Note', image:'Picture', audio:'Recording', sketch:'Handwriting'};
let db, pendingFile = null, pendingType = null, pendingBlankNote = false;
let curId = null, curBlobUrl = null, curType = null, curNoteRaw = null;
// v1.62.0: sub-tabs inside one note. The note is still ONE stored text; each tab after the
// first starts with a hidden marker line `<!-- shelfmark-tab: Name -->` (invisible in Obsidian
// and other Markdown apps). curNoteRaw is always the ACTIVE tab's text, so reading, editing,
// find, outline, checkboxes and table edits keep working on it unchanged; curTabs holds all tabs.
let curTabs = null, curTabIdx = 0;
let curBaseContent = null;   // v1.84.0: the saved text of the open note as this window last saw it (3-way merge base)
const NOTE_TAB_DEFAULT = 'Tab 1';
const NOTE_TAB_COLORS = Object.freeze({ red:'#d64545', orange:'#e07b2a', amber:'#c9a227', green:'#3f9a5b', teal:'#2a9d9d', blue:'#3b78d8', purple:'#8a5cc7', pink:'#d65a9b', gray:'#7a7a72' });
function cleanTabName(n){ return String(n == null ? '' : n).replace(/-->/g, '').replace(/~c:/g, '').replace(/[\r\n]+/g, ' ').trim().slice(0, 60); }
// The marker holds the colour as a suffix: `<!-- shelfmark-tab: Ideas ~c:blue -->`
function splitTabMarkerName(raw){
  const m = String(raw).match(/^(.*?) ?~c:([a-z]+)\s*$/);
  if(!m) return { name: raw, color: '' };
  return { name: m[1], color: Object.prototype.hasOwnProperty.call(NOTE_TAB_COLORS, m[2]) ? m[2] : '' };
}
function parseNoteTabs(full){
  full = String(full == null ? '' : full);
  const re = /^<!-- ?shelfmark-tab: ?(.*?) ?-->[ \t]*(?:\r?\n|$)/gm;
  const marks = []; let m;
  while((m = re.exec(full)) !== null){
    const sp = splitTabMarkerName(m[1]);
    marks.push({ name: sp.name, color: sp.color, start: m.index, end: m.index + m[0].length });
    if(m[0].length === 0) re.lastIndex++;
  }
  if(!marks.length) return [{ name: NOTE_TAB_DEFAULT, text: full, color: '' }];
  const tabs = [];
  const pre = full.slice(0, marks[0].start);
  if(pre.trim()) tabs.push({ name: NOTE_TAB_DEFAULT, text: pre.replace(/\n$/, ''), color: '' });
  marks.forEach((mk, i)=>{
    const last = i === marks.length - 1;
    let t = full.slice(mk.end, last ? full.length : marks[i + 1].start);
    if(!last && t.endsWith('\n')) t = t.slice(0, -1);
    tabs.push({ name: cleanTabName(mk.name) || ('Tab ' + (tabs.length + 1)), text: t, color: mk.color });
  });
  return tabs;
}
function composeNoteTabs(tabs){
  if(tabs.length === 1 && tabs[0].name === NOTE_TAB_DEFAULT && !tabs[0].color) return tabs[0].text; // an ordinary one-tab note stays plain text
  return tabs.map((t, i)=> '<!-- shelfmark-tab: ' + (cleanTabName(t.name) || ('Tab ' + (i + 1))) + (NOTE_TAB_COLORS[t.color] ? ' ~c:' + t.color : '') + ' -->\n' + t.text + (i < tabs.length - 1 ? '\n' : '')).join('');
}
// Tab names are unique inside a note (bookmarks and folds find their tab by name).
function uniqueTabName(name, exceptIdx){
  const taken = n=>curTabs.some((t, i)=>i !== exceptIdx && t.name.toLowerCase() === n.toLowerCase());
  if(!taken(name)) return name;
  for(let k = 2; k < 1000; k++){ const c = name.slice(0, 55) + ' ' + k; if(!taken(c)) return c; }
  return name;
}
// A bookmark made on a tab carries that tab's name. No name = made before tabs existed = the first tab.
// Returns -1 when its tab no longer exists.
function bmTabIdx(b){
  if(!curTabs || b.tab == null) return 0;
  return curTabs.findIndex(t=>t.name === b.tab);
}
// Heading-fold keys are per tab once a note has several (the prefix is the tab name). A note with one tab
// keeps the old unprefixed keys, so existing fold state is untouched.
function foldPfxFor(name){ return '\u00a7' + encodeURIComponent(name) + '\u00a7'; }
function foldPrefix(name){
  return (curTabs && curTabs.length > 1) ? foldPfxFor(name == null ? curTabs[curTabIdx].name : name) : '';
}
// Write the active tab's new text (or, with no argument, just the current tab structure).
// v1.70.0: `others` ({tabIndex: text}) writes the other tabs' unsaved edits in the same single write
// (Save while several tabs have changes). All or nothing: a failed write puts every tab's text back.
async function putNoteSlice(text, others){
  if(!curTabs){ return putContentOnly(curId, 'markdown', text); }
  const prevTexts = curTabs.map(t=>t.text);
  if(text !== undefined) curTabs[curTabIdx].text = text;
  if(others) Object.keys(others).forEach(k=>{ const i = Number(k); if(i !== curTabIdx && curTabs[i]) curTabs[i].text = others[k]; });
  try{ await putContentOnly(curId, 'markdown', composeNoteTabs(curTabs)); }
  catch(err){ curTabs.forEach((t, i)=>{ t.text = prevTexts[i]; }); throw err; }
  if(text !== undefined) curNoteRaw = text;
}
// Maps this edit session's `img:N` placeholders (what actually shows in the
// textarea) back to the real `data:image/...;base64,...` URI each one
// stands in for. Rebuilt every time the editor opens (collapseImagesForEdit)
// and consumed once, on Save (expandImagesForSave) — the stored note content
// itself is untouched: it's still one plain markdown string with the real
// data URIs inline, exactly as before. Only the on-screen textarea is
// decluttered, so export/import/rendering all stay the same format.
let curNoteImageRefs = [];
// Same trick for audio dropped into a note (v1.46.1): the recording lives in
// the note as `[name](data:audio/...;base64,...)`, the textarea only shows
// `[name](aud:N)`.
let curNoteAudioRefs = [];
function collapseImagesForEdit(text){
  curNoteImageRefs = [];
  curNoteAudioRefs = [];
  return text.replace(/!\[(.*?)\]\((data:[^)]+)\)/g, (_, alt, dataUri)=>{
    curNoteImageRefs.push(dataUri);
    return `![${alt || 'image ' + curNoteImageRefs.length}](img:${curNoteImageRefs.length})`;
  }).replace(/(^|[^!])\[([^\]\n]*)\]\((data:audio\/[^)]+)\)/g, (_, pre, label, dataUri)=>{
    curNoteAudioRefs.push(dataUri);
    return `${pre}[${label || 'audio ' + curNoteAudioRefs.length}](aud:${curNoteAudioRefs.length})`;
  });
}
function expandImagesForSave(text){
  return text.replace(/!\[(.*?)\]\(img:(\d+)\)/g, (whole, alt, n)=>{
    const dataUri = curNoteImageRefs[Number(n) - 1];
    // If the placeholder's number doesn't match anything (typed by hand, or
    // its image was never actually inserted this session), leave the text
    // exactly as written rather than guessing.
    return dataUri ? `![${alt}](${dataUri})` : whole;
  }).replace(/(^|[^!])\[([^\]\n]*)\]\(aud:(\d+)\)/g, (whole, pre, label, n)=>{
    const dataUri = curNoteAudioRefs[Number(n) - 1];
    return dataUri ? `${pre}[${label}](${dataUri})` : whole;
  });
}

// ---- PDF reader (page-by-page canvas render via pdf.js) ----
// curPdfDoc is the live pdf.js document for whatever's open in the reader;
// curPdfPage/curPdfNumPages track where we are. curPdfRenderToken guards
// against a slow render from a page the reader already navigated away from
// (or already closed) landing on the canvas after the fact — each call to
// renderPdfPage() takes the current token, and only applies its result if
// the token is still current when the async render finishes.
let curPdfDoc = null, curPdfPage = 1, curPdfNumPages = 0, curPdfRenderToken = 0;
// Fit-width vs fixed-zoom for the PDF page render. 'fit' scales to the
// container width (the original behavior); a number is a multiplier on TOP
// of that fit scale, so zooming still adapts to whatever width the reader
// happens to have. Resets to 'fit' every time a (possibly different) PDF is
// opened; not persisted — same lifetime as curPdfPage etc.

// ---- Inline shelf audio player ----
// Audio items play directly from the shelf row (tap to play/pause, inline
// progress bar) instead of opening the full-page reader. One shared <audio>
// element is reused across tracks; the file is only decrypted when actually
// played, not eagerly for every audio row.
let shelfAudioEl = null, shelfPlayingId = null, shelfPlayingTitle = null, shelfPlayingCategory = null, shelfAudioBlobUrl = null;
// Which category headers are collapsed. Since v1.51.0 this is remembered:
// the live Set is mirrored into the encrypted prefs record as
// prefs.collapsedCats (an array of category names) every time a header is
// toggled, and reloaded at unlock (restoreShelfViewPrefs). Default is
// all-expanded on a fresh shelf.
const collapsedCats = new Set();
// Sort order for items within each category: 'newest' (added-date desc,
// the original behavior) or 'title' (alphabetical). Also remembered since
// v1.51.0, as prefs.itemSortMode.
let itemSortMode = 'newest';
function syncSortBtn(){
  const btn = document.getElementById('sortBtn');
  if(!btn) return;
  btn.textContent = itemSortMode === 'newest' ? 'Newest' : 'A\u2013Z';
  btn.title = itemSortMode === 'newest'
    ? 'Sorting items by newest added \u2014 tap for A\u2013Z'
    : 'Sorting items A\u2013Z \u2014 tap for newest added';
}
function toggleSortMode(){
  itemSortMode = itemSortMode === 'newest' ? 'title' : 'newest';
  syncSortBtn();
  prefs.itemSortMode = itemSortMode;
  putPrefs(prefs).catch(()=>{});
  render();
}
// ---- Big-shelf helpers (v1.68.0) ----------------------------------------------------------------
// A shelf with 100+ items is one very long scroll. Three display-only aids, none of which touches the
// items themselves (all state lives in the encrypted prefs record):
//   * Compact view  - prefs.shelfView 'cards' (as before) | 'compact' (one slim line per item).
//   * Folded start  - the first time the shelf reaches BIG_SHELF items and nothing has been folded yet,
//                     every category is folded once (prefs.bigShelfFolded stops it ever repeating).
//   * Recent strip  - the last items opened (prefs.recentIds, newest first) as chips above the shelf.
// Search always shows its matches open: a folded category must not hide a result.
const BIG_SHELF = 40;        // shelf size at which categories are folded once
const SHELF_BAR_MIN = 15;    // below this the Compact / Collapse-all / Recent row stays hidden
const RECENT_KEEP = 12;      // ids remembered (some may be deleted later)
const RECENT_SHOW = 8;       // chips drawn
let lastRenderedCats = [];   // categories drawn by the last render() (for Collapse all / Expand all)
function shelfViewMode(){ return (prefs.shelfView === 'compact' || prefs.shelfView === 'thumbs' || prefs.shelfView === 'books') ? prefs.shelfView : 'cards'; }
function toggleShelfView(){   // Cards <-> Compact (from Thumbnails it goes to Compact)
  prefs.shelfView = shelfViewMode() === 'compact' ? 'cards' : 'compact';
  putPrefs(prefs).catch(()=>{});
  render();
}
function toggleThumbsView(){  // v1.77.0: Cards <-> Thumbnails
  prefs.shelfView = shelfViewMode() === 'thumbs' ? 'cards' : 'thumbs';
  putPrefs(prefs).catch(()=>{});
  render();
}
function toggleBooksView(){   // v1.79.0: Cards <-> Bookshelf
  prefs.shelfView = shelfViewMode() === 'books' ? 'cards' : 'books';
  putPrefs(prefs).catch(()=>{});
  render();
}
// Bookshelf view (v1.79.0): every category is a wooden shelf, every item a book standing on it. Display only: the
// colour (v1.79.1: one of 10 from BOOK_COLORS), height, width and shade come from the item's id so a book never changes
// between renders. Tap = open; press-and-hold (phone) or right-click (PC) = rename / recategorize; delete via Select.
const BOOK_COLORS = ['#8a3b32','#3f6a4e','#35508a','#6b3f7a','#a07a2a','#2f6f73','#7a4a2b','#4a5568','#9a4a63','#5b6f2e'];
function bookLook(id){
  let h = 0; const str = String(id);
  for(let i = 0; i < str.length; i++) h = (h * 31 + str.charCodeAt(i)) >>> 0;
  h = Math.imul(h ^ (h >>> 15), 2246822519) >>> 0; h = (h ^ (h >>> 13)) >>> 0;   // spread short ids too
  return { height: 138 + (h % 6) * 9, width: 36 + ((h >>> 4) % 3) * 5, mix: 78 + ((h >>> 8) % 4) * 7, color: BOOK_COLORS[(h >>> 11) % BOOK_COLORS.length] };
}
function allCatsFolded(){
  return lastRenderedCats.length > 0 && lastRenderedCats.every(c => collapsedCats.has(c));
}
function updateFoldBtn(){
  const fb = document.getElementById('foldAllBtn');
  if(fb) fb.textContent = allCatsFolded() ? 'Expand all' : 'Collapse all';
}
function toggleAllCats(){
  if(searchQuery) return; // search shows everything open; nothing to fold
  if(allCatsFolded()) for(const c of lastRenderedCats) collapsedCats.delete(c);
  else for(const c of lastRenderedCats) collapsedCats.add(c);
  prefs.collapsedCats = [...collapsedCats];
  putPrefs(prefs).catch(()=>{});
  render();
}
function rememberRecent(id){
  if(typeof id !== 'string' || !id) return;
  const cur = Array.isArray(prefs.recentIds) ? prefs.recentIds : [];
  if(cur[0] === id) return;
  prefs.recentIds = [id, ...cur.filter(x => x !== id)].slice(0, RECENT_KEEP);
  putPrefs(prefs).catch(()=>{});
}
function renderShelfBar(allItems, cats){
  const bar = document.getElementById('shelfBar');
  if(!bar) return;
  // v1.77.0 / v1.79.0: a small shelf gets the bar too (view buttons only), so Thumbnails and Bookshelf can be chosen.
  const small = allItems.length < SHELF_BAR_MIN;
  const show = allItems.length > 0 && !selectMode;   // v1.79.0: any non-empty shelf (the Bookshelf button is for small shelves too)
  bar.style.display = show ? '' : 'none';
  if(!show) return;
  const searching = !!searchQuery;
  document.getElementById('viewToggleBtn').textContent = shelfViewMode() === 'compact' ? 'Cards view' : 'Compact view';
  const tb = document.getElementById('thumbsToggleBtn'); if(tb) tb.classList.toggle('on', shelfViewMode() === 'thumbs');
  const bb = document.getElementById('booksToggleBtn'); if(bb) bb.classList.toggle('on', shelfViewMode() === 'books');
  const bh = document.getElementById('booksHint'); if(bh) bh.style.display = shelfViewMode() === 'books' ? '' : 'none';
  document.getElementById('foldAllBtn').style.display = (small || searching || cats.length < 2) ? 'none' : '';
  updateFoldBtn();
  const strip = document.getElementById('recentStrip');
  strip.innerHTML = '';
  const byId = new Map(allItems.map(it => [it.id, it]));
  const recent = (Array.isArray(prefs.recentIds) ? prefs.recentIds : []).map(id => byId.get(id)).filter(Boolean).slice(0, RECENT_SHOW);
  if(small || searching || !recent.length){ strip.style.display = 'none'; return; }
  strip.style.display = '';
  const lab = document.createElement('span');
  lab.className = 'rlabel'; lab.textContent = 'Recent';
  strip.appendChild(lab);
  for(const it of recent){
    const chip = document.createElement('button');
    chip.type = 'button'; chip.className = 'recentchip';
    chip.style.setProperty('--t', TYPE_COLOR[it.type]);
    chip.textContent = it.title; chip.title = it.title;
    chip.onclick = () => openReader(it.id);
    strip.appendChild(chip);
  }
}

// Called once at unlock, after the saved prefs are merged in.
function restoreShelfViewPrefs(){
  prefs.shelfView = (prefs.shelfView === 'compact' || prefs.shelfView === 'thumbs' || prefs.shelfView === 'books') ? prefs.shelfView : 'cards';
  prefs.recentIds = Array.isArray(prefs.recentIds) ? prefs.recentIds.filter(x => typeof x === 'string').slice(0, RECENT_KEEP) : [];
  itemSortMode = prefs.itemSortMode === 'title' ? 'title' : 'newest';
  collapsedCats.clear();
  if(Array.isArray(prefs.collapsedCats)){
    for(const c of prefs.collapsedCats) if(typeof c === 'string') collapsedCats.add(c);
  }
  syncSortBtn();
}

function ensureShelfAudio(){
  if(shelfAudioEl) return shelfAudioEl;
  shelfAudioEl = new Audio();
  shelfAudioEl.addEventListener('timeupdate', onShelfAudioTimeUpdate);
  shelfAudioEl.addEventListener('play', ()=>refreshShelfAudioRowUI());
  shelfAudioEl.addEventListener('pause', ()=>refreshShelfAudioRowUI());
  shelfAudioEl.addEventListener('ended', onShelfAudioEnded);
  return shelfAudioEl;
}
// Shelf order within a category, same sort/grouping render() uses — used to
// find "the next track" for auto-advance.
async function categoryAudioOrder(category){
  const items = (await getAll()).sort((a,b)=>b.addedAt-a.addedAt);
  return items.filter(it=>it.type==='audio' && (it.category||'Uncategorized')===category).map(it=>it.id);
}
async function onShelfAudioEnded(){
  const finishedId = shelfPlayingId, cat = shelfPlayingCategory;
  if(finishedId) await saveShelfProgress(finishedId, 0);
  if(cat){
    const order = await categoryAudioOrder(cat);
    const idx = order.indexOf(finishedId);
    if(idx > -1 && idx < order.length - 1){
      await playShelfTrack(order[idx+1]);
      return;
    }
    // Last track in the category: loop back to the first one if the loop
    // toggle (header, 🔁) is on. Only loops when there's more than one
    // track — a single-item category just replays itself.
    if(prefs.loopAudio && order.length > 0){
      await playShelfTrack(order[0]);
      return;
    }
  }
  shelfPlayingId = null; shelfPlayingTitle = null; shelfPlayingCategory = null;
  refreshShelfAudioRowUI();
}
async function playShelfTrack(id, opts){
  const autoplay = !opts || opts.autoplay !== false;
  const aud = ensureShelfAudio();
  if(shelfPlayingId && shelfPlayingId !== id){
    await saveShelfProgress(shelfPlayingId, aud.currentTime);
  }
  if(shelfAudioBlobUrl){ URL.revokeObjectURL(shelfAudioBlobUrl); shelfAudioBlobUrl = null; }
  const it = await getOne(id);
  if(!it || it.type !== 'audio'){
    alert("This linked recording isn't on your shelf anymore — it may have been deleted.");
    return;
  }
  shelfAudioBlobUrl = URL.createObjectURL(it.content);
  shelfPlayingId = id;
  shelfPlayingTitle = it.title;
  shelfPlayingCategory = it.category || 'Uncategorized';
  aud.src = shelfAudioBlobUrl;
  aud.playbackRate = audioSpeed;
  aud.onloadedmetadata = ()=>{
    if(it.progress && it.progress.time) aud.currentTime = it.progress.time;
    if(autoplay) aud.play();
    onShelfAudioTimeUpdate(); // paint scrub/time/mini-player right away, don't wait for the first tick
  };
  refreshShelfAudioRowUI();
}
async function toggleShelfPlay(id){
  const aud = ensureShelfAudio();
  if(shelfPlayingId === id){
    if(aud.paused) aud.play(); else aud.pause();
    return;
  }
  await playShelfTrack(id);
}
function onShelfAudioTimeUpdate(){
  if(!shelfPlayingId) return;
  const aud = shelfAudioEl;
  const pct = aud.duration ? (aud.currentTime/aud.duration)*100 : 0;
  document.querySelectorAll(`[data-audio-id="${shelfPlayingId}"]`).forEach(row=>{
    const fill = row.querySelector('.inline-bar-fill');
    if(fill) fill.style.width = pct + '%';
    const timeEl = row.querySelector('.inline-time');
    if(timeEl) timeEl.textContent = fmtTime(aud.currentTime) + ' / ' + fmtTime(aud.duration || 0);
  });
  // Also keep the full-page audio reader in sync, when it's open and
  // showing this exact track (it reads the same shared element, not a
  // separate one, so this is just painting its scrub bar/time label).
  if(curId === shelfPlayingId && curType === 'audio'){
    const scrub = document.getElementById('scrub');
    if(scrub) scrub.value = pct;
    const atime = document.getElementById('atime');
    if(atime) atime.textContent = fmtTime(aud.currentTime) + ' / ' + fmtTime(aud.duration || 0);
  }
  const mpFill = document.getElementById('mpBarFill');
  if(mpFill) mpFill.style.width = pct + '%';
  clearTimeout(aud._t);
  aud._t = setTimeout(()=>saveShelfProgress(shelfPlayingId, aud.currentTime), 800);
}
async function saveShelfProgress(id, time){
  try{ await putMetaOnly(id, { progress: { time } }); }
  catch(err){ /* autosave — fail silently, don't interrupt playback with alerts */ }
}
function refreshShelfAudioRowUI(){
  document.querySelectorAll('[data-audio-id]').forEach(row=>{
    const isCurrent = row.dataset.audioId === shelfPlayingId;
    row.classList.toggle('playing', isCurrent && shelfAudioEl && !shelfAudioEl.paused);
    const btn = row.querySelector('.inline-play');
    if(btn) btn.innerHTML = (isCurrent && shelfAudioEl && !shelfAudioEl.paused) ? '&#10074;&#10074;' : '&#9658;';
  });
  const playing = shelfAudioEl && !shelfAudioEl.paused;
  const readerPlayBtn = document.getElementById('playBtn');
  if(readerPlayBtn && curId === shelfPlayingId && curType === 'audio'){
    readerPlayBtn.innerHTML = playing ? '&#10074;&#10074;' : '&#9658;';
  }
  updateMiniPlayer();
}

// ---- Persistent mini-player ----
// Shows whenever a track is loaded (playing or paused), so playback keeps
// going — and stays controllable — while browsing anywhere else in the
// app. Hidden specifically when the full-page audio reader is already open
// for this exact track, since its own controls make the mini bar redundant
// right there.
function updateMiniPlayer(){
  const mp = document.getElementById('miniPlayer');
  const readerShowingThisTrack = curId === shelfPlayingId && curType === 'audio'
    && document.getElementById('reader').classList.contains('open');
  if(!shelfPlayingId || readerShowingThisTrack || selectMode){
    mp.classList.remove('show');
    return;
  }
  mp.classList.add('show');
  document.getElementById('mpTitle').textContent = shelfPlayingTitle || '';
  const playing = shelfAudioEl && !shelfAudioEl.paused;
  document.getElementById('mpPlayBtn').innerHTML = playing ? '&#10074;&#10074;' : '&#9658;';
}
function miniPlayerToggle(){ if(shelfPlayingId) toggleShelfPlay(shelfPlayingId); }
function miniPlayerOpenFull(){ if(shelfPlayingId) openReader(shelfPlayingId); }
function miniPlayerClose(){
  if(!shelfPlayingId) return;
  if(shelfAudioEl){
    shelfAudioEl.pause();
    saveShelfProgress(shelfPlayingId, shelfAudioEl.currentTime);
  }
  shelfPlayingId = null; shelfPlayingTitle = null; shelfPlayingCategory = null;
  refreshShelfAudioRowUI(); // also hides the mini bar and resets shelf-row icons
}

function openDB(){
  return new Promise((res,rej)=>{
    const req = indexedDB.open('shelfmark', 3);
    req.onupgradeneeded = (e)=>{
      const d = req.result;
      if(!d.objectStoreNames.contains('items')) d.createObjectStore('items',{keyPath:'id'});
      if(!d.objectStoreNames.contains('settings')) d.createObjectStore('settings',{keyPath:'id'});
      if(!d.objectStoreNames.contains('security')) d.createObjectStore('security',{keyPath:'id'});
    };
    // v1.52.2: let another window erase or upgrade the database. Without this the
    // request waits for us forever ("blocked"): an erase in one window never
    // finished while another one was open, and a later schema upgrade would be
    // stuck behind an old window. We close our connection and ask for a reload.
    req.onsuccess = ()=>{
      const d = req.result;
      d.onversionchange = ()=>{ try{ d.close(); }catch(e){} showDbNotice('Shelfmark was erased or updated in another window. Reload this page to continue.'); };
      res(d);
    };
    req.onblocked = ()=>showDbNotice('Close your other Shelfmark windows so this one can open.');
    req.onerror = ()=>rej(req.error);
  });
}
// A plain, always-visible banner (no dependency on the rest of the UI being ready).
function showDbNotice(msg){
  let el = document.getElementById('dbNotice');
  if(!el){
    el = document.createElement('div'); el.id = 'dbNotice'; el.setAttribute('role','alert');
    el.style.cssText = 'position:fixed;left:0;right:0;top:0;z-index:99999;padding:12px 16px;background:#7a3b2e;color:#fff;font:14px/1.4 sans-serif;text-align:center';
    document.body.appendChild(el);
  }
  el.textContent = msg;
}
function blobToDataURL(blob){
  return new Promise((res,rej)=>{
    const r = new FileReader();
    r.onload = ()=>res(r.result);
    r.onerror = rej;
    r.readAsDataURL(blob);
  });
}

// v1.52.1: a write is only DONE when its transaction has COMMITTED, not when the
// put()/delete() request reports success. IndexedDB reports the request first and
// commits afterwards; a storage-quota failure (or any commit failure) surfaces at
// the commit as a transaction abort. Resolving on the request's onsuccess (what
// these helpers did until v1.52.0) therefore said "saved" for writes that were then
// dropped - a large PDF added near the quota just vanished, and the existing
// "storage is full" messages never had a chance to appear. Now this resolves on
// oncomplete and rejects (with the browser's own error, e.g. QuotaExceededError)
// on abort, so every caller's existing error path works.
function idbWrite(storeName, op){
  return new Promise((res,rej)=>{
    const t = db.transaction(storeName, 'readwrite');
    t.oncomplete = ()=>res();
    t.onabort = ()=>rej(t.error || new DOMException('The write was aborted', 'AbortError'));
    op(t.objectStore(storeName));
  });
}
function tx(mode){ return db.transaction('items',mode).objectStore('items'); }
function getAllRaw(){ return new Promise((res)=>{ const r = tx('readonly').getAll(); r.onsuccess=()=>res(r.result||[]); r.onerror=()=>res([]); }); }
function getOneRaw(id){ return new Promise((res)=>{ const r = tx('readonly').get(id); r.onsuccess=()=>res(r.result); }); }
function putRaw(rec){ return idbWrite('items', st=>st.put(rec)); }
function delRaw(id){ const p = idbWrite('items', st=>st.delete(id)); p.then(()=>syncPost({ t:'del', id })).catch(()=>{}); return p; }
// v1.51.10: del() / put() / restoreRaw() go through the same write queue as
// putMetaOnly, putContentOnly and the draft writers. Unqueued, a delete could
// land while one of those was mid-way through reading the record, and the
// slower writer would then put its stale copy back (a deleted item coming back
// to life; an import or add being overwritten by an old copy).
function del(id){ return serialized(()=>delRaw(id)); }
function restoreRaw(rec){ return serialized(async ()=>{ await putRaw(rec); syncPost({ t:'chg', id:rec.id, list:true }); }); }
function isQuotaError(err){
  return !!err && (err.name === 'QuotaExceededError' || /quota/i.test(err.message || ''));
}
function fmtBytes(n){
  if(n == null || isNaN(n)) return '—';
  const units = ['B','KB','MB','GB','TB'];
  let i = 0, v = n;
  while(v >= 1024 && i < units.length - 1){ v /= 1024; i++; }
  return v.toFixed(v < 10 && i > 0 ? 1 : 0) + ' ' + units[i];
}
async function updateStorageBadge(){
  const btn = document.getElementById('storageBtn');
  if(!btn) return;
  if(!(navigator.storage && navigator.storage.estimate)){ btn.style.display = 'none'; return; }
  try{
    const { usage, quota } = await navigator.storage.estimate();
    const pct = quota ? Math.round((usage / quota) * 100) : null;
    btn.textContent = pct === null ? fmtBytes(usage) : pct + '%';
    btn.title = `Storage used: ${fmtBytes(usage)}${quota ? ' of ' + fmtBytes(quota) + ' available' : ''} — tap for details`;
    btn.style.display = 'flex';
  }catch(err){ btn.style.display = 'none'; }
}
async function showStorageDetail(){
  if(!(navigator.storage && navigator.storage.estimate)){
    alert("Your browser doesn't report storage usage here, so there's nothing to show — Shelfmark itself has no built-in size limit beyond what your browser/device allows.");
    return;
  }
  const { usage, quota } = await navigator.storage.estimate();
  const pct = quota ? Math.round((usage / quota) * 100) : null;
  let persisted = 'unknown';
  if(navigator.storage && navigator.storage.persisted){
    try{ persisted = (await navigator.storage.persisted()) ? 'yes' : 'no'; }catch(err){}
  }
  alert(
    `Storage used: ${fmtBytes(usage)}${quota ? ` of ${fmtBytes(quota)} available (${pct}%)` : ''}\n` +
    `Protected from automatic cleanup: ${persisted}\n\n` +
    `This is shared with everything else this site stores in your browser — Shelfmark itself doesn't cap how much you can add beyond that.`
  );
}

// Every item is stored as { id, metaIv, metaCipher, contentIv, contentCipher,
// metaBound, contentBound } (+ draftIv/draftCipher/draftBound while a draft exists).
// Metadata (title/category/type/mime/addedAt/progress/bookmarks) is one small
// encrypted JSON blob; file content is encrypted separately (and only
// decrypted on demand, when actually opened) so listing the shelf never has
// to hold every PDF/image/audio blob decrypted in memory at once.
async function encryptItemRecord(item){
  const { id, content, ...meta } = item;
  const rec = { id };
  await sealItemJSON(cryptoKey, rec, 'meta', meta);
  let contentBytes;
  if(meta.type === 'markdown') contentBytes = new TextEncoder().encode(content);
  else contentBytes = await content.arrayBuffer();
  await sealItemBlob(cryptoKey, rec, 'content', contentBytes);
  return rec;
}
async function decryptMeta(rec){
  const meta = await openItemJSON(cryptoKey, rec, 'meta');
  // v1.64.3: second layer. An item stored by an earlier version from a damaged or crafted backup can hold a
  // title / category that is not text; the list code calls string methods on them. Shown as the defaults;
  // text is never touched.
  if(typeof meta.title !== 'string') meta.title = 'Untitled';
  if(meta.category != null && typeof meta.category !== 'string') meta.category = 'Uncategorized';
  return { id: rec.id, ...meta };
}
async function decryptContent(rec, type, mime){
  const plain = await openItemBlob(cryptoKey, rec, 'content');
  if(type === 'markdown') return new TextDecoder().decode(plain);
  return new Blob([plain], { type: mime || undefined });
}
// v1.52.3: listing must not pull the whole shelf into memory. store.getAll() returns
// every record WITH its content ciphertext (PDFs, recordings, pictures) although a
// listing only needs the metadata. This walks a cursor and keeps just the four
// fields decryptMeta reads, so at most one full record is alive at a time. Same
// error behaviour as getAllRaw (a failed read gives an empty list).
function getAllMetaRaw(){
  return new Promise(res=>{
    const out = [];
    const r = tx('readonly').openCursor();
    r.onsuccess = ()=>{
      const c = r.result;
      if(!c) return res(out);
      const v = c.value;
      out.push({ id:v.id, metaIv:v.metaIv, metaCipher:v.metaCipher, metaBound:v.metaBound });
      c.continue();
    };
    r.onerror = ()=>res([]);
  });
}
async function getAll(){
  const raws = await getAllMetaRaw();
  return Promise.all(raws.map(decryptMeta));
}
// One item's metadata without touching any other record or its content.
async function getMeta(id){
  const rec = await getOneRaw(id);
  return rec ? decryptMeta(rec) : null;
}
async function getOne(id){
  const rec = await getOneRaw(id);
  if(!rec) return null;
  const meta = await decryptMeta(rec);
  meta.content = await decryptContent(rec, meta.type, meta.mime);
  return meta;
}
// The encryption happens INSIDE the queue on purpose: reencryptEverything (a
// passcode change) is queued too, and an item encrypted before it but written
// after it would be stored under the old key and never open again.
function put(item){
  return serialized(async ()=>{
    const rec = await encryptItemRecord(item);
    await putRaw(rec);
    syncPost({ t:'chg', id:item.id, list:true });
  });
}
// Metadata-only update (rename, recategorize, progress, bookmarks) — keeps
// the existing encrypted content blob untouched, just re-encrypts metadata.
async function putMetaOnly(id, metaUpdates){
  return serialized(async ()=>{
    const rec = await getOneRaw(id);
    if(!rec) return;
    const meta = await openItemJSON(cryptoKey, rec, 'meta');
    Object.assign(meta, metaUpdates);
    await sealItemJSON(cryptoKey, rec, 'meta', meta);
    await putRaw(rec);
    // reading position, active tab, folds, bookmarks and reader prefs are per-window comforts: no shelf refresh elsewhere
    if(Object.keys(metaUpdates).some(k=>!['activeTab','progress','folds','readerPrefs','bookmarks'].includes(k))) syncPost({ t:'chg', id, list:true });
  });
}
// Thrown when a linked note's on-disk file changed since it was opened and
// the user chose not to overwrite that outside change (v1.51.3). Callers
// already catch putContentOnly's errors and leave the editor open with the
// text intact, so this reuses that path rather than needing its own UI.
class ExtConflictError extends Error {}
// Content-only update (editing a note's text)
async function putContentOnly(id, type, contentValue){
  return serialized(async ()=>{
    const rec = await getOneRaw(id);
    if(!rec) return;
    // v1.84.0: another window may have saved this note since this one loaded it. Merge tab by tab instead of
    // writing this window's older copy over it (see mergeThreeWay).
    let finalText = contentValue;
    if(type === 'markdown' && id === curId && curBaseContent !== null && typeof contentValue === 'string'){
      const latest = await decryptContent(rec, 'markdown');
      if(latest !== curBaseContent && latest !== contentValue) finalText = mergeThreeWay(curBaseContent, contentValue, latest);
    }
    const bytes = type === 'markdown' ? new TextEncoder().encode(finalText) : await contentValue.arrayBuffer();
    await sealItemBlob(cryptoKey, rec, 'content', bytes);
    // Linked note (v1.50.0): write the file on disk FIRST; if that fails, throw
    // so the caller keeps the editor open and nothing diverges.
    let meta = null;
    if(type === 'markdown'){
      meta = await openItemJSON(cryptoKey, rec, 'meta');
      if(meta.extPath){
        // v1.51.3: the file may have been edited outside Shelfmark (e.g. in
        // Obsidian) since this note was opened — writing blind here used to
        // silently discard those outside changes with no warning at all.
        let liveMtime = null;
        try{ liveMtime = (await (await extFileHandle(meta.extPath, false, meta.extRoot)).getFile()).lastModified; }catch(e){ /* file missing/unreadable: fall through and let extWriteFile surface it */ }
        if(liveMtime !== null && meta.extMtime !== null && liveMtime !== meta.extMtime){
          const overwrite = confirm(
            `"${meta.extPath}" was changed outside Shelfmark since you opened this note (e.g. edited in Obsidian).\n\n`+
            `Save anyway and overwrite that outside version? Cancel to keep your edits here without saving — reopen the note afterward to load the outside version instead.`
          );
          if(!overwrite) throw new ExtConflictError('Save cancelled: the linked file changed outside Shelfmark.');
        }
        const mtime = await extWriteFile(meta.extPath, finalText, meta.extRoot);
        meta.extMtime = mtime;
      }
      meta.updatedAt = Date.now();
      await sealItemJSON(cryptoKey, rec, 'meta', meta);
    }
    await putRaw(rec);
    if(type === 'markdown' && id === curId){
      curBaseContent = finalText;
      if(finalText !== contentValue) adoptMergedContent(finalText);
    }
    syncPost({ t:'chg', id, list:true });
  });
}
// putMetaOnly / putContentOnly / the draft writers below are all
// read-modify-write on the SAME whole record (get it, change one blob, put it
// back), and each has awaits in the middle. Two of them overlapping — an
// autosaved draft landing while Save writes the note, say — would let the
// slower one put back a stale copy of the record and silently undo the
// other's change (a draft write could resurrect the OLD note text over a
// just-saved one). This queue makes them run strictly one after another.
let dbWriteQueue = Promise.resolve();
// v1.84.0: with several windows open, two read-modify-writes of the same record could still overlap (this window's
// queue cannot see the other window). The Web Lock makes each one atomic across every window of the app.
function serialized(fn){
  const run = ()=> (typeof navigator !== 'undefined' && navigator.locks && navigator.locks.request) ? navigator.locks.request('shelfmark-db', ()=>fn()) : fn();
  const p = dbWriteQueue.then(run);
  dbWriteQueue = p.catch(()=>{});
  return p;
}
// ---- Note drafts (v1.31.0) ----
// An unsaved edit is kept as a third encrypted blob (draftIv/draftCipher) on
// the SAME record as the note — deliberately not in the content blob (Save and
// Cancel keep their meaning: only Save changes the note) and not in the
// metadata blob (that one is decrypted for every item on every shelf listing;
// a draft with pictures in it can be megabytes). Never exported, dropped with
// the note when it's deleted, and cleared by Save/Cancel.
// v1.70.0: `edits` ({tabIndex: text}) carries the unsaved text of the OTHER tabs of the note (the ones you
// switched away from mid-edit); `text` / `tab` stay the tab that was open in the editor, so older drafts
// (no `edits`) read exactly as before.
function putDraft(id, text, tab, edits){
  return serialized(async ()=>{
    const rec = await getOneRaw(id);
    if(!rec) return;
    const payload = { text, savedAt: Date.now(), tab, win: WIN_ID };
    if(edits && Object.keys(edits).length) payload.edits = edits;
    await sealItemJSON(cryptoKey, rec, 'draft', payload);
    await putRaw(rec);
    unsavedNotes.add(id);   // v1.83.0: this note has edits parked this session (see "Unsaved edits across notes")
  });
}
async function getDraft(id){
  const rec = await getOneRaw(id);
  if(!rec || !rec.draftCipher) return null;
  try{ return await openItemJSON(cryptoKey, rec, 'draft'); }
  catch(err){ return null; }
}
function clearDraft(id){
  return serialized(async ()=>{
    const rec = await getOneRaw(id);
    if(!rec || !rec.draftCipher){ unsavedNotes.delete(id); return; }
    // v1.84.0: a draft that another OPEN window is still editing is theirs: leave it alone
    try{ const dd = await openItemJSON(cryptoKey, rec, 'draft'); if(dd && dd.win && dd.win !== WIN_ID && peerAlive(dd.win)) return; }catch(e){}
    delete rec.draftIv; delete rec.draftCipher; delete rec.draftBound;
    await putRaw(rec);
    unsavedNotes.delete(id);
  });
}

// ---- Several windows (v1.84.0) ---------------------------------------------------------------------------------
// "Open in new window" (tab menu, ⧉ in the reader bar on a computer, command palette) opens the same shelf in a
// second window on the chosen note and tab, for side-by-side comparing, copying and moving. Each window asks for the
// passcode itself (the key only ever lives in memory). What keeps two windows from hurting each other:
//   * every database read-modify-write takes a Web Lock, so it is atomic across windows (serialized());
//   * a save merges tab by tab with what the other window saved meanwhile (mergeThreeWay) and asks only when both
//     windows changed the SAME tab (or the tabs themselves);
//   * a window that is only reading follows the other window's saves at once; one that is editing is told and merges at Save;
//   * a draft another open window is still editing is left to that window;
//   * copy / cut tab works between windows, and locking one window locks all of them.
// Windows talk over a BroadcastChannel (same origin only, nothing stored); it carries note ids and the copied tab.
let WIN_ID = Math.random().toString(36).slice(2, 10);
const syncCh = (typeof BroadcastChannel === 'function') ? new BroadcastChannel('shelfmark-sync') : null;
const peers = new Map();   // window id -> last time it was heard from
function peerAlive(w){ const t = peers.get(w); return !!t && Date.now() - t < 12000; }
function syncPost(m){ if(!syncCh) return; try{ syncCh.postMessage({ ...m, w: WIN_ID }); }catch(e){} }
let pendingOpen = parseWindowHash(typeof location !== 'undefined' ? location.hash : '');
if(pendingOpen){ try{ history.replaceState(null, '', location.pathname + location.search); }catch(e){} }
function parseWindowHash(h){
  const m = /^#w=([^.&]+)(?:\.(\d+))?$/.exec(h || '');
  if(!m) return null;
  let id; try{ id = decodeURIComponent(m[1]); }catch(e){ return null; }
  return { id, tab: m[2] !== undefined ? Number(m[2]) : null };
}
function windowUrl(id, tab){
  return location.origin + location.pathname + location.search + '#w=' + encodeURIComponent(id) + (tab === null || tab === undefined ? '' : '.' + tab);
}
function openInNewWindow(id, tab){
  if(!id) return null;
  const aw = (screen && screen.availWidth) || 1200, ah = (screen && screen.availHeight) || 800;
  const al = (screen && screen.availLeft) || 0, at = (screen && screen.availTop) || 0;
  const w = Math.round(aw / 2);   // the right half of the screen; the current window stays where it is
  return window.open(windowUrl(id, tab), 'shelfmark-' + Date.now(), 'popup=yes,noopener,width=' + w + ',height=' + ah + ',left=' + (al + aw - w) + ',top=' + at);
}
function openTabInNewWindow(){ closeNoteTabMenu(); if(curId) openInNewWindow(curId, curTabs ? curTabIdx : null); }
function openItemInNewWindow(){ if(curId) openInNewWindow(curId, curType === 'markdown' && curTabs && curTabs.length > 1 ? curTabIdx : null); }
async function openPendingWindowTarget(){
  const p = pendingOpen; pendingOpen = null;
  if(!p) return;
  await openReader(p.id);
  if(curTabs && p.tab !== null && p.tab !== curTabIdx && curTabs[p.tab]) await selectNoteTab(String(p.tab));
}
function startSyncPresence(){
  if(startSyncPresence.done) return; startSyncPresence.done = true;
  syncPost({ t:'hi' }); syncPost({ t:'clip?' });
  setInterval(()=>syncPost({ t:'hi' }), 4000);
  window.addEventListener('pagehide', ()=>syncPost({ t:'bye' }));
}
// Tab-by-tab three-way merge of one note: `base` = what this window loaded / last saved, `ours` = what it is saving,
// `latest` = what is in the database now. Throws ExtConflictError (the editor stays open, nothing is written) when
// the user declines to overwrite.
function mergeThreeWay(base, ours, latest){
  const B = parseNoteTabs(base), O = parseNoteTabs(ours), T = parseNoteTabs(latest);
  const same = (a, b)=> a.length === b.length && a.every((t, i)=>t.name === b[i].name && (t.color || '') === (b[i].color || ''));
  if(!(same(B, O) && same(B, T))){
    if(!confirm('This note was also changed in another window (its tabs were added, moved, renamed, coloured or deleted).\n\nOK = save this window\u2019s version over it\nCancel = don\u2019t save yet (your text stays open here)')) throw new ExtConflictError('Save cancelled: the tabs were changed in another window.');
    return ours;
  }
  const out = O.map((t, i)=>{
    const b = B[i].text, th = T[i].text, o = t.text;
    if(o === b || o === th) return { ...t, text: th };   // untouched here, or both windows agree
    if(th === b) return t;                                // only this window changed it
    if(!confirm('The tab \u201c' + t.name + '\u201d was changed in both windows.\n\nOK = keep this window\u2019s text (overwrites the other window\u2019s change)\nCancel = don\u2019t save yet (your text stays open here)')) throw new ExtConflictError('Save cancelled: the same tab was changed in another window.');
    return t;
  });
  return composeNoteTabs(out);
}
// Take new saved text (a merge result, or what another window saved) into the open note.
function adoptMergedContent(raw){
  if(curType !== 'markdown') return;
  const t = parseNoteTabs(raw);
  if(curTabs && t.length === curTabs.length && t.every((x, i)=>x.name === curTabs[i].name)) t.forEach((x, i)=>{ curTabs[i].text = x.text; curTabs[i].color = x.color; });
  else { curTabs = t; curTabIdx = Math.min(curTabIdx, t.length - 1); }
  curNoteRaw = curTabs[curTabIdx].text;
  if(!editSession){ renderNoteTabs(); rerenderNoteView(); }
}
let lastExtToastAt = 0;
async function onNoteChangedElsewhere(id){
  if(id !== curId || curType !== 'markdown' || curBaseContent === null) return;
  const it = await getOne(id).catch(()=>null);
  if(!it || it.content === curBaseContent) return;
  if(editSession){
    if(Date.now() - lastExtToastAt > 60000){ lastExtToastAt = Date.now(); tabToast('This note was changed in another window. When you save, both versions are merged.'); }
    return;
  }
  curBaseContent = it.content;
  adoptMergedContent(it.content);
}
let listRenderTimer = null, lockedByPeer = false;
function handleSyncMessage(m){
  if(!m || typeof m !== 'object' || !m.w || m.w === WIN_ID) return;
  peers.set(m.w, Date.now());
  if(m.t === 'bye'){ peers.delete(m.w); return; }
  if(!cryptoKey) return;   // a locked window ignores everything
  if(m.t === 'chg' || m.t === 'del'){
    if(m.list || m.t === 'del'){ clearTimeout(listRenderTimer); listRenderTimer = setTimeout(()=>{ render().catch(()=>{}); }, 800); }
    if(m.id && m.id === curId){
      if(m.t === 'del'){ if(!editSession){ closeReader(); tabToast('That note was deleted in another window.'); } else tabToast('This note was deleted in another window. Copy what you need before you close it.'); }
      else onNoteChangedElsewhere(m.id).catch(()=>{});
    }
  } else if(m.t === 'clip'){
    if(m.clip && typeof m.clip.text === 'string') tabClipboard = { name: String(m.clip.name || ''), color: String(m.clip.color || ''), text: m.clip.text, from: m.clip.from };
  } else if(m.t === 'clip?'){
    if(tabClipboard) syncPost({ t:'clip', clip: tabClipboard });
  } else if(m.t === 'lock'){
    if(!lockedByPeer){ lockedByPeer = true; lockNow(); }
  }
}
if(syncCh) syncCh.onmessage = ev => { try{ handleSyncMessage(ev.data); }catch(e){ console.error('[sync]', e); } };

// ---- Unsaved edits across notes (v1.83.0) ----
// Edits never have to be saved before you go somewhere else: another tab, another note, a tab operation. They stay
// as encrypted drafts (see putDraft) and a note you left mid-edit reopens in the editor with them. The one place the
// app asks is when YOU leave it: Lock now offers Save all / Don't save / Cancel, and closing the tab or window
// triggers the browser's own "leave?" question. (Auto-lock and a swiped-away app cannot ask anyone: the drafts stay
// on the device, encrypted, and are offered back at the next unlock.)
const unsavedNotes = new Set();   // ids that have a draft written this session and not saved / discarded since
let allowUnload = false;
function currentEditDirty(){ return !!(curId && curType === 'markdown' && editSession && dirtyTabSet().size > 0); }
function draftDiffersFromSaved(it, d){
  const tabs = parseNoteTabs(it.content);
  const t = (Number.isInteger(d.tab) && tabs[d.tab]) ? d.tab : 0;
  if(d.text !== tabs[t].text) return true;
  return Object.keys(d.edits || {}).some(k=> tabs[Number(k)] && typeof d.edits[k] === 'string' && d.edits[k] !== tabs[Number(k)].text);
}
// Notes that really have unsaved text right now: [{id, title}]. Drafts identical to the saved note are tidied away.
async function collectUnsaved(){
  try{ flushDraftNow(); await dbWriteQueue; }catch(e){}
  const ids = new Set(unsavedNotes);
  if(currentEditDirty()) ids.add(curId);
  const out = [];
  for(const id of ids){
    const it = await getOne(id).catch(()=>null), d = await getDraft(id).catch(()=>null);
    if(!it || !d || it.type !== 'markdown'){ unsavedNotes.delete(id); continue; }
    if(draftDiffersFromSaved(it, d)) out.push({ id, title: it.title });
    else { unsavedNotes.delete(id); clearDraft(id).catch(()=>{}); }
  }
  return out;
}
// Save one note's parked edits: the open note through the normal Save, any other by applying its draft.
async function saveUnsavedNote(id){
  if(id === curId && editSession){ await saveEditNote(); return; }
  const it = await getOne(id), d = await getDraft(id);
  if(!it || !d) return;
  const tabs = parseNoteTabs(it.content);
  const t = (Number.isInteger(d.tab) && tabs[d.tab]) ? d.tab : 0;
  tabs[t].text = d.text;
  Object.keys(d.edits || {}).forEach(k=>{ const i = Number(k); if(tabs[i] && typeof d.edits[k] === 'string') tabs[i].text = d.edits[k]; });
  await putContentOnly(id, 'markdown', composeNoteTabs(tabs));
  await clearDraft(id);
}
let quitList = [];
function quitCancel(){ const o = document.getElementById('quitOverlay'); if(o) o.style.display = 'none'; }
async function lockNowAsk(){
  if(!autoLockActive()) return;
  const list = await collectUnsaved();
  if(!list.length){ lockNow(); return; }
  quitList = list;
  const n = list.length;
  document.getElementById('quitText').textContent = n === 1 ? 'This note has edits that are not saved yet:' : n + ' notes have edits that are not saved yet:';
  document.getElementById('quitNotes').innerHTML = list.slice(0, 8).map(x=>'<li>' + escapeHtml(x.title || 'Untitled') + '</li>').join('') + (n > 8 ? '<li>and ' + (n - 8) + ' more</li>' : '');
  document.getElementById('quitOverlay').style.display = 'flex';
}
async function quitSave(){
  quitCancel();
  for(const x of quitList){
    try{ await saveUnsavedNote(x.id); }
    catch(err){ alert('Couldn\u2019t save \u201c' + (x.title || 'Untitled') + '\u201d, so the shelf was not locked. Your edits are still kept.'); return; }
  }
  lockNow();
}
async function quitDiscard(){
  quitCancel();
  if(editSession){ stopDraftTimer(); resetTabEdits(); leaveEditMode(); }
  curDraft = null;
  for(const x of quitList){ await clearDraft(x.id).catch(()=>{}); }
  unsavedNotes.clear();
  lockNow();
}
window.addEventListener('beforeunload', e => {
  if(allowUnload) return;
  if(unsavedNotes.size || currentEditDirty()){ try{ flushDraftNow(); }catch(err){} e.preventDefault(); e.returnValue = ''; }
});

// ---- Export / Import ----
// Export can be either a passphrase-encrypted file (AES-256-GCM, PBKDF2-
// derived key, own random salt — independent of the app-lock passcode, so a
// backup is portable even if you later change or forget your app passcode)
// or plain JSON (fully readable, opt-in only, for people who explicitly want
// that). Import auto-detects which kind a file is via its `encrypted` flag.
let exportMode = 'enc';
let pendingImportBackup = null;

function setExportMode(m){
  exportMode = m;
  const quick = m === 'shelf';   // v1.67.0: 💾 one-tap backup sealed with the shelf passcode
  document.getElementById('expModeEnc').classList.toggle('active', m==='enc');
  document.getElementById('expModePlain').classList.toggle('active', m==='plain');
  document.getElementById('expModeSeg').style.display = quick ? 'none' : '';
  document.getElementById('expShelfNote').style.display = quick ? 'block' : 'none';
  document.getElementById('expShelfNameRow').style.display = quick ? 'none' : '';
  document.getElementById('expPassFields').style.display = m==='enc' ? 'block' : 'none';
  document.getElementById('expPlainWarning').style.display = m==='plain' ? 'block' : 'none';
  document.getElementById('expNoPassWarning').style.display = (m==='plain' && authMode !== 'passcode') ? 'block' : 'none';
  // The "put my name in the file" choice only matters for encrypted files:
  // a plain file is readable anyway, so its header always carries the name.
  document.getElementById('expNameToggleRow').style.display = (m==='enc' || m==='shelf') && !quick ? 'block' : 'none';
  document.getElementById('expError').textContent = '';
  const go = document.getElementById('expGoBtn'); if(go) go.style.display = quick ? 'none' : '';
}
// Advisory strength hint (v1.51.8). The 4-character minimum is unchanged and
// nothing is blocked; this only tells people who chose something short that a
// copy of their data could be guessed at quickly.
function passHintText(pass){
  if(pass.length < 4) return '';
  const weak = pass.length < 8 || /^[0-9]+$/.test(pass) && pass.length < 10;
  return weak ? 'Short or all-digit passcodes can be guessed quickly if someone copies your data. 8+ characters, or a few words, is much safer (4 still works).' : '';
}
function updatePassHint(el){
  const hint = document.getElementById(el.dataset.hintId); if(!hint) return;
  const gate = el.dataset.hintWhen && document.getElementById(el.dataset.hintWhen);
  hint.textContent = (gate && gate.style.display === 'none') ? '' : passHintText(el.value);
}
function clearPassHints(){ document.querySelectorAll('.pass-hint').forEach(h=>{ h.textContent=''; }); }
function openExportModal(){
  clearPassHints();
  document.getElementById('exppass').value = '';
  document.getElementById('exppass2').value = '';
  document.getElementById('expError').textContent = '';
  document.getElementById('expShelfName').value = prefs.shelfName || '';
  document.getElementById('expNameInFile').checked = prefs.exportShelfName !== false;
  setExportMode('enc');
  document.getElementById('exportOverlay').style.display = 'flex';
}

// ---- Shelf identity (v1.49.0) -----------------------------------------------
// Every shelf has a random `shelfId` (made once, kept in the encrypted prefs)
// and an optional human label `shelfName`. Backups carry both in a plain
// header so a file can be told apart without opening it, and import warns
// before merging a backup that came from a different shelf. The ID is the
// real identity; the name is only for people.
function newShelfId(){ return buf2b64(randomBytes(9)).replace(/\+/g,'-').replace(/\//g,'_'); }
async function ensureShelfId(){
  if(typeof prefs.shelfId === 'string' && prefs.shelfId) return;
  prefs.shelfId = newShelfId();
  try{ await putPrefs(prefs); }catch(e){}
}
function cleanShelfName(n){ return String(n == null ? '' : n).replace(/\s+/g,' ').trim().slice(0,60); }
async function setShelfName(n){
  prefs.shelfName = cleanShelfName(n);
  try{ await putPrefs(prefs); }catch(e){}
}
function renameShelf(){
  const n = prompt('Name this shelf (shown on backups so you can tell them apart).\n\nLeave empty to remove the name.', prefs.shelfName || '');
  if(n === null) return;
  setShelfName(n);
}
// Name as it appears in a file name: letters/digits only (any script), so a
// name like "Ah Meng's shelf" becomes "Ah-Meng-s-shelf".
function shelfNameForFile(n){
  return cleanShelfName(n).replace(/[^\p{L}\p{N}]+/gu,'-').replace(/^-+|-+$/g,'').slice(0,40);
}
function backupHeader(itemCount, includeName){
  const h = { app:'shelfmark', appVersion:APP_VERSION, exportedAt:Date.now(), itemCount, shelfId:prefs.shelfId };
  if(includeName && prefs.shelfName) h.shelfName = prefs.shelfName;
  return h;
}
function backupFilename(includeName, ext){
  const day = new Date().toISOString().slice(0,10);
  const nm = includeName ? shelfNameForFile(prefs.shelfName) : '';
  return (nm ? nm+'-shelfmark-' : 'shelfmark-backup-') + day + ext;
}
// What a backup file says about its origin, or null (old files, bare arrays).
function backupIdentity(parsed){
  if(!parsed || Array.isArray(parsed) || typeof parsed.shelfId !== 'string' || !parsed.shelfId) return null;
  const n = Number(parsed.itemCount), t = Number(parsed.exportedAt);
  return {
    id: parsed.shelfId.slice(0,40),
    name: cleanShelfName(parsed.shelfName),
    count: Number.isFinite(n) && n >= 0 ? n : null,
    date: Number.isFinite(t) && t > 0 ? new Date(t).toISOString().slice(0,10) : ''
  };
}
function describeBackupOwner(info){
  const who = info.name ? '\u201c'+info.name+'\u201d' : 'another shelf (ID '+info.id.slice(0,6)+')';
  const bits = [];
  if(info.count != null) bits.push(info.count+' item'+(info.count===1?'':'s'));
  if(info.date) bits.push(info.date);
  return who + (bits.length ? ' ('+bits.join(', ')+')' : '');
}
const NO_OWNER_NOTE = 'This file has no owner information (it was made before v1.49.0), so it can\u2019t be checked against this shelf.';

// The metadata half of a backup item (everything except the content), shared
// by the plain and the v2 encrypted writers. `getOne` hands back DECRYPTED
// content, so backups stay portable across passcodes (see item-id binding).
function exportMetaOf(full){
  return {id:full.id, title:full.title, category:full.category, type:full.type, mime:full.mime,
    addedAt:full.addedAt, updatedAt: typeof full.updatedAt === 'number' ? full.updatedAt : full.addedAt,
    progress:full.progress, bookmarks:full.bookmarks, cover:full.cover || null,
    readerPrefs: readPrefsClean(full.readerPrefs)};
}
// Shared by both the whole-shelf JSON export (below) and exporting a single
// item's own file (exportCurrentItem, in the reader section) — same
// share-sheet-first-then-anchor-click fallback either way, just handed
// whatever Blob/mime the caller already has.
async function downloadBlob(blob, filename){
  // In a standalone, home-screen-installed PWA (iOS especially — this app
  // ships an apple-touch-icon for exactly that use case) there's no browser
  // chrome to catch a synthetic <a download> click, so it silently does
  // nothing: no error, no download, no dialog. It also has to fire
  // *synchronously* inside the user's tap — any await beforehand (we do
  // IndexedDB reads and, for encrypted exports, PBKDF2 + AES-GCM) already
  // breaks that. The Web Share API routes through the native share sheet
  // instead, which does work from an installed PWA, so try that first and
  // only fall back to the old anchor-click for browsers/tabs that don't
  // support sharing files.
  const file = new File([blob], filename, {type: blob.type || 'application/octet-stream'});
  // Desktop PCs/Macs: skip the share sheet (Windows' one has no "save to Downloads"); a plain download goes to the Downloads folder.
  const isMobile = /Android|iPhone|iPad|iPod/i.test(navigator.userAgent) || (navigator.platform === 'MacIntel' && navigator.maxTouchPoints > 1);
  if(isMobile && navigator.canShare && navigator.canShare({files:[file]})){
    try{
      await navigator.share({files:[file], title: filename});
      return;
    }catch(err){
      if(err && err.name === 'AbortError') return; // user closed the share sheet — not a failure
      // any other error: fall through to the download-link path below
    }
  }
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url; a.download = filename;
  document.body.appendChild(a); a.click(); a.remove();
  setTimeout(()=>URL.revokeObjectURL(url), 4000);
}
// ---- Backup file format v2 (v1.52.0) ----------------------------------------
// Why: the old encrypted export built the whole shelf as strings (data: URLs,
// one JSON string, its bytes, the ciphertext, that ciphertext as base64, and
// the wrapper JSON again) - several copies of a 1.33x-1.78x blow-up alive at
// once, and Chromium's ~512 MiB string limit is reached at roughly 290 MiB of
// shelf. v2 keeps memory near ONE ITEM: items are written one at a time, and
// each item's bytes are sealed in fixed-size segments, each with its own IV.
//
// Layout (all integers big-endian):
//   "SHELFMARK2\n"            magic - old files start with "{" or "["
//   <header JSON>"\n"         format:2, encrypted:true, kdf, iterations, salt,
//                             chunkSize, itemCount + the usual identity fields
//   frame*                    frame = u32 ctLen | u8 last | iv(12) | ciphertext
//     key-check frame         proves the passphrase ("Incorrect passphrase")
//     per item: META frame, then one or more CONTENT frames (last=1 on the
//               final one; a zero-byte item has one empty frame)
//     TRAILER frame           {itemCount}; the file must end right after it
// Every frame is AES-GCM sealed with additional data = fixed prefix + SHA-256
// of the header bytes + item index + segment index + kind + last flag, so a
// dropped, reordered, duplicated, truncated or spliced-in-from-another-backup
// frame fails to decrypt, not just a flipped byte. The passphrase key check is
// the first frame, so a failure there is a wrong passphrase and a failure later
// is a damaged or altered file.
const BACKUP_MAGIC = 'SHELFMARK2\n';
let BACKUP_CHUNK = 8 * 1024 * 1024;            // segment size (a test can shrink it)
const BACKUP_MAX_CHUNK = 64 * 1024 * 1024;     // largest chunkSize an imported file may declare
const BACKUP_META_MAX = 16 * 1024 * 1024;      // largest metadata frame (a cover + bookmarks)
const BACKUP_MAX_ITEMS = 1000000;
const BACKUP_MAX_ITEM_BYTES = 2 * 1024 * 1024 * 1024;
const BACKUP_HEADER_MAX = 64 * 1024;
// A backup made by v1.51.14 or earlier is one JSON string that has to be read
// whole. Past this size it is refused with a message instead of freezing the tab.
const LEGACY_IMPORT_MAX = 256 * 1024 * 1024;
const BK_KEYCHECK = 0, BK_META = 1, BK_SEG = 2, BK_TRAILER = 3;
class BackupFormatError extends Error {}   // damaged, incomplete, or altered file
class BackupWrongKey extends Error {}      // the passphrase check frame failed
class BackupCancelled extends Error {}     // the user pressed Cancel

function bkAad(hh, idx, seg, kind, last){
  const pre = new TextEncoder().encode('shelfmark:backup:v2:');
  const out = new Uint8Array(pre.length + 32 + 10);
  // The key-check frame is bound to the passphrase only, NOT the header hash: that way
  // a wrong passphrase and an edited/damaged header stay distinguishable messages.
  out.set(pre, 0); out.set(kind === BK_KEYCHECK ? new Uint8Array(32) : hh, pre.length);
  const dv = new DataView(out.buffer); const o = pre.length + 32;
  dv.setUint32(o, idx); dv.setUint32(o + 4, seg); out[o + 8] = kind; out[o + 9] = last ? 1 : 0;
  return out;
}
async function bkSealFrame(key, plain, aad, last){
  const { iv, cipher } = await aesEncrypt(key, plain, aad);
  const ct = new Uint8Array(cipher);
  const f = new Uint8Array(5 + 12 + ct.length);
  new DataView(f.buffer).setUint32(0, ct.length);
  f[4] = last ? 1 : 0; f.set(iv, 5); f.set(ct, 17);
  return f;
}
async function bkHeaderHash(hdrBytes){ return new Uint8Array(await crypto.subtle.digest('SHA-256', hdrBytes)); }
function bkHeaderBytes(hdr){ return new TextEncoder().encode(BACKUP_MAGIC + JSON.stringify(hdr) + '\n'); }

// Writes the encrypted v2 file to `sink` one item at a time.
async function writeEncryptedBackup(sink, metas, key, hdr, progress, cancelled){
  const enc = s => new TextEncoder().encode(s);
  const hdrBytes = bkHeaderBytes(hdr);
  const hh = await bkHeaderHash(hdrBytes);
  await sink.write(hdrBytes);
  await sink.write(await bkSealFrame(key, enc('shelfmark-backup-ok'), bkAad(hh, 0, 0, BK_KEYCHECK, true), true));
  let idx = 0;
  for(const m of metas){
    if(cancelled()) throw new BackupCancelled();
    progress(idx + 1, metas.length);
    const full = await getOne(m.id);
    if(!full) throw new Error('An item changed while exporting. Please try the export again.');
    const bytes = full.type === 'markdown' ? enc(full.content) : new Uint8Array(await full.content.arrayBuffer());
    const meta = { ...exportMetaOf(full), size: bytes.length };
    await sink.write(await bkSealFrame(key, enc(JSON.stringify(meta)), bkAad(hh, idx, 0, BK_META, true), true));
    let seg = 0, off = 0;
    do{
      const end = Math.min(off + BACKUP_CHUNK, bytes.length);
      const last = end >= bytes.length;
      await sink.write(await bkSealFrame(key, bytes.subarray(off, end), bkAad(hh, idx, seg, BK_SEG, last), last));
      off = end; seg++;
    } while(off < bytes.length);
    idx++;
  }
  await sink.write(await bkSealFrame(key, enc(JSON.stringify({ itemCount: idx })), bkAad(hh, idx, 0, BK_TRAILER, true), true));
}
// Plain export keeps the exact old JSON format (older versions can read it),
// but is assembled from one small part per item instead of one giant string.
async function writePlainBackup(sink, metas, hdr, progress, cancelled){
  const head = JSON.stringify({ ...hdr, encrypted:false });
  await sink.write(head.slice(0, -1) + ',"items":[');
  let first = true, i = 0;
  for(const m of metas){
    if(cancelled()) throw new BackupCancelled();
    progress(++i, metas.length);
    const full = await getOne(m.id);
    if(!full) throw new Error('An item changed while exporting. Please try the export again.');
    const content = full.type === 'markdown' ? full.content : await blobToDataURL(full.content);
    await sink.write((first ? '' : ',') + JSON.stringify({ ...exportMetaOf(full), content }));
    first = false;
  }
  await sink.write(']}');
}

// Where the file goes. With showSaveFilePicker (desktop Chromium) it streams
// straight to disk. The picker must be opened from the click itself, BEFORE
// any await (PBKDF2, IndexedDB), or the browser refuses it - so the caller
// makes this its first async call. Returns null if the person closed the
// picker. Everywhere else it falls back to a Blob built from parts (the
// browser can keep those out of the JS heap) handed to downloadBlob.
async function openBackupSink(filename, mime, ext){
  if(typeof window.showSaveFilePicker === 'function'){
    let handle = null;
    try{ handle = await window.showSaveFilePicker({ suggestedName: filename, types:[{ description:'Shelfmark backup', accept:{ [mime]: [ext] } }] }); }
    catch(err){ if(err && err.name === 'AbortError') return null; /* any other refusal: use the fallback */ }
    if(handle){
      const ws = await handle.createWritable();
      return { streamed:true, write: x => ws.write(x), close: () => ws.close(), abort: () => Promise.resolve().then(()=>ws.abort()).catch(()=>{}) };
    }
  }
  const parts = [];
  return { streamed:false,
    write: async x => { parts.push(new Blob([x])); },
    close: async () => { await downloadBlob(new Blob(parts, { type: mime }), filename); },
    abort: async () => { parts.length = 0; } };
}

let exportRunning = false, exportCancel = false, shelfCountHint = null;
function setBackupBusy(btnId, progId, busy, text){
  const b = document.getElementById(btnId); if(b) b.disabled = !!busy;
  const p = document.getElementById(progId); if(p) p.textContent = text || '';
}
function doExport(){ return holdAutoLock(doExportInner); }
async function doExportInner(){
  if(exportRunning) return;
  const errEl = document.getElementById('expError');
  errEl.textContent = '';
  const plain = exportMode === 'plain';
  const viaShelf = exportMode === 'shelf';   // v1.67.0: sealed with the shelf key already in memory
  // Everything up to openBackupSink is synchronous on purpose (see above).
  let pass = '';
  if(viaShelf && !(shelfKdf && cryptoKey)){
    errEl.textContent = "Couldn't use the shelf passcode for this backup. Close this and use Export shelf from the command palette instead.";
    return;
  }
  if(!plain && !viaShelf){
    pass = document.getElementById('exppass').value;
    if(pass.length < 4){ errEl.textContent = 'Use at least 4 characters.'; return; }
    if(pass !== document.getElementById('exppass2').value){ errEl.textContent = "Passphrases don't match."; return; }
  }
  if(shelfCountHint === 0){ errEl.textContent = 'Your shelf is empty — nothing to export yet.'; return; }
  // Save the name/choice typed in the modal so it sticks for next time.
  prefs.shelfName = cleanShelfName(document.getElementById('expShelfName').value);
  if(!plain && !viaShelf) prefs.exportShelfName = document.getElementById('expNameInFile').checked;
  const includeName = plain ? true : prefs.exportShelfName !== false;
  const ext = plain ? '.json' : '.shelfmark';
  const mime = plain ? 'application/json' : 'application/octet-stream';
  const filename = backupFilename(includeName, ext);
  exportRunning = true; exportCancel = false;
  setBackupBusy('expGoBtn', 'expProgress', true, 'Choosing where to save…');
  let sink = null;
  try{
    sink = await openBackupSink(filename, mime, ext);
    if(!sink){ setBackupBusy('expGoBtn', 'expProgress', false, ''); return; }   // picker closed: nothing happened
    await ensureShelfId();
    putPrefs(prefs).catch(()=>{});
    const metas = await getAll();
    if(!metas.length){
      await sink.abort();
      errEl.textContent = 'Your shelf is empty — nothing to export yet.';
      return;
    }
    const cancelled = () => exportCancel;
    const progress = (i, n) => { document.getElementById('expProgress').textContent = 'Exporting item '+i+' of '+n+'…'; };
    const hdr = backupHeader(metas.length, includeName);
    if(plain){
      await writePlainBackup(sink, metas, hdr, progress, cancelled);
    } else if(viaShelf){
      // No PBKDF2 here: the shelf key is already derived. The header carries the shelf's own salt and
      // iteration count, so the normal import re-derives the same key from the shelf passcode.
      await writeEncryptedBackup(sink, metas, cryptoKey,
        { ...hdr, encrypted:true, format:2, kdf:'PBKDF2', iterations: shelfKdf.iterations, salt: shelfKdf.salt, chunkSize: BACKUP_CHUNK },
        progress, cancelled);
    } else {
      document.getElementById('expProgress').textContent = 'Preparing the key…';
      const salt = randomBytes(16);
      const key = await deriveKey(pass, salt, PBKDF2_ITERATIONS);
      await writeEncryptedBackup(sink, metas, key,
        { ...hdr, encrypted:true, format:2, kdf:'PBKDF2', iterations: PBKDF2_ITERATIONS, salt: buf2b64(salt), chunkSize: BACKUP_CHUNK },
        progress, cancelled);
    }
    if(cancelled()) throw new BackupCancelled();
    await sink.close();
    sink = null;
    closeExportModal();
  }catch(err){
    if(sink){ try{ await sink.abort(); }catch(e){} }
    if(err instanceof BackupCancelled){ /* the person cancelled: nothing was saved */ }
    else errEl.textContent = 'Export failed: '+(err && err.message ? err.message : 'unknown error')+'. Nothing was saved.';
  }finally{
    exportRunning = false;
    setBackupBusy('expGoBtn', 'expProgress', false, '');
  }
}

let pendingImportInfo = null, pendingImportV2 = null, importRunning = false, importCancel = false;
// v1.58.1: "Import from JSON — only new items". importOnlyNewNext is set by that palette command right
// before the file picker opens; onImportFile moves it into importOnlyNew for the file just chosen (and
// clears it), so the ordinary Import always behaves as before.
let importOnlyNewNext = false, importOnlyNew = false;
function showImportPassModal(info, shelfEmpty, differs){
  // Show where it came from BEFORE asking for the passphrase.
  pendingImportInfo = info;
  const sum = document.getElementById('impSummary');
  if(!info){
    sum.textContent = shelfEmpty ? '' : NO_OWNER_NOTE;
    sum.style.color = 'var(--ink-soft)';
  } else if(differs){
    sum.textContent = 'This backup is from '+describeBackupOwner(info)+', not this shelf. Importing will merge its items into this shelf.';
    sum.style.color = '#b23b3b';
  } else {
    sum.textContent = 'This backup is from '+(info.id === prefs.shelfId ? 'this shelf' : describeBackupOwner(info))+(info.id === prefs.shelfId && (info.count != null || info.date) ? ' ('+[info.count != null ? info.count+' item'+(info.count===1?'':'s') : '', info.date].filter(Boolean).join(', ')+')' : '')+'.';
    sum.style.color = 'var(--ink-soft)';
  }
  if(importOnlyNew) sum.textContent = (sum.textContent ? sum.textContent+' ' : '')+'Only items that are not already on this shelf will be imported.';
  sum.style.display = sum.textContent ? 'block' : 'none';
  document.getElementById('imppass').value = '';
  document.getElementById('impError').textContent = '';
  document.getElementById('impProgress').textContent = '';
  document.getElementById('importPassOverlay').style.display = 'flex';
}
// Reads and checks a v2 header. Returns {hdr, hdrBytes} or throws BackupFormatError.
async function readBackupHeaderV2(f){
  const buf = new Uint8Array(await f.slice(0, Math.min(f.size, BACKUP_HEADER_MAX)).arrayBuffer());
  const nl = buf.indexOf(10, BACKUP_MAGIC.length);
  if(nl < 0) throw new BackupFormatError('header');
  let hdr;
  try{ hdr = JSON.parse(new TextDecoder().decode(buf.subarray(BACKUP_MAGIC.length, nl))); }catch(e){ throw new BackupFormatError('header'); }
  const okInt = (v, lo, hi) => typeof v === 'number' && Number.isInteger(v) && v >= lo && v <= hi;
  if(!hdr || typeof hdr !== 'object' || hdr.format !== 2 || hdr.encrypted !== true || hdr.kdf !== 'PBKDF2') throw new BackupFormatError('header');
  if(typeof hdr.iterations !== 'number' || !safeIterations(hdr.iterations)) throw new BackupFormatError('iterations');
  if(!okInt(hdr.chunkSize, 1, BACKUP_MAX_CHUNK) || !okInt(hdr.itemCount, 0, BACKUP_MAX_ITEMS)) throw new BackupFormatError('header');
  try{ if(typeof hdr.salt !== 'string' || b642buf(hdr.salt).length !== 16) throw 0; }catch(e){ throw new BackupFormatError('header'); }
  return { hdr, hdrBytes: buf.slice(0, nl + 1) };
}
// Closing the file picker without choosing anything must not leave the only-new choice armed for the next Import.
document.getElementById('importPick').addEventListener('cancel', ()=>{ importOnlyNewNext = false; });
async function onImportFile(e){
  const f = e.target.files[0];
  e.target.value = '';
  importOnlyNew = importOnlyNewNext; importOnlyNewNext = false;
  if(!f) return;
  let head = '';
  try{ head = new TextDecoder().decode(new Uint8Array(await f.slice(0, BACKUP_MAGIC.length).arrayBuffer())); }catch(err){}
  const v2 = head === BACKUP_MAGIC;
  let parsed = null, info = null, v2Head = null;
  if(v2){
    try{ v2Head = await readBackupHeaderV2(f); }
    catch(err){
      alert(err && err.message === 'iterations'
        ? "This backup can't be opened: its key-derivation setting is invalid. The file may be damaged or not made by Shelfmark."
        : "Couldn't read that file — its header is damaged or it isn't a Shelfmark export.");
      return;
    }
    info = backupIdentity(v2Head.hdr);
  } else {
    if(f.size > LEGACY_IMPORT_MAX){
      alert("This backup is in the older single-string format and is too large ("+Math.round(f.size/1048576)+" MB) to open in one piece here (limit "+Math.round(LEGACY_IMPORT_MAX/1048576)+" MB). Open it in the version that made it and export again, or split the shelf into smaller backups.");
      return;
    }
    try{ parsed = JSON.parse(await f.text()); }
    catch(err){ alert("Couldn't read that file — make sure it's a Shelfmark export."); return; }
    info = backupIdentity(parsed);
  }
  let shelfEmpty = false;
  try{ shelfEmpty = (await getAll()).length === 0; }catch(err){}
  const differs = !!info && info.id !== prefs.shelfId && !shelfEmpty;

  if(v2){
    pendingImportBackup = null;
    pendingImportV2 = { file: f, hdr: v2Head.hdr, hdrBytes: v2Head.hdrBytes };
    showImportPassModal(info, shelfEmpty, differs);
    return;
  }
  if(parsed && parsed.encrypted === true){
    if(!safeIterations(parsed.iterations)){
      alert("This backup can't be opened: its key-derivation setting is invalid ("+String(parsed.iterations).slice(0,20)+"). The file may be damaged or not made by Shelfmark.");
      return;
    }
    pendingImportV2 = null;
    pendingImportBackup = parsed;
    showImportPassModal(info, shelfEmpty, differs);
    return;
  }
  if(differs && !confirm('This backup is from '+describeBackupOwner(info)+', not this shelf.\n\nMerge its items into this shelf?')) return;
  await mergeImportedItems(Array.isArray(parsed) ? parsed : (parsed.items || []), info);
}
function closeImportPassModal(){
  if(importRunning) importCancel = true;
  document.getElementById('importPassOverlay').style.display = 'none';
  pendingImportBackup = null; pendingImportInfo = null; pendingImportV2 = null;
}
// 💾 in the top bar (v1.67.0). Shelf with a passcode: one tap, the file picker / share sheet opens at once and
// the backup is sealed with the shelf passcode (nothing to type). Shelf without a passcode: there is nothing
// to follow, so the Export dialog opens on Plain JSON with a clear warning (and the Encrypted tab one tap away).
// openExportModal + doExport run in the same tap, so the file picker still gets its user gesture.
function quickBackup(){
  if(exportRunning){ document.getElementById('exportOverlay').style.display = 'flex'; return; }
  openExportModal();
  if(authMode === 'passcode' && cryptoKey && shelfKdf){
    setExportMode('shelf');
    doExport();
  } else if(authMode !== 'passcode'){
    setExportMode('plain');
  }
  // passcode shelf whose key info could not be confirmed: the normal Encrypted dialog stays open
}
function closeExportModal(){
  if(exportRunning) exportCancel = true;
  document.getElementById('exportOverlay').style.display = 'none';
}

function doImportDecrypt(){ return holdAutoLock(doImportDecryptInner); }
async function doImportDecryptInner(){
  if(importRunning) return;
  if(pendingImportV2) return doImportV2();
  const errEl = document.getElementById('impError');
  errEl.textContent = '';
  const pass = document.getElementById('imppass').value;
  if(!pendingImportBackup) return;
  try{
    const iters = safeIterations(pendingImportBackup.iterations);
    if(!iters){ errEl.textContent = 'This backup has an invalid key-derivation setting.'; return; }
    const salt = b642buf(pendingImportBackup.salt);
    const key = await deriveKey(pass, salt, iters);
    const { items } = await decryptJSON(key, b642buf(pendingImportBackup.iv), b642buf(pendingImportBackup.cipher));
    const info = pendingImportInfo;
    document.getElementById('importPassOverlay').style.display = 'none';
    pendingImportBackup = null; pendingImportInfo = null;
    await mergeImportedItems(items || [], info);
  }catch(err){
    errEl.textContent = 'Incorrect passphrase.';
  }
}

// ---- v2 import ---------------------------------------------------------------
async function bkRead(file, pos, n){
  if(pos + n > file.size) throw new BackupFormatError('truncated');
  return new Uint8Array(await file.slice(pos, pos + n).arrayBuffer());
}
// Walks a v2 file frame by frame. `keep` false = only authenticate (nothing is
// retained). `onItem(meta, parts, idx)` is called with each item's decrypted
// segments (ArrayBuffers) when keep is true. Memory: one segment, plus the
// current item's segments when keep is true.
async function bkWalk(file, ctx, keep, onItem, progress, cancelled){
  let pos = ctx.dataStart;
  const readFrame = async (idx, seg, kind, maxPlain, mustBeLast) => {
    const lenB = await bkRead(file, pos, 5);
    const ctLen = new DataView(lenB.buffer, lenB.byteOffset, 4).getUint32(0);
    const last = lenB[4] === 1;
    if(lenB[4] > 1 || ctLen < 16 || ctLen > maxPlain + 16 || (mustBeLast && !last)) throw new BackupFormatError('frame');
    const body = await bkRead(file, pos + 5, 12 + ctLen);
    pos += 5 + 12 + ctLen;
    let plain;
    try{ plain = await aesDecrypt(ctx.key, body.subarray(0, 12), body.subarray(12), bkAad(ctx.hh, idx, seg, kind, last)); }
    catch(err){ throw kind === BK_KEYCHECK ? new BackupWrongKey() : new BackupFormatError('auth'); }
    return { plain, last };
  };
  const check = await readFrame(0, 0, BK_KEYCHECK, 64, true);
  if(new TextDecoder().decode(check.plain) !== 'shelfmark-backup-ok') throw new BackupWrongKey();
  const n = ctx.hdr.itemCount;
  for(let idx = 0; idx < n; idx++){
    if(cancelled()) throw new BackupCancelled();
    let meta;
    try{ meta = JSON.parse(new TextDecoder().decode((await readFrame(idx, 0, BK_META, BACKUP_META_MAX, true)).plain)); }
    catch(err){ if(err instanceof BackupFormatError) throw err; throw new BackupFormatError('meta'); }
    if(!meta || typeof meta !== 'object' || !Number.isInteger(meta.size) || meta.size < 0 || meta.size > BACKUP_MAX_ITEM_BYTES) throw new BackupFormatError('meta');
    let seg = 0, total = 0;
    const parts = [];
    for(;;){
      const { plain, last } = await readFrame(idx, seg, BK_SEG, ctx.hdr.chunkSize, false);
      total += plain.byteLength;
      if(total > meta.size || (!last && plain.byteLength === 0)) throw new BackupFormatError('size');
      if(keep) parts.push(plain);
      seg++;
      if(last) break;
    }
    if(total !== meta.size) throw new BackupFormatError('size');
    if(onItem) await onItem(meta, parts, idx);
    if(progress) progress(idx + 1, n);
  }
  const tr = await readFrame(n, 0, BK_TRAILER, 4096, true);
  let t; try{ t = JSON.parse(new TextDecoder().decode(tr.plain)); }catch(err){ throw new BackupFormatError('trailer'); }
  if(!t || t.itemCount !== n) throw new BackupFormatError('trailer');
  if(pos !== file.size) throw new BackupFormatError('extra');
}
const BACKUP_DAMAGED_MSG = "This backup file is damaged, incomplete, or has been changed since it was made, so it can't be trusted.";
async function doImportV2(){
  const errEl = document.getElementById('impError'), progEl = document.getElementById('impProgress');
  errEl.textContent = '';
  const pend = pendingImportV2;
  const pass = document.getElementById('imppass').value;
  const info = pendingImportInfo;
  importRunning = true; importCancel = false;
  setBackupBusy('impGoBtn', 'impProgress', true, 'Preparing the key…');
  let session = null, modalClosed = false;
  try{
    const key = await deriveKey(pass, b642buf(pend.hdr.salt), safeIterations(pend.hdr.iterations));
    const ctx = { key, hdr: pend.hdr, hh: await bkHeaderHash(pend.hdrBytes), dataStart: pend.hdrBytes.length };
    const cancelled = () => importCancel;
    // Pass 1: authenticate the WHOLE file before touching the shelf, so a
    // truncated or altered file imports nothing at all.
    await bkWalk(pend.file, ctx, false, null, (i, n) => { progEl.textContent = 'Checking item '+i+' of '+n+'…'; }, cancelled);
    document.getElementById('importPassOverlay').style.display = 'none'; modalClosed = true;
    pendingImportV2 = null; pendingImportInfo = null;
    // Pass 2: import one item at a time.
    session = await beginImport(info);
    const dec = new TextDecoder();
    let stopped = false;
    const onItem = async (meta, parts) => {
      if(stopped) return;
      const it = { ...meta };
      if(KNOWN_ITEM_TYPES.has(meta.type)){
        if(meta.type === 'markdown'){
          let s = ''; for(const p of parts) s += dec.decode(p, { stream:true });
          it.content = s + dec.decode();
        } else {
          it.content = new Blob(parts, { type: meta.mime || undefined });
        }
      }
      if(!(await importOneItem(session, it))) stopped = true;
    };
    try{
      await bkWalk(pend.file, ctx, true, async (m, p, i) => {
        progEl.textContent = 'Importing item '+(i+1)+' of '+ctx.hdr.itemCount+'…';
        await onItem(m, p);
      }, null, cancelled);
    }catch(err){
      // The file passed the check a moment ago, so this is a cancel or the file
      // changing underneath us. Say exactly what was imported.
      render();
      const why = err instanceof BackupCancelled ? 'Import cancelled.' : BACKUP_DAMAGED_MSG;
      alert(why+' '+importCountsText(session, 'Before it stopped, ')+'Re-import the same file to pick up the rest.');
      return;
    }
    await finishImport(session);
  }catch(err){
    if(err instanceof BackupWrongKey){ errEl.textContent = 'Incorrect passphrase.'; }
    else if(err instanceof BackupCancelled){ /* cancelled while checking: nothing was imported */ }
    else if(err instanceof BackupFormatError){
      if(!modalClosed) errEl.textContent = BACKUP_DAMAGED_MSG+' Nothing was imported.';
      else alert(BACKUP_DAMAGED_MSG);
    }
    else { errEl.textContent = "Couldn't import that file: "+(err && err.message ? err.message : 'unknown error'); }
  }finally{
    importRunning = false;
    setBackupBusy('impGoBtn', 'impProgress', false, '');
  }
}

// A backup file is untrusted input — it may be an old copy of this shelf, a
// shelf from another device, or (v1.51.3) a deliberately crafted file. Three
// checks below exist because of that, not because a genuine Shelfmark export
// would ever trip them:
//   - id: used to be written unescaped into an inline onclick="...('${id}')"
//     handler when the item is opened (see openReader), so a raw id from the
//     file could break out of that string and run script. Handlers are now
//     data-* attributes (v1.51.4), but ids still end up in selectors, DOM ids
//     and attributes, so any id that isn't plain word-characters/dot/dash is
//     still replaced with a fresh one.
//   - content for non-markdown items used to be handed straight to fetch(),
//     so a crafted item could make the app request an arbitrary URL during
//     import. Now only a data: URI is accepted.
//   - type is checked against the four kinds the app knows, instead of
//     trusting whatever string the file contains.
const SAFE_ID_RE = /^[\w.-]{1,64}$/;
const KNOWN_ITEM_TYPES = new Set(['markdown','pdf','image','audio','sketch']);
// v1.64.3: what an imported item's descriptive fields may hold. A backup (plain JSON in particular, which has
// no authentication) is untrusted input: a title that is a number or an object used to be stored as is and then
// stopped the shelf from drawing. Only clearly unusable values are replaced; ordinary text, Chinese, emoji and
// symbols pass through untouched. The limits are generous so a real title or category is never cut.
const IMPORT_TITLE_MAX = 500, IMPORT_CATEGORY_MAX = 200, IMPORT_SNIPPET_MAX = 1000, IMPORT_TAB_MAX = 200;
function cleanImportText(v, max, fallback){
  if(typeof v !== 'string' || !v) return fallback;
  if(v.length <= max) return v;
  let t = v.slice(0, max);
  const last = t.charCodeAt(t.length - 1);
  if(last >= 0xD800 && last <= 0xDBFF) t = t.slice(0, -1);   // do not leave half an emoji
  return t;
}
const isPlainObj = o => !!o && typeof o === 'object' && !Array.isArray(o);
// Bookmarks are {idx, snippet, createdAt, tab?} (notes). Older builds saved a PDF bookmark as just {page}, and
// those are kept as they were. Entries that are not usable at all are dropped; good ones keep their values.
function cleanImportBookmarks(b){
  if(!Array.isArray(b)) return [];
  const out = [];
  for(const x of b){
    if(!isPlainObj(x)) continue;
    if(Number.isFinite(x.createdAt)){
      const bm = {
        idx: (Number.isInteger(x.idx) && x.idx >= 0) ? x.idx : 0,
        snippet: cleanImportText(x.snippet, IMPORT_SNIPPET_MAX, ''),
        createdAt: x.createdAt
      };
      if(Number.isFinite(x.page)) bm.page = x.page;
      if(typeof x.tab === 'string') bm.tab = cleanImportText(x.tab, IMPORT_TAB_MAX, '');
      out.push(bm);
    } else if(Number.isFinite(x.page)){
      out.push({ page: x.page });          // older builds: PDF bookmark
    }
  }
  return out;
}
// Progress is {time} (audio), {page} (PDF) or {scroll} (note). Only keys holding real numbers are kept (so a value
// from an older build is not lost); anything else becomes null.
function cleanImportProgress(p){
  if(!isPlainObj(p)) return null;
  const out = {};
  for(const k of Object.keys(p)){ if(k !== '__proto__' && Number.isFinite(p[k])) out[k] = p[k]; }
  return Object.keys(out).length ? out : null;
}
function sanitizeImportedId(rawId){
  return (typeof rawId === 'string' && SAFE_ID_RE.test(rawId)) ? rawId : null;
}
// The merge is split so the v2 importer can feed it ONE item at a time:
// beginImport (read the shelf's item list once), importOneItem (per item),
// finishImport (identity adoption + the summary). mergeImportedItems is the
// old whole-list entry point, behaving exactly as before.
async function beginImport(info){
  const existingItems = await getAll();
  // v1.51.9: two kinds of skip are counted separately, because they mean very
  // different things. keptNewer is normal and harmless (the shelf already has a
  // newer copy); unreadable means the backup item itself could not be used.
  return { info, existingItems, wasEmpty: existingItems.length === 0,
    onlyNew: importOnlyNew, alreadyHad:0,
    added:0, updated:0, keptNewer:0, unreadable:0, stoppedOnQuota:false };
}
// v1.58.2: data: URI -> Blob without fetch(); base64 is decoded in slices so a large
// audio/PDF never needs a second full-size copy as one string.
function dataUrlToBlob(u, fallbackMime){
  const comma = u.indexOf(',');
  if(!u.startsWith('data:') || comma < 0) throw new Error('not a data URL');
  const head = u.slice(5, comma);
  const isB64 = /;base64$/i.test(head);
  let mime = head.replace(/;base64$/i, '').split(';')[0].trim();
  if(!mime || mime === 'application/octet-stream') mime = fallbackMime || mime || 'application/octet-stream';
  if(!isB64) return new Blob([decodeURIComponent(u.slice(comma + 1))], { type: mime });
  const parts = [];
  const STEP = 4 * 65536; // multiple of 4 so every slice is valid base64 on its own
  for(let i = comma + 1; i < u.length; i += STEP){
    const bin = atob(u.slice(i, i + STEP).replace(/\s+/g, ''));
    const arr = new Uint8Array(bin.length);
    for(let k = 0; k < bin.length; k++) arr[k] = bin.charCodeAt(k);
    parts.push(arr);
  }
  return new Blob(parts, { type: mime });
}
// Returns false when the import must stop (storage full), true otherwise.
async function importOneItem(s, it){
  const existingItems = s.existingItems;
  if(!it || !KNOWN_ITEM_TYPES.has(it.type)){ s.unreadable++; (s.unreadableTitles = s.unreadableTitles || []).push((it && it.title) || 'Untitled'); return true; }
  const safeId = it.id ? sanitizeImportedId(it.id) : null;
  const cleanTitle = cleanImportText(it.title, IMPORT_TITLE_MAX, 'Untitled');          // v1.64.3
  const cleanCategory = cleanImportText(it.category, IMPORT_CATEGORY_MAX, 'Uncategorized');
  let existing = safeId ? existingItems.find(x=>x.id===safeId) : null;
  if(!existing){
    existing = existingItems.find(x=>(x.title===it.title || x.title===cleanTitle) && x.type===it.type && x.addedAt===it.addedAt);
  }
  // v1.58.1 only-new mode: anything the shelf already has (same id, or same title + type + addedAt)
  // is left exactly as it is: not updated, not counted as newer.
  if(existing && s.onlyNew){ s.alreadyHad++; return true; }
  // Newer-wins on a genuine conflict: only replace an existing record if
  // the imported copy doesn't carry an older updatedAt than what's
  // already here (older items have no updatedAt at all, so they still
  // compare as "unknown" and are allowed through, matching pre-v1.51.3
  // behavior for backups made before this field existed).
  if(existing && typeof existing.updatedAt === 'number' && typeof it.updatedAt === 'number' && it.updatedAt < existing.updatedAt){
    s.keptNewer++; return true;
  }
  let content = it.content;
  if(it.type !== 'markdown'){
    // A Blob only comes from the v2 importer (JSON cannot hold one); a JSON
    // backup must still carry a data: URI.
    if(content instanceof Blob){ /* already decrypted bytes */ }
    else {
      if(typeof content !== 'string' || !content.startsWith('data:')){ s.unreadable++; (s.unreadableTitles = s.unreadableTitles || []).push(it.title || 'Untitled'); return true; }
      // v1.58.2: decode the data: URI ourselves instead of fetch(dataUri). On phones fetch()
      // fails on big data URIs (a lossless .flac is tens of MB), which made those items
      // "unreadable" even though the backup was fine.
      try{ content = dataUrlToBlob(content, it.mime); }
      catch(err){ s.unreadable++; (s.unreadableTitles = s.unreadableTitles || []).push(it.title || 'Untitled'); return true; }
    }
  }
  const id = existing ? existing.id : (safeId || Date.now()+'-'+Math.random().toString(36).slice(2));
  const record = {
    id, title: cleanTitle, category: cleanCategory,
    type: it.type, content, mime: typeof it.mime === 'string' ? it.mime : undefined,
    addedAt: Number.isFinite(it.addedAt) && it.addedAt ? it.addedAt : Date.now(), updatedAt: Number.isFinite(it.updatedAt) ? it.updatedAt : Date.now(),
    progress: cleanImportProgress(it.progress),
    bookmarks: cleanImportBookmarks(it.bookmarks), cover: isValidCoverDataUrl(it.cover) ? it.cover : null,
    readerPrefs: readPrefsClean(it.readerPrefs)
  };
  try{
    await put(record);
  }catch(err){
    if(isQuotaError(err)){ s.stoppedOnQuota = true; return false; } // stop; keep whatever imported so far
    throw err;
  }
  if(existing){ s.updated++; } else { s.added++; existingItems.push(record); }
  return true;
}
function importSummaryParts(s){
  const parts = [];
  if(s.added) parts.push(`added ${s.added} new item${s.added===1?'':'s'}`);
  if(s.updated) parts.push(`updated ${s.updated} existing item${s.updated===1?'':'s'}`);
  if(s.alreadyHad) parts.push(`skipped ${s.alreadyHad} item${s.alreadyHad===1?'':'s'} already on your shelf`);
  if(s.keptNewer) parts.push(`left ${s.keptNewer} item${s.keptNewer===1?'':'s'} unchanged because your shelf already has a newer copy`);
  if(s.unreadable){
    const names = (s.unreadableTitles || []).slice(0, 3).map(t=>'\u201c'+String(t).slice(0, 40)+'\u201d').join(', ');
    parts.push(`skipped ${s.unreadable} item${s.unreadable===1?'':'s'} that couldn't be read (unknown type or damaged data)` + (names ? ': ' + names + ((s.unreadableTitles.length > 3) ? ', \u2026' : '') : ''));
  }
  return parts;
}
function importCountsText(s, lead){
  const p = importSummaryParts(s);
  return p.length ? lead + p.join(', ') + '. ' : lead + 'nothing had been imported. ';
}
async function finishImport(s){
  const { info, wasEmpty } = s;
  // Restoring onto an empty shelf (new device, after an erase): take on the
  // backup's identity so later backups from here match the original shelf.
  if(wasEmpty && s.added && info){
    prefs.shelfId = info.id;
    if(info.name && !prefs.shelfName) prefs.shelfName = info.name;
    putPrefs(prefs).catch(()=>{});
  }
  render();
  const tail = (!info && !wasEmpty) ? '\n\n'+NO_OWNER_NOTE : '';
  const parts = importSummaryParts(s);
  if(s.stoppedOnQuota){
    alert((parts.length ? parts.join(', ')+', then s' : 'S')+"topped partway through — your device's storage is full. Free up space or remove a few items, then re-import the same file to pick up the rest (already-imported items will be skipped)."+tail);
  } else {
    alert((parts.length ? parts.join(', ')+'.' : "That file didn't contain any recognizable items.")+tail);
  }
}
// v1.68.1: any internal error used to be reported as "Couldn't read that file", even when the file was
// fine (storage error, database error), and the items already imported were not mentioned. Now the
// message says what went wrong and what had been imported before it stopped.
async function mergeImportedItems(items, info){
  let s = null;
  try{
    s = await beginImport(info);
    for(const it of items){
      if(!(await importOneItem(s, it))) break;
    }
    await finishImport(s);
  }catch(err){
    console.error('[import]', err);
    const why = (err && err.message) ? String(err.message).slice(0, 160) : 'unknown error';
    if(!s){ alert("Couldn't start the import: " + why); return; }
    try{ render(); }catch(e){}
    const parts = importSummaryParts(s);
    alert((parts.length ? 'Stopped partway through because of an error (' + why + '). So far: ' + parts.join(', ') + '. Re-importing the same file picks up the rest.'
                        : 'The import stopped because of an error (' + why + '); nothing was imported.'));
  }
}

const FONT_MAP = {serif:"Georgia,'Times New Roman',serif", sans:"-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif", mono:"'SFMono-Regular',Consolas,Menlo,monospace", zh:"'PingFang SC','Heiti SC','Microsoft YaHei',sans-serif"};
const SIZE_MAP = {s:'15px', m:'17px', l:'19px', xl:'22px'};
// v1.82.0: A- / A+ fine text size. `px` (0 = off, use the S/M/L/XL preset) is a whole number
// of pixels between READ_PX_MIN and READ_PX_MAX and wins over the preset when set.
const READ_PX_MIN = 12, READ_PX_MAX = 34;
function validReadPx(n){ return Number.isInteger(n) && n >= READ_PX_MIN && n <= READ_PX_MAX; }
function effReadPx(e){ return validReadPx(e.px) ? e.px : (parseInt(SIZE_MAP[e.size] || SIZE_MAP.m, 10)); }
// v1.58.0: reading-column width. Only affects screens wider than the value; phones look the same.
const WIDTH_MAP = {narrow:'640px', wide:'960px', full:'100%'};
// Remote media (v1.52.4): a note's ![](https://...) image or https audio link is never
// loaded by the app. The page's Content-Security-Policy (img-src / media-src allow only
// 'self', data: and blob:) blocks it anyway, so nothing can reach out from a note, whether
// it was typed, imported from a backup or synced from a folder. Such a link renders as a
// plain link (see remoteMediaPlaceholder) that the person can open in a new tab. data:/blob:
// media (pasted-in pictures, on-shelf audio links) still display in the note.
let prefs = {theme:'auto', font:'serif', size:'m', px:0, width:'wide', sections:'plain', secLevel:'lv-auto', loopAudio:false, itemSortMode:'newest', collapsedCats:[], shelfView:'cards', recentIds:[], bigShelfFolded:false, tocSideHidden:false, categoryOrder:[], shelfId:'', shelfName:'', exportShelfName:true, autoLockIdleMin:10, autoLockAwayMin:5, clipClear:true, extRemoveOnDelete:false, extIgnored:{}};
let settingsPanelOpen = false;

function txS(mode){ return db.transaction('settings',mode).objectStore('settings'); }
async function getPrefsDecrypted(){
  const rec = await new Promise(res=>{ const r = txS('readonly').get('prefs'); r.onsuccess=()=>res(r.result); r.onerror=()=>res(null); });
  if(!rec) return null;
  try{ return await decryptJSON(cryptoKey, rec.iv, rec.cipher); }catch(e){ return null; }
}
async function putPrefs(p){
  const { iv, cipher } = await encryptJSON(cryptoKey, p);
  return idbWrite('settings', st=>st.put({id:'prefs', iv, cipher}));
}

// v1.53.0: per-page reading settings. A note can carry its own page color / font / text
// size (`readerPrefs` in its metadata). Only the keys the person set "for this page" are
// stored; anything missing follows the app-wide setting. `curReadOverride` is the open
// note's override (null when none), `settingsScope` is which of the two the panel edits.
const READ_PREF_VALUES = {
  theme: ['auto','light','white','dark','sepia'],
  font:  Object.keys(FONT_MAP),
  size:  Object.keys(SIZE_MAP),
  width: Object.keys(WIDTH_MAP),
  // v1.61.0: section cards. 'plain' = as before; 'cards' = each section is drawn as a card.
  sections: ['plain','cards'],
  secLevel: ['lv-auto','lv1','lv2','lv3']
};
let curReadOverride = null;
let settingsScope = 'app'; // 'app' | 'page'
// Whatever is stored (a backup, an old build, a hand-edited file) is reduced to known keys with
// known values; nothing else is ever put into a style property. Empty -> null.
function readPrefsClean(o){
  if(!o || typeof o !== 'object' || Array.isArray(o)) return null;
  const out = {};
  for(const k of Object.keys(READ_PREF_VALUES)){
    if(typeof o[k] === 'string' && READ_PREF_VALUES[k].includes(o[k])) out[k] = o[k];
  }
  if(o.px === 0 || validReadPx(o.px)) out.px = o.px;   // 0 = "use the S/M/L/XL preset"
  return Object.keys(out).length ? out : null;
}
function applyPrefs(p){
  const e = curReadOverride ? { ...p, ...curReadOverride } : p;
  if(e.theme === 'auto') document.documentElement.removeAttribute('data-theme');
  else document.documentElement.setAttribute('data-theme', e.theme);
  document.documentElement.style.setProperty('--read-font', FONT_MAP[e.font] || FONT_MAP.serif);
  document.documentElement.style.setProperty('--read-size', validReadPx(e.px) ? e.px + 'px' : (SIZE_MAP[e.size] || SIZE_MAP.m));
  document.documentElement.style.setProperty('--read-width', WIDTH_MAP[e.width] || WIDTH_MAP.wide);
  if(e.sections === 'cards') document.documentElement.setAttribute('data-sections', 'cards');
  else document.documentElement.removeAttribute('data-sections');
  curSecLevel = READ_PREF_VALUES.secLevel.includes(e.secLevel) ? e.secLevel : 'lv-auto';
  const mdv = document.getElementById('mdView');
  if(mdv && mdv.querySelector('.mdblock')) applySectionCards(mdv);
  const loopBtn = document.getElementById('loopBtn');
  if(loopBtn) loopBtn.classList.toggle('active', !!p.loopAudio);
}
function toggleLoopAudio(){
  prefs.loopAudio = !prefs.loopAudio;
  applyPrefs(prefs);
  putPrefs(prefs).catch(()=>{});
}
function setPref(key, val){
  prefs[key] = val;
  if(key === 'size') prefs.px = 0;   // picking S/M/L/XL drops the fine A-/A+ size
  applyPrefs(prefs);
  putPrefs(prefs).catch(()=>{});
  refreshSettingsUI();
}
// The reading panel's buttons. In "All pages" scope this is the old app-wide setting; in
// "This page only" scope it is stored on the open note and wins over the app-wide one.
// (The command palette's Theme commands stay app-wide.)
function saveReadOverride(){
  const id = curId, val = curReadOverride ? { ...curReadOverride } : null;
  if(!id) return Promise.resolve();
  return putMetaOnly(id, { readerPrefs: val }).catch(()=>{});
}
function setReadPref(key, val){
  if(key === 'px' && !(val === 0 || validReadPx(val))) return;
  if(settingsScope === 'page' && curId && curType === 'markdown'){
    if(key !== 'px' && (!READ_PREF_VALUES[key] || !READ_PREF_VALUES[key].includes(val))) return;
    curReadOverride = { ...(curReadOverride || {}), [key]: val };
    if(key === 'size') curReadOverride.px = 0;
    applyPrefs(prefs);
    saveReadOverride();
    refreshSettingsUI();
    return;
  }
  setPref(key, val);
}
// A- / A+ : one pixel step from whatever size is showing now (preset or fine), clamped.
function stepReadSize(d){
  const eff = settingsScope === 'page' ? { ...prefs, ...(curReadOverride || {}) } : prefs;
  const n = Math.max(READ_PX_MIN, Math.min(READ_PX_MAX, effReadPx(eff) + (parseInt(d, 10) || 0)));
  setReadPref('px', n);
}
function setSettingsScope(scope){
  settingsScope = (scope === 'page' && curId && curType === 'markdown') ? 'page' : 'app';
  refreshSettingsUI();
}
function resetReadPrefs(){
  if(!curReadOverride) return;
  curReadOverride = null;
  applyPrefs(prefs);
  saveReadOverride();
  refreshSettingsUI();
}
function refreshSettingsUI(){
  const eff = settingsScope === 'page' ? { ...prefs, ...(curReadOverride || {}) } : prefs;
  document.querySelectorAll('#settingsPanel .seg').forEach(seg=>{
    seg.querySelectorAll('button').forEach(b=>{
      if(b.dataset.scope){ b.classList.toggle('active', settingsScope === b.dataset.scope); return; }
      if(!b.dataset.v) return; // the Reset button
      const key = ['auto','light','white','dark','sepia'].includes(b.dataset.v) ? 'theme'
        : ['serif','sans','mono','zh'].includes(b.dataset.v) ? 'font'
        : ['plain','cards'].includes(b.dataset.v) ? 'sections'
        : ['lv-auto','lv1','lv2','lv3'].includes(b.dataset.v) ? 'secLevel'
        : ['narrow','wide','full'].includes(b.dataset.v) ? 'width' : 'size';
      b.classList.toggle('active', eff[key] === b.dataset.v && (key !== 'size' || !validReadPx(eff.px)));
    });
  });
  const px = effReadPx(eff);
  const nowEl = document.getElementById('sizeNow'); if(nowEl) nowEl.textContent = px + ' px';
  const mBtn = document.getElementById('sizeMinusBtn'); if(mBtn) mBtn.disabled = px <= READ_PX_MIN;
  const pBtn = document.getElementById('sizePlusBtn'); if(pBtn) pBtn.disabled = px >= READ_PX_MAX;
  const reset = document.getElementById('readPrefsResetRow');
  if(reset) reset.style.display = (settingsScope === 'page' && curReadOverride) ? 'flex' : 'none';
  const hint = document.getElementById('settingsScopeHint');
  if(hint) hint.textContent = settingsScope === 'page'
    ? 'Only this note changes. Other pages keep the app-wide look.'
    : (curReadOverride ? 'This note has its own look, which wins over these.' : 'Applies to every page without its own look.');
  const gear = document.getElementById('settingsBtn');
  if(gear) gear.classList.toggle('active', !!curReadOverride);
}
function toggleSettingsPanel(){
  closeIndexPanel();
  bmPanelOpen = false;
  document.getElementById('bmPanel').style.display = 'none';
  outlinePanelOpen = false;
  document.getElementById('outlinePanel').style.display = 'none';
  settingsPanelOpen = !settingsPanelOpen;
  document.getElementById('settingsPanel').style.display = settingsPanelOpen ? 'block' : 'none';
  if(settingsPanelOpen) refreshSettingsUI();
}

function detectType(file){
  const ext = file.name.split('.').pop().toLowerCase();
  if(ext==='pdf' || file.type==='application/pdf') return 'pdf';
  if(ext==='md'||ext==='markdown'||ext==='txt') return 'markdown';
  if(file.type.startsWith('image/')) return 'image';
  if(file.type.startsWith('audio/')) return 'audio';
  return null;
}

// Starting a blank note skips the file picker entirely — there's nothing to
// read off disk, so saveItem() below just stores whatever content the
// chosen template provides (empty for "Blank"). Picking an actual file
// afterwards (onFile) cancels this back out, and vice versa, since the two
// are mutually exclusive ways of filling the Add sheet.
// Each template supplies a starting title and a markdown skeleton — picking
// one is just a head start, everything stays freely editable afterwards.
const NOTE_TEMPLATES = {
  blank: {
    title: ()=> 'Untitled note',
    content: ()=> ''
  },
  diary: {
    title: ()=> new Date().toLocaleDateString(undefined, {weekday:'long', year:'numeric', month:'long', day:'numeric'}),
    content: ()=> `## ${new Date().toLocaleDateString(undefined, {weekday:'long', year:'numeric', month:'long', day:'numeric'})}\n\n`
  },
  meeting: {
    title: ()=> 'Meeting notes \u2013 ' + new Date().toLocaleDateString(),
    content: ()=> '## Attendees\n- \n\n## Agenda\n- \n\n## Notes\n\n\n## Action items\n- [ ] \n'
  },
  todo: {
    title: ()=> 'To-do list',
    content: ()=> '- [ ] \n- [ ] \n- [ ] \n'
  },
  index: {
    title: ()=> 'Index',
    content: ()=> '```index\n```\n'
  }
};
let pendingNoteTemplate = null; // key into NOTE_TEMPLATES, read by saveItem()
let lastAutoTitle = null; // last title we auto-filled, so switching templates
                          // can safely overwrite it but a title the person
                          // actually typed themselves is never clobbered
function chooseNoteTemplate(key){
  const tpl = NOTE_TEMPLATES[key];
  if(!tpl) return;
  pendingFile = null; pendingType = 'markdown'; pendingBlankNote = true; pendingNoteTemplate = key;
  document.getElementById('fbtn').textContent = 'Choose a file\u2026';
  document.getElementById('fbtn').classList.remove('has-file');
  document.querySelectorAll('#tplGrid .tpl-btn').forEach(b=>b.classList.toggle('active', b.dataset.tpl === key));
  const ti = document.getElementById('ttitle');
  const newTitle = tpl.title();
  if(!ti.value.trim() || ti.value === lastAutoTitle) ti.value = newTitle;
  lastAutoTitle = newTitle;
  document.getElementById('saveBtn').disabled = false;
  document.getElementById('coverField').style.display = 'block';
}
function onFile(e){
  const f = e.target.files[0];
  if(!f) return;
  const t = detectType(f);
  if(!t){ alert("That file type isn't supported yet — try a PDF, markdown/text note, picture, or audio file."); return; }
  pendingBlankNote = false; pendingNoteTemplate = null;
  document.querySelectorAll('#tplGrid .tpl-btn').forEach(b=>b.classList.remove('active'));
  pendingFile = f; pendingType = t;
  document.getElementById('fbtn').textContent = f.name;
  document.getElementById('fbtn').classList.add('has-file');
  const ti = document.getElementById('ttitle');
  if(!ti.value) ti.value = f.name.replace(/\.[^.]+$/, '');
  document.getElementById('saveBtn').disabled = false;
  // A cover image doesn't make sense on top of a picture that's already the
  // whole item, so the field only shows for the other three types.
  const coverField = document.getElementById('coverField');
  if(t === 'image'){
    coverField.style.display = 'none';
    removeCover('add');
  } else {
    coverField.style.display = 'block';
  }
}

async function populateCategoryDatalist(datalistId, excludeUncategorized){
  const items = await getAll();
  let cats = [...new Set(items.map(i=>i.category).filter(Boolean))];
  if(excludeUncategorized) cats = cats.filter(c=>c !== 'Uncategorized');
  cats.sort();
  document.getElementById(datalistId).innerHTML = cats.map(c=>`<option value="${escapeHtml(c)}">`).join('');
}

async function openAdd(){
  pendingFile = null; pendingType = null; pendingBlankNote = false; pendingNoteTemplate = null; lastAutoTitle = null;
  document.getElementById('fbtn').textContent = 'Choose a file\u2026';
  document.getElementById('fbtn').classList.remove('has-file');
  document.querySelectorAll('#tplGrid .tpl-btn').forEach(b=>b.classList.remove('active'));
  document.getElementById('ttitle').value = '';
  document.getElementById('tcat').value = '';
  document.getElementById('saveBtn').disabled = true;
  document.getElementById('coverField').style.display = 'none';
  removeCover('add');
  await populateCategoryDatalist('catlist');
  document.getElementById('overlay').style.display = 'flex';
}
function closeAdd(){ document.getElementById('overlay').style.display = 'none'; }

async function saveItem(){
  if(!pendingFile && !pendingBlankNote) return;
  const title = document.getElementById('ttitle').value.trim() || (pendingBlankNote ? 'Untitled note' : pendingFile.name);
  const category = document.getElementById('tcat').value.trim() || 'Uncategorized';
  let content, mime;
  if(pendingBlankNote){
    const tpl = NOTE_TEMPLATES[pendingNoteTemplate] || NOTE_TEMPLATES.blank;
    content = tpl.content(); mime = 'text/markdown';
  }
  else if(pendingType === 'markdown'){ content = await pendingFile.text(); mime = pendingFile.type; }
  else { content = pendingFile; mime = pendingFile.type; }
  const item = {
    id: Date.now()+'-'+Math.random().toString(36).slice(2),
    title, category, type: pendingType, content, mime,
    addedAt: Date.now(), updatedAt: Date.now(), progress: null,
    ...(pendingCoverDataUrl ? {cover: pendingCoverDataUrl} : {})
  };
  try{
    await put(item);
  }catch(err){
    if(isQuotaError(err)) alert("Your device's storage is full, so this couldn't be saved. Free up space, remove a few items from your shelf, or export a backup and move it elsewhere — then try again.");
    else alert("Couldn't save this item — please try again.");
    return; // keep the Add sheet open with the fields intact
  }
  const wasBlankNote = pendingBlankNote, wasSketch = pendingType === 'sketch' && !pendingBlankNote;
  closeAdd();
  render();
  // A freshly created blank note is pointless to look at unopened — jump
  // straight into its editor so "start a blank note" acts like a real
  // "new note" action rather than just adding an empty shelf row.
  if(wasBlankNote){ await openReader(item.id); startEditNote(); }
  else if(wasSketch){ await openReader(item.id); }
}

// ---- Quick "new note" shortcut ----
// The header's 📝 button next to "+ Add" — creates a blank untitled note in
// one tap and drops straight into its editor, bypassing the full Add sheet
// (title/category/template/cover fields) entirely for the common case of
// "I just want to jot something down right now". The note can still be
// retitled and re-categorized afterwards from the note's own edit view like
// any other item.
// `title` is optional (the header button calls this with none, falling back
// to "Untitled note") — an unresolved [[Wiki link]]'s missing-link pill also
// calls this, passing the exact title it was written with, so a link-first
// note gets created under the title the link already expects.
async function quickNewNote(title, content){
  const item = {
    id: Date.now()+'-'+Math.random().toString(36).slice(2),
    title: (title && title.trim()) || 'Untitled note', category: 'Uncategorized', type: 'markdown',
    content: (typeof content === 'string') ? content : '', mime: 'text/markdown',
    addedAt: Date.now(), progress: null
  };
  try{
    await put(item);
  }catch(err){
    alert(isQuotaError(err) ? "Your device's storage is full, so this couldn't be saved. Free up space, remove a few items from your shelf, or export a backup and move it elsewhere — then try again." : "Couldn't create a new note — please try again.");
    return;
  }
  render();
  await openReader(item.id);
  startEditNote();
}

// ---- Cover images ----
// A cover is stored as a small resized JPEG data URL right inside the
// item's (already-encrypted) metadata — not as a separate encrypted field
// like PDF/audio/image content — so it shows up in the shelf list without
// having to decrypt each item's full content just to list them. Keeping it
// downsized matters because every item's metadata, cover included, gets
// decrypted every time the shelf list renders.
let pendingCoverDataUrl = null; // Add sheet: null = none chosen
let editCoverDataUrl; // Edit sheet: undefined = unchanged, null = removed, string = new
function resizeCoverImage(file, maxDim, quality){
  maxDim = maxDim || 640; quality = quality || 0.82;
  return new Promise((resolve, reject)=>{
    const img = new Image();
    const url = URL.createObjectURL(file);
    img.onload = ()=>{
      let { width, height } = img;
      if(width > maxDim || height > maxDim){
        if(width >= height){ height = Math.round(height * (maxDim / width)); width = maxDim; }
        else { width = Math.round(width * (maxDim / height)); height = maxDim; }
      }
      const canvas = document.createElement('canvas');
      canvas.width = width; canvas.height = height;
      const ctx = canvas.getContext('2d');
      // JPEG has no alpha channel — an un-filled canvas defaults to
      // transparent-black, so a transparent PNG cover would otherwise come
      // out with a solid black background once flattened to JPEG.
      ctx.fillStyle = '#fff';
      ctx.fillRect(0, 0, width, height);
      ctx.drawImage(img, 0, 0, width, height);
      URL.revokeObjectURL(url);
      resolve(canvas.toDataURL('image/jpeg', quality));
    };
    img.onerror = ()=>{ URL.revokeObjectURL(url); reject(new Error('image load failed')); };
    img.src = url;
  });
}
async function onCoverPick(e, mode){
  const f = e.target.files[0];
  e.target.value = '';
  if(!f) return;
  let dataUrl;
  try{ dataUrl = await resizeCoverImage(f); }
  catch(err){ alert("Couldn't use that image \u2014 try a different file."); return; }
  if(mode === 'add') pendingCoverDataUrl = dataUrl; else editCoverDataUrl = dataUrl;
  const preview = document.getElementById(mode === 'add' ? 'coverPreview' : 'coverPreviewEdit');
  preview.src = dataUrl; preview.style.display = 'block';
  document.getElementById(mode === 'add' ? 'coverRemoveBtn' : 'coverRemoveBtnEdit').style.display = 'block';
}
function removeCover(mode){
  if(mode === 'add') pendingCoverDataUrl = null; else editCoverDataUrl = null;
  const preview = document.getElementById(mode === 'add' ? 'coverPreview' : 'coverPreviewEdit');
  preview.src = ''; preview.style.display = 'none';
  document.getElementById(mode === 'add' ? 'coverRemoveBtn' : 'coverRemoveBtnEdit').style.display = 'none';
}

let searchQuery = '';
function reorderCategory(draggedCat, targetCat){
  const order = (prefs.categoryOrder||[]).slice();
  const from = order.indexOf(draggedCat);
  if(from===-1) return;
  order.splice(from,1);
  const to = order.indexOf(targetCat);
  order.splice(to===-1 ? order.length : to, 0, draggedCat);
  prefs.categoryOrder = order;
  putPrefs(prefs).catch(()=>{});
  render();
}
// ---- Deep search: also match inside note text (opt-in, v1.28.0) ----
// The default search only ever compares against title/category, which are
// already decrypted as part of listing the shelf — free, so it can run on
// every keystroke. Matching note *text* means decrypting every markdown
// note's content (the same cost class as buildTagIndex/renderBacklinks), so
// it's behind a toggle instead of always on. Deliberately session-only, not
// saved in prefs: it resets to off on every reopen (unlike the sort mode and
// collapsed categories, which are remembered since v1.51.0), so it stays a conscious "yes, decrypt everything"
// choice rather than something left on forever and quietly costing time/
// battery on every search.
let deepSearchOn = false;
let deepSearchMatchIds = null; // Set of note ids whose TEXT matched searchQuery; null = not computed for this query yet
let deepSearchToken = 0;       // bumped per keystroke/toggle so a stale in-flight scan discards itself (same idea as wikiACToken)
let deepSearchTimer = null;
function toggleDeepSearch(){
  deepSearchOn = !deepSearchOn;
  const btn = document.getElementById('deepSearchBtn');
  btn.classList.toggle('active', deepSearchOn);
  btn.setAttribute('aria-pressed', deepSearchOn ? 'true' : 'false');
  deepSearchMatchIds = null;
  deepSearchToken++;
  clearTimeout(deepSearchTimer);
  if(deepSearchOn && searchQuery) scheduleDeepSearch();
  render();
}
function scheduleDeepSearch(){
  clearTimeout(deepSearchTimer);
  // Debounced: without this, typing "hello" would decrypt every note five
  // times over, once per letter.
  deepSearchTimer = setTimeout(runDeepSearch, 300);
}
async function runDeepSearch(){
  const myToken = ++deepSearchToken;
  const query = searchQuery;
  if(!query || !deepSearchOn) return;
  const metas = (await getAll()).filter(m=>m.type==='markdown');
  const matches = new Set();
  for(const m of metas){
    if(myToken !== deepSearchToken) return; // a newer keystroke/toggle superseded this scan mid-way
    let full;
    try{ full = await getOne(m.id); } catch(err){ continue; } // skip unreadable/corrupt entries
    if(full && full.content && full.content.toLowerCase().includes(query)) matches.add(m.id);
  }
  if(myToken !== deepSearchToken) return;
  deepSearchMatchIds = matches;
  render();
}

function onSearchInput(){
  searchQuery = document.getElementById('searchInput').value.trim().toLowerCase();
  // Any cached text-matches belong to the previous query; drop them until
  // the debounced scan below finishes. Meanwhile title/category matches
  // still show instantly, then text-only matches appear when the scan lands.
  deepSearchMatchIds = null;
  deepSearchToken++;
  if(deepSearchOn && searchQuery) scheduleDeepSearch();
  else clearTimeout(deepSearchTimer);
  render();
}

// ---- Thumbnail view (v1.77.0) ------------------------------------------------------------------------
// Shelf view 'thumbs': a grid of tiles. A tile shows the item's own cover if it has one; otherwise a PDF's FIRST PAGE
// (or a picture, shrunk). That small JPEG is made once, only for tiles that scroll into view, and kept in the item's
// encrypted metadata as thumb + thumbAt (thumbAt = the item's updatedAt when it was made, so an edited PDF gets a new
// one). A file that cannot be drawn (e.g. a PDF that needs an open password) is remembered as thumbFail and not retried
// until the file changes. thumb / thumbAt / thumbFail are never exported or imported: they are rebuilt on demand.
const THUMB_W = 300;
let thumbIO = null, thumbQ = [], thumbRunning = false;
function thumbStamp(it){ return it.updatedAt || it.addedAt || 0; }
function thumbSrcOf(it){
  if(it.cover) return it.cover;
  return (typeof it.thumb === 'string' && it.thumb.startsWith('data:image/') && it.thumbAt === thumbStamp(it)) ? it.thumb : '';
}
function rowCoverHTML(it){
  if(shelfViewMode() !== 'thumbs') return it.cover ? `<img class="cover-thumb" src="${escapeHtml(it.cover)}">` : '';
  const src = thumbSrcOf(it);
  if(src) return `<div class="tbox" data-tid="${escapeHtml(it.id)}"><img src="${escapeHtml(src)}" alt=""></div>`;
  const need = (it.type === 'pdf' || it.type === 'image' || it.type === 'sketch') && it.thumbFail !== thumbStamp(it);
  const glyph = it.type === 'audio' ? '&#9835;' : it.type === 'sketch' ? '&#9997;&#xFE0E;' : escapeHtml(TYPE_LABEL[it.type] || '').toUpperCase();
  return `<div class="tbox"${need ? ' data-need="1"' : ''} data-tid="${escapeHtml(it.id)}"><span class="tph">${glyph}</span></div>`;
}
async function thumbFromPdf(blob){
  const doc = await pdfOpenDocBytes(new Uint8Array(await blob.arrayBuffer()));
  try{
    const page = await doc.getPage(1), b = page.getViewport({ scale: 1 }), vp = page.getViewport({ scale: THUMB_W / b.width });
    const cv = document.createElement('canvas');
    cv.width = Math.max(1, Math.round(vp.width)); cv.height = Math.max(1, Math.round(Math.min(vp.height, vp.width * 4 / 3)));   // a very tall page keeps its top part
    const cx = cv.getContext('2d'); cx.fillStyle = '#fff'; cx.fillRect(0, 0, cv.width, cv.height);
    await page.render({ canvasContext: cx, viewport: vp }).promise;
    const url = cv.toDataURL('image/jpeg', 0.78); cv.width = cv.height = 0; page.cleanup();
    return url;
  } finally { try{ await doc.destroy(); }catch(e){} }
}
async function thumbFromImage(blob){
  let bmp = null;
  try{ bmp = await createImageBitmap(blob); }catch(e){}
  const el = bmp || await pdfImgEl(blob), w0 = el.width || el.naturalWidth, h0 = el.height || el.naturalHeight;
  const k = Math.min(1, THUMB_W / Math.max(w0, h0)), cv = document.createElement('canvas');
  cv.width = Math.max(1, Math.round(w0 * k)); cv.height = Math.max(1, Math.round(h0 * k));
  const cx = cv.getContext('2d'); cx.fillStyle = '#fff'; cx.fillRect(0, 0, cv.width, cv.height); cx.drawImage(el, 0, 0, cv.width, cv.height);
  const url = cv.toDataURL('image/jpeg', 0.8); cv.width = cv.height = 0; if(bmp && bmp.close) bmp.close();
  return url;
}
// Makes (and stores) one item's thumbnail. Resolves to the data URL, or '' when it could not be drawn.
async function thumbMake(id){
  const full = await getOne(id);
  if(!full || !(full.content instanceof Blob)) return '';
  const stamp = thumbStamp(full);
  let url = '';
  try{ url = full.type === 'pdf' ? await thumbFromPdf(full.content) : full.type === 'image' ? await thumbFromImage(full.content) : full.type === 'sketch' ? await skThumbFromBlob(full.content) : ''; }catch(e){ url = ''; }
  try{ await putMetaOnly(id, url ? { thumb: url, thumbAt: stamp, thumbFail: null } : { thumbFail: stamp }); }catch(e){ /* quota etc.: the tile still shows it this time */ }
  return url;
}
async function thumbPump(){
  if(thumbRunning) return;
  thumbRunning = true;
  try{
    while(thumbQ.length){
      const el = thumbQ.shift();
      if(!el.isConnected || !cryptoKey) continue;
      el.removeAttribute('data-need');
      try{
        const url = await thumbMake(el.dataset.tid);
        if(url && el.isConnected){ el.textContent = ''; const im = new Image(); im.alt = ''; im.src = url; el.appendChild(im); }
      }catch(e){ /* a tile that fails keeps its label */ }
      await new Promise(r => setTimeout(r, 20));   // let the page breathe between thumbnails
    }
  } finally { thumbRunning = false; }
}
// Called at the end of every render(): watch the tiles that still need a thumbnail; make each when it scrolls into view.
function thumbWatch(){
  if(thumbIO){ thumbIO.disconnect(); thumbIO = null; }
  thumbQ = [];
  if(shelfViewMode() !== 'thumbs' || typeof IntersectionObserver !== 'function') return;
  const els = document.querySelectorAll('#shelf .tbox[data-need]');
  if(!els.length) return;
  thumbIO = new IntersectionObserver(entries => {
    for(const en of entries) if(en.isIntersecting){ thumbIO.unobserve(en.target); thumbQ.push(en.target); }
    thumbPump();
  }, { rootMargin: '300px' });
  els.forEach(el => thumbIO.observe(el));
}

async function render(){
  refreshLockButtons();
  const allItems = (await getAll()).sort((a,b)=>b.addedAt-a.addedAt);
  shelfCountHint = allItems.length;   // lets Export refuse an empty shelf before opening the save dialog
  const items = searchQuery
    ? allItems.filter(it => it.title.toLowerCase().includes(searchQuery)
        || (it.category||'').toLowerCase().includes(searchQuery)
        || (deepSearchMatchIds && deepSearchMatchIds.has(it.id)))
    : allItems;
  document.getElementById('empty').style.display = allItems.length ? 'none' : 'block';
  const noResults = document.getElementById('noResults');
  const deepScanPending = deepSearchOn && !!searchQuery && deepSearchMatchIds === null;
  if(allItems.length && searchQuery && !items.length && !deepScanPending){
    document.getElementById('noResultsText').textContent = `No matches for "${document.getElementById('searchInput').value.trim()}"`;
    noResults.style.display = 'block';
  } else {
    noResults.style.display = 'none';
  }
  const shelf = document.getElementById('shelf');
  shelf.innerHTML = '';
  shelf.setAttribute('data-view', shelfViewMode());
  updateStorageBadge();
  lastRenderedIds = items.map(it=>it.id);

  const groups = new Map();
  for(const it of items){
    const cat = it.category || 'Uncategorized';
    if(!groups.has(cat)) groups.set(cat, []);
    groups.get(cat).push(it);
  }
  // Category order is manual (drag a header to move it), stored in prefs.
  // 'Uncategorized' is never part of that ordering and always sorts last,
  // same as before. Anything not yet in the saved order (a brand-new
  // category) is appended alphabetically and the saved order is topped up
  // to match, so a fresh install still looks alphabetical until the user
  // actually drags something.
  const realCats = [...groups.keys()].filter(c=>c!=='Uncategorized');
  const hasUncat = groups.has('Uncategorized');
  let order = (prefs.categoryOrder||[]).filter(c=>realCats.includes(c));
  const known = new Set(order);
  const freshOnes = realCats.filter(c=>!known.has(c)).sort((a,b)=>a.localeCompare(b));
  order = [...order, ...freshOnes];
  if(JSON.stringify(order) !== JSON.stringify(prefs.categoryOrder||[])){
    prefs.categoryOrder = order;
    putPrefs(prefs).catch(()=>{});
  }
  const cats = hasUncat ? [...order, 'Uncategorized'] : order;
  lastRenderedCats = cats;
  const searching = !!searchQuery;
  // v1.68.0: the first time the shelf is big and nothing has been folded yet, fold every category once.
  // Someone who already folded some categories keeps their choice; one category alone is never folded.
  if(!searching && !prefs.bigShelfFolded && allItems.length >= BIG_SHELF){
    prefs.bigShelfFolded = true;
    if(cats.length >= 2 && collapsedCats.size === 0){
      for(const c of cats) collapsedCats.add(c);
      prefs.collapsedCats = [...collapsedCats];
    }
    putPrefs(prefs).catch(()=>{});
  }
  renderShelfBar(allItems, cats);
  if(itemSortMode === 'title'){
    // numeric:true so "2" sorts before "10" (plain localeCompare would put
    // "10" first) — matters for titles like the recordings in the
    // screenshot (01, 02_1, 02_2, 02_10, ...).
    for(const list of groups.values()){
      list.sort((a,b)=>a.title.localeCompare(b.title, undefined, {numeric:true, sensitivity:'base'}));
    }
  }

  for(const cat of cats){
    const count = groups.get(cat).length;
    const head = document.createElement('div');
    head.className = 'cathead';
    const folded = !searching && collapsedCats.has(cat);   // v1.68.0: search results are always shown open
    if(folded) head.classList.add('collapsed');
    // 'Uncategorized' is pinned last and excluded from manual ordering (see
    // above), so it gets no drag handle — nothing to drag it in front of.
    const draggable = cat !== 'Uncategorized';
    head.innerHTML = (draggable ? `<span class="cat-drag" title="Drag to reorder">&#8942;&#8942;</span>` : '')
      + `<span class="chev">&#9656;</span><span>${escapeHtml(cat)}</span>`
      + `<span class="catcount">(${count})</span>`;
    if(draggable){
      head.draggable = true;
      head.addEventListener('dragstart', e=>{
        e.dataTransfer.setData('text/plain', cat);
        e.dataTransfer.effectAllowed = 'move';
        head.classList.add('dragging');
      });
      head.addEventListener('dragend', ()=> head.classList.remove('dragging'));
      head.addEventListener('dragover', e=>{
        if(e.dataTransfer.types.includes('text/plain')){ e.preventDefault(); e.dataTransfer.dropEffect = 'move'; head.classList.add('drag-over'); }
      });
      head.addEventListener('dragleave', ()=> head.classList.remove('drag-over'));
      head.addEventListener('drop', e=>{
        e.preventDefault();
        head.classList.remove('drag-over');
        const draggedCat = e.dataTransfer.getData('text/plain');
        if(draggedCat && draggedCat !== cat) reorderCategory(draggedCat, cat);
      });
    }
    shelf.appendChild(head);

    const body = document.createElement('div');
    body.className = 'catbody';
    if(folded) body.classList.add('collapsed');

    head.onclick = () => {
      const nowCollapsed = body.classList.toggle('collapsed');
      head.classList.toggle('collapsed', nowCollapsed);
      if(searching) return;   // while searching a tap is only a temporary fold, never saved
      if(nowCollapsed) collapsedCats.add(cat); else collapsedCats.delete(cat);
      prefs.collapsedCats = [...collapsedCats];
      putPrefs(prefs).catch(()=>{});
      updateFoldBtn();
    };

    for(const it of groups.get(cat)){
      const row = document.createElement('div');
      row.className = 'spine';
      row.dataset.id = it.id;
      row.style.setProperty('--t', TYPE_COLOR[it.type]);
      const booksView = shelfViewMode() === 'books';
      if(booksView){
        const bk = bookLook(it.id);
        row.style.setProperty('--bh', bk.height + 'px'); row.style.setProperty('--bw', bk.width + 'px'); row.style.setProperty('--bm', bk.mix + '%'); row.style.setProperty('--bc', bk.color);
        row.title = it.title + ' \u00b7 ' + TYPE_LABEL[it.type];
        if(/[\u3040-\u30ff\u3400-\u9fff\uac00-\ud7af\uf900-\ufaff]/.test(it.title)) row.classList.add('cjk');   // v1.79.2: Chinese / Japanese / Korean titles get a clearer font and size
        if(!selectMode) bookGestures(row, it.id);
      }

      if(selectMode){
        const isSelected = selectedIds.has(it.id);
        row.classList.toggle('selected', isSelected);
        row.innerHTML = `<div class="sel-indicator">${isSelected ? '&#10003;' : ''}</div>
          ${rowCoverHTML(it)}
          <div class="meta"><div class="title">${escapeHtml(it.title)}</div>
          <div class="sub">${TYPE_LABEL[it.type]}</div></div>`;
        row.onclick = ()=>toggleSelectItem(it.id, row);
        body.appendChild(row);
        continue;
      }

      if(it.type === 'audio'){
        row.classList.add('audio-row');
        row.dataset.audioId = it.id;
        if(shelfPlayingId === it.id) row.classList.add('playing');
        row.innerHTML = `<button class="inline-play">${shelfPlayingId===it.id && shelfAudioEl && !shelfAudioEl.paused ? '&#10074;&#10074;' : '&#9658;'}</button>
          ${rowCoverHTML(it)}
          <div class="meta"><div class="title">${escapeHtml(it.title)}</div>
          <div class="sub">${TYPE_LABEL[it.type]}</div>
          <div class="inline-bar"><div class="inline-bar-fill"></div></div>
          <div class="inline-time"></div></div>
          <button class="expand" title="Open full player">&#8599;</button>
          <button class="edit" title="Rename or recategorize">&#9998;</button>
          <button class="del" title="Remove">&times;</button>`;
        row.querySelector('.inline-play').onclick = (e)=>{ e.stopPropagation(); toggleShelfPlay(it.id); };
        row.querySelector('.expand').onclick = (e)=>{ e.stopPropagation(); openReader(it.id); };
        row.onclick = booksView ? (()=>{ if(!row._held) openReader(it.id); row._held = false; }) : (()=>toggleShelfPlay(it.id));
      } else {
        row.onclick = booksView ? (()=>{ if(!row._held) openReader(it.id); row._held = false; }) : (()=>openReader(it.id));
        row.innerHTML = `${rowCoverHTML(it)}
          <div class="meta"><div class="title">${escapeHtml(it.title)}</div>
          <div class="sub">${TYPE_LABEL[it.type]}${it.progress ? ' \u00b7 in progress' : ''}</div></div>
          <button class="edit" title="Rename or recategorize">&#9998;</button>
          <button class="del" title="Remove">&times;</button>`;
      }
      row.querySelector('.edit').onclick = (e)=>{ e.stopPropagation(); openEdit(it.id); };
      row.querySelector('.del').onclick = (e)=>{ e.stopPropagation(); removeItem(it.id); };
      body.appendChild(row);
    }
    shelf.appendChild(body);
  }
  if(shelfPlayingId) refreshShelfAudioRowUI();
  if(selectMode) updateSelectBar();
  thumbWatch();
}
// Bookshelf view: press-and-hold a book (0.5 s, finger not moved) or right-click it to rename / recategorize.
function bookGestures(row, id){
  let timer = null, x0 = 0, y0 = 0;
  const stop = ()=>{ clearTimeout(timer); timer = null; };
  row.addEventListener('touchstart', e=>{
    const t = e.touches[0]; x0 = t.clientX; y0 = t.clientY; row._held = false; stop();
    timer = setTimeout(()=>{ timer = null; row._held = true; openEdit(id); }, 500);
  }, {passive:true});
  row.addEventListener('touchmove', e=>{
    const t = e.touches[0]; if(Math.abs(t.clientX - x0) > 8 || Math.abs(t.clientY - y0) > 8) stop();
  }, {passive:true});
  row.addEventListener('touchend', stop); row.addEventListener('touchcancel', stop);
  row.addEventListener('contextmenu', e=>{ e.preventDefault(); stop(); openEdit(id); });
}
// v1.64.3: coerces first. A title/category that was not text (a crafted or damaged backup) used to throw
// "s.replace is not a function" here and stop the whole shelf from drawing. null/undefined print as nothing.
function escapeHtml(s){ s = (s === null || s === undefined) ? '' : String(s); return s.replace(/[&<>"']/g, c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])); }
// Inverse of escapeHtml — needed wherever text that renderMarkdown already
// escaped (e.g. a [[Wiki link]]'s title, kept escaped so it matches
// buildLinkTypeMap's __byTitle keys) has to go back to plain text to be
// stored as a real field, like a new note's title.
function unescapeHtml(s){ return s.replace(/&(amp|lt|gt|quot|#39);/g, (_, e)=>({amp:'&',lt:'<',gt:'>',quot:'"','#39':"'"}[e])); }
function isValidCoverDataUrl(s){
  return typeof s === 'string' && /^data:image\/(png|jpe?g|gif|webp);base64,[A-Za-z0-9+/=]+$/i.test(s);
}

// ---- Delete with a brief undo window (single item or a batch) ----
// Deletion is real and immediate (no confirm() dialog) — the raw encrypted
// record(s) are kept in memory for a few seconds so Undo can restore them
// via putRaw(). Only one undo slot: starting a new delete while a previous
// one is still undoable lets that earlier one's grace period lapse right
// away (it's already permanently gone either way, so nothing is lost).
let lastDeleted = null; // { items: [{id, rec}], timeoutId }
// v1.51.14: the Undo slot holds records exactly as they were encrypted at delete
// time. A passcode set/remove re-encrypts the shelf under a new key, so a record
// restored from before it would be under the OLD key and could never be opened
// (and one such record stops the whole shelf listing). reencryptEverything
// therefore empties the slot and bumps keyEpoch; a delete that was already in
// flight when that happened (it read its records before the key changed) checks
// the epoch and offers no Undo.
let keyEpoch = 0;
function dropUndoSlot(){
  if(lastDeleted){ clearTimeout(lastDeleted.timeoutId); lastDeleted = null; }
  hideUndoToast();
}
async function deleteItemsWithUndo(ids, opts){
  opts = opts || {};
  const epoch = keyEpoch;
  const items = [];
  for(const id of ids){
    const rec = await getOneRaw(id);
    if(rec) items.push({ id, rec });
  }
  if(!items.length) return;
  for(const { id } of items) await del(id);
  if(epoch !== keyEpoch){ dropUndoSlot(); return; } // key changed meanwhile: deleted for good, no Undo
  if(lastDeleted) clearTimeout(lastDeleted.timeoutId);
  const timeoutId = setTimeout(()=>{ lastDeleted = null; hideUndoToast(); }, 6000);
  lastDeleted = { items, timeoutId, ignoreKeys: opts.ignoreKeys || [], unlinkOnUndo: opts.unlinkOnUndo || [] };
  document.getElementById('undoToastText').textContent = opts.msg ||
    (items.length === 1 ? 'Removed from your shelf' : `Removed ${items.length} items from your shelf`);
  showUndoToast();
}
async function removeItem(id){
  if(!(await removeItemsFlow([id]))) return;
  render();
}
function showUndoToast(){
  document.getElementById('undoToast').classList.add('show');
}
function hideUndoToast(){
  document.getElementById('undoToast').classList.remove('show');
}
async function undoDelete(){
  if(!lastDeleted) return;
  clearTimeout(lastDeleted.timeoutId);
  const { items, ignoreKeys = [], unlinkOnUndo = [] } = lastDeleted;
  lastDeleted = null;
  hideUndoToast();
  try{ for(const { rec } of items) await restoreRaw(rec); }
  catch(err){ alert("Couldn't bring that back — please try again."); return; }
  // v1.78.0: the item is back on the shelf, so its file is no longer "removed on purpose"; and if its file was deleted
  // from the folder too, the restored item is an ordinary one (it must not be linked to a file that is gone).
  if(ignoreKeys.length){ const mp = extIgnMap(); for(const k of ignoreKeys) delete mp[k]; await extIgnoreSave(); }
  for(const id of unlinkOnUndo){ try{ await putMetaOnly(id, { extPath:null, extMtime:null, extSize:null, extRoot:null }); }catch(e){} }
  render();
}

// ---- Multi-select ----
// A lightweight mode: while active, rows show a selection indicator instead
// of their normal controls (play/edit/delete/expand), and a bottom bar
// offers bulk Move-to-category and Delete. The mini-player is hidden while
// selecting to avoid competing for the same screen real estate.
let selectMode = false;
let selectedIds = new Set();
let lastRenderedIds = []; // ids currently visible (post-search), for "Select all"
function toggleSelectMode(){
  selectMode = !selectMode;
  if(!selectMode) selectedIds.clear();
  const btn = document.getElementById('selectModeBtn');
  btn.classList.toggle('active', selectMode);
  btn.innerHTML = selectMode ? '&times;' : '&#9745;';
  btn.title = selectMode ? 'Exit selection' : 'Select multiple items';
  document.getElementById('selectBar').classList.toggle('show', selectMode);
  updateSelectBar();
  updateMiniPlayer();
  render();
}
function exitSelectMode(){ if(selectMode) toggleSelectMode(); }
function toggleSelectItem(id, rowEl){
  if(selectedIds.has(id)) selectedIds.delete(id); else selectedIds.add(id);
  const nowSelected = selectedIds.has(id);
  if(rowEl){
    rowEl.classList.toggle('selected', nowSelected);
    const ind = rowEl.querySelector('.sel-indicator');
    if(ind) ind.innerHTML = nowSelected ? '&#10003;' : '';
  }
  updateSelectBar();
}
function updateSelectBar(){
  document.getElementById('selectCount').textContent = `${selectedIds.size} selected`;
  const allSelected = lastRenderedIds.length > 0 && lastRenderedIds.every(id=>selectedIds.has(id));
  document.getElementById('selectAllBtn').textContent = allSelected ? 'Select none' : 'Select all';
}
function selectAllToggle(){
  const allSelected = lastRenderedIds.length > 0 && lastRenderedIds.every(id=>selectedIds.has(id));
  if(allSelected) lastRenderedIds.forEach(id=>selectedIds.delete(id));
  else lastRenderedIds.forEach(id=>selectedIds.add(id));
  render();
}
async function bulkDeleteSelected(){
  if(!selectedIds.size) return;
  const ids = [...selectedIds];
  if(!(await removeItemsFlow(ids))) return;   // v1.78.0: asks first when linked folder files are involved
  selectedIds.clear();
  exitSelectMode(); // renders once, already reflecting the deletion
}
function openMoveCategory(){
  if(!selectedIds.size) return;
  document.getElementById('moveCatInput').value = '';
  populateCategoryDatalist('catlist3', true);
  document.getElementById('moveCatOverlay').style.display = 'flex';
}
function closeMoveCategory(){ document.getElementById('moveCatOverlay').style.display = 'none'; }
async function confirmMoveCategory(){
  const category = document.getElementById('moveCatInput').value.trim() || 'Uncategorized';
  const ids = [...selectedIds];
  closeMoveCategory();
  let failed = 0;
  for(const id of ids){
    try{ await putMetaOnly(id, { category }); }
    catch(err){ failed++; }
  }
  selectedIds.clear();
  exitSelectMode(); // renders once, already reflecting the moved category
  if(failed) alert(`Moved ${ids.length - failed} of ${ids.length} items — ${failed} couldn't be saved. Please try those again.`);
}

let editId = null;
async function openEdit(id){
  editId = id;
  const it = await getMeta(id);
  if(!it) return;
  document.getElementById('etitle').value = it.title;
  document.getElementById('ecat').value = (it.category && it.category !== 'Uncategorized') ? it.category : '';
  await populateCategoryDatalist('catlist2', true);
  editCoverDataUrl = undefined; // unchanged, unless the user picks/removes one below
  const coverField = document.getElementById('coverFieldEdit');
  const preview = document.getElementById('coverPreviewEdit');
  const removeBtn = document.getElementById('coverRemoveBtnEdit');
  if(it.type === 'image'){
    coverField.style.display = 'none';
  } else {
    coverField.style.display = 'block';
    if(it.cover){ preview.src = it.cover; preview.style.display = 'block'; removeBtn.style.display = 'block'; }
    else { preview.src = ''; preview.style.display = 'none'; removeBtn.style.display = 'none'; }
  }
  document.getElementById('editOverlay').style.display = 'flex';
}
function closeEdit(){ document.getElementById('editOverlay').style.display = 'none'; editId = null; }
async function saveEdit(){
  if(!editId) return;
  const title = document.getElementById('etitle').value.trim();
  const category = document.getElementById('ecat').value.trim() || 'Uncategorized';
  const updates = { ...(title && {title}), category };
  if(editCoverDataUrl !== undefined) updates.cover = editCoverDataUrl; // string (new) or null (removed)
  try{
    await putMetaOnly(editId, updates);
  }catch(err){
    alert(isQuotaError(err) ? "Your device's storage is full, so this couldn't be saved." : "Couldn't save these changes — please try again.");
    return;
  }
  closeEdit();
  render();
}

// ---- Reader ----
async function openReader(id){
  refreshLockButtons();
  if(!pdfConfirmLeave()) return;   // unsaved PDF edits
  skLeave();   // a handwriting notebook that was open is saved first
  pdfResetSession();
  flushDraftNow(); // opening another item while a note is mid-edit (palette jump, note link…) must not lose that edit
  stopDraftTimer();
  await extRefreshOne(id).catch(()=>{}); // linked note: pick up changes made outside (e.g. in Obsidian)
  const it = await getOne(id);
  if(!it) return;
  curId = id; curType = it.type;
  rememberLastOpened(id);
  rememberRecent(id);   // v1.68.0: feeds the Recent strip on the shelf
  curDraft = null;
  curTabs = null; curTabIdx = 0; curBaseContent = null;
  resetTabEdits();
  editSession = false;
  closeNoteTabMenu();
  // v1.53.0: this note's own reading look (markdown notes only), applied on top of the app-wide one
  curReadOverride = it.type === 'markdown' ? readPrefsClean(it.readerPrefs) : null;
  settingsScope = curReadOverride ? 'page' : 'app';
  applyPrefs(prefs);
  refreshSettingsUI();
  document.getElementById('rtitle').textContent = it.title;
  document.getElementById('bmBtn').style.display = 'none';
  document.getElementById('editNoteBtn').style.display = 'none';
  document.getElementById('findBtn').style.display = 'none';
  closeFindBar(); // a find bar left open from the previous note must not carry over
  document.getElementById('settingsBtn').style.display = 'none';
  document.getElementById('outlineBtn').style.display = 'none';
  applyOutlineDock(); // no outline for the item that is opening yet: drop the docked column
  settingsPanelOpen = false;
  document.getElementById('settingsPanel').style.display = 'none';
  bmPanelOpen = false;
  document.getElementById('bmPanel').style.display = 'none';
  outlinePanelOpen = false;
  document.getElementById('outlinePanel').style.display = 'none';
  closeIndexPanel();
  document.getElementById('indexBtn').style.display = 'none'; // shown again by refreshIndexBtn once we know an Index note exists
  const c = document.getElementById('rcontent');
  c.className = ''; c.innerHTML = ''; c.style.display = ''; c.style.flexDirection = '';
  if(curBlobUrl){ URL.revokeObjectURL(curBlobUrl); curBlobUrl = null; }
  // PDFDocumentProxy (what getDocument().promise resolves to) has no
  // destroy() of its own in the pdf.js build vendored here — only its
  // loadingTask does. Calling curPdfDoc.destroy() directly throws
  // "curPdfDoc.destroy is not a function", and since that throw happens
  // before curPdfDoc is ever reset to null, every openReader/closeReader
  // call afterwards hits the same throw on the same stale doc and aborts
  // immediately — which is what made the reader look like it could never
  // open a second PDF once one had been opened and closed.
  if(curPdfDoc){ curPdfDoc.loadingTask.destroy(); curPdfDoc = null; }
  // Bump the token now and remember it as THIS open's id. Every checkpoint in
  // the pdf branch below re-checks against the live counter before touching
  // shared state (curPdfDoc/curPdfNumPages) or the DOM, so a slow load from
  // an open the user has since closed or replaced can't clobber whatever's
  // current when it finally resolves — it just quietly discards itself.
  const openToken = ++curPdfRenderToken;
  curPdfPage = 1; curPdfNumPages = 0;
  // Show the reader chrome before any type-specific content loads. The pdf
  // branch measures #pdfPage's rendered width to pick a render scale; while
  // #reader still has display:none (i.e. before this class is added) that
  // width reads as 0, so the very first page was rendering at a hardcoded
  // 320px fallback and staying that small even once the reader appeared.
  document.getElementById('reader').classList.add('open');
  refreshIndexBtn(id).catch(()=>{}); // not awaited: the Index button must never delay opening the item

  if(it.type === 'pdf'){
    pdfZoomMode = 'width'; pdfTool = null; pdfThumbsOpen = false;
    pdfSelItem = null; pdfTxtEd = null; pdfItDrag = null; pdfTap = null; pdfTxtPreset = null;
    c.classList.add('pad0');
    // Rendered page-by-page onto a <canvas> via pdf.js rather than handed to
    // an <iframe>/native PDF plugin — matches the companion Ledger and
    // Family Health & Shield apps. Two things that native viewer couldn't
    // give us: reading progress (which page you left off on, restored next
    // time you open this item) and identical rendering across every
    // platform, since some mobile browsers have no built-in PDF viewer at
    // all and would otherwise just offer the file as a download.
    c.style.display = 'flex'; c.style.flexDirection = 'column';
    const pdfWrap = document.createElement('div');
    pdfWrap.className = 'pdfwrap';
    if(it.cover){
      const coverImg = document.createElement('img');
      coverImg.className = 'reader-cover';
      coverImg.src = it.cover;
      c.appendChild(coverImg);
    }
    const zopts = PDF_ZOOMS.map(z => `<option value="${z}">${z}%</option>`).join('');
    pdfWrap.innerHTML = `
      <div class="pdftb" id="pdfTb">
        <button id="pdfThumbBtn" data-on-click="togglePdfThumbs" title="Pages: thumbnails, delete, extract, rotate, reorder, insert, replace" aria-label="Pages panel">&#9638;</button>
        <span class="tbsep"></span>
        <input id="pdfPageInput" class="pgin" inputmode="numeric" autocomplete="off" aria-label="Page number" data-on-keydown="onPdfPageKey" data-args-keydown='["$ev"]' data-on-change="onPdfPageChange" data-args-change='["$el"]'><span id="pdfOfN" class="ofn"></span>
        <button id="pdfFindBtn" data-on-click="togglePdfFind" title="Find text (Ctrl+F)" aria-label="Find text">&#128269;&#xFE0E;</button>
        <span class="tbsep"></span>
        <button id="pdfView1" data-on-click="setPdfView" data-arg-click="single" title="One page" aria-label="One page view">&#9647;</button>
        <button id="pdfView2" data-on-click="setPdfView" data-arg-click="two" title="Two pages side by side" aria-label="Two page view">&#9647;&#9647;</button>
        <span class="tbsep"></span>
        <button id="pdfZoomOut" data-on-click="pdfZoomStep" data-arg-click="-1" title="Zoom out" aria-label="Zoom out">&minus;</button>
        <select id="pdfZoomSel" data-on-change="onPdfZoomSelect" data-args-change='["$el"]' aria-label="Zoom"><option value="width">Fit width</option><option value="page">Fit page</option>${zopts}</select>
        <button id="pdfZoomIn" data-on-click="pdfZoomStep" data-arg-click="1" title="Zoom in" aria-label="Zoom in">+</button>
        <button id="pdfFitBtn" data-on-click="cyclePdfZoom" aria-label="Fit width or fit page">&#10530;</button>
        <span class="tbsep"></span>
        <button id="pdfToolHl" data-on-click="setPdfTool" data-arg-click="highlight" title="Highlight text" aria-label="Highlight">&#9998;&#xFE0E;<small>Highlight</small></button>
        <button id="pdfToolDraw" data-on-click="setPdfTool" data-arg-click="draw" title="Draw freehand" aria-label="Draw">&#10002;&#xFE0E;<small>Draw</small></button>
        <button id="pdfToolText" data-on-click="setPdfTool" data-arg-click="text" title="Add text: tap the page, type. Tap text again to edit, drag to move" aria-label="Add text"><b style="font-family:serif">T</b><small>Text</small></button>
        <button id="pdfToolImg" data-on-click="setPdfTool" data-arg-click="image" title="Insert a picture, then drag to move or resize it" aria-label="Insert image">&#128444;&#xFE0E;<small>Image</small></button>
        <button id="pdfToolSign" data-on-click="pdfOpenSig" title="Draw a signature and place it on the page" aria-label="Signature">&#9997;&#xFE0E;<small>Sign</small></button>
        <button id="pdfToolErase" data-on-click="setPdfTool" data-arg-click="erase" title="Tap a highlight or drawing to remove it" aria-label="Remove highlights or drawings">&#9003;<small>Erase</small></button>
        <span class="tbsep"></span>
        <button id="pdfUndoBtn" data-on-click="pdfEditUndo" title="Undo (Ctrl+Z)" aria-label="Undo">&#8630;</button>
        <button id="pdfRedoBtn" data-on-click="pdfEditRedo" title="Redo (Ctrl+Y)" aria-label="Redo">&#8631;</button>
        <button id="pdfProtBtn" data-on-click="pdfOpenProt" title="Make a password-protected copy (open password, no editing, no copying)" aria-label="Protected copy">&#128274;&#xFE0E;</button>
        <button id="pdfSaveBtn" class="pdfsave" data-on-click="pdfEditSave" title="Save changes into this PDF (Ctrl+S)">Saved</button>
        <span id="pdfBusyNote" class="pdfbusy" style="display:none">Working&hellip;</span>
        <input type="file" id="pdfImgPick" accept="image/*" hidden data-on-change="onPdfImgFile" data-args-change='["$el"]'>
      </div>
      <div class="pdfopts" id="pdfOpts" style="display:none"></div>
      <div class="pdffind" id="pdfFindBar" style="display:none">
        <input id="pdfFindInput" type="search" placeholder="Find in this PDF" autocomplete="off" aria-label="Find in this PDF" data-on-input="onPdfFindInput" data-on-keydown="onPdfFindKey" data-args-keydown='["$ev"]'>
        <button data-on-click="pdfFindStep" data-arg-click="-1" aria-label="Previous match">&#8593;</button>
        <button data-on-click="pdfFindStep" data-arg-click="1" aria-label="Next match">&#8595;</button>
        <button id="pdfFindCaseBtn" data-on-click="pdfFindCase" title="Match case" aria-label="Match case">Aa</button>
        <span id="pdfFindCount" class="fcount"></span>
        <button data-on-click="closePdfFind" aria-label="Close find">&times;</button>
      </div>
      <div class="pdfbody">
        <div class="pdfthumbs" id="pdfThumbs" style="display:none">
          <div class="pthead">
            <div class="ptactions">
              <button id="pdfSelModeBtn" data-on-click="togglePdfSelectMode" title="Select several pages by tapping">Select</button>
              <button data-on-click="pdfPageAction" data-arg-click="insert">Insert</button>
              <button data-on-click="pdfPageAction" data-arg-click="extract">Extract</button>
              <button data-on-click="pdfPageAction" data-arg-click="replace">Replace</button>
              <button data-on-click="pdfPageAction" data-arg-click="delete">Delete</button>
              <button data-on-click="pdfPageAction" data-arg-click="rotL" aria-label="Rotate left">&#8634;</button>
              <button data-on-click="pdfPageAction" data-arg-click="rotR" aria-label="Rotate right">&#8635;</button>
              <button data-on-click="openPdfMenu" data-args-click='["$el"]' aria-label="More page actions">&#8943;</button>
            </div>
            <div id="pdfSelInfo" class="selinfo"></div>
          </div>
          <div class="ptlist" id="pdfThumbList"></div>
        </div>
        <div class="pdfpage" id="pdfPage"><p class="pdfmsg">Loading PDF\u2026</p></div>
      </div>
      <div class="pdfnav">
        <button id="pdfPrev" data-on-click="pdfPrevPage" title="Previous page">&#8249;</button>
        <span class="pnum" id="pdfPnum"></span>
        <button id="pdfNext" data-on-click="pdfNextPage" title="Next page">&#8250;</button>
      </div>
      <div class="pdftoast" id="pdfToast" role="status" aria-live="polite"></div>`;
    c.appendChild(pdfWrap);
    pdfWirePage(document.getElementById('pdfPage')); pdfWireThumbs(); pdfEdInit(it.content); pdfUpdateEditUI();
    try{
      const buf = await it.content.arrayBuffer();
      if(openToken !== curPdfRenderToken) return; // superseded while reading the file — bail before touching anything
      const pdfjsLib = await pdfjsLibPromise;
      if(openToken !== curPdfRenderToken) return; // superseded while pdf.js was loading
      // isEvalSupported: false — belt-and-suspenders on top of only ever
      // calling getPage()/render() here: tells pdf.js not to use eval()/
      // new Function() for any internal optimization, so a malicious PDF
      // can't get script execution out of the parser. Harmless for
      // rendering — eval is only ever used there as a speed optimization.
      // v1.65.2/v1.65.3: wasmUrl is required since pdf.js 5. Scanner PDFs (1-bit CCITT / JBIG2 pages) and
      // JPEG2000 images are decoded by the files in lib/wasm/; without it those pages come out blank
      // ("JBig2 failed to initialize"). Two ways in, same result: the .wasm module, or - when the page's CSP
      // does not allow compiling WebAssembly (script-src 'self' only, as here and in the host's _headers) -
      // the plain-JavaScript *_nowasm_fallback.js next to it, which pdf.js loads by itself. The folder must
      // come from the SAME pdfjs-dist version.
      const wasmUrl = new URL('lib/wasm/', document.baseURI).href;
      const doc = await pdfOpenDocBytes(new Uint8Array(buf));
      if(openToken !== curPdfRenderToken){
        // The reader was closed or moved on to a different item while this
        // document was parsing. Destroy this orphaned doc immediately rather
        // than assigning it to curPdfDoc — otherwise a slow first open could
        // resolve after a second, faster open already has its own document
        // and canvas on screen, silently swapping curPdfDoc out from under
        // it and stealing the next render-page token so the real, current
        // open never finishes rendering.
        doc.loadingTask.destroy();
        return;
      }
      curPdfDoc = doc;
      curPdfNumPages = curPdfDoc.numPages;
      pdfEd.loadedRev = 0;
      const startPage = (it.progress && it.progress.page) ? Math.min(Math.max(1, it.progress.page), curPdfNumPages) : 1;
      await renderPdfPage(startPage);
      pdfBuildThumbs(); pdfUpdateEditUI();
    } catch(pdfErr){
      if(openToken !== curPdfRenderToken) return; // reader moved on; nowhere to report this error
      const pageEl = document.getElementById('pdfPage');
      if(pageEl) pageEl.innerHTML = `<p style="color:var(--pdf);">Could not open this PDF: ${escapeHtml(pdfErr.message)}</p>`;
    }
  } else if(it.type === 'sketch'){
    await skOpen(id, it, c);
  } else if(it.type === 'image'){
    curBlobUrl = URL.createObjectURL(it.content);
    c.innerHTML = `<img class="full" src="${curBlobUrl}">`;
  } else if(it.type === 'markdown'){
    curBaseContent = it.content;
    curTabs = parseNoteTabs(it.content);
    curTabIdx = Math.min(Math.max(0, Number(it.activeTab) || 0), curTabs.length - 1);
    curNoteRaw = curTabs[curTabIdx].text;
    curDraft = await loadDraftFor(id, curNoteRaw);
    if(curDraft && curDraft.tab !== curTabIdx){ curTabIdx = curDraft.tab; curNoteRaw = curTabs[curTabIdx].text; } // a draft always reopens on its own tab
    if(it.cover){
      const coverImg = document.createElement('img');
      coverImg.className = 'reader-cover';
      coverImg.src = it.cover;
      c.appendChild(coverImg);
    }
    const tabBar = document.createElement('div');
    tabBar.id = 'noteTabs';
    tabBar.className = 'note-tabs';
    c.appendChild(tabBar);
    renderNoteTabs();
    const div = document.createElement('div');
    div.className = 'mdbody';
    div.id = 'mdView';
    curFolds = new Set(Array.isArray(it.folds) ? it.folds : []);
    div.innerHTML = renderMarkdown(curNoteRaw, await buildLinkTypeMap());
    wireInlineAudio(div);
    wireNoteLinks(div);
    wireMissingWikiLinks(div);
    wireTagPills(div);
    wireTaskCheckboxes(div);
    wireParagraphEdit(div);
    wireHeadingFold(div);
    wireTableEdit(div);
    await renderBacklinks(id, div);
    const editWrap = document.createElement('div');
    editWrap.id = 'mdEditWrap';
    editWrap.innerHTML = `<div id="draftNotice" class="draft-notice" style="display:none;"><span id="draftNoticeText"></span><button type="button" data-on-click="revertToSaved">Revert to saved</button></div>
      <textarea class="mdedit" id="mdEditArea" spellcheck="false"></textarea>
      <div class="ebar">
        <div class="style-menu" id="styleMenu" style="display:none;" role="group" aria-label="Text style">
          <div class="sm-row"><span class="sm-label">Text</span>${STYLE_TEXT.map(k=>`<button type="button" class="sm-sw sw-${k}" data-on-click="applyTextStyle" data-arg-click="${k}" title="${k} text" aria-label="${k} text"></button>`).join('')}<label class="sm-custom" title="Any text colour"><input type="color" id="styleCustomText" value="#d6453d" data-on-change="applyCustomStyle" data-arg-change="text" aria-label="Custom text colour"></label></div>
          <div class="sm-row"><span class="sm-label">Highlight</span>${STYLE_BG.map(k=>`<button type="button" class="sm-sw sw-bg-${k}" data-on-click="applyTextStyle" data-arg-click="bg-${k}" title="${k} highlight" aria-label="${k} highlight"></button>`).join('')}<label class="sm-custom" title="Any highlight colour"><input type="color" id="styleCustomBg" value="#ffe08a" data-on-change="applyCustomStyle" data-arg-change="bg" aria-label="Custom highlight colour"></label></div>
          <div class="sm-row"><span class="sm-label">Line</span>${STYLE_TEXT.map(k=>`<button type="button" class="sm-sw sw-${k}" data-on-click="applyLineColor" data-arg-click="${k}" title="${k} line" aria-label="${k} line"></button>`).join('')}<label class="sm-custom" title="Any line colour"><input type="color" id="styleCustomLine" value="#d6453d" data-on-change="applyCustomStyle" data-arg-change="line" aria-label="Custom line colour"></label><button type="button" class="sm-btn" data-on-click="applyLineColor" data-arg-click="plain" title="Plain divider line">Plain</button></div>
          <div class="sm-row"><button type="button" class="sm-btn" data-on-click="applyTextStyle" data-arg-click="small"><small>Small text</small></button><button type="button" class="sm-btn" data-on-click="applyTextStyle" data-arg-click="clear">Remove style</button></div>
        </div>
        <div class="ebar-tools">
          <button class="tool tool-esc" id="escEditBtn" data-on-click="cancelEditNote" title="Leave edit mode (asks first only if you have unsaved changes)" aria-label="Leave edit mode">Esc</button>
          <button class="tool" id="undoBtn" data-on-click="undoEdit" title="Undo">&#8617;</button>
          <button class="tool" id="redoBtn" data-on-click="redoEdit" title="Redo">&#8618;</button>
          <button class="tool" data-on-click="toggleBoldAtSelection" title="Bold"><b>B</b></button>
          <button class="tool" data-on-click="toggleStrikeAtSelection" title="Strikethrough"><s>S</s></button>
          <button class="tool" data-on-click="toggleHighlightAtSelection" title="Highlight"><span class="tool-hl">A</span></button>
          <button class="tool" data-on-click="scriptAtSelection" data-arg-click="sup" title="Raise: the selected characters, or the number just before the cursor, become raised characters (x&sup2;, &sup3;&sup2;ralts&#8313;&#8312;)">x&sup2;</button><button class="tool" data-on-click="scriptAtSelection" data-arg-click="sub" title="Lower: the selected characters, or the number just before the cursor, become lowered characters (H&#8322;O)">x&#8322;</button><button class="tool" data-on-click="scriptAtSelection" data-arg-click="norm" title="Back to normal characters">x</button>
          <button class="tool" id="styleMenuBtn" data-on-click="toggleStyleMenu" title="Small text, text colour, highlight colour for the selected text" aria-expanded="false"><span class="tool-ts"><span class="tool-ts-a">A</span><small>a</small></span></button>
          <button class="tool" data-on-click="toggleHeadingAtLine" title="Heading">H</button>
          <button class="tool" data-on-click="insertDivider" title="Insert divider">&#8213;</button>
          <button class="tool" data-on-click="insertTimestamp" title="Insert date/time">&#128197;</button>
          <button class="tool" data-on-click="openAudioLinkPicker" title="Link a recording already on your shelf">&#127925;</button>
          <button class="tool" data-on-click="openNoteLinkPicker" title="Link another note already on your shelf">&#128279;</button>
          <button class="tool" data-on-click="openPdfLinkPicker" title="Link a PDF already on your shelf">&#128196;</button>
          <button class="tool" data-click-target="noteImgPick" title="Insert a picture">&#128247;</button>
          <button class="tool" data-on-click="insertTableTemplate" title="Insert a table">&#9638;</button>
          <button class="tool" id="helpToggleBtn" data-on-click="toggleMarkdownHelp" title="Markdown formatting help — stays open while you edit" aria-pressed="false">?</button>
        </div>
        <div class="ebar-actions">
          <button class="cancel" data-on-click="cancelEditNote">Cancel</button>
          <button class="save" data-on-click="saveEditNote">Save</button>
        </div>
      </div>`;
    c.appendChild(div);
    c.appendChild(editWrap);
    renderDraftBanner();
    guardEditorScroll(document.getElementById('mdEditArea'));
    document.getElementById('mdEditArea').addEventListener('paste', onNoteEditPaste);
    ['dragenter','dragover'].forEach(t=>document.getElementById('mdEditArea').addEventListener(t, onNoteEditDragOver));
    ['dragleave','dragend'].forEach(t=>document.getElementById('mdEditArea').addEventListener(t, onNoteEditDragLeave));
    document.getElementById('mdEditArea').addEventListener('drop', onNoteEditDrop);
    document.getElementById('mdEditArea').addEventListener('input', onNoteEditInput);
    document.getElementById('mdEditArea').addEventListener('keydown', onNoteEditKeydown);
    document.getElementById('mdEditArea').addEventListener('beforeinput', onNoteEditBeforeInput);
    document.getElementById('mdEditArea').addEventListener('blur', closeWikiAutocomplete);
    if(it.progress && it.progress.scroll) c.scrollTop = it.progress.scroll;
    c.onscroll = ()=>{ clearTimeout(c._t); c._t = setTimeout(()=>saveProgress({scroll:c.scrollTop}), 400); };
    document.getElementById('bmBtn').style.display = 'flex';
    document.getElementById('editNoteBtn').style.display = 'flex';
    document.getElementById('findBtn').style.display = 'flex';
    document.getElementById('settingsBtn').style.display = 'flex';
    updateBookmarkUI(it.bookmarks || []);
    updateOutlineUI(buildOutline(div));
    // v1.83.0: a note you left mid-edit earlier in this session reopens straight in the editor with your
    // unsaved text (no "Continue editing" tap). Drafts from an earlier session still show the banner.
    if(curDraft && unsavedNotes.has(id)) startEditNote();
  } else if(it.type === 'audio'){
    // Reuses the SAME shared player as the shelf list and note-embedded
    // shelf:// links — not a separate <audio> element — so there's only
    // ever one "now playing" state, and this view, the shelf rows, and the
    // mini-player all agree. Opening this view for a track that isn't
    // already loaded loads it paused (autoplay:false) so just looking at
    // the full player doesn't itself start playback.
    if(shelfPlayingId !== id) await playShelfTrack(id, {autoplay:false});
    const aud = shelfAudioEl;
    aud.playbackRate = audioSpeed;
    const pct = aud.duration ? (aud.currentTime/aud.duration)*100 : 0;
    c.innerHTML = `
      <div class="avwrap">
        ${it.cover ? `<img class="disc-cover" src="${escapeHtml(it.cover)}">` : `<div class="disc">&#9835;</div>`}
        <div class="actrl">
          <button class="skip" data-on-click="skip" data-args-click='[-10]'>&#8634;10</button>
          <button class="play" id="playBtn" data-on-click="toggleShelfPlay" data-arg-click="${escapeHtml(String(id))}">${!aud.paused ? '&#10074;&#10074;' : '&#9658;'}</button>
          <button class="skip" data-on-click="skip" data-args-click='[10]'>10&#8635;</button>
        </div>
        <input type="range" class="scrub" id="scrub" min="0" max="100" value="${pct}">
        <div class="time" id="atime">${fmtTime(aud.currentTime)} / ${fmtTime(aud.duration||0)}</div>
        <button class="speedBtn" id="speedBtn" data-on-click="cycleSpeed">${audioSpeed}x</button>
      </div>`;
    document.getElementById('scrub').oninput = (e)=>{ aud.currentTime = (e.target.value/100)*(aud.duration||0); };
  }
  updateMiniPlayer(); // may need to hide now that the reader is showing this track
}
// ---- Export a single item as its own file ----
// Distinct from the whole-shelf backup (doExport above): this
// hands back the note/PDF/picture/recording exactly as it'd look outside
// Shelfmark — plain markdown text, or the original file bytes — with no
// encryption and no wrapper JSON, so it can be opened in any other app.
const MIME_EXT = {
  'image/jpeg':'.jpg', 'image/png':'.png', 'image/gif':'.gif', 'image/webp':'.webp',
  'image/svg+xml':'.svg', 'image/bmp':'.bmp', 'image/heic':'.heic',
  'audio/mpeg':'.mp3', 'audio/mp4':'.m4a', 'audio/x-m4a':'.m4a', 'audio/wav':'.wav',
  'audio/x-wav':'.wav', 'audio/ogg':'.ogg', 'audio/webm':'.weba', 'audio/aac':'.aac',
  'audio/flac':'.flac', 'audio/opus':'.opus'
};
function extForItem(type, mime){
  if(type === 'markdown') return '.md';
  if(type === 'pdf') return '.pdf';
  const base = mime ? mime.split(';')[0].trim().toLowerCase() : '';
  const known = MIME_EXT[base];
  if(known) return known;
  // Unrecognized but still a real mime subtype (e.g. some odd recorder
  // output) — a short guess beats no extension at all.
  if(base.includes('/')) return '.' + base.split('/')[1].replace(/[^a-z0-9]/gi,'').slice(0,5);
  return '';
}
// Strips characters that trip up common filesystems and keeps the name a
// sane length — the title itself (still shown in the app) is untouched.
function safeExportFilename(title, ext){
  let base = (title || 'Untitled').trim().replace(/[\\/:*?"<>|]+/g,'-').slice(0,80) || 'Untitled';
  // A title that already happens to end with the extension (e.g. a note
  // literally titled "notes.md") shouldn't get it doubled once the date
  // stamp is inserted before it.
  if(base.toLowerCase().endsWith(ext.toLowerCase())) base = base.slice(0, base.length - ext.length);
  // Same date stamp convention as the whole-shelf backup filename below
  // (doExport). Re-exporting the same item later in the day overwrites/
  // dedupes the same as before; exporting on a different day no longer
  // silently collides with — and gets renamed "(1)" over — the old file.
  const stamp = new Date().toISOString().slice(0,10);
  return `${base} ${stamp}${ext}`;
}
// v1.81.0: on a note with 2+ tabs the ⇧ button asks what to export: the open tab alone or the whole note.
function closeExportItemMenu(){
  const m = document.getElementById('exportItemMenu');
  if(m) m.remove();
  document.removeEventListener('click', onExportItemMenuOutside, true);
}
function onExportItemMenuOutside(e){
  const m = document.getElementById('exportItemMenu');
  if(!m) return;
  if(m.contains(e.target) || (e.target.closest && e.target.closest('#exportItemBtn'))) return;
  closeExportItemMenu();
}
function openExportItemMenu(el){
  if(document.getElementById('exportItemMenu')){ closeExportItemMenu(); return; }
  if(curType !== 'markdown' || !curTabs || curTabs.length < 2) return exportCurrentItem();
  if(!el || !el.getBoundingClientRect) return exportCurrentItem();
  const m = document.createElement('div');
  m.id = 'exportItemMenu';
  m.className = 'ntab-menu';
  m.innerHTML = `<button type="button" data-on-click="exportNoteTab" title="Save only the open tab as its own .md file">This tab only \u201c${escapeHtml(tabClipLabel(curTabs[curTabIdx].name))}\u201d</button>`
    + `<button type="button" data-on-click="exportWholeNote" title="Save the whole note, all ${curTabs.length} tabs, as one .md file">Whole note (${curTabs.length} tabs)</button>`;
  document.body.appendChild(m);
  const r = el.getBoundingClientRect();
  m.style.top = Math.min(r.bottom + 4, window.innerHeight - m.offsetHeight - 8) + 'px';
  m.style.left = Math.max(8, Math.min(r.right - m.offsetWidth, window.innerWidth - m.offsetWidth - 8)) + 'px';
  setTimeout(()=>document.addEventListener('click', onExportItemMenuOutside, true), 0);
}
function exportWholeNote(){ closeExportItemMenu(); return exportCurrentItem(); }
// Exports ONLY the open tab: plain markdown with no tab marker, so it opens cleanly in any other app.
// Takes the text on screen, unsaved edits included (same rule as Copy tab).
async function exportNoteTab(){
  closeExportItemMenu();
  if(!curId || !curTabs || curType !== 'markdown') return;
  const it = await getOne(curId);
  if(!it){ alert("Couldn't find this item \u2014 it may have just been deleted."); return; }
  const t = curTabs[curTabIdx];
  const raw = liveTabText(curTabIdx);
  const filename = safeExportFilename((it.title || 'Untitled') + ' - ' + (t.name || ('Tab ' + (curTabIdx + 1))), '.md');
  try{ await downloadBlob(new Blob([raw], {type:'text/markdown'}), filename); }
  catch(err){ alert("Couldn't export this tab \u2014 please try again."); }
}
async function exportCurrentItem(){
  closeExportItemMenu();
  if(!curId) return;
  const it = await getOne(curId);
  if(!it){ alert("Couldn't find this item — it may have just been deleted."); return; }
  const filename = safeExportFilename(it.title, extForItem(it.type, it.mime));
  try{
    if(it.type === 'markdown'){
      // If a note is mid-edit, export exactly what's in the text box rather
      // than the last-saved version, so nothing just typed goes missing.
      const editWrap = document.getElementById('mdEditWrap');
      const isEditing = editWrap && editWrap.style.display === 'flex';
      // With tabs, "what is in the text box" is only ONE tab, so rebuild the whole note from every tab's
      // live text (v1.81.0); before this a whole-note export made mid-edit held just the tab being edited.
      const raw = (isEditing && curTabs && curTabs.length > 1)
        ? composeNoteTabs(curTabs.map((t, i)=>({ name: t.name, color: t.color, text: liveTabText(i) })))
        : isEditing
          ? expandImagesForSave(document.getElementById('mdEditArea').value)
          : it.content;
      await downloadBlob(new Blob([raw], {type:'text/markdown'}), filename);
    } else {
      await downloadBlob(it.content, filename);
    }
  }catch(err){
    alert("Couldn't export this file — please try again.");
  }
}

function skip(s){ const a = shelfAudioEl; if(!a) return; a.currentTime = Math.max(0, Math.min((a.duration||0), a.currentTime+s)); }
// Sticks for the rest of this session (not saved across app restarts) —
// picking a speed once and having it apply to the next recording you open
// matches how podcast/audiobook apps behave.
const SPEED_STEPS = [1, 1.25, 1.5, 1.75, 2, 0.5, 0.75];
let audioSpeed = 1;
function cycleSpeed(){
  const i = SPEED_STEPS.indexOf(audioSpeed);
  audioSpeed = SPEED_STEPS[(i + 1) % SPEED_STEPS.length];
  if(shelfAudioEl) shelfAudioEl.playbackRate = audioSpeed;
  const btn = document.getElementById('speedBtn');
  if(btn) btn.textContent = audioSpeed + 'x';
}
function fmtTime(t){ t=Math.floor(t); return Math.floor(t/60)+':'+String(t%60).padStart(2,'0'); }

// ============================================================================
// v1.73.0 (+ v1.75.0 text / image / signature) — PDF reader: view tools (page box, search, one/two pages, zoom %), highlight / draw / erase,
// and in-place page editing (delete, extract, rotate, reorder, insert, replace, blank page) with undo.
//
// Editing model: pdfEd.cur is the working copy {bytes, pend, rev}. `bytes` is the PDF as a Uint8Array (null =
// the stored original, read lazily), `pend` holds highlights / drawings not yet written into the file, `rev`
// changes whenever the bytes change (so undo knows when the viewer must reload). Every change makes a NEW
// snapshot, so Undo / Redo just swap snapshots. Nothing is stored until Save, which overwrites this item's
// PDF (the stored copy is encrypted like every other item). pdf-lib (lib/pdf-lib.min.js) is loaded only when
// something is actually edited.
// Page edits rebuild the file from only the pages that remain (so a deleted page's content really leaves the
// file); bookmarks / outline and form fields are not carried over by such a rebuild.
// ============================================================================
const PDF_CSS_DPI = 96 / 72;                       // 100% zoom = 96 dpi, like Acrobat
const PDF_ZOOMS = [50, 75, 100, 125, 150, 200, 300, 400];
const PDF_HL_COLORS = ['#ffea00', '#7bd88f', '#ff9ecb', '#7cc4ff', '#ffb066'];
const PDF_INK_COLORS = ['#d6453d', '#1f5fd6', '#111111', '#1f9d55', '#e08a00'];
const PDF_INK_WIDTHS = [1, 2, 4, 8];
const PDF_UNDO_MAX = 20, PDF_UNDO_BYTES = 300 * 1024 * 1024;
let pdfZoomMode = 'width';                          // 'width' | 'page' | a percent number
let pdfViewMode = 'single';                         // 'single' | 'two'
let pdfTool = null;                                 // null | 'highlight' | 'draw' | 'erase'
let pdfHlColor = PDF_HL_COLORS[0], pdfInkColor = PDF_INK_COLORS[0], pdfInkWidth = 2;
let pdfEd = null;                                   // editing session of the open PDF (null when none)
let pdfSel = new Set(), pdfSelAnchor = 0, pdfSelectMode = false;
let pdfThumbsOpen = false, pdfBusy = false, pdfCurScale = 1;
let pdfThumbToken = 0, pdfLibPromise = null, pdfSrc = null, pdfCtxEl = null, pdfToastTimer = null;
let pdfSearch = { open: false, q: '', cs: false, pages: null, matches: [], idx: -1, byPage: {}, token: 0 };
let pdfStroke = null, pdfBoxDrag = null, pdfSelTimer = null;

function pdfPdfActive(){ return curType === 'pdf' && !!document.getElementById('pdfPage'); }
function pdfDirty(){ return !!pdfEd && pdfEd.cur !== pdfEd.saved; }
function pdfHasPend(S){ return Object.values((S || pdfEd.cur).pend).some(a => a && a.length); }
function pdfToast(text, actionLabel, action){
  const el = document.getElementById('pdfToast'); if(!el) return;
  el.innerHTML = '';
  const span = document.createElement('span'); span.textContent = text; el.appendChild(span);
  if(actionLabel){ const b = document.createElement('button'); b.type = 'button'; b.textContent = actionLabel; b.onclick = ()=>{ el.classList.remove('show'); action(); }; el.appendChild(b); }
  el.classList.add('show'); clearTimeout(pdfToastTimer);
  pdfToastTimer = setTimeout(()=>el.classList.remove('show'), actionLabel ? 9000 : 4500);
}
function loadPdfLib(){
  if(window.PDFLib) return Promise.resolve(window.PDFLib);
  if(!pdfLibPromise) pdfLibPromise = new Promise((res, rej)=>{
    const s = document.createElement('script'); s.src = 'lib/pdf-lib.min.js';
    s.onload = ()=> window.PDFLib ? res(window.PDFLib) : rej(new Error('The PDF editor library did not start.'));
    s.onerror = ()=>{ pdfLibPromise = null; rej(new Error('Could not load the PDF editor library (lib/pdf-lib.min.js).')); };
    document.head.appendChild(s);
  });
  return pdfLibPromise;
}
function pdfErrText(err){
  const m = (err && (err.message || String(err))) || 'unknown error';
  if(/encrypt|password/i.test(m)) return "This PDF is password-protected, so it can't be edited here.";
  if(isQuotaError(err)) return "Your device's storage is full, so this couldn't be saved.";
  return m;
}

// ---- editing session ----
function pdfEdInit(blob){
  const s0 = { bytes: null, pend: {}, rev: 0 };
  pdfEd = { blob, cur: s0, saved: s0, undo: [], redo: [], revSeq: 0, loadedRev: 0, lastSave: null };
  pdfSel = new Set(); pdfSelAnchor = 0; pdfSelectMode = false;
  pdfSearch = { open: false, q: '', cs: false, pages: null, matches: [], idx: -1, byPage: {}, token: 0 };
}
async function pdfBytesOf(S){
  if(!S.bytes) S.bytes = new Uint8Array(await pdfEd.blob.arrayBuffer());
  return S.bytes;
}
function pdfTrimUndo(){
  const seen = new Set(); let total = 0;
  for(const S of pdfEd.undo.concat(pdfEd.redo, [pdfEd.cur])) if(S.bytes && !seen.has(S.bytes)){ seen.add(S.bytes); total += S.bytes.length; }
  while(pdfEd.undo.length > PDF_UNDO_MAX || (total > PDF_UNDO_BYTES && pdfEd.undo.length > 1)){
    const d = pdfEd.undo.shift();
    if(d.bytes && !pdfEd.undo.concat(pdfEd.redo, [pdfEd.cur]).some(S => S.bytes === d.bytes)) total -= d.bytes.length;
  }
}
async function pdfCommit(S){
  pdfEd.undo.push(pdfEd.cur); pdfEd.redo.length = 0; pdfEd.cur = S; pdfTrimUndo();
  await pdfSyncView();
}
async function pdfSyncView(){
  if(!pdfEd) return;
  if(pdfEd.cur.rev !== pdfEd.loadedRev) await pdfReloadDoc(); else pdfRefreshOverlays();
  pdfUpdateEditUI();
}
async function pdfEditUndo(){
  pdfTxtFlush();
  if(pdfBusy || !pdfEd || !pdfEd.undo.length) return;
  pdfEd.redo.push(pdfEd.cur); pdfEd.cur = pdfEd.undo.pop(); await pdfSyncView();
}
async function pdfEditRedo(){
  pdfTxtFlush();
  if(pdfBusy || !pdfEd || !pdfEd.redo.length) return;
  pdfEd.undo.push(pdfEd.cur); pdfEd.cur = pdfEd.redo.pop(); await pdfSyncView();
}
function pdfSetBusy(on){
  pdfBusy = on;
  const w = document.querySelector('.pdfwrap'); if(w) w.classList.toggle('busy', on);
  const el = document.getElementById('pdfBusyNote'); if(el) el.style.display = on ? '' : 'none';
  pdfUpdateEditUI();
}
function pdfUpdateEditUI(){
  const g = id => document.getElementById(id); if(!g('pdfTb')) return;
  const has = !!pdfEd;
  g('pdfUndoBtn').disabled = pdfBusy || !has || !pdfEd.undo.length;
  g('pdfRedoBtn').disabled = pdfBusy || !has || !pdfEd.redo.length;
  const dirty = pdfDirty();
  const sb = g('pdfSaveBtn'); sb.disabled = pdfBusy || !dirty; sb.classList.toggle('dirty', dirty);
  sb.textContent = dirty ? 'Save \u2022' : 'Saved';
  g('pdfTb').classList.toggle('is-dirty', dirty);
  g('pdfToolHl').classList.toggle('on', pdfTool === 'highlight');
  g('pdfToolDraw').classList.toggle('on', pdfTool === 'draw');
  g('pdfToolErase').classList.toggle('on', pdfTool === 'erase');
  g('pdfToolText').classList.toggle('on', pdfTool === 'text');
  g('pdfToolImg').classList.toggle('on', pdfTool === 'image');
  g('pdfThumbBtn').classList.toggle('on', pdfThumbsOpen);
  g('pdfFindBtn').classList.toggle('on', pdfSearch.open);
  g('pdfView1').classList.toggle('on', pdfViewMode === 'single');
  g('pdfView2').classList.toggle('on', pdfViewMode === 'two');
  const wrap = document.querySelector('.pdfwrap');
  if(wrap){ wrap.classList.remove('tool-highlight', 'tool-draw', 'tool-erase', 'tool-text', 'tool-image'); if(pdfTool) wrap.classList.add('tool-' + pdfTool); }
  pdfRenderOpts();
  pdfUpdateSelUI();
}
function pdfRenderOpts(){
  const el = document.getElementById('pdfOpts'); if(!el) return;
  if(pdfTool === 'text' || pdfTool === 'image'){
    const sw = c => `<button type="button" class="pdfsw${c === pdfTxtColor ? ' on' : ''}" style="background:${c}" data-on-click="setPdfColor" data-arg-click="${c}" aria-label="colour ${c}"></button>`;
    const chip = (v, label) => `<button type="button" class="pdfchip${pdfTxtPreset === v ? ' on' : ''}" data-on-click="setPdfTxtPreset" data-arg-click="${v}" aria-label="${label}">${label}</button>`;
    el.innerHTML = pdfTool === 'text'
      ? '<span class="pdfopt-l">Text</span>' + PDF_INK_COLORS.map(sw).join('') + '<span class="pdfopt-l">Size</span>'
        + PDF_TXT_SIZES.map(n => `<button type="button" class="pdfwd${n === pdfTxtSize ? ' on' : ''}" data-on-click="setPdfTxtSize" data-arg-click="${n}" aria-label="size ${n}">${n}</button>`).join('')
        + '<span class="pdfopt-l">Quick</span>' + chip('date', 'Date') + chip('\u2713', '\u2713') + chip('\u2717', '\u2717')
        + '<span class="pdfopt-hint">' + (pdfTxtPreset ? 'Tap the page to place it.' : 'Tap the page and type. Drag to move, corner to resize.') + '</span>'
      : '<span class="pdfopt-l">Image</span><button type="button" class="pdfopt-btn" style="margin-left:0" data-on-click="pdfPickImage">Choose image\u2026</button>'
        + '<button type="button" class="pdfopt-btn" style="margin-left:0" data-on-click="pdfOpenSig">Signature\u2026</button>'
        + '<span class="pdfopt-hint">Drag to move, drag the blue corner to resize, red \u00d7 removes it.</span>';
    el.style.display = 'flex'; return;
  }
  if(pdfTool !== 'highlight' && pdfTool !== 'draw'){ el.style.display = 'none'; return; }
  const hl = pdfTool === 'highlight';
  const cols = hl ? PDF_HL_COLORS : PDF_INK_COLORS, cur = hl ? pdfHlColor : pdfInkColor;
  let h = `<span class="pdfopt-l">${hl ? 'Highlight' : 'Pen'}</span>` + cols.map(c =>
    `<button type="button" class="pdfsw${c === cur ? ' on' : ''}" style="background:${c}" data-on-click="setPdfColor" data-arg-click="${c}" aria-label="colour ${c}"></button>`).join('');
  if(!hl) h += '<span class="pdfopt-l">Width</span>' + PDF_INK_WIDTHS.map(w =>
    `<button type="button" class="pdfwd${w === pdfInkWidth ? ' on' : ''}" data-on-click="setPdfInkWidth" data-arg-click="${w}" aria-label="width ${w}"><i style="height:${Math.min(w, 8)}px"></i></button>`).join('');
  h += hl ? '<span class="pdfopt-hint">Select text to highlight it. On scanned pages, drag a box.</span><button type="button" id="pdfHlApply" class="pdfopt-btn" data-on-click="pdfApplySelectionHighlight" style="display:none">Highlight selection</button>'
          : '<span class="pdfopt-hint">Draw with a finger, pen or mouse.</span>';
  el.innerHTML = h; el.style.display = 'flex';
}
function setPdfColor(c){
  if(pdfTool === 'text' || pdfTool === 'image'){ pdfTxtColor = c; if(!pdfSelUpdate({ color: c })) pdfRenderOpts(); return; }
  if(pdfTool === 'highlight') pdfHlColor = c; else pdfInkColor = c; pdfRenderOpts();
}
function setPdfInkWidth(w){ pdfInkWidth = Number(w) || 2; pdfRenderOpts(); }
function setPdfTool(t){
  pdfTxtFlush();
  if(t === 'erase' && pdfTool === 'erase') t = null; else if(t === pdfTool) t = null;
  pdfTool = t || null;
  if(pdfTool !== 'text' && pdfTool !== 'image') pdfSelItem = null;
  if(pdfTool === 'image') pdfPickImage();
  try{ window.getSelection().removeAllRanges(); }catch(e){}
  pdfUpdateEditUI(); pdfRefreshOverlays();
}

// ---- opening / loading the document ----
async function pdfOpenDocBytes(u8){
  const pdfjsLib = await pdfjsLibPromise;
  const wasmUrl = new URL('lib/wasm/', document.baseURI).href;
  // a COPY goes to pdf.js: it may take ownership of the buffer, and the editor needs its own bytes intact
  return pdfjsLib.getDocument({ data: u8.slice(), isEvalSupported: false, wasmUrl }).promise;
}
async function pdfReloadDoc(){
  const S = pdfEd.cur;
  const bytes = await pdfBytesOf(S);
  const doc = await pdfOpenDocBytes(bytes);
  if(!pdfEd || pdfEd.cur !== S){ doc.loadingTask.destroy(); return; }
  if(curPdfDoc) curPdfDoc.loadingTask.destroy();
  curPdfDoc = doc; curPdfNumPages = doc.numPages; pdfEd.loadedRev = S.rev;
  pdfSearch.pages = null; pdfSearch.matches = []; pdfSearch.idx = -1; pdfSearch.byPage = {};
  curPdfPage = Math.min(Math.max(1, curPdfPage), curPdfNumPages);
  pdfSel = new Set([...pdfSel].filter(p => p <= curPdfNumPages));
  await renderPdfPage(curPdfPage);
  pdfBuildThumbs();
  pdfUpdateEditUI();
}

// ---- page view: one / two pages, zoom, text layer, overlay ----
function pdfPagesInView(n){
  if(pdfViewMode === 'two'){ const a = n % 2 === 1 ? n : n - 1; return [a, a + 1].filter(p => p >= 1 && p <= curPdfNumPages); }
  return [n];
}
function pdfPageStep(){ return pdfViewMode === 'two' ? 2 : 1; }
async function renderPdfPage(pageNum, keepScroll){
  if(!curPdfDoc) return;
  pdfTxtFlush();
  const myToken = ++curPdfRenderToken;
  const pageEl = document.getElementById('pdfPage'); if(!pageEl) return;
  pageNum = Math.min(Math.max(1, Math.floor(Number(pageNum)) || 1), curPdfNumPages);
  const nums = pdfPagesInView(pageNum);
  const prevScroll = keepScroll ? { x: pageEl.scrollLeft / Math.max(1, pageEl.scrollWidth), y: pageEl.scrollTop / Math.max(1, pageEl.scrollHeight) } : null;
  if(!pageEl.firstElementChild) pageEl.innerHTML = '<p class="pdfmsg">Loading page\u2026</p>';
  try{
    const pages = await Promise.all(nums.map(n => curPdfDoc.getPage(n)));
    if(myToken !== curPdfRenderToken) return;
    const base = pages.map(p => p.getViewport({ scale: 1 }));
    const GAP = 12, PAD = 12;
    const availW = Math.max(120, pageEl.clientWidth - PAD * 2 - GAP * (nums.length - 1));
    const availH = Math.max(120, pageEl.clientHeight - PAD * 2);
    const fitW = availW / base.reduce((a, v) => a + v.width, 0);
    const fitP = Math.min(fitW, availH / Math.max(...base.map(v => v.height)));
    const scale = Math.max(0.05, pdfZoomMode === 'width' ? fitW : pdfZoomMode === 'page' ? fitP : pdfZoomMode / 100 * PDF_CSS_DPI);
    pdfCurScale = scale;
    const spread = document.createElement('div'); spread.className = 'pdfspread'; spread.id = 'pdfSpread';
    const jobs = [];
    pages.forEach((page, k) => {
      const vp = page.getViewport({ scale });
      let dpr = Math.min(window.devicePixelRatio || 1, 2);
      while(dpr > 1 && vp.width * vp.height * dpr * dpr > 16e6) dpr = Math.max(1, dpr - 0.25);
      const box = document.createElement('div'); box.className = 'pgbox';
      box.style.width = vp.width + 'px'; box.style.height = vp.height + 'px';
      box._p = nums[k]; box._vp = vp; box._page = page; box._hasText = true; box._dpr = dpr;
      const canvas = document.createElement('canvas');
      canvas.width = Math.max(1, Math.floor(vp.width * dpr)); canvas.height = Math.max(1, Math.floor(vp.height * dpr));
      canvas.style.width = vp.width + 'px'; canvas.style.height = vp.height + 'px';
      const tl = document.createElement('div'); tl.className = 'textLayer';
      tl.style.setProperty('--scale-factor', String(scale)); tl.style.setProperty('--user-unit', '1');
      tl.style.setProperty('--total-scale-factor', 'calc(var(--scale-factor) * var(--user-unit))');
      tl.style.setProperty('--scale-round-x', '1px'); tl.style.setProperty('--scale-round-y', '1px');
      const ov = document.createElement('canvas'); ov.className = 'pdfov';
      ov.width = canvas.width; ov.height = canvas.height; ov.style.width = vp.width + 'px'; ov.style.height = vp.height + 'px';
      box.append(canvas, tl, ov); spread.appendChild(box);
      jobs.push((async ()=>{
        await page.render({ canvasContext: canvas.getContext('2d'), viewport: vp, transform: dpr !== 1 ? [dpr, 0, 0, dpr, 0, 0] : undefined }).promise;
        if(myToken !== curPdfRenderToken) return;
        try{
          const pdfjsLib = await pdfjsLibPromise;
          const tc = await page.getTextContent();
          box._hasText = tc.items.some(it => it.str && it.str.trim());
          if(box._hasText){
            await new pdfjsLib.TextLayer({ textContentSource: tc, container: tl, viewport: vp }).render();
            tl.style.width = vp.width + 'px'; tl.style.height = vp.height + 'px';
          }
        }catch(e){ box._hasText = false; }
        box.classList.toggle('notext', !box._hasText);
        // saved highlights / drawings, for the eraser
        try{
          const pv = page.view, pa = Math.abs((pv[2] - pv[0]) * (pv[3] - pv[1])) || 1;
          box._saved = (await page.getAnnotations()).filter(a => a.subtype === 'Highlight' || a.subtype === 'Ink'
            || ((a.subtype === 'FreeText' || a.subtype === 'Stamp') && a.rect && Math.abs((a.rect[2] - a.rect[0]) * (a.rect[3] - a.rect[1])) < pa * 0.6));   // text / pictures, but never a page-sized stamp
        }catch(e){ box._saved = []; }
      })());
    });
    await Promise.all(jobs);
    if(myToken !== curPdfRenderToken) return;
    pdfTxtFlush();                                     // a text box opened while this page was still drawing is kept, not thrown away with the old page
    pageEl.replaceChildren(spread);
    if(prevScroll){ pageEl.scrollLeft = prevScroll.x * pageEl.scrollWidth; pageEl.scrollTop = prevScroll.y * pageEl.scrollHeight; }
    else { pageEl.scrollTop = 0; pageEl.scrollLeft = 0; }
    curPdfPage = nums[0];
    pdfRefreshOverlays();
    updatePdfNavUI(); updatePdfZoomUI();
    pdfMarkThumbCurrent();
    saveProgress({ page: curPdfPage });
    if(pdfSearch.idx >= 0) pdfScrollToMatch();
  }catch(pdfErr){
    if(myToken !== curPdfRenderToken) return;
    pageEl.innerHTML = `<p class="pdfmsg" style="color:var(--pdf);">Could not render this page: ${escapeHtml(pdfErr.message)}</p>`;
  }
}
function pdfBoxes(){ return [...document.querySelectorAll('#pdfSpread .pgbox')]; }
function pdfRefreshOverlays(){ pdfBoxes().forEach(pdfDrawOverlay); }
function pdfHex(c){ const n = parseInt(c.slice(1), 16); return [(n >> 16) & 255, (n >> 8) & 255, n & 255]; }
function pdfDrawOverlay(box){
  const ov = box.querySelector('.pdfov'); if(!ov) return;
  const ctx = ov.getContext('2d'), vp = box._vp, d = box._dpr;
  ctx.setTransform(1, 0, 0, 1, 0, 0); ctx.clearRect(0, 0, ov.width, ov.height); ctx.setTransform(d, 0, 0, d, 0, 0);
  const rectPath = r => { const a = vp.convertToViewportPoint(r[0], r[1]), b = vp.convertToViewportPoint(r[2], r[3]); return [Math.min(a[0], b[0]), Math.min(a[1], b[1]), Math.abs(b[0] - a[0]), Math.abs(b[1] - a[1])]; };
  // search hits
  const hits = pdfSearch.byPage[box._p];
  if(hits){
    for(const h of hits){
      ctx.globalAlpha = h.cur ? 0.5 : 0.45; ctx.fillStyle = h.cur ? '#ff8a1f' : '#ffe14d';
      for(const r of h.rects){ const [x, y, w, hh] = rectPath(r); ctx.fillRect(x, y, w, hh); }
      ctx.globalAlpha = 1;
    }
  }
  // pending highlights / drawings
  for(const a of (pdfEd && pdfEd.cur.pend[box._p - 1]) || []){
    if(a.t === 'hl'){
      ctx.globalAlpha = 0.4; ctx.fillStyle = a.color;   // alpha, not multiply: this canvas sits above the page, so the text underneath must stay visible
      for(const r of a.rects){ const [x, y, w, hh] = rectPath(r); ctx.fillRect(x, y, w, hh); }
      ctx.globalAlpha = 1;
    } else if(pdfIsItem(a)){
      if(!(pdfTxtEd && pdfTxtEd.item === a)) pdfDrawItem(ctx, box, pdfItDrag && pdfItDrag.item === a ? pdfItDrag.live : a);
    } else {
      ctx.globalCompositeOperation = 'source-over'; ctx.strokeStyle = a.color; ctx.lineWidth = Math.max(1, a.w * pdfCurScale);
      ctx.lineCap = 'round'; ctx.lineJoin = 'round'; ctx.beginPath();
      a.pts.forEach((p, i) => { const q = vp.convertToViewportPoint(p[0], p[1]); i ? ctx.lineTo(q[0], q[1]) : ctx.moveTo(q[0], q[1]); });
      ctx.stroke();
    }
  }
  pdfDrawSel(ctx, box);
  // live stroke / live box
  ctx.globalCompositeOperation = 'source-over';
  if(pdfStroke && pdfStroke.box === box && pdfStroke.pts.length){
    ctx.strokeStyle = pdfInkColor; ctx.lineWidth = Math.max(1, pdfInkWidth * pdfCurScale); ctx.lineCap = 'round'; ctx.lineJoin = 'round'; ctx.beginPath();
    pdfStroke.pts.forEach((p, i) => i ? ctx.lineTo(p[0], p[1]) : ctx.moveTo(p[0], p[1])); ctx.stroke();
  }
  if(pdfBoxDrag && pdfBoxDrag.box === box){
    const g = pdfBoxDrag; ctx.globalAlpha = 0.4; ctx.fillStyle = pdfHlColor;
    ctx.fillRect(Math.min(g.x0, g.x1), Math.min(g.y0, g.y1), Math.abs(g.x1 - g.x0), Math.abs(g.y1 - g.y0)); ctx.globalAlpha = 1;
  }
}

// ---- toolbar: page box, zoom, view mode ----
function updatePdfZoomUI(){
  const sel = document.getElementById('pdfZoomSel'); if(!sel) return;
  const eff = Math.round(pdfCurScale / PDF_CSS_DPI * 100);
  sel.options[0].textContent = 'Fit width' + (pdfZoomMode === 'width' ? ' (' + eff + '%)' : '');
  sel.options[1].textContent = 'Fit page' + (pdfZoomMode === 'page' ? ' (' + eff + '%)' : '');
  sel.value = String(pdfZoomMode);
  const fb = document.getElementById('pdfFitBtn');
  if(fb) fb.title = pdfZoomMode === 'width' ? 'Fitted to width \u2014 tap for fit page' : pdfZoomMode === 'page' ? 'Fitted to page \u2014 tap for fit width' : 'Tap for fit width';
}
function pdfSetZoom(mode){
  pdfZoomMode = (mode === 'width' || mode === 'page') ? mode : Math.min(400, Math.max(25, Number(mode) || 100));
  updatePdfZoomUI(); if(curPdfDoc) renderPdfPage(curPdfPage, true);
}
function onPdfZoomSelect(el){ pdfSetZoom(el.value); }
function pdfZoomStep(dir){
  dir = Number(dir) || 1;
  const eff = pdfCurScale / PDF_CSS_DPI * 100;
  const next = dir > 0 ? PDF_ZOOMS.find(z => z > eff + 1) : [...PDF_ZOOMS].reverse().find(z => z < eff - 1);
  pdfSetZoom(next || (dir > 0 ? 400 : 50));
}
function cyclePdfZoom(){ pdfSetZoom(pdfZoomMode === 'width' ? 'page' : 'width'); }
function setPdfView(m){
  pdfViewMode = m === 'two' ? 'two' : 'single';
  pdfUpdateEditUI(); if(curPdfDoc) renderPdfPage(curPdfPage);
}
function updatePdfNavUI(){
  const nums = pdfPagesInView(curPdfPage);
  const pnum = document.getElementById('pdfPnum');
  if(pnum) pnum.textContent = (nums.length > 1 ? nums[0] + '\u2013' + nums[1] : nums[0]) + ' / ' + curPdfNumPages;
  const inp = document.getElementById('pdfPageInput');
  if(inp && document.activeElement !== inp) inp.value = String(nums[0]);
  const of = document.getElementById('pdfOfN'); if(of) of.textContent = '/ ' + curPdfNumPages;
  const prev = document.getElementById('pdfPrev'), next = document.getElementById('pdfNext');
  if(prev) prev.disabled = nums[0] <= 1;
  if(next) next.disabled = nums[nums.length - 1] >= curPdfNumPages;
}
function pdfPrevPage(){ if(curPdfPage > 1) renderPdfPage(Math.max(1, curPdfPage - pdfPageStep())); }
function pdfNextPage(){ const last = pdfPagesInView(curPdfPage).slice(-1)[0]; if(last < curPdfNumPages) renderPdfPage(last + 1); }
function onPdfPageKey(e){
  if(e.key === 'Enter'){ e.preventDefault(); onPdfPageChange(e.target); e.target.blur(); }
  else if(e.key === 'Escape'){ e.target.value = String(curPdfPage); e.target.blur(); }
}
function onPdfPageChange(el){
  const n = Math.floor(Number(String(el.value).replace(/[^\d]/g, '')));
  if(n >= 1 && curPdfDoc) renderPdfPage(Math.min(n, curPdfNumPages)); else el.value = String(curPdfPage);
}
function pdfGoto(n){ if(curPdfDoc) renderPdfPage(n); }

// ---- highlight / draw / erase on the page ----
function pdfPt(e, box){ const r = box.getBoundingClientRect(); return [e.clientX - r.left, e.clientY - r.top]; }
function pdfPendSet(pageIdx, list){
  const S = pdfEd.cur, pend = { ...S.pend };
  if(list.length) pend[pageIdx] = list; else delete pend[pageIdx];
  pdfCommit({ bytes: S.bytes, pend, rev: S.rev }).catch(()=>{});
}
function pdfPendAdd(pageIdx, ann){ pdfPendSet(pageIdx, ((pdfEd.cur.pend[pageIdx]) || []).concat([ann])); }
function pdfWirePage(pageEl){
  pageEl.addEventListener('pointerdown', pdfOvDown);
  pageEl.addEventListener('pointermove', pdfOvMove);
  pageEl.addEventListener('pointerup', pdfOvUp);
  pageEl.addEventListener('pointercancel', ()=>{ pdfStroke = null; pdfBoxDrag = null; pdfItDrag = null; pdfTap = null; pdfRefreshOverlays(); });
}
function pdfOvDown(e){
  const ov = e.target.closest && e.target.closest('.pdfov');
  if(!ov || !pdfTool || !pdfEd || pdfBusy || (e.pointerType === 'mouse' && e.button > 0)) return;
  const box = ov.parentElement;
  if(pdfTool === 'draw'){
    e.preventDefault(); try{ ov.setPointerCapture(e.pointerId); }catch(_){}
    pdfStroke = { box, pts: [pdfPt(e, box)], id: e.pointerId }; pdfDrawOverlay(box);
  } else if(pdfTool === 'highlight' && !box._hasText){
    e.preventDefault(); try{ ov.setPointerCapture(e.pointerId); }catch(_){}
    const p = pdfPt(e, box); pdfBoxDrag = { box, x0: p[0], y0: p[1], x1: p[0], y1: p[1], id: e.pointerId };
  } else if(pdfTool === 'erase'){
    e.preventDefault(); pdfEraseAt(box, pdfPt(e, box));
  } else if(pdfTool === 'text' || pdfTool === 'image'){
    e.preventDefault(); pdfSelDown(e, box, ov);
  }
}
function pdfOvMove(e){
  if(pdfSelMove(e)) return;
  if(pdfStroke && e.pointerId === pdfStroke.id){
    const evs = e.getCoalescedEvents ? e.getCoalescedEvents() : [e];
    for(const ev of (evs.length ? evs : [e])){
      const p = pdfPt(ev, pdfStroke.box), l = pdfStroke.pts[pdfStroke.pts.length - 1];
      if(Math.hypot(p[0] - l[0], p[1] - l[1]) >= 1.2) pdfStroke.pts.push(p);
    }
    pdfDrawOverlay(pdfStroke.box);
  } else if(pdfBoxDrag && e.pointerId === pdfBoxDrag.id){
    const p = pdfPt(e, pdfBoxDrag.box); pdfBoxDrag.x1 = p[0]; pdfBoxDrag.y1 = p[1]; pdfDrawOverlay(pdfBoxDrag.box);
  }
}
function pdfOvUp(e){
  if(pdfSelUp(e)) return;
  if(pdfStroke && e.pointerId === pdfStroke.id){
    const s = pdfStroke; pdfStroke = null;
    let pts = s.pts.slice(); if(pts.length === 1) pts.push([pts[0][0] + 0.01, pts[0][1]]);
    const pp = pts.map(p => s.box._vp.convertToPdfPoint(p[0], p[1]).map(v => Math.round(v * 100) / 100));
    pdfPendAdd(s.box._p - 1, { t: 'ink', pts: pp, color: pdfInkColor, w: pdfInkWidth });
  } else if(pdfBoxDrag && e.pointerId === pdfBoxDrag.id){
    const g = pdfBoxDrag; pdfBoxDrag = null;
    if(Math.abs(g.x1 - g.x0) > 3 && Math.abs(g.y1 - g.y0) > 3){
      const a = g.box._vp.convertToPdfPoint(g.x0, g.y0), b = g.box._vp.convertToPdfPoint(g.x1, g.y1);
      pdfPendAdd(g.box._p - 1, { t: 'hl', rects: [[Math.min(a[0], b[0]), Math.min(a[1], b[1]), Math.max(a[0], b[0]), Math.max(a[1], b[1])]], color: pdfHlColor });
    } else pdfDrawOverlay(g.box);
  }
}
function pdfSelectionInText(){
  const sel = window.getSelection(); if(!sel || sel.isCollapsed || !sel.rangeCount) return false;
  const n = sel.anchorNode, el = n && (n.nodeType === 1 ? n : n.parentElement);
  return !!(el && el.closest && el.closest('#pdfPage .textLayer'));
}
function pdfApplySelectionHighlight(){
  if(!pdfEd || pdfBusy || !pdfSelectionInText()) return false;
  const sel = window.getSelection(), boxes = pdfBoxes(), per = new Map();
  for(let r = 0; r < sel.rangeCount; r++){
    for(const cr of sel.getRangeAt(r).getClientRects()){
      if(cr.width < 1 || cr.height < 1) continue;
      const cx = cr.left + cr.width / 2, cy = cr.top + cr.height / 2;
      const box = boxes.find(b => { const bb = b.getBoundingClientRect(); return cx >= bb.left && cx <= bb.right && cy >= bb.top && cy <= bb.bottom; });
      if(!box) continue;
      const bb = box.getBoundingClientRect();
      if(cr.width * cr.height > bb.width * bb.height * 0.4) continue;        // a container's box, not a line of text
      if(!per.has(box)) per.set(box, []);
      per.get(box).push([cr.left - bb.left, cr.top - bb.top, cr.right - bb.left, cr.bottom - bb.top]);
    }
  }
  let added = 0;
  for(const [box, rs0] of per){
    const rs = rs0.filter((a, i) => !rs0.some((b, j) => j !== i && b[0] <= a[0] + 0.5 && b[1] <= a[1] + 0.5 && b[2] >= a[2] - 0.5 && b[3] >= a[3] - 0.5 && (b[2] - b[0]) * (b[3] - b[1]) > (a[2] - a[0]) * (a[3] - a[1]) + 0.01));
    const rects = rs.map(r => {
      const a = box._vp.convertToPdfPoint(r[0], r[1]), b = box._vp.convertToPdfPoint(r[2], r[3]);
      return [Math.min(a[0], b[0]), Math.min(a[1], b[1]), Math.max(a[0], b[0]), Math.max(a[1], b[1])].map(v => Math.round(v * 100) / 100);
    });
    if(rects.length){ pdfPendAdd(box._p - 1, { t: 'hl', rects, color: pdfHlColor }); added++; }
  }
  try{ sel.removeAllRanges(); }catch(e){}
  const b = document.getElementById('pdfHlApply'); if(b) b.style.display = 'none';
  return added > 0;
}
function pdfSegDist(px, py, x1, y1, x2, y2){
  const dx = x2 - x1, dy = y2 - y1, l2 = dx * dx + dy * dy;
  const t = l2 ? Math.max(0, Math.min(1, ((px - x1) * dx + (py - y1) * dy) / l2)) : 0;
  return Math.hypot(px - (x1 + t * dx), py - (y1 + t * dy));
}
function pdfHitPend(a, px, py, tol){
  if(pdfIsItem(a)) return px >= a.r[0] - tol && px <= a.r[2] + tol && py >= a.r[1] - tol && py <= a.r[3] + tol;
  if(a.t === 'hl') return a.rects.some(r => px >= r[0] - tol / 2 && px <= r[2] + tol / 2 && py >= r[1] - tol / 2 && py <= r[3] + tol / 2);
  for(let i = 1; i < a.pts.length; i++) if(pdfSegDist(px, py, a.pts[i - 1][0], a.pts[i - 1][1], a.pts[i][0], a.pts[i][1]) <= tol + a.w / 2) return true;
  return a.pts.length === 1 && Math.hypot(px - a.pts[0][0], py - a.pts[0][1]) <= tol + a.w / 2;
}
function pdfNumList(v){      // pdf.js hands coordinates as flat numbers or as {x,y} points, depending on the build
  const out = []; (function walk(x){ if(Array.isArray(x)) x.forEach(walk); else if(x && typeof x === 'object' && 'x' in x) out.push(x.x, x.y); else if(typeof x === 'number') out.push(x); })(v);
  return out;
}
function pdfHitSaved(a, px, py, tol){
  const r = a.rect;
  if(!r || px < r[0] - tol || px > r[2] + tol || py < r[1] - tol || py > r[3] + tol) return false;
  if(a.subtype === 'Highlight'){
    const q = pdfNumList(a.quadPoints);
    if(q.length >= 8 && q.length % 8 === 0){
      for(let i = 0; i < q.length; i += 8){
        const xs = [q[i], q[i + 2], q[i + 4], q[i + 6]], ys = [q[i + 1], q[i + 3], q[i + 5], q[i + 7]];
        if(px >= Math.min(...xs) - tol / 2 && px <= Math.max(...xs) + tol / 2 && py >= Math.min(...ys) - tol / 2 && py <= Math.max(...ys) + tol / 2) return true;
      }
      return false;
    }
    return true;
  }
  const lists = Array.isArray(a.inkLists) ? a.inkLists : [];
  const w = (a.borderStyle && a.borderStyle.width) || 1;
  for(const l of lists){
    const n = pdfNumList(l);
    for(let i = 2; i < n.length; i += 2) if(pdfSegDist(px, py, n[i - 2], n[i - 1], n[i], n[i + 1]) <= tol + w / 2) return true;
  }
  return !lists.length;
}
function pdfEraseAt(box, pt){
  if(!pdfEd || pdfBusy) return;
  const pp = box._vp.convertToPdfPoint(pt[0], pt[1]), tol = 8 / Math.max(0.2, pdfCurScale);
  const list = (pdfEd.cur.pend[box._p - 1]) || [];
  for(let i = list.length - 1; i >= 0; i--){
    if(pdfHitPend(list[i], pp[0], pp[1], tol)){ pdfPendSet(box._p - 1, list.filter((_, j) => j !== i)); return; }
  }
  for(const a of box._saved || []){
    if(pdfHitSaved(a, pp[0], pp[1], tol)){
      const m = /^(\d+)R(\d*)$/.exec(String(a.id));
      if(!m) return;
      const num = Number(m[1]), gen = m[2] ? Number(m[2]) : 0, pageIdx = box._p - 1;
      pdfRunOp(async (PL, base) => {
        const doc = await PL.PDFDocument.load(base, { updateMetadata: false });
        const page = doc.getPage(pageIdx), annots = page.node.Annots(), ref = PL.PDFRef.of(num, gen);
        const at = annots ? annots.indexOf(ref) : -1;
        if(at < 0) throw new Error("That mark can't be removed (it is not a plain highlight or drawing).");
        try{
          const d = doc.context.lookup(ref), ap = d && d.get && d.get(PL.PDFName.of('AP')), n = ap && ap.get && ap.get(PL.PDFName.of('N'));
          if(n && n.constructor && n.constructor.name === 'PDFRef') doc.context.delete(n);
        }catch(_){}
        annots.remove(at); doc.context.delete(ref);
        return await doc.save();
      });
      return;
    }
  }
}

// ---- v1.75.0: add text, insert image, signature ----
// Text and pictures live in `pend` next to highlights / drawings (so Undo / Redo / Erase work the same) and are
// written as real PDF annotations on Save: Latin text becomes a FreeText annotation (Helvetica, editable in Acrobat);
// anything the standard font cannot draw (Chinese, Malay diacritics are fine, symbols such as a tick are not) is drawn
// once to a transparent picture and becomes a Stamp annotation whose /Contents still holds the text. Pictures and
// signatures are Stamp annotations. Every item is {t:'txt'|'img', r:[x0,y0,x1,y1] (PDF user space), rot (page
// rotation when it was made), ...}; on screen it is always drawn upright from the viewport rectangle of `r`.
const PDF_TXT_SIZES = [10, 12, 16, 20, 28];
const PDF_TXT_PAD = 1, PDF_TXT_LH = 1.2, PDF_TXT_ASC = 0.9;
const PDF_TXT_FONT = 'Helvetica, Arial, "Liberation Sans", sans-serif';
const PDF_SIG_COLORS = ['#111111', '#1f3a93'];
let pdfTxtSize = 12, pdfTxtColor = PDF_INK_COLORS[2], pdfTxtPreset = null;
let pdfSelItem = null;                       // { p: page number, item }
let pdfTxtEd = null;                         // the open text box { box, el, item, vx, vy, size, color }
let pdfItDrag = null, pdfTap = null, pdfSigLast = null, pdfSig = null, pdfMeasureCtx = null;

function pdfIsItem(a){ return !!a && (a.t === 'txt' || a.t === 'img'); }
function pdfBoxFor(p){ return pdfBoxes().find(b => b._p === p) || null; }
function pdfVr2R(box, v){
  const a = box._vp.convertToPdfPoint(v[0], v[1]), b = box._vp.convertToPdfPoint(v[2], v[3]);
  return [Math.min(a[0], b[0]), Math.min(a[1], b[1]), Math.max(a[0], b[0]), Math.max(a[1], b[1])].map(n => Math.round(n * 100) / 100);
}
function pdfR2Vr(box, r){
  const a = box._vp.convertToViewportPoint(r[0], r[1]), b = box._vp.convertToViewportPoint(r[2], r[3]);
  return [Math.min(a[0], b[0]), Math.min(a[1], b[1]), Math.max(a[0], b[0]), Math.max(a[1], b[1])];
}
function pdfTxtLayout(text, size){            // size in points -> {lines, w, h} in points
  const c = pdfMeasureCtx || (pdfMeasureCtx = document.createElement('canvas').getContext('2d'));
  c.font = '100px ' + PDF_TXT_FONT;
  const lines = String(text).split('\n'); let w = 0;
  for(const l of lines) w = Math.max(w, c.measureText(l).width * size / 100);
  return { lines, w: w + 2 * PDF_TXT_PAD, h: lines.length * size * PDF_TXT_LH };
}
function pdfDrawItem(ctx, box, a){
  const vr = pdfR2Vr(box, a.r), s = pdfCurScale;
  if(a.t === 'img'){
    if(a.src.el && a.src.el.complete) ctx.drawImage(a.src.el, vr[0], vr[1], vr[2] - vr[0], vr[3] - vr[1]);
    return;
  }
  ctx.fillStyle = a.color; ctx.font = (a.size * s) + 'px ' + PDF_TXT_FONT; ctx.textBaseline = 'alphabetic';
  String(a.text).split('\n').forEach((l, i) => ctx.fillText(l, vr[0] + PDF_TXT_PAD * s, vr[1] + (PDF_TXT_ASC + i * PDF_TXT_LH) * a.size * s));
}
function pdfDrawSel(ctx, box){
  const s = pdfSelItem; if(!s || s.p !== box._p || !pdfEd || (pdfTool !== 'text' && pdfTool !== 'image')) return;
  if(!((pdfEd.cur.pend[box._p - 1]) || []).includes(s.item) || (pdfTxtEd && pdfTxtEd.item === s.item)) return;
  const a = pdfItDrag && pdfItDrag.item === s.item ? pdfItDrag.live : s.item, vr = pdfR2Vr(box, a.r);
  ctx.save(); ctx.setLineDash([5, 4]); ctx.lineWidth = 1.5; ctx.strokeStyle = '#2f7bf5';
  ctx.strokeRect(vr[0] - 1.5, vr[1] - 1.5, vr[2] - vr[0] + 3, vr[3] - vr[1] + 3); ctx.setLineDash([]);
  ctx.fillStyle = '#d6453d'; ctx.beginPath(); ctx.arc(vr[2], vr[1], 9, 0, 6.2832); ctx.fill();            // delete (top right)
  ctx.strokeStyle = '#fff'; ctx.lineWidth = 2; ctx.beginPath();
  ctx.moveTo(vr[2] - 3.5, vr[1] - 3.5); ctx.lineTo(vr[2] + 3.5, vr[1] + 3.5); ctx.moveTo(vr[2] + 3.5, vr[1] - 3.5); ctx.lineTo(vr[2] - 3.5, vr[1] + 3.5); ctx.stroke();
  ctx.fillStyle = '#2f7bf5'; ctx.fillRect(vr[2] - 6, vr[3] - 6, 12, 12);                                   // resize (bottom right)
  ctx.strokeStyle = '#fff'; ctx.lineWidth = 1.5; ctx.strokeRect(vr[2] - 6, vr[3] - 6, 12, 12);
  ctx.restore();
}
function pdfTxtFlush(){ if(pdfTxtEd) pdfTxtCommit(false); }
function pdfNewText(box, text, size, color, vx, vy){
  const lay = pdfTxtLayout(text, size), s = pdfCurScale;
  return { t: 'txt', r: pdfVr2R(box, [vx, vy, vx + lay.w * s, vy + lay.h * s]), rot: box._vp.rotation || 0, text, size, color };
}
function pdfTxtOpen(box, item, vx, vy){
  pdfTxtFlush();
  const s = pdfCurScale, size = item ? item.size : pdfTxtSize, color = item ? item.color : pdfTxtColor;
  const el = document.createElement('textarea'); el.className = 'pdftxted'; el.wrap = 'off'; el.spellcheck = false;
  el.setAttribute('aria-label', 'Text to add'); el.value = item ? item.text : '';
  Object.assign(el.style, { left: vx + 'px', top: vy + 'px', fontSize: (size * s) + 'px', color, lineHeight: String(PDF_TXT_LH), fontFamily: PDF_TXT_FONT, padding: '0 ' + (PDF_TXT_PAD * s) + 'px' });
  const fit = () => { el.style.width = '1px'; el.style.height = '1px'; el.style.width = Math.max(el.scrollWidth + 4, size * s * 3) + 'px'; el.style.height = el.scrollHeight + 'px'; };
  el.addEventListener('input', fit);
  el.addEventListener('keydown', ev => {
    if(ev.key === 'Escape'){ ev.preventDefault(); ev.stopPropagation(); pdfTxtCommit(true); }
    else if(ev.key === 'Enter' && (ev.ctrlKey || ev.metaKey)){ ev.preventDefault(); pdfTxtCommit(false); }
  });
  el.addEventListener('blur', () => { if(pdfTxtEd && pdfTxtEd.el === el) pdfTxtCommit(false); });
  box.appendChild(el); pdfTxtEd = { box, el, item, vx, vy, size, color };
  pdfDrawOverlay(box); fit();
  try{ el.focus({ preventScroll: true }); }catch(_){}        // inside the tap itself, so a phone raises its keyboard; the timer below only repairs a stolen focus
  setTimeout(() => { if(pdfTxtEd && pdfTxtEd.el === el && document.activeElement !== el){ try{ el.focus({ preventScroll: true }); }catch(_){} } }, 0);
}
function pdfTxtCommit(cancel){
  const ed = pdfTxtEd; if(!ed) return; pdfTxtEd = null;
  const text = ed.el.value.replace(/\s+$/, '');
  ed.el.remove();
  if(cancel || !pdfEd || (ed.item && text === ed.item.text)){ if(pdfEd) pdfDrawOverlay(ed.box); return; }
  const idx = ed.box._p - 1, list = (pdfEd.cur.pend[idx]) || [];
  if(ed.item && !list.includes(ed.item)){ pdfDrawOverlay(ed.box); return; }
  if(!text.trim()){
    if(ed.item){ pdfSelItem = null; pdfPendSet(idx, list.filter(x => x !== ed.item)); } else pdfDrawOverlay(ed.box);
    return;
  }
  const item = pdfNewText(ed.box, text, ed.size, ed.color, ed.vx, ed.vy);
  pdfSelItem = { p: ed.box._p, item };
  pdfPendSet(idx, ed.item ? list.map(x => x === ed.item ? item : x) : list.concat([item]));
}
function pdfPresetText(){ return pdfTxtPreset === 'date' ? new Date().toLocaleDateString(navigator.language || undefined) : pdfTxtPreset; }
function pdfTextTap(box, p){
  const s = pdfCurScale;
  if(pdfTxtPreset){
    const text = pdfPresetText(), lay = pdfTxtLayout(text, pdfTxtSize);
    const item = pdfNewText(box, text, pdfTxtSize, pdfTxtColor, p[0] - lay.w * s / 2, p[1] - lay.h * s / 2);
    pdfSelItem = { p: box._p, item }; pdfPendAdd(box._p - 1, item);
  } else pdfTxtOpen(box, null, p[0], p[1] - pdfTxtSize * s * 0.6);
}
function setPdfTxtSize(n){
  pdfTxtSize = Math.max(6, Math.min(96, Number(n) || 12));
  if(!pdfSelUpdate({ size: pdfTxtSize })) pdfRenderOpts(); 
}
function setPdfTxtPreset(v){ pdfTxtPreset = pdfTxtPreset === v ? null : v; pdfRenderOpts(); }
function pdfSelUpdate(patch){                  // change size / colour of the selected text
  const s = pdfSelItem; if(!s || s.item.t !== 'txt' || !pdfEd) return false;
  const box = pdfBoxFor(s.p), list = (pdfEd.cur.pend[s.p - 1]) || []; if(!box || !list.includes(s.item)) return false;
  const a = s.item, n = { ...a, ...patch }, vr = pdfR2Vr(box, a.r), lay = pdfTxtLayout(n.text, n.size), sc = pdfCurScale;
  n.r = pdfVr2R(box, [vr[0], vr[1], vr[0] + lay.w * sc, vr[1] + lay.h * sc]);
  pdfSelItem = { p: s.p, item: n }; pdfPendSet(s.p - 1, list.map(x => x === a ? n : x)); return true;
}
function pdfItemMoved(box, a, mode, dx, dy){
  const vr = pdfR2Vr(box, a.r), s = pdfCurScale;
  if(mode === 'move') return { ...a, r: pdfVr2R(box, [vr[0] + dx, vr[1] + dy, vr[2] + dx, vr[3] + dy]) };
  const w0 = vr[2] - vr[0], h0 = vr[3] - vr[1], w = Math.max(14, w0 + dx), k = w / Math.max(1, w0);
  if(a.t === 'txt'){
    const size = Math.min(96, Math.max(6, Math.round(a.size * k * 2) / 2)), lay = pdfTxtLayout(a.text, size);
    return { ...a, size, r: pdfVr2R(box, [vr[0], vr[1], vr[0] + lay.w * s, vr[1] + lay.h * s]) };
  }
  return { ...a, r: pdfVr2R(box, [vr[0], vr[1], vr[0] + w, vr[1] + h0 * k]) };
}
// pointer down in the Text / Image tools: handles of the selected item, then items, then empty space
function pdfSelDown(e, box, ov){
  pdfTxtFlush();
  const p = pdfPt(e, box), list = (pdfEd.cur.pend[box._p - 1]) || [];
  const sel = pdfSelItem && pdfSelItem.p === box._p && list.includes(pdfSelItem.item) ? pdfSelItem.item : null;
  const cap = () => { try{ ov.setPointerCapture(e.pointerId); }catch(_){} };
  if(sel){
    const vr = pdfR2Vr(box, sel.r);
    if(Math.hypot(p[0] - vr[2], p[1] - vr[1]) <= 14){ pdfSelItem = null; pdfPendSet(box._p - 1, list.filter(x => x !== sel)); return; }
    if(Math.hypot(p[0] - vr[2], p[1] - vr[3]) <= 14){ cap(); pdfItDrag = { box, item: sel, mode: 'resize', id: e.pointerId, p0: p, live: sel, moved: false }; return; }
  }
  for(let i = list.length - 1; i >= 0; i--){
    const a = list[i]; if(!pdfIsItem(a)) continue;
    const vr = pdfR2Vr(box, a.r);
    if(p[0] >= vr[0] - 4 && p[0] <= vr[2] + 4 && p[1] >= vr[1] - 4 && p[1] <= vr[3] + 4){
      cap(); pdfSelItem = { p: box._p, item: a };
      pdfItDrag = { box, item: a, mode: 'move', id: e.pointerId, p0: p, live: a, moved: false }; pdfDrawOverlay(box); return;
    }
  }
  pdfSelItem = null;
  if(pdfTool === 'text') pdfTap = { box, p, id: e.pointerId };           // the box opens on pointer up, so the tap cannot steal its focus
  pdfRefreshOverlays();
}
function pdfSelMove(e){
  if(pdfItDrag && e.pointerId === pdfItDrag.id){
    const d = pdfItDrag, p = pdfPt(e, d.box), dx = p[0] - d.p0[0], dy = p[1] - d.p0[1];
    if(!d.moved && Math.hypot(dx, dy) < 4) return;
    d.moved = true; d.live = pdfItemMoved(d.box, d.item, d.mode, dx, dy); pdfDrawOverlay(d.box); return true;
  }
  return false;
}
function pdfSelUp(e){
  if(pdfItDrag && e.pointerId === pdfItDrag.id){
    const d = pdfItDrag; pdfItDrag = null;
    const idx = d.box._p - 1, list = (pdfEd && pdfEd.cur.pend[idx]) || [];
    if(d.moved && list.includes(d.item)){ pdfSelItem = { p: d.box._p, item: d.live }; pdfPendSet(idx, list.map(x => x === d.item ? d.live : x)); }
    else if(!d.moved && d.item.t === 'txt' && pdfTool === 'text' && d.mode === 'move'){ const vr = pdfR2Vr(d.box, d.item.r); pdfTxtOpen(d.box, d.item, vr[0], vr[1]); }
    else pdfDrawOverlay(d.box);
    return true;
  }
  if(pdfTap && e.pointerId === pdfTap.id){
    const t = pdfTap, q = pdfPt(e, t.box); pdfTap = null;
    if(Math.hypot(q[0] - t.p[0], q[1] - t.p[1]) < 6) pdfTextTap(t.box, t.p);
    return true;
  }
  return false;
}
// ---- pictures ----
function pdfPickImage(){ const i = document.getElementById('pdfImgPick'); if(i) i.click(); }
async function onPdfImgFile(inp){
  const f = inp.files && inp.files[0]; inp.value = ''; if(!f || !pdfEd) return;
  try{ pdfPlaceImage(await pdfLoadImage(f), 'img'); }catch(err){ pdfToast(pdfErrText(err)); }
}
function pdfImgEl(blob){
  return new Promise((res, rej) => {
    const url = URL.createObjectURL(blob), el = new Image();
    el.onload = () => res(el); el.onerror = () => { URL.revokeObjectURL(url); rej(new Error('That image could not be read.')); }; el.src = url;
  });
}
async function pdfLoadImage(file){
  const mime = file.type || '', MAX = 2400;
  let bytes = new Uint8Array(await file.arrayBuffer());
  let el = await pdfImgEl(new Blob([bytes], { type: mime }));
  let w = el.naturalWidth, h = el.naturalHeight;
  if(!w || !h) throw new Error('That image could not be read.');
  const direct = mime === 'image/png' || mime === 'image/jpeg';
  if(!direct || Math.max(w, h) > MAX){                           // other formats and very large pictures are re-encoded
    const k = Math.min(1, MAX / Math.max(w, h)), c = document.createElement('canvas');
    c.width = Math.max(1, Math.round(w * k)); c.height = Math.max(1, Math.round(h * k));
    c.getContext('2d').drawImage(el, 0, 0, c.width, c.height);
    const outMime = mime === 'image/jpeg' ? 'image/jpeg' : 'image/png';
    const blob = await new Promise(r => c.toBlob(r, outMime, 0.9));
    if(!blob) throw new Error('That image could not be converted.');
    bytes = new Uint8Array(await blob.arrayBuffer()); el = await pdfImgEl(blob); w = c.width; h = c.height;
    return { bytes, mime: outMime, w, h, el };
  }
  return { bytes, mime, w, h, el };
}
function pdfEnterTool(t){ pdfTool = t; pdfUpdateEditUI(); pdfRefreshOverlays(); }
function pdfPlaceImage(src, kind){                            // centre of what is on screen, on the page that shows most
  const pageEl = document.getElementById('pdfPage'), boxes = pdfBoxes(); if(!pageEl || !boxes.length || !pdfEd) return;
  pdfTxtFlush();
  const pr = pageEl.getBoundingClientRect(); let best = null, bestA = -1;
  for(const b of boxes){
    const r = b.getBoundingClientRect(), w = Math.min(r.right, pr.right) - Math.max(r.left, pr.left), h = Math.min(r.bottom, pr.bottom) - Math.max(r.top, pr.top);
    const a = Math.max(0, w) * Math.max(0, h); if(a > bestA){ bestA = a; best = { b, r }; }
  }
  const box = best.b, r = best.r, vp = box._vp;
  const cx = (Math.max(r.left, pr.left) + Math.min(r.right, pr.right)) / 2 - r.left, cy = (Math.max(r.top, pr.top) + Math.min(r.bottom, pr.bottom)) / 2 - r.top;
  let w = vp.width * (kind === 'sig' ? 0.28 : 0.4), h = w * src.h / src.w;
  if(h > vp.height * 0.5){ h = vp.height * 0.5; w = h * src.w / src.h; }
  const item = { t: 'img', r: pdfVr2R(box, [cx - w / 2, cy - h / 2, cx + w / 2, cy + h / 2]), rot: vp.rotation || 0, src, kind };
  if(pdfTool !== 'image' && pdfTool !== 'text') pdfEnterTool('image');
  pdfSelItem = { p: box._p, item }; pdfPendAdd(box._p - 1, item);
}
// ---- signature pad (kept in memory for this session; stored only if "Remember" is ticked: v1.76.4, in the encrypted prefs, never in backups) ----
function pdfOpenSig(){
  if(!pdfEd || pdfBusy) return; pdfTxtFlush();
  const o = document.getElementById('pdfSigOverlay'), cv = document.getElementById('pdfSigCanvas'); if(!o || !cv) return;
  if(!pdfSig){
    pdfSig = { strokes: [], cur: null, color: PDF_SIG_COLORS[0] };
    const pt = e => { const r = cv.getBoundingClientRect(); return [(e.clientX - r.left) * cv.width / r.width, (e.clientY - r.top) * cv.height / r.height]; };
    cv.addEventListener('pointerdown', e => { e.preventDefault(); try{ cv.setPointerCapture(e.pointerId); }catch(_){} pdfSig.cur = { color: pdfSig.color, pts: [pt(e)], id: e.pointerId }; pdfSigRedraw(); });
    cv.addEventListener('pointermove', e => {
      const s = pdfSig.cur; if(!s || s.id !== e.pointerId) return;
      for(const ev of (e.getCoalescedEvents ? e.getCoalescedEvents() : [e])) s.pts.push(pt(ev));
      pdfSigRedraw();
    });
    const end = e => { const s = pdfSig.cur; if(!s || s.id !== e.pointerId) return; pdfSig.cur = null; if(s.pts.length === 1) s.pts.push([s.pts[0][0] + 0.1, s.pts[0][1]]); pdfSig.strokes.push(s); pdfSigRedraw(); };
    cv.addEventListener('pointerup', end); cv.addEventListener('pointercancel', end);
  }
  pdfSig.strokes = []; pdfSig.cur = null; pdfSigRedraw();
  const hasSaved = !!(prefs.savedSig && prefs.savedSig.png), lb = document.getElementById('pdfSigLastBtn'), fb = document.getElementById('pdfSigForgetBtn'), rm = document.getElementById('pdfSigRemember');
  if(lb){ lb.style.display = (pdfSigLast || hasSaved) ? '' : 'none'; lb.textContent = hasSaved ? 'Use my saved signature' : 'Use the last one'; }
  if(fb) fb.style.display = hasSaved ? '' : 'none';
  if(rm) rm.checked = false;
  pdfSigOpts(); o.style.display = 'flex';
}
function pdfSigOpts(){
  const el = document.getElementById('pdfSigOpts'); if(!el || !pdfSig) return;
  el.innerHTML = PDF_SIG_COLORS.map(c => `<button type="button" class="pdfsw${c === pdfSig.color ? ' on' : ''}" style="background:${c}" data-on-click="pdfSigColor" data-arg-click="${c}" aria-label="ink ${c}"></button>`).join('');
}
function pdfSigColor(c){ if(pdfSig) pdfSig.color = c; pdfSigOpts(); }
function pdfSigRedraw(){
  const cv = document.getElementById('pdfSigCanvas'); if(!cv || !pdfSig) return;
  const ctx = cv.getContext('2d'); ctx.clearRect(0, 0, cv.width, cv.height);
  ctx.lineCap = 'round'; ctx.lineJoin = 'round'; ctx.lineWidth = 5;
  for(const s of pdfSig.strokes.concat(pdfSig.cur ? [pdfSig.cur] : [])){
    ctx.strokeStyle = s.color; ctx.beginPath();
    s.pts.forEach((p, i) => i ? ctx.lineTo(p[0], p[1]) : ctx.moveTo(p[0], p[1])); ctx.stroke();
  }
}
function pdfSigClear(){ if(pdfSig){ pdfSig.strokes = []; pdfSig.cur = null; pdfSigRedraw(); } }
function closePdfSig(){ const o = document.getElementById('pdfSigOverlay'); if(o) o.style.display = 'none'; }
async function pdfSigUse(){
  if(!pdfSig || !pdfSig.strokes.length){ pdfToast('Draw your signature first.'); return; }
  const cv = document.getElementById('pdfSigCanvas'), pts = pdfSig.strokes.flatMap(s => s.pts), pad = 8;
  const x0 = Math.max(0, Math.floor(Math.min(...pts.map(p => p[0])) - pad)), y0 = Math.max(0, Math.floor(Math.min(...pts.map(p => p[1])) - pad));
  const x1 = Math.min(cv.width, Math.ceil(Math.max(...pts.map(p => p[0])) + pad)), y1 = Math.min(cv.height, Math.ceil(Math.max(...pts.map(p => p[1])) + pad));
  const c = document.createElement('canvas'); c.width = Math.max(1, x1 - x0); c.height = Math.max(1, y1 - y0);
  c.getContext('2d').drawImage(cv, x0, y0, c.width, c.height, 0, 0, c.width, c.height);
  const blob = await new Promise(r => c.toBlob(r, 'image/png')); if(!blob){ pdfToast('Could not make the signature.'); return; }
  const src = { bytes: new Uint8Array(await blob.arrayBuffer()), mime: 'image/png', w: c.width, h: c.height, el: await pdfImgEl(blob) };
  pdfSigLast = src;
  const rm = document.getElementById('pdfSigRemember');
  if(rm && rm.checked){                                       // keep it on this device: encrypted with the shelf, left out of backups
    prefs.savedSig = { png: pdfBytesToB64(src.bytes), w: src.w, h: src.h };
    try{ await putPrefs(prefs); pdfToast('Signature saved on this device.'); }catch(e){ delete prefs.savedSig; pdfToast('Could not save the signature here.'); }
  }
  closePdfSig(); pdfPlaceImage(src, 'sig');
}
function pdfBytesToB64(u8){ let s = ''; for(let i = 0; i < u8.length; i += 8192) s += String.fromCharCode.apply(null, u8.subarray(i, i + 8192)); return btoa(s); }
async function pdfSigLastUse(){
  if(!pdfSigLast && prefs.savedSig && prefs.savedSig.png){
    try{
      const bytes = Uint8Array.from(atob(prefs.savedSig.png), c => c.charCodeAt(0));
      pdfSigLast = { bytes, mime: 'image/png', w: prefs.savedSig.w, h: prefs.savedSig.h, el: await pdfImgEl(new Blob([bytes], { type: 'image/png' })) };
    }catch(e){ pdfToast('The saved signature could not be read.'); return; }
  }
  if(pdfSigLast){ closePdfSig(); pdfPlaceImage(pdfSigLast, 'sig'); }
}
async function pdfSigForget(){
  if(!(prefs.savedSig && prefs.savedSig.png)) return;
  if(!confirm('Delete the signature saved on this device?')) return;
  delete prefs.savedSig; pdfSigLast = null;
  try{ await putPrefs(prefs); }catch(e){}
  const lb = document.getElementById('pdfSigLastBtn'), fb = document.getElementById('pdfSigForgetBtn');
  if(lb) lb.style.display = 'none'; if(fb) fb.style.display = 'none';
  pdfToast('Saved signature deleted.');
}

// ---- writing text / pictures into the file ----
async function pdfItemAnnot(PL, doc, a, st){
  const ctx = doc.context, n2 = v => Math.round(v * 1000) / 1000, r = a.r.map(n2), rot = a.rot || 0, swap = rot === 90 || rot === 270;
  const W = n2(swap ? r[3] - r[1] : r[2] - r[0]), H = n2(swap ? r[2] - r[0] : r[3] - r[1]);
  const mat = ({ 90: [0, 1, -1, 0, 0, 0], 180: [-1, 0, 0, -1, 0, 0], 270: [0, -1, 1, 0, 0, 0] })[rot] || [1, 0, 0, 1, 0, 0];
  const ap = (content, res) => ctx.register(ctx.stream(content, { Type: 'XObject', Subtype: 'Form', FormType: 1, BBox: [0, 0, W, H], Matrix: mat, Resources: res }));
  const stamp = async (bytes, jpg, label) => {
    const key = bytes, cached = st.imgs.get(key);
    const im = cached || (jpg ? await doc.embedJpg(bytes) : await doc.embedPng(bytes)); st.imgs.set(key, im);
    return ctx.obj({ Type: 'Annot', Subtype: 'Stamp', Rect: r, F: 4, Border: [0, 0, 0], Contents: PL.PDFHexString.fromText(label), AP: { N: ap(`q ${W} 0 0 ${H} 0 0 cm /Im0 Do Q`, { XObject: { Im0: im.ref } }) } });
  };
  if(a.t === 'img') return stamp(a.src.bytes, a.src.mime === 'image/jpeg', a.kind === 'sig' ? 'Signature' : 'Image');
  const lines = String(a.text).split('\n'), col = pdfHex(a.color).map(v => n2(v / 255));
  if(!st.font) st.font = await doc.embedFont(PL.StandardFonts.Helvetica);
  let latin = true; try{ for(const l of lines) st.font.encodeText(l); }catch(_){ latin = false; }
  if(latin){
    let c = `q ${col.join(' ')} rg BT /Helv ${a.size} Tf `;
    lines.forEach((l, i) => { c += `1 0 0 1 ${PDF_TXT_PAD} ${n2(H - (PDF_TXT_ASC + i * PDF_TXT_LH) * a.size)} Tm ${st.font.encodeText(l).toString()} Tj `; });
    c += 'ET Q';
    return ctx.obj({ Type: 'Annot', Subtype: 'FreeText', Rect: r, F: 4, Border: [0, 0, 0], Contents: PL.PDFHexString.fromText(a.text), DA: PL.PDFString.of(`/Helv ${a.size} Tf ${col.join(' ')} rg`), Q: 0, AP: { N: ap(c, { Font: { Helv: st.font.ref } }) } });
  }
  const K = Math.min(4, 4096 / Math.max(W, H)), cv = document.createElement('canvas');   // not drawable with the standard font: draw it once as a picture
  cv.width = Math.max(1, Math.ceil(W * K)); cv.height = Math.max(1, Math.ceil(H * K));
  const cx = cv.getContext('2d'); cx.fillStyle = a.color; cx.font = (a.size * K) + 'px ' + PDF_TXT_FONT; cx.textBaseline = 'alphabetic';
  lines.forEach((l, i) => cx.fillText(l, PDF_TXT_PAD * K, (PDF_TXT_ASC + i * PDF_TXT_LH) * a.size * K));
  const blob = await new Promise(res => cv.toBlob(res, 'image/png')); if(!blob) throw new Error('Could not draw the text.');
  const annot = await stamp(new Uint8Array(await blob.arrayBuffer()), false, a.text);
  return annot;
}

// ---- v1.76.0: password-protected copy ----
// "Protected copy" makes a SEPARATE file (the PDF on the shelf is never changed, so it stays editable here) with the
// standard PDF 2.0 security handler: AES-256 (V5 / R6), an optional open password, an owner password and permission
// flags (print / edit / copy / comments). Written in plain JavaScript with WebCrypto, so the strict CSP (no WebAssembly)
// is untouched. Honest limits: the open password really encrypts the content; the permission flags are only honoured by
// well-behaved readers (Acrobat, Preview, browsers) and can be removed by tools that ignore them.
const PDF_PERM_BASE = 0xFFFFF0C0;                          // every permission off (bits 7-8 and 13-32 are reserved ones)
const PDF_PERM_BITS = { print: 0x4 | 0x800, edit: 0x8 | 0x400, copy: 0x10, notes: 0x20 | 0x100 };
const PDF_PERM_ALWAYS = 0x200;                              // text extraction for screen readers stays allowed
let pdfProt = null;                                         // { blob, name } of the copy that is ready to save
function pdfCat(...a){ const o = new Uint8Array(a.reduce((n, x) => n + x.length, 0)); let p = 0; for(const x of a){ o.set(x, p); p += x.length; } return o; }
async function pdfSha(bits, u8){ return new Uint8Array(await crypto.subtle.digest('SHA-' + bits, u8)); }
async function pdfAesCbcRaw(key, iv, data){                 // AES-CBC without padding (data is a multiple of 16 bytes)
  const k = await crypto.subtle.importKey('raw', key, 'AES-CBC', false, ['encrypt']);
  return new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-CBC', iv }, k, data)).subarray(0, data.length);
}
async function pdfHashR6(pw, salt, udata){                  // ISO 32000-2, algorithm 2.B
  let K = await pdfSha(256, pdfCat(pw, salt, udata)), E = new Uint8Array(1), i = 0;
  while(i < 64 || E[E.length - 1] > i - 32){
    const one = pdfCat(pw, K, udata), K1 = new Uint8Array(one.length * 64);
    for(let j = 0; j < 64; j++) K1.set(one, j * one.length);
    E = await pdfAesCbcRaw(K.subarray(0, 16), K.subarray(16, 32), K1);
    let m = 0; for(let j = 0; j < 16; j++) m += E[j];
    K = await pdfSha([256, 384, 512][m % 3], E); i++;
  }
  return K.subarray(0, 32);
}
function pdfPermFlags(allow){                                // allow = {print, edit, copy, notes}; returns the signed 32-bit /P value
  let f = PDF_PERM_BASE | PDF_PERM_ALWAYS;
  for(const k of Object.keys(PDF_PERM_BITS)) if(allow[k]) f |= PDF_PERM_BITS[k];
  return f | 0;
}
async function pdfEncryptBytes(PL, bytes, o){               // o = { user, owner, allow }
  const { PDFDocument, PDFName, PDFHexString, PDFString, PDFDict, PDFArray, PDFRawStream } = PL;
  let doc = await PDFDocument.load(bytes, { updateMetadata: false });
  doc = await PDFDocument.load(await doc.save({ useObjectStreams: false }), { updateMetadata: false });   // every object plain: no object / xref streams
  const ctx = doc.context, rnd = n => crypto.getRandomValues(new Uint8Array(n)), none = new Uint8Array(0), zero = new Uint8Array(16);
  const fileKey = rnd(32), aesKey = await crypto.subtle.importKey('raw', fileKey, 'AES-CBC', false, ['encrypt']);
  const enc = async u8 => { const iv = rnd(16); return pdfCat(iv, new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-CBC', iv }, aesKey, u8))); };
  const hex = u8 => PDFHexString.of(Array.from(u8, b => b.toString(16).padStart(2, '0')).join(''));
  const isStr = v => v instanceof PDFString || v instanceof PDFHexString;
  const walk = async node => {
    if(node instanceof PDFDict){ for(const [k, v] of node.entries()){ if(isStr(v)) node.set(k, hex(await enc(v.asBytes()))); else await walk(v); } }
    else if(node instanceof PDFArray){ for(let i = 0; i < node.size(); i++){ const v = node.get(i); if(isStr(v)) node.set(i, hex(await enc(v.asBytes()))); else await walk(v); } }
  };
  for(const [ref, obj] of ctx.enumerateIndirectObjects()){
    if(obj instanceof PDFRawStream){
      await walk(obj.dict); ctx.assign(ref, PDFRawStream.of(obj.dict, await enc(obj.contents)));
    } else if(isStr(obj)) ctx.assign(ref, hex(await enc(obj.asBytes())));
    else await walk(obj);
  }
  const pw = s => new TextEncoder().encode(String(s || '').normalize('NFKC')).subarray(0, 127);
  const uPw = pw(o.user), oPw = pw(o.owner), P = pdfPermFlags(o.allow);
  const vs = rnd(8), ks = rnd(8), U = pdfCat(await pdfHashR6(uPw, vs, none), vs, ks);
  const UE = await pdfAesCbcRaw(await pdfHashR6(uPw, ks, none), zero, fileKey);
  const vs2 = rnd(8), ks2 = rnd(8), O = pdfCat(await pdfHashR6(oPw, vs2, U), vs2, ks2);
  const OE = await pdfAesCbcRaw(await pdfHashR6(oPw, ks2, U), zero, fileKey);
  const perms = new Uint8Array(16); new DataView(perms.buffer).setUint32(0, P >>> 0, true);
  perms.set([255, 255, 255, 255], 4); perms[8] = 0x54; perms.set([0x61, 0x64, 0x62], 9); perms.set(rnd(4), 12);
  const Perms = await pdfAesCbcRaw(fileKey, zero, perms);    // one block: CBC with a zero IV is the same as ECB
  const encRef = ctx.register(ctx.obj({
    Filter: 'Standard', V: 5, R: 6, Length: 256, P, O: hex(O), U: hex(U), OE: hex(OE), UE: hex(UE), Perms: hex(Perms),
    CF: { StdCF: { AuthEvent: 'DocOpen', CFM: 'AESV3', Length: 32 } }, StmF: 'StdCF', StrF: 'StdCF'
  }));
  const id = hex(rnd(16)); ctx.trailerInfo.Encrypt = encRef; ctx.trailerInfo.ID = ctx.obj([id, id]);
  return doc.save({ useObjectStreams: false });
}
// Flatten: every page becomes one sharp picture (about 250 dpi, JPEG 92%), so a signature or stamp can no longer be selected,
// lifted or moved as a separate object. The text is no longer selectable either, and the file gets bigger.
async function pdfFlattenBytes(PL, bytes, onPage){
  const src = await pdfOpenDocBytes(bytes);
  try{
    const out = await PL.PDFDocument.create();
    try{
      const t = (await src.getMetadata()).info || {};
      if(t.Title) out.setTitle(String(t.Title)); if(t.Author) out.setAuthor(String(t.Author));
    }catch(_){}
    out.setProducer('Shelfmark'); out.setCreator('Shelfmark');
    const DPI = 250, MAX_PX = 24e6;
    for(let n = 1; n <= src.numPages; n++){
      if(onPage) onPage(n, src.numPages);
      const page = await src.getPage(n), v1 = page.getViewport({ scale: 1 });
      let sc = DPI / 72; if(v1.width * v1.height * sc * sc > MAX_PX) sc = Math.sqrt(MAX_PX / (v1.width * v1.height));
      const vp = page.getViewport({ scale: sc }), cv = document.createElement('canvas');
      cv.width = Math.max(1, Math.round(vp.width)); cv.height = Math.max(1, Math.round(vp.height));
      const cx = cv.getContext('2d'); cx.fillStyle = '#fff'; cx.fillRect(0, 0, cv.width, cv.height);
      await page.render({ canvasContext: cx, viewport: vp }).promise;
      const blob = await new Promise((res, rej) => cv.toBlob(b => b ? res(b) : rej(new Error('Could not make the page picture')), 'image/jpeg', 0.92));
      const img = await out.embedJpg(new Uint8Array(await blob.arrayBuffer()));
      cv.width = cv.height = 0; page.cleanup();
      const pg = out.addPage([v1.width, v1.height]); pg.drawImage(img, { x: 0, y: 0, width: v1.width, height: v1.height });
    }
    return await out.save({ useObjectStreams: false });
  } finally { try{ await src.destroy(); }catch(_){} }
}
function pdfProtField(id){ return document.getElementById(id); }
function pdfProtMsg(t){ const m = pdfProtField('pdfProtMsg'); if(m) m.textContent = t || ''; }
function pdfOpenProt(){
  if(!pdfEd || pdfBusy) return; pdfTxtFlush();
  for(const id of ['pdfProtUser', 'pdfProtUser2', 'pdfProtOwner']) pdfProtField(id).value = '';
  for(const id of ['pdfProtPrint', 'pdfProtEdit', 'pdfProtCopy', 'pdfProtNotes']) pdfProtField(id).checked = true;
  pdfProtField('pdfProtFlat').checked = false;
  pdfProt = null; pdfProtMsg(''); pdfProtField('pdfProtGo').style.display = ''; pdfProtField('pdfProtSave').style.display = 'none';
  pdfProtField('pdfProtOverlay').style.display = 'flex';
}
function closePdfProt(){
  const o = pdfProtField('pdfProtOverlay'); if(o) o.style.display = 'none';
  for(const id of ['pdfProtUser', 'pdfProtUser2', 'pdfProtOwner']){ const f = pdfProtField(id); if(f) f.value = ''; }
  pdfProt = null;
}
function pdfRandomPassword(){
  const abc = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789', r = crypto.getRandomValues(new Uint8Array(24));
  return Array.from(r, b => abc[b % abc.length]).join('');
}
async function pdfProtGo(){
  if(pdfBusy || !pdfEd) return;
  const user = pdfProtField('pdfProtUser').value, user2 = pdfProtField('pdfProtUser2').value; let owner = pdfProtField('pdfProtOwner').value;
  const allow = { print: pdfProtField('pdfProtPrint').checked, edit: pdfProtField('pdfProtEdit').checked, copy: pdfProtField('pdfProtCopy').checked, notes: pdfProtField('pdfProtNotes').checked };
  const limited = !(allow.print && allow.edit && allow.copy && allow.notes);
  const flat = pdfProtField('pdfProtFlat').checked;
  if(user !== user2){ pdfProtMsg('The two open passwords are not the same.'); return; }
  if(!user && !limited && !flat){ pdfProtMsg('Nothing to protect yet: type an open password, untick something that others may do, or tick "Flatten pages".'); return; }
  if(owner && owner === user && limited){ pdfProtMsg('The owner password must be different from the open password, or the limits would not apply.'); return; }
  if(!owner) owner = pdfRandomPassword();                    // not shown: it is only needed to lift the limits later
  pdfProtMsg('Working\u2026'); pdfSetBusy(true);
  try{
    const PL = await loadPdfLib(); let base = await pdfFlatBytes(PL);
    if(flat) base = await pdfFlattenBytes(PL, base, (n, t) => pdfProtMsg('Flattening page ' + n + ' of ' + t + '\u2026'));
    const bytes = (user || limited) ? await pdfEncryptBytes(PL, base, { user, owner, allow }) : base;   // flatten only: nothing to encrypt
    const meta = await getMeta(curId), title = ((meta && meta.title) || 'PDF').replace(/[\\/:*?"<>|]+/g, ' ').trim() || 'PDF';
    pdfProt = { blob: new Blob([bytes], { type: 'application/pdf' }), name: title + ' (protected).pdf' };
    pdfProtMsg('Ready (' + (bytes.length / 1048576).toFixed(1) + ' MB). ' + (user ? 'It asks for the open password. ' : 'It opens without a password. ')
      + (limited ? 'Readers that follow the rules will block the things you unticked. ' : '') + (flat ? 'Pages are flattened: the signature is part of the page picture. ' : '') + 'The PDF on your shelf is unchanged.');
    pdfProtField('pdfProtGo').style.display = 'none'; pdfProtField('pdfProtSave').style.display = '';
  }catch(err){ console.error('[pdf protect]', err); pdfProtMsg("Couldn't make the copy: " + pdfErrText(err)); }
  finally{ pdfSetBusy(false); }
}
// Any change to a password or tick-box after the copy was made: throw that copy away, so the next save uses the NEW settings.
function pdfProtDirty(){
  if(!pdfProt) return;
  pdfProt = null; pdfProtField('pdfProtGo').style.display = ''; pdfProtField('pdfProtSave').style.display = 'none';
  pdfProtMsg('Settings changed \u2014 tap \u201cCreate protected copy\u201d again to make a new one.');
}
function pdfProtSave(){ if(pdfProt) downloadBlob(pdfProt.blob, pdfProt.name); }   // its own tap, so the share sheet / download is allowed

// ---- writing highlights / drawings into the file (real PDF annotations, with appearance streams) ----
async function pdfWriteAnnots(PL, doc, pend){
  const ctx = doc.context, n2 = v => Math.round(v * 1000) / 1000, st = { font: null, imgs: new Map() };
  for(const [idx, list] of Object.entries(pend)){
    const page = doc.getPage(Number(idx));
    for(const a of list){
      if(pdfIsItem(a)){ page.node.addAnnot(ctx.register(await pdfItemAnnot(PL, doc, a, st))); continue; }
      const c = pdfHex(a.color).map(v => n2(v / 255));
      let annot, ap;
      if(a.t === 'hl'){
        const xs = a.rects.flatMap(r => [r[0], r[2]]), ys = a.rects.flatMap(r => [r[1], r[3]]);
        const bb = [Math.min(...xs), Math.min(...ys), Math.max(...xs), Math.max(...ys)].map(n2);
        const quads = a.rects.flatMap(r => [r[0], r[3], r[2], r[3], r[0], r[1], r[2], r[1]].map(n2));
        const content = 'q /GS1 gs ' + c.join(' ') + ' rg ' + a.rects.map(r => `${n2(r[0])} ${n2(r[1])} ${n2(r[2] - r[0])} ${n2(r[3] - r[1])} re f`).join(' ') + ' Q';
        ap = ctx.register(ctx.stream(content, { Type: 'XObject', Subtype: 'Form', FormType: 1, BBox: bb, Resources: { ExtGState: { GS1: { Type: 'ExtGState', BM: 'Multiply' } } } }));
        annot = ctx.obj({ Type: 'Annot', Subtype: 'Highlight', Rect: bb, QuadPoints: quads, C: c, F: 4, Border: [0, 0, 0], AP: { N: ap } });
      } else {
        const xs = a.pts.map(p => p[0]), ys = a.pts.map(p => p[1]), pad = a.w + 1;
        const bb = [Math.min(...xs) - pad, Math.min(...ys) - pad, Math.max(...xs) + pad, Math.max(...ys) + pad].map(n2);
        const path = a.pts.map((p, i) => `${n2(p[0])} ${n2(p[1])} ${i ? 'l' : 'm'}`).join(' ');
        const content = `q 1 J 1 j ${c.join(' ')} RG ${a.w} w ${path} S Q`;
        ap = ctx.register(ctx.stream(content, { Type: 'XObject', Subtype: 'Form', FormType: 1, BBox: bb }));
        annot = ctx.obj({ Type: 'Annot', Subtype: 'Ink', Rect: bb, InkList: [a.pts.flatMap(p => [n2(p[0]), n2(p[1])])], C: c, F: 4, BS: { W: a.w }, Border: [0, 0, a.w], AP: { N: ap } });
      }
      page.node.addAnnot(ctx.register(annot));
    }
  }
}
async function pdfFlatBytes(PL){
  const S = pdfEd.cur, base = await pdfBytesOf(S);
  if(!pdfHasPend(S)) return base;
  const doc = await PL.PDFDocument.load(base, { updateMetadata: false });
  await pdfWriteAnnots(PL, doc, S.pend);
  return await doc.save();
}
// Runs one file-changing operation: builder(PL, bytesWithPendingMarksWritten) -> new bytes. The result becomes
// the new working copy (undoable); nothing is stored until Save.
async function pdfRunOp(builder){
  pdfTxtFlush();
  if(pdfBusy || !pdfEd) return false;
  pdfSetBusy(true);
  try{
    const PL = await loadPdfLib();
    const base = await pdfFlatBytes(PL);
    const out = await builder(PL, base);
    await pdfCommit({ bytes: out, pend: {}, rev: ++pdfEd.revSeq });
    return true;
  }catch(err){ console.error('[pdf edit]', err); pdfToast(pdfErrText(err)); return false; }
  finally{ pdfSetBusy(false); }
}

// ---- page edits (rebuild the file from a plan) ----
async function pdfBuildFromPlan(PL, base, plan, ext){
  const { PDFDocument, degrees } = PL;
  const src = await PDFDocument.load(base, { updateMetadata: false });
  const out = await PDFDocument.create();
  try{ const t = src.getTitle(), a = src.getAuthor(); if(t) out.setTitle(t); if(a) out.setAuthor(a); }catch(_){}
  out.setProducer('Shelfmark'); out.setCreator('Shelfmark');
  const ci = plan.filter(x => x.d === 'cur').map(x => x.i), ei = plan.filter(x => x.d === 'ext').map(x => x.i);
  const cp = ci.length ? await out.copyPages(src, ci) : [], ep = ei.length ? await out.copyPages(ext.doc, ei) : [];
  let a = 0, b = 0;
  for(const it of plan){
    let pg;
    if(it.d === 'blank'){ const s = src.getPage(Math.min(Math.max(0, it.like), src.getPageCount() - 1)).getSize(); pg = out.addPage([s.width, s.height]); }
    else { pg = it.d === 'cur' ? cp[a++] : ep[b++]; out.addPage(pg); }
    if(it.r){ const ang = (((pg.getRotation().angle + it.r) % 360) + 360) % 360; pg.setRotation(degrees(ang)); }
  }
  return await out.save();
}
function pdfSelPages(){ return pdfSel.size ? [...pdfSel].sort((x, y) => x - y) : [curPdfPage]; }
function pdfCurPlan(){ return Array.from({ length: curPdfNumPages }, (_, i) => ({ d: 'cur', i, r: 0 })); }
function pdfRangeLabel(pages){
  const out = []; let s = pages[0], p = s;
  for(let i = 1; i <= pages.length; i++){
    if(pages[i] === p + 1){ p = pages[i]; continue; }
    out.push(s === p ? String(s) : s + '-' + p); s = pages[i]; p = s;
  }
  return out.join(', ');
}
async function pdfPageAction(name){
  closePdfCtx();
  if(pdfBusy || !pdfEd || !curPdfDoc) return;
  const sel = pdfSelPages(), N = curPdfNumPages;
  const keepSel = () => { /* selection is page numbers; keep it unless the pages changed */ };
  switch(name){
    case 'selectAll': pdfSel = new Set(Array.from({ length: N }, (_, i) => i + 1)); pdfUpdateSelUI(); return;
    case 'delete': {
      if(sel.length >= N){ pdfToast('A PDF needs at least one page.'); return; }
      if(!confirm(`Delete ${sel.length === 1 ? 'page ' + sel[0] : sel.length + ' pages (' + pdfRangeLabel(sel) + ')'}?\n\nYou can undo this until you leave the PDF.`)) return;
      const del = new Set(sel);
      const ok = await pdfRunOp((PL, base) => pdfBuildFromPlan(PL, base, pdfCurPlan().filter(x => !del.has(x.i + 1))));
      if(ok){ pdfSel = new Set(); curPdfPage = Math.min(sel[0], curPdfNumPages); await renderPdfPage(curPdfPage); pdfUpdateSelUI(); }
      return;
    }
    case 'rotL': case 'rotR': {
      const d = name === 'rotL' ? -90 : 90, set = new Set(sel);
      const ok = await pdfRunOp((PL, base) => pdfBuildFromPlan(PL, base, pdfCurPlan().map(x => set.has(x.i + 1) ? { ...x, r: d } : x)));
      return ok;
    }
    case 'earlier': case 'later': {
      const plan = pdfCurPlan(), set = new Set(sel);
      const order = plan.slice();
      if(name === 'earlier'){ if(sel[0] <= 1) return; for(let i = 1; i < order.length; i++) if(set.has(order[i].i + 1) && !set.has(order[i - 1].i + 1)){ const t = order[i - 1]; order[i - 1] = order[i]; order[i] = t; } }
      else { if(sel[sel.length - 1] >= N) return; for(let i = order.length - 2; i >= 0; i--) if(set.has(order[i].i + 1) && !set.has(order[i + 1].i + 1)){ const t = order[i + 1]; order[i + 1] = order[i]; order[i] = t; } }
      const newSel = new Set(); order.forEach((x, k) => { if(set.has(x.i + 1)) newSel.add(k + 1); });
      const ok = await pdfRunOp((PL, base) => pdfBuildFromPlan(PL, base, order));
      if(ok){ pdfSel = newSel; pdfUpdateSelUI(); const first = Math.min(...newSel); await renderPdfPage(first); }
      return;
    }
    case 'blank': {
      const at = sel[sel.length - 1], plan = pdfCurPlan();
      plan.splice(at, 0, { d: 'blank', like: at - 1, r: 0 });
      const ok = await pdfRunOp((PL, base) => pdfBuildFromPlan(PL, base, plan));
      if(ok){ pdfSel = new Set([at + 1]); curPdfPage = at + 1; await renderPdfPage(curPdfPage); pdfUpdateSelUI(); }
      return;
    }
    case 'extract': return pdfExtractPages(sel);
    case 'insert': case 'replace': return pdfOpenSource(name);
  }
}
async function pdfExtractPages(sel){
  if(pdfBusy || !pdfEd) return;
  pdfSetBusy(true);
  try{
    const PL = await loadPdfLib(), base = await pdfFlatBytes(PL);
    const bytes = await pdfBuildFromPlan(PL, base, sel.map(i => ({ d: 'cur', i: i - 1, r: 0 })));
    const meta = await getMeta(curId);
    const title = `${(meta && meta.title) || 'PDF'} (p. ${pdfRangeLabel(sel)})`;
    const item = { id: Date.now() + '-' + Math.random().toString(36).slice(2), title, category: (meta && meta.category) || 'Uncategorized',
      type: 'pdf', content: new Blob([bytes], { type: 'application/pdf' }), mime: 'application/pdf', addedAt: Date.now(), updatedAt: Date.now(), progress: null };
    await put(item);
    pdfToast(`Extracted ${sel.length === 1 ? '1 page' : sel.length + ' pages'} to a new PDF on your shelf: \u201c${title}\u201d`);
  }catch(err){ console.error('[pdf extract]', err); pdfToast(pdfErrText(err)); }
  finally{ pdfSetBusy(false); }
}

// ---- insert / replace from another PDF ----
function pdfParseRange(str, max){
  str = (str || '').trim().toLowerCase();
  if(!str || str === 'all') return Array.from({ length: max }, (_, i) => i + 1);
  const out = [];
  for(const part of str.split(/[,;\s]+/).filter(Boolean)){
    const m = /^(\d*)-(\d*)$/.exec(part);
    if(m && (m[1] || m[2])){
      let a = m[1] ? Number(m[1]) : 1, b = m[2] ? Number(m[2]) : max; if(a > b) [a, b] = [b, a];
      if(a < 1 || b > max) return null; for(let i = a; i <= b; i++) out.push(i);
    } else if(/^\d+$/.test(part)){ const n = Number(part); if(n < 1 || n > max) return null; out.push(n); }
    else return null;
  }
  return out.length ? out : null;
}
async function pdfOpenSource(kind){
  const sel = pdfSelPages();
  pdfSrc = { kind, doc: null, count: 0, name: '' };
  document.getElementById('pdfSrcTitle').textContent = kind === 'replace' ? `Replace ${sel.length === 1 ? 'page ' + sel[0] : sel.length + ' pages'}` : 'Insert pages';
  document.getElementById('pdfSrcGo').textContent = kind === 'replace' ? 'Replace' : 'Insert';
  document.getElementById('pdfSrcPosRow').style.display = kind === 'insert' ? '' : 'none';
  document.getElementById('pdfSrcHint').textContent = kind === 'replace'
    ? `The selected page${sel.length === 1 ? '' : 's'} (${pdfRangeLabel(sel)}) will be swapped for the pages you choose below.`
    : 'Pick a PDF from your shelf or from this device.';
  document.getElementById('pdfSrcInfo').textContent = ''; document.getElementById('pdfSrcRange').value = '';
  const go = document.getElementById('pdfSrcGo'); go.disabled = true;
  const list = document.getElementById('pdfSrcList');
  const items = (await getAll()).filter(it => it.type === 'pdf' && it.id !== curId)
    .sort((a, b) => a.title.localeCompare(b.title, undefined, { numeric: true, sensitivity: 'base' }));
  list.innerHTML = items.length ? items.map(it => `<button type="button" class="alink-row" data-id="${escapeHtml(it.id)}" data-title="${escapeHtml(it.title)}"><span class="alink-title">${escapeHtml(it.title)}</span><span class="alink-cat">${escapeHtml(it.category || 'Uncategorized')}</span></button>`).join('')
    : '<div class="alink-empty">No other PDFs on your shelf \u2014 use \u201cChoose a PDF from this device\u201d.</div>';
  list.querySelectorAll('.alink-row').forEach(b => { b.onclick = () => pdfPickShelfSource(b.dataset.id, b.dataset.title); });
  document.getElementById('pdfSrcOverlay').style.display = 'flex';
}
function closePdfSrc(){ const o = document.getElementById('pdfSrcOverlay'); if(o) o.style.display = 'none'; pdfSrc = null; }
async function pdfSetSrc(bytes, name){
  const info = document.getElementById('pdfSrcInfo'), go = document.getElementById('pdfSrcGo');
  info.textContent = 'Reading\u2026'; go.disabled = true;
  try{
    const PL = await loadPdfLib();
    const doc = await PL.PDFDocument.load(bytes, { updateMetadata: false });
    if(!pdfSrc) return;
    pdfSrc.doc = doc; pdfSrc.count = doc.getPageCount(); pdfSrc.name = name;
    info.textContent = `\u201c${name}\u201d \u2014 ${pdfSrc.count} page${pdfSrc.count === 1 ? '' : 's'}`;
    go.disabled = false;
  }catch(err){ info.textContent = pdfErrText(err); }
}
async function pdfPickShelfSource(id, title){
  const it = await getOne(id); if(!it || !it.content) return;
  await pdfSetSrc(new Uint8Array(await it.content.arrayBuffer()), title);
}
async function onPdfSrcFile(e){
  const f = e.target.files && e.target.files[0]; e.target.value = '';
  if(!f) return;
  await pdfSetSrc(new Uint8Array(await f.arrayBuffer()), f.name);
}
async function confirmPdfSrc(){
  if(!pdfSrc || !pdfSrc.doc || pdfBusy) return;
  const pages = pdfParseRange(document.getElementById('pdfSrcRange').value, pdfSrc.count);
  const info = document.getElementById('pdfSrcInfo');
  if(!pages){ info.textContent = `Use page numbers between 1 and ${pdfSrc.count}, like \u201c1-3, 5\u201d, or leave empty for all pages.`; return; }
  const kind = pdfSrc.kind, ext = { doc: pdfSrc.doc }, sel = pdfSelPages(), N = curPdfNumPages;
  const posSel = document.getElementById('pdfSrcPos').value;
  const extItems = pages.map(i => ({ d: 'ext', i: i - 1, r: 0 }));
  let plan = pdfCurPlan(), at;
  if(kind === 'replace'){
    const set = new Set(sel); at = plan.findIndex(x => set.has(x.i + 1));
    plan = plan.filter(x => !set.has(x.i + 1));
  } else at = posSel === 'before' ? sel[0] - 1 : posSel === 'start' ? 0 : posSel === 'end' ? N : sel[sel.length - 1];
  plan.splice(at, 0, ...extItems);
  closePdfSrc();
  const ok = await pdfRunOp((PL, base) => pdfBuildFromPlan(PL, base, plan, ext));
  if(ok){ pdfSel = new Set(extItems.map((_, k) => at + k + 1)); curPdfPage = at + 1; await renderPdfPage(curPdfPage); pdfUpdateSelUI(); }
}

// ---- save (overwrites this item's PDF) and undo of a save ----
let pdfSaveChoiceResolve = null, pdfSaveAsStash = null;
function pdfAskLinkedSave(path){
  document.getElementById('pdfSaveAsPath').textContent = path;
  document.getElementById('pdfSaveAsOverlay').style.display = 'flex';
  return new Promise(res => { pdfSaveChoiceResolve = res; });
}
function pdfSaveChoice(c){
  const o = document.getElementById('pdfSaveAsOverlay'); if(o) o.style.display = 'none';
  const r = pdfSaveChoiceResolve; pdfSaveChoiceResolve = null; if(r) r(c);
}
function closePdfSaveAs(){ pdfSaveChoice('cancel'); }
// Save. A PDF that comes from the linked notes folder asks every time: overwrite the original file, or save a new
// "(edited)" file next to it (the original stays untouched). Any other PDF just replaces the copy on the shelf.
async function pdfEditSave(){
  pdfTxtFlush();
  if(pdfBusy || !pdfEd || !pdfDirty() || !curId) return;
  const meta = await getMeta(curId);
  let mode = 'shelf';
  if(meta && meta.extPath && extHandleFor(meta.extRoot)){ mode = await pdfAskLinkedSave(meta.extPath); if(mode === 'cancel') return; }
  pdfSetBusy(true);
  try{
    if(mode === 'new') await pdfSaveAsNew(meta); else await pdfSaveOverwrite(meta, mode === 'overwrite');
  }catch(err){ console.error('[pdf save]', err); pdfToast("Couldn't save: " + pdfErrText(err)); }
  finally{ pdfSetBusy(false); }
}
async function pdfSaveOverwrite(meta, toDisk){
  await holdAutoLock(async () => {
    const PL = await loadPdfLib(), bytes = await pdfFlatBytes(PL);
    const blob = new Blob([bytes], { type: 'application/pdf' });
    const prevBlob = pdfEd.blob, prevSaved = pdfEd.saved;
    for(const S of pdfEd.undo.concat(pdfEd.redo, [pdfEd.cur, prevSaved])) await pdfBytesOf(S);   // older snapshots keep their own bytes once the stored file changes
    const upd = { updatedAt: Date.now(), progress: { page: curPdfPage } };
    if(toDisk){
      if(!(await extPerm(true, extHandleFor(meta.extRoot)))) throw new Error('Permission to the notes folder was not granted.');
      let live = null; try{ live = (await (await extFileHandle(meta.extPath, false, meta.extRoot)).getFile()).lastModified; }catch(e){}
      if(live !== null && meta.extMtime != null && live !== meta.extMtime &&
         !confirm(`"${meta.extPath}" was changed outside Shelfmark since you opened it.\n\nOverwrite that outside version?`)) throw new Error('Save cancelled: the file changed outside Shelfmark.');
      upd.extMtime = await extWriteBytes(meta.extPath, bytes, meta.extRoot); upd.extSize = bytes.length;   // disk first: if it fails, nothing diverges
    }
    await putContentOnly(curId, 'pdf', blob);
    await putMetaOnly(curId, upd);
    const S = { bytes, pend: {}, rev: pdfHasPend() ? ++pdfEd.revSeq : pdfEd.cur.rev };
    pdfEd.blob = blob; pdfEd.lastSave = { blob: prevBlob, S: prevSaved, disk: toDisk ? { path: meta.extPath, root: meta.extRoot } : null };
    if(S.rev !== pdfEd.cur.rev || pdfHasPend()){ pdfEd.undo.push(pdfEd.cur); pdfEd.redo.length = 0; }
    pdfEd.cur = S; pdfEd.saved = S; pdfTrimUndo();
  });
  await pdfSyncView();
  pdfToast(toDisk ? 'Saved \u2014 the original file was overwritten.' : 'Saved \u2014 this PDF on your shelf is now the edited version.', 'Undo save', pdfUndoLastSave);
}
async function pdfSaveAsNew(meta){
  const PL = await loadPdfLib(), bytes = await pdfFlatBytes(PL);
  if(!(await extPerm(true, extHandleFor(meta.extRoot)))) throw new Error('Permission to the notes folder was not granted.');
  const dir = extDirOf(meta.extPath), stem = meta.extPath.split('/').pop().replace(/\.pdf$/i, '');
  let newPath = '', k = 1;
  for(;; k++){
    if(k > 99) throw new Error('There are already many \u201c(edited)\u201d copies in that folder \u2014 rename or remove some first.');
    const nm = stem + ' (edited' + (k > 1 ? ' ' + k : '') + ').pdf';
    newPath = dir ? dir + '/' + nm : nm;
    if(await extIsGone(newPath, meta.extRoot)) break;
  }
  const fh = await extFileHandle(newPath, true, meta.extRoot);
  const w = await fh.createWritable(); await w.write(bytes); await w.close();
  const mtime = (await fh.getFile()).lastModified;
  const newId = Date.now() + '-' + Math.random().toString(36).slice(2);
  await put({ id: newId, title: extTitleOf(newPath), category: meta.category || 'Uncategorized', type: 'pdf', mime: 'application/pdf',
    content: new Blob([bytes], { type: 'application/pdf' }), addedAt: Date.now(), updatedAt: Date.now(), progress: { page: curPdfPage },
    extPath: newPath, extMtime: mtime, extSize: bytes.length, ...(meta.extRoot ? { extRoot: meta.extRoot } : {}) });
  // keep the working copy so Undo can bring it back, then show the new file
  pdfSaveAsStash = { origId: curId, newId, newPath, root: meta.extRoot, ed: { cur: pdfEd.cur, undo: pdfEd.undo, redo: pdfEd.redo, revSeq: pdfEd.revSeq } };
  pdfEd.saved = pdfEd.cur;                       // nothing left to "leave without saving"
  await render();
  await openReader(newId);
  pdfToast(`Saved as \u201c${extTitleOf(newPath)}.pdf\u201d next to the original, which is untouched.`, 'Undo', pdfUndoSaveAs);
}
async function pdfUndoSaveAs(){
  const st = pdfSaveAsStash; if(!st || pdfBusy) return;
  pdfSetBusy(true);
  try{
    if(!(await extPerm(true, extHandleFor(st.root)))) throw new Error('Permission to the notes folder was not granted.');
    const parts = st.newPath.split('/'); let d = extHandleFor(st.root);
    for(let i = 0; i < parts.length - 1; i++) d = await d.getDirectoryHandle(parts[i]);
    await d.removeEntry(parts[parts.length - 1]);
    await del(st.newId);
    pdfSaveAsStash = null;
    await render();
    await openReader(st.origId);
    pdfEd.undo = st.ed.undo; pdfEd.redo = st.ed.redo; pdfEd.cur = st.ed.cur; pdfEd.revSeq = st.ed.revSeq; pdfEd.loadedRev = -1;
    await pdfReloadDoc();
    pdfToast('Undone \u2014 the new file is deleted and your edits are back, unsaved.');
  }catch(err){ console.error('[pdf undo save as]', err); pdfToast("Couldn't undo: " + pdfErrText(err)); }
  finally{ pdfSetBusy(false); }
}
async function pdfUndoLastSave(){
  if(pdfBusy || !pdfEd || !pdfEd.lastSave || !curId) return;
  pdfSetBusy(true);
  try{
    await holdAutoLock(async () => {
      const L = pdfEd.lastSave;
      const upd = { updatedAt: Date.now() };
      if(L.disk){ const pb = new Uint8Array(await L.blob.arrayBuffer()); upd.extMtime = await extWriteBytes(L.disk.path, pb, L.disk.root); upd.extSize = pb.length; }
      await putContentOnly(curId, 'pdf', L.blob);
      await putMetaOnly(curId, upd);
      pdfEd.blob = L.blob; pdfEd.cur = L.S; pdfEd.saved = L.S; pdfEd.undo = []; pdfEd.redo = []; pdfEd.lastSave = null;
    });
    await pdfReloadDoc();
    pdfToast('Save undone \u2014 the previous version is back.');
  }catch(err){ console.error('[pdf undo save]', err); pdfToast("Couldn't undo the save: " + pdfErrText(err)); }
  finally{ pdfSetBusy(false); }
}
function pdfConfirmLeave(){
  return !(curType === 'pdf' && pdfDirty()) || confirm('You have unsaved changes to this PDF. Leave without saving them?');
}
function pdfResetSession(){
  pdfEd = null; pdfTool = null; if(pdfSaveChoiceResolve) pdfSaveChoice('cancel'); pdfThumbsOpen = false; pdfSel = new Set(); pdfSelectMode = false; pdfStroke = null; pdfBoxDrag = null;
  pdfSearch = { open: false, q: '', cs: false, pages: null, matches: [], idx: -1, byPage: {}, token: 0 };
  pdfThumbToken++; pdfThumbQueue.length = 0; closePdfCtx();
  const t = document.getElementById('pdfToast'); if(t) t.classList.remove('show');
}
window.addEventListener('beforeunload', e => { if(pdfDirty()){ e.preventDefault(); e.returnValue = ''; } });

// ---- find text in the PDF ----
async function pdfSearchPrepare(){
  if(pdfSearch.pages) return;
  const doc = curPdfDoc, pages = [];
  for(let n = 1; n <= doc.numPages; n++){
    const page = await doc.getPage(n), tc = await page.getTextContent();
    let text = ''; const spans = [];
    for(const it of tc.items){
      if(it.str === undefined) continue;
      const s = text.length; text += it.str; spans.push({ s, e: text.length, it });
      if(it.hasEOL) text += '\n';
    }
    pages.push({ text, spans });
    if(n % 8 === 0) await new Promise(r => setTimeout(r, 0));
    if(doc !== curPdfDoc) return;
  }
  pdfSearch.pages = pages;
}
function pdfMatchRects(pg, ms, me){
  const out = [];
  for(const sp of pg.spans){
    if(sp.e <= ms || sp.s >= me || sp.e === sp.s) continue;
    const len = sp.e - sp.s, a = Math.max(ms, sp.s) - sp.s, b = Math.min(me, sp.e) - sp.s, t = sp.it.transform, w = sp.it.width || 0, h = Math.abs(sp.it.height || t[3] || 10);
    out.push([t[4] + w * a / len, t[5] - h * 0.2, t[4] + w * b / len, t[5] + h * 0.85]);
  }
  return out;
}
async function pdfSearchRun(){
  const input = document.getElementById('pdfFindInput'), count = document.getElementById('pdfFindCount');
  if(!input || !curPdfDoc) return;
  const q = input.value, token = ++pdfSearch.token;
  pdfSearch.q = q;
  const clear = () => { pdfSearch.matches = []; pdfSearch.idx = -1; pdfSearch.byPage = {}; pdfRefreshOverlays(); };
  if(!q){ clear(); count.textContent = ''; return; }
  count.textContent = 'Searching\u2026';
  await pdfSearchPrepare();
  if(token !== pdfSearch.token || !pdfSearch.pages) return;
  const cs = pdfSearch.cs, needle = cs ? q : q.toLowerCase(), matches = [];
  let totalChars = 0;
  pdfSearch.pages.forEach((pg, k) => {
    totalChars += pg.text.length;
    const hay = cs ? pg.text : pg.text.toLowerCase();
    if(hay.length !== pg.text.length) return;
    let at = 0;
    while(matches.length < 2000 && (at = hay.indexOf(needle, at)) >= 0){
      const rects = pdfMatchRects(pg, at, at + needle.length);
      if(rects.length) matches.push({ p: k + 1, rects, cur: false });
      at += Math.max(1, needle.length);
    }
  });
  pdfSearch.matches = matches; pdfSearch.byPage = {};
  matches.forEach(m => (pdfSearch.byPage[m.p] = pdfSearch.byPage[m.p] || []).push(m));
  if(!matches.length){
    pdfSearch.idx = -1; pdfRefreshOverlays();
    count.textContent = totalChars < 1 ? 'No searchable text (scanned pages?)' : 'No matches';
    return;
  }
  const first = matches.findIndex(m => m.p >= curPdfPage);
  pdfSearch.idx = -1; pdfFindStepTo(first < 0 ? 0 : first);
}
function pdfFindStepTo(i){
  const ms = pdfSearch.matches; if(!ms.length) return;
  i = ((i % ms.length) + ms.length) % ms.length;
  ms.forEach(m => { m.cur = false; }); ms[i].cur = true; pdfSearch.idx = i;
  const c = document.getElementById('pdfFindCount'); if(c) c.textContent = (i + 1) + ' of ' + ms.length + (ms.length >= 2000 ? '+' : '');
  if(pdfPagesInView(curPdfPage).includes(ms[i].p)){ pdfRefreshOverlays(); pdfScrollToMatch(); }
  else renderPdfPage(ms[i].p);
}
function pdfFindStep(dir){ if(pdfSearch.matches.length) pdfFindStepTo(pdfSearch.idx + (Number(dir) || 1)); else pdfSearchRun(); }
function pdfScrollToMatch(){
  const m = pdfSearch.matches[pdfSearch.idx], pageEl = document.getElementById('pdfPage'); if(!m || !pageEl) return;
  const box = pdfBoxes().find(b => b._p === m.p); if(!box) return;
  const r = m.rects[0], a = box._vp.convertToViewportPoint(r[0], r[1]), b = box._vp.convertToViewportPoint(r[2], r[3]);
  const top = box.offsetTop + Math.min(a[1], b[1]), left = box.offsetLeft + Math.min(a[0], b[0]);
  if(top < pageEl.scrollTop + 24 || top > pageEl.scrollTop + pageEl.clientHeight - 70) pageEl.scrollTop = Math.max(0, top - pageEl.clientHeight / 3);
  if(left < pageEl.scrollLeft + 24 || left > pageEl.scrollLeft + pageEl.clientWidth - 70) pageEl.scrollLeft = Math.max(0, left - pageEl.clientWidth / 3);
}
let pdfFindTimer = null;
function togglePdfFind(force){
  pdfSearch.open = force === true ? true : !pdfSearch.open;
  const bar = document.getElementById('pdfFindBar'); if(!bar) return;
  bar.style.display = pdfSearch.open ? 'flex' : 'none';
  if(pdfSearch.open){ const i = document.getElementById('pdfFindInput'); i.focus(); i.select(); if(i.value && !pdfSearch.matches.length) pdfSearchRun(); }
  else { pdfSearch.matches = []; pdfSearch.idx = -1; pdfSearch.byPage = {}; pdfSearch.token++; pdfRefreshOverlays(); }
  pdfUpdateEditUI();
}
function closePdfFind(){ if(pdfSearch.open) togglePdfFind(false); }
function onPdfFindInput(){ clearTimeout(pdfFindTimer); pdfFindTimer = setTimeout(pdfSearchRun, 250); }
function onPdfFindKey(e){
  if(e.key === 'Enter'){ e.preventDefault(); pdfFindStep(e.shiftKey ? -1 : 1); }
  else if(e.key === 'Escape'){ e.preventDefault(); e.stopPropagation(); closePdfFind(); }
}
function pdfFindCase(){
  pdfSearch.cs = !pdfSearch.cs;
  const b = document.getElementById('pdfFindCaseBtn'); if(b) b.classList.toggle('on', pdfSearch.cs);
  pdfSearchRun();
}

// ---- page thumbnails panel ----
let pdfThumbObserver = null, pdfThumbQueue = [], pdfThumbRunning = false, pdfDrag = null, pdfDragEndedAt = 0;
function pdfNarrow(){ return window.matchMedia('(max-width: 699px)').matches; }
function togglePdfThumbs(){
  pdfThumbsOpen = !pdfThumbsOpen;
  const p = document.getElementById('pdfThumbs'); if(!p) return;
  p.style.display = pdfThumbsOpen ? 'flex' : 'none';
  document.querySelector('.pdfwrap').classList.toggle('thumbs-open', pdfThumbsOpen);
  pdfUpdateEditUI();
  if(pdfThumbsOpen) pdfMarkThumbCurrent(true);
  if(!pdfNarrow() && curPdfDoc) setTimeout(() => renderPdfPage(curPdfPage, true), 0);
}
function pdfBuildThumbs(){
  const list = document.getElementById('pdfThumbList'); if(!list) return;
  const tok = ++pdfThumbToken; pdfThumbQueue.length = 0; list.innerHTML = '';
  for(let n = 1; n <= curPdfNumPages; n++){
    const d = document.createElement('div'); d.className = 'pthumb'; d.dataset.p = String(n); d.tabIndex = 0;
    d.innerHTML = '<canvas></canvas><span class="pt-n">' + n + '</span><span class="pt-ck">\u2713</span>';
    list.appendChild(d);
  }
  if(pdfThumbObserver) pdfThumbObserver.disconnect();
  pdfThumbObserver = new IntersectionObserver(entries => {
    for(const en of entries) if(en.isIntersecting){ pdfThumbObserver.unobserve(en.target); pdfThumbQueue.push(en.target); }
    pdfThumbPump(tok);
  }, { root: list, rootMargin: '400px' });
  list.querySelectorAll('.pthumb').forEach(t => pdfThumbObserver.observe(t));
  pdfMarkThumbCurrent(); pdfUpdateSelUI();
}
async function pdfThumbPump(tok){
  if(pdfThumbRunning) return;
  pdfThumbRunning = true;
  try{
    while(pdfThumbQueue.length){
      const el = pdfThumbQueue.shift();
      if(tok !== pdfThumbToken || !el.isConnected || !curPdfDoc) continue;
      try{
        const page = await curPdfDoc.getPage(Number(el.dataset.p));
        if(tok !== pdfThumbToken) continue;
        const b = page.getViewport({ scale: 1 }), vp = page.getViewport({ scale: 110 / b.width });
        const dpr = Math.min(window.devicePixelRatio || 1, 2), c = el.querySelector('canvas');
        c.width = Math.floor(vp.width * dpr); c.height = Math.floor(vp.height * dpr);
        c.style.width = vp.width + 'px'; c.style.height = vp.height + 'px';
        await page.render({ canvasContext: c.getContext('2d'), viewport: vp, transform: dpr !== 1 ? [dpr, 0, 0, dpr, 0, 0] : undefined }).promise;
      }catch(e){ /* a thumbnail that fails stays blank */ }
    }
  } finally { pdfThumbRunning = false; }
}
function pdfMarkThumbCurrent(scroll){
  const list = document.getElementById('pdfThumbList'); if(!list) return;
  const inView = new Set(pdfPagesInView(curPdfPage));
  list.querySelectorAll('.pthumb').forEach(t => t.classList.toggle('cur', inView.has(Number(t.dataset.p))));
  if(scroll || pdfThumbsOpen){ const c = list.querySelector('.pthumb.cur'); if(c && c.scrollIntoView) c.scrollIntoView({ block: 'nearest' }); }
}
function pdfUpdateSelUI(){
  const list = document.getElementById('pdfThumbList'); if(!list) return;
  list.querySelectorAll('.pthumb').forEach(t => t.classList.toggle('sel', pdfSel.has(Number(t.dataset.p))));
  const info = document.getElementById('pdfSelInfo');
  if(info) info.textContent = pdfSel.size ? pdfSel.size + ' selected' : 'Tap a page to select it';
  const sb = document.getElementById('pdfSelModeBtn'); if(sb) sb.classList.toggle('on', pdfSelectMode);
}
function togglePdfSelectMode(){ pdfSelectMode = !pdfSelectMode; pdfUpdateSelUI(); }
function pdfThumbClick(e){
  if(Date.now() - pdfDragEndedAt < 400) return;
  const t = e.target.closest('.pthumb'); if(!t) return;
  const p = Number(t.dataset.p);
  if(e.shiftKey && pdfSelAnchor){
    const a = Math.min(pdfSelAnchor, p), b = Math.max(pdfSelAnchor, p);
    pdfSel = new Set(); for(let i = a; i <= b; i++) pdfSel.add(i);
  } else if(e.ctrlKey || e.metaKey || pdfSelectMode){
    if(pdfSel.has(p)) pdfSel.delete(p); else pdfSel.add(p);
    pdfSelAnchor = p;
  } else {
    pdfSel = new Set([p]); pdfSelAnchor = p; pdfGoto(p);
    if(pdfNarrow()) togglePdfThumbs();
  }
  pdfUpdateSelUI();
}
function pdfWireThumbs(){
  const list = document.getElementById('pdfThumbList'); if(!list) return;
  list.addEventListener('click', pdfThumbClick);
  list.addEventListener('contextmenu', e => {
    const t = e.target.closest('.pthumb'); if(!t) return;
    e.preventDefault();
    const p = Number(t.dataset.p); if(!pdfSel.has(p)){ pdfSel = new Set([p]); pdfSelAnchor = p; pdfUpdateSelUI(); }
    openPdfCtx(e.clientX, e.clientY);
  });
  list.addEventListener('pointerdown', pdfThumbDown);
  list.addEventListener('pointermove', pdfThumbMove);
  list.addEventListener('pointerup', pdfThumbUp);
  list.addEventListener('pointercancel', pdfThumbCancel);
  list.addEventListener('touchmove', e => { if(pdfDrag && pdfDrag.active && e.cancelable) e.preventDefault(); }, { passive: false });
}
// Reordering: drag a thumbnail (mouse: just drag; touch: press and hold ~0.35 s, then drag). A dragged page that
// is part of the selection moves the whole selection. "Move earlier / later" in the page menu does the same
// without dragging.
function pdfThumbDown(e){
  const t = e.target.closest('.pthumb');
  if(!t || pdfBusy || (e.pointerType === 'mouse' && e.button !== 0)) return;
  pdfDrag = { p: Number(t.dataset.p), x: e.clientX, y: e.clientY, id: e.pointerId, touch: e.pointerType !== 'mouse', active: false, timer: null, over: 0, after: false };
  if(pdfDrag.touch) pdfDrag.timer = setTimeout(pdfDragBegin, 350);
}
function pdfDragBegin(){
  const d = pdfDrag, list = document.getElementById('pdfThumbList'); if(!d || d.active || !list) return;
  d.active = true;
  try{ list.setPointerCapture(d.id); }catch(_){}
  if(!pdfSel.has(d.p)){ pdfSel = new Set([d.p]); pdfSelAnchor = d.p; pdfUpdateSelUI(); }
  list.classList.add('dragging');
  const ind = document.createElement('div'); ind.className = 'pdrop'; ind.style.display = 'none'; list.appendChild(ind); d.ind = ind;
}
function pdfThumbMove(e){
  const d = pdfDrag; if(!d || e.pointerId !== d.id) return;
  const dist = Math.hypot(e.clientX - d.x, e.clientY - d.y);
  if(!d.active){
    if(d.touch){ if(dist > 10){ clearTimeout(d.timer); pdfDrag = null; } }
    else if(dist > 6) pdfDragBegin();
    if(!d.active) return;
  }
  e.preventDefault();
  const list = document.getElementById('pdfThumbList'), lr = list.getBoundingClientRect();
  if(e.clientY < lr.top + 36) list.scrollTop -= 14; else if(e.clientY > lr.bottom - 36) list.scrollTop += 14;
  const t = document.elementFromPoint(e.clientX, e.clientY), th = t && t.closest && t.closest('.pthumb');
  if(!th) return;
  const r = th.getBoundingClientRect(), thumbs = list.querySelectorAll('.pthumb');
  const grid = thumbs.length > 1 && thumbs[0].offsetTop === thumbs[1].offsetTop;
  d.over = Number(th.dataset.p); d.after = grid ? e.clientX > r.left + r.width / 2 : e.clientY > r.top + r.height / 2;
  const s = d.ind.style; s.display = 'block';
  if(grid){ s.left = (th.offsetLeft + (d.after ? th.offsetWidth : 0) - 2) + 'px'; s.top = th.offsetTop + 'px'; s.width = '4px'; s.height = th.offsetHeight + 'px'; }
  else { s.left = th.offsetLeft + 'px'; s.top = (th.offsetTop + (d.after ? th.offsetHeight : 0) - 2) + 'px'; s.width = th.offsetWidth + 'px'; s.height = '4px'; }
}
function pdfThumbCancel(){
  const d = pdfDrag; if(!d) return;
  clearTimeout(d.timer);
  const list = document.getElementById('pdfThumbList'); if(list){ list.classList.remove('dragging'); }
  if(d.ind) d.ind.remove();
  pdfDrag = null;
}
function pdfThumbUp(e){
  const d = pdfDrag; if(!d || e.pointerId !== d.id) return;
  clearTimeout(d.timer);
  if(!d.active){ pdfDrag = null; return; }
  pdfDragEndedAt = Date.now();
  const over = d.over, after = d.after, grabbed = d.p;
  pdfThumbCancel();
  if(!over) return;
  const N = curPdfNumPages, moved = pdfSel.has(grabbed) ? [...pdfSel].sort((a, b) => a - b) : [grabbed], set = new Set(moved);
  const rest = []; for(let n = 1; n <= N; n++) if(!set.has(n)) rest.push(n);
  const idx = set.has(over) ? rest.filter(n => n < over).length : rest.indexOf(over) + (after ? 1 : 0);
  const order = [...rest.slice(0, idx), ...moved, ...rest.slice(idx)];
  if(order.every((n, i) => n === i + 1)) return;
  const newSel = new Set(); order.forEach((n, k) => { if(set.has(n)) newSel.add(k + 1); });
  pdfRunOp((PL, base) => pdfBuildFromPlan(PL, base, order.map(n => ({ d: 'cur', i: n - 1, r: 0 })))).then(ok => {
    if(ok){ pdfSel = newSel; pdfUpdateSelUI(); renderPdfPage(Math.min(...newSel)); }
  });
}

// ---- right-click / "more" menu for pages ----
function openPdfCtx(x, y){
  closePdfCtx();
  const n = pdfSelPages().length, one = n === 1, b = (label, act) => `<button type="button" data-on-click="pdfPageAction" data-arg-click="${act}">${label}</button>`;
  const el = document.createElement('div'); el.className = 'pdfctx';
  el.innerHTML = b('Insert pages\u2026', 'insert') + b('Insert blank page', 'blank') + b(one ? 'Extract page\u2026' : 'Extract pages\u2026', 'extract')
    + b(one ? 'Replace page\u2026' : 'Replace pages\u2026', 'replace') + b(one ? 'Delete page' : 'Delete pages', 'delete') + '<hr>'
    + b('Rotate left', 'rotL') + b('Rotate right', 'rotR') + '<hr>' + b('Move earlier', 'earlier') + b('Move later', 'later') + '<hr>' + b('Select all pages', 'selectAll');
  document.body.appendChild(el);
  el.style.left = Math.max(6, Math.min(x, window.innerWidth - el.offsetWidth - 6)) + 'px';
  el.style.top = Math.max(6, Math.min(y, window.innerHeight - el.offsetHeight - 6)) + 'px';
  pdfCtxEl = el;
  setTimeout(() => document.addEventListener('pointerdown', pdfCtxOutside, true), 0);
}
function pdfCtxOutside(e){ if(pdfCtxEl && !pdfCtxEl.contains(e.target)) closePdfCtx(); }
function closePdfCtx(){
  if(pdfCtxEl){ pdfCtxEl.remove(); pdfCtxEl = null; }
  document.removeEventListener('pointerdown', pdfCtxOutside, true);
}
function openPdfMenu(btn){ const r = btn.getBoundingClientRect(); openPdfCtx(r.left, r.bottom + 4); }

// ---- keyboard + selection plumbing ----
document.addEventListener('keydown', e => {
  const rd = document.getElementById('reader');
  if(!pdfPdfActive() || !rd || !rd.classList.contains('open')) return;
  const tag = e.target && e.target.tagName, inField = tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT' || (e.target && e.target.isContentEditable);
  const mod = e.ctrlKey || e.metaKey, k = (e.key || '').toLowerCase();
  if(mod && k === 'f'){ e.preventDefault(); togglePdfFind(true); return; }
  if(inField) return;
  if(mod && k === 'z'){ e.preventDefault(); if(e.shiftKey) pdfEditRedo(); else pdfEditUndo(); return; }
  if(mod && k === 'y'){ e.preventDefault(); pdfEditRedo(); return; }
  if(mod && k === 's'){ e.preventDefault(); pdfEditSave(); return; }
  if((e.key === 'Delete' || e.key === 'Backspace') && pdfSelItem && pdfEd && (pdfTool === 'text' || pdfTool === 'image')){
    const sel = pdfSelItem, list = (pdfEd.cur.pend[sel.p - 1]) || [];
    if(list.includes(sel.item)){ e.preventDefault(); pdfSelItem = null; pdfPendSet(sel.p - 1, list.filter(x => x !== sel.item)); return; }
  }
  if((e.key === 'Delete' || e.key === 'Backspace') && pdfThumbsOpen && pdfSel.size && e.target.closest && e.target.closest('#pdfThumbs')){ e.preventDefault(); pdfPageAction('delete'); return; }
  if(mod || e.altKey) return;
  if(e.key === 'PageDown'){ e.preventDefault(); pdfNextPage(); }
  else if(e.key === 'PageUp'){ e.preventDefault(); pdfPrevPage(); }
  else if((e.key === 'ArrowRight' || e.key === 'ArrowLeft') && (pdfZoomMode === 'width' || pdfZoomMode === 'page') && !pdfSearch.open){ e.preventDefault(); if(e.key === 'ArrowRight') pdfNextPage(); else pdfPrevPage(); }
});
document.addEventListener('pointerup', e => {
  if(pdfTool !== 'highlight' || !pdfPdfActive() || e.pointerType !== 'mouse') return;
  setTimeout(pdfApplySelectionHighlight, 0);
});
document.addEventListener('selectionchange', () => {
  if(pdfTool !== 'highlight' || !pdfPdfActive()) return;
  clearTimeout(pdfSelTimer);
  pdfSelTimer = setTimeout(() => { const b = document.getElementById('pdfHlApply'); if(b) b.style.display = pdfSelectionInText() ? '' : 'none'; }, 120);
});

async function saveProgress(p){
  if(!curId) return;
  try{ await putMetaOnly(curId, { progress: p }); }
  catch(err){ /* autosave — fail silently */ }
}

// Reading position around an edit (v1.67.0). The reading view is hidden while the editor is open, which
// throws its scroll position away, so Save used to land at the top. startEditNote remembers where the
// reading view was; Save returns to the paragraph the person was working on (the caret if it is on
// screen in the editor, otherwise the middle of what the editor shows); Cancel / no change returns to
// where the reading view was. Paragraph numbers are the same blank-line blocks the reader draws.
let editEnterScroll = 0;
function editReturnSpot(){
  const ta = document.getElementById('mdEditArea');
  if(!ta) return { scrollTop: editEnterScroll };
  if(editBaselineValue !== null && ta.value === editBaselineValue) return { scrollTop: editEnterScroll };
  const ranges = blockOffsets(ta.value);
  let pos = ta.selectionStart;
  try{
    const c = caretPixelPosition(ta, pos);
    const visible = c.top >= ta.scrollTop - c.lineHeight && c.top <= ta.scrollTop + ta.clientHeight;
    if(!visible) pos = Math.round(((ta.scrollTop + ta.clientHeight / 2) / Math.max(ta.scrollHeight, 1)) * ta.value.length);
  }catch(e){}
  let idx = ranges.findIndex(r => pos <= r[1]);
  if(idx < 0) idx = ranges.length - 1;
  return { idx };
}
function restoreReadingSpot(spot){
  const rc = document.getElementById('rcontent');
  if(!rc || !spot) return;
  if(spot.idx != null){
    const mdv = document.getElementById('mdView');
    // v1.90.1: a paragraph number can have no block of its own — blank lines INSIDE a ``` code block count as
    // paragraphs in the editor but the reader draws the whole fence as one block. A caret in such a spot used to
    // fall through to the LAST block (Save "jumped to the bottom"). Now: the nearest block at or before it
    // (the code block itself), else the first one after it; the last block only if the note got shorter.
    const all = Array.from(mdv.querySelectorAll('.mdblock'));
    let el = null, best = -1, next = null, nextIdx = Infinity;
    for(const b of all){
      const n = Number(b.dataset.idx);
      if(!Number.isFinite(n)) continue;
      if(n <= spot.idx && n > best){ best = n; el = b; }
      else if(n > spot.idx && n < nextIdx){ nextIdx = n; next = b; }
    }
    if(!el) el = next || all[all.length - 1] || null;
    if(el && typeof el.scrollIntoView === 'function'){
      try{ revealBlock(el); }catch(e){}
      el.scrollIntoView({ block: el.offsetHeight > rc.clientHeight ? 'start' : 'center' });
      return;
    }
  }
  rc.scrollTop = spot.scrollTop || 0;
}
// v1.70.1: show the editor in place of the reading view / put the reading view back, WITHOUT ending the edit
// session (the textarea keeps its text and undo history while another tab is being read).
function enterEditorUI(){
  document.getElementById('mdView').style.display = 'none';
  document.getElementById('mdEditWrap').style.display = 'flex';
  refreshTabDots();   // tabs stay usable while editing (they used to be greyed out and refused)
  if(helpDockWanted) openHelpDock(); else syncHelpToggleBtn();
  document.getElementById('bmBtn').style.display = 'none';
  document.getElementById('outlineBtn').style.display = 'none';
  applyOutlineDock(); // the editor has no outline column
  document.getElementById('editNoteBtn').classList.add('active');
  document.getElementById('mdEditArea').focus();
}
function exitEditorUI(){
  closeWikiAutocomplete();
  document.getElementById('mdEditWrap').style.display = 'none';
  document.getElementById('mdView').style.display = 'block';
  document.getElementById('bmBtn').style.display = 'flex';
  document.getElementById('editNoteBtn').classList.remove('active');
  findRefresh();
}
function startEditNote(){
  if(editSession){
    // v1.70.1: already editing. In the editor: nothing to do. Another tab is showing in reading view
    // (pencil / paragraph tap there): the editor moves to that tab, the old tab keeps its unsaved text.
    if(curTabIdx !== editorTabIdx) moveEditorTo(curTabIdx);
    else if(!noteEditActive()) switchTabWhileEditing(editorTabIdx);
    return;
  }
  { const rc = document.getElementById('rcontent'); editEnterScroll = rc ? rc.scrollTop : 0; }
  // If an unsaved draft exists for this note, editing RESUMES it rather than
  // starting over from the saved text — otherwise the first autosave tick
  // would overwrite the draft the user never got back.
  // v1.70.0: a draft can cover several tabs. The tab on screen opens with its own draft text (if it has
  // one); the drafts of the other tabs wait in `tabEdits` until you switch to them.
  resetTabEdits();
  tabBackFromSwitch = false;
  if(curDraft && curTabs){
    if(curDraft.text !== (curTabs[curDraft.tab] || {}).text) tabEdits.set(curDraft.tab, curDraft.text);
    Object.keys(curDraft.edits || {}).forEach(k=>{ tabEdits.set(Number(k), curDraft.edits[k]); });
  } else if(curDraft){
    tabEdits.set(curTabIdx, curDraft.text);
  }
  editResumedDraft = false;
  const draftBanner = document.getElementById('draftBanner');
  if(draftBanner) draftBanner.style.display = 'none'; // the editor's own notice takes over while editing
  if(tabEdits.has(curTabIdx)){
    document.getElementById('mdEditArea').value = collapseImagesForEdit(tabEdits.get(curTabIdx));
    tabEdits.delete(curTabIdx);
    editResumedDraft = true;
    editBaselineValue = null;
  } else {
    document.getElementById('mdEditArea').value = collapseImagesForEdit(curNoteRaw);
    editBaselineValue = document.getElementById('mdEditArea').value;
  }
  editSession = true; editorTabIdx = curTabIdx;
  enterEditorUI();
  resetUndoHistory();
  draftLastValue = document.getElementById('mdEditArea').value;
  tabEditsSavedRev = tabEditsRev;   // opening the editor is not a change: no draft write until something changes
  startDraftTimer();
  updateDraftNotice();
  findRefresh(); // switch an open find bar over to editor mode
}
// ---- Undo/Redo for the note editor textarea ----
// Assigning straight to ta.value (every toolbar button and autocomplete
// insert above does this) silently wipes the browser's own native undo
// stack, so Ctrl+Z stopped doing anything useful the moment any of those
// touched the textarea. This is a small undo/redo stack of our own instead:
// a snapshot is pushed before every programmatic edit (one snapshot = one
// undo step, so a toolbar action reverses in a single Undo), and plain
// typing is grouped into a step per pause rather than per keystroke, the
// same granularity most text editors use.
let undoStack = [];
let redoStack = [];
let undoTypingTimer = null;
const UNDO_TYPING_PAUSE_MS = 500;
const UNDO_MAX_STEPS = 100;
function undoSnapshotNow(){
  const ta = document.getElementById('mdEditArea');
  return { value: ta.value, start: ta.selectionStart, end: ta.selectionEnd };
}
function resetUndoHistory(){
  clearTimeout(undoTypingTimer);
  undoStack = [undoSnapshotNow()];
  redoStack = [];
  updateUndoRedoButtons();
}
function updateUndoRedoButtons(){
  const undoBtn = document.getElementById('undoBtn');
  const redoBtn = document.getElementById('redoBtn');
  // Undo is available when there's an earlier snapshot, OR when the text has
  // moved on from the newest snapshot (a programmatic edit — Replace, Bold,
  // etc. — that hasn't been snapshotted yet: undoEdit() snapshots it on
  // demand). Counting only undoStack.length left the button greyed out after
  // a first-ever Replace All, so it couldn't be tapped even though Ctrl+Z worked.
  const ta = document.getElementById('mdEditArea');
  const top = undoStack[undoStack.length - 1];
  const unsnapshotted = !!(ta && top && top.value !== ta.value);
  if(undoBtn) undoBtn.disabled = undoStack.length < 2 && !unsnapshotted;
  if(redoBtn) redoBtn.disabled = redoStack.length === 0;
}
// Call before any programmatic change to ta.value (toolbar buttons, link/
// image/wiki-link inserts) so that change becomes its own undo step.
function pushUndoBeforeEdit(){
  clearTimeout(undoTypingTimer);
  const ta = document.getElementById('mdEditArea');
  const top = undoStack[undoStack.length - 1];
  if(!top || top.value !== ta.value){
    undoStack.push(undoSnapshotNow());
    if(undoStack.length > UNDO_MAX_STEPS) undoStack.shift();
  }
  redoStack = [];
  updateUndoRedoButtons();
  // The caller changes ta.value right after this returns, so refresh once
  // more after that edit lands — otherwise the button state is computed
  // against the pre-edit text.
  setTimeout(updateUndoRedoButtons, 0);
}
// Called on every keystroke from onNoteEditInput; only actually snapshots
// after a pause in typing, so a burst of keystrokes undoes as one step.
function noteTypingForUndo(){
  redoStack = [];
  clearTimeout(undoTypingTimer);
  undoTypingTimer = setTimeout(()=>{
    const ta = document.getElementById('mdEditArea');
    const top = undoStack[undoStack.length - 1];
    if(!top || top.value !== ta.value){
      undoStack.push(undoSnapshotNow());
      if(undoStack.length > UNDO_MAX_STEPS) undoStack.shift();
    }
    updateUndoRedoButtons();
  }, UNDO_TYPING_PAUSE_MS);
}
function applyUndoSnapshot(s){
  const ta = document.getElementById('mdEditArea');
  ta.value = s.value;
  ta.focus();
  ta.setSelectionRange(s.start, s.end);
}
function undoEdit(){
  clearTimeout(undoTypingTimer);
  const ta = document.getElementById('mdEditArea');
  if(!ta || ta.closest('#mdEditWrap').style.display === 'none') return;
  // Flush whatever's been typed since the last snapshot so Undo steps back
  // from right now, not from wherever the debounce last landed.
  const top = undoStack[undoStack.length - 1];
  if(!top || top.value !== ta.value) undoStack.push(undoSnapshotNow());
  if(undoStack.length < 2) return; // nothing earlier to go back to
  redoStack.push(undoStack.pop());
  applyUndoSnapshot(undoStack[undoStack.length - 1]);
  updateUndoRedoButtons();
}
function redoEdit(){
  clearTimeout(undoTypingTimer);
  if(!redoStack.length) return;
  const s = redoStack.pop();
  undoStack.push(s);
  applyUndoSnapshot(s);
  updateUndoRedoButtons();
}
// Same block split renderMarkdown uses (blank-line separated), but returns
// each block's [start,end] character offset instead of its text — lets
// editParagraphAt find exactly where a tapped paragraph starts in the
// textarea without disturbing anything renderMarkdown itself does.
function blockOffsets(text){
  const offsets = [];
  let start = 0;
  const re = /\n{2,}/g;
  let m;
  while((m = re.exec(text))){
    offsets.push([start, m.index]);
    start = m.index + m[0].length;
  }
  offsets.push([start, text.length]);
  return offsets;
}
// Jumps straight into the existing source editor with the cursor placed at
// paragraph `idx`, instead of only landing at the top via the pencil
// button. Offsets are computed against the COLLAPSED text (same
// collapseImagesForEdit output startEditNote puts in the textarea) since
// that's what's actually on screen — collapsing an image link to `img:N`
// only shortens it in place, so block boundaries still line up 1:1 with
// curNoteRaw's.
function editParagraphAt(idx){
  if(curNoteRaw == null) return;
  // v1.83.0: reading another tab while an edit is open: a tap on text moves the editor to that tab (the tab you
  // leave keeps its unsaved text), so you can edit anywhere without saving first.
  startEditNote();
  // Resuming a draft: paragraph numbers refer to the SAVED text, so they don't
  // line up with the draft — leave the caret alone rather than land on the
  // wrong paragraph.
  if(editResumedDraft) return;
  const ta = document.getElementById('mdEditArea');
  const range = blockOffsets(ta.value)[idx];
  if(!range) return;
  const pos = range[0];
  // Rough proportional nudge so a long note doesn't leave the caret way off
  // screen before the browser's own focus/selection scrolling takes over —
  // measuring the exact wrapped-line position isn't worth the complexity
  // here.
  if(ta.scrollHeight > ta.clientHeight){
    ta.scrollTop = Math.max(0, (pos / ta.value.length) * ta.scrollHeight - ta.clientHeight / 3);
  }
  ta.setSelectionRange(pos, pos);
}
// Lets a tap on a paragraph in reading view jump straight into edit mode at
// that paragraph. Skips taps on anything with its own tap behavior (a link,
// a button, a checkbox, an audio/note-link widget) so those keep working
// exactly as before.
// `summary` = the title row of a foldable callout: tapping it must fold/unfold, not open the editor.
const PARAGRAPH_TAP_EXCLUDE = 'button, a, input, summary, td, th, img.md-img, .md-audio-inline, .md-note-link';
let paragraphLongPressFired = false;
function wireParagraphEdit(container){
  container.querySelectorAll('.mdblock').forEach(el=>{
    el.onclick = (e)=>{
      if(paragraphLongPressFired){ paragraphLongPressFired = false; return; }
      if(e.target.closest(PARAGRAPH_TAP_EXCLUDE)) return;
      // A mouse drag that selects text still fires a click on mouseup (as
      // long as it started/ended on the same element), so without this
      // check every text selection would get yanked straight into edit
      // mode instead of leaving you free to copy. Only treat this as a
      // genuine tap when there's no active (non-empty) selection.
      const sel = window.getSelection();
      if(sel && sel.toString().length > 0) return;
      editParagraphAt(Number(el.dataset.idx));
    };
  });
  wireParagraphLongPress(container);
}
// Touch fallback for the tap-to-edit gesture above: there's no hover state
// on touch to hint a paragraph is tappable before you tap it, so a
// long-press instead pops up an explicit "Edit this paragraph" menu at the
// touch point. Same destination (editParagraphAt) — just discoverable
// without a mouse.
function wireParagraphLongPress(container){
  container.querySelectorAll('.mdblock').forEach(el=>{
    let timer = null, startX = 0, startY = 0, moved = false;
    el.addEventListener('touchstart', (e)=>{
      if(e.target.closest(PARAGRAPH_TAP_EXCLUDE)) return;
      moved = false;
      const t = e.touches[0];
      startX = t.clientX; startY = t.clientY;
      const idx = Number(el.dataset.idx);
      clearTimeout(timer);
      timer = setTimeout(()=>{
        if(moved) return;
        // A long-press is also how touch devices start a native text
        // selection, so if one has already kicked in by the time our timer
        // fires, defer to it instead of popping the edit menu on top of the
        // selection handles.
        const sel = window.getSelection();
        if(sel && sel.toString().length > 0) return;
        paragraphLongPressFired = true;
        setTimeout(()=>{ paragraphLongPressFired = false; }, 800); // fail-safe in case no click follows to reset this
        showParagraphMenu(idx, t.clientX, t.clientY);
      }, 550);
    }, {passive:true});
    el.addEventListener('touchmove', (e)=>{
      const t = e.touches[0];
      if(Math.abs(t.clientX-startX) > 10 || Math.abs(t.clientY-startY) > 10){
        moved = true;
        clearTimeout(timer);
      }
    }, {passive:true});
    el.addEventListener('touchend', ()=>clearTimeout(timer));
    el.addEventListener('touchcancel', ()=>clearTimeout(timer));
  });
}
let paragraphMenuEl = null;
function closeParagraphMenu(){
  if(paragraphMenuEl){ paragraphMenuEl.remove(); paragraphMenuEl = null; }
  document.removeEventListener('touchstart', closeParagraphMenuOnOutside, true);
  document.removeEventListener('click', closeParagraphMenuOnOutside, true);
}
function closeParagraphMenuOnOutside(e){
  if(paragraphMenuEl && !paragraphMenuEl.contains(e.target)) closeParagraphMenu();
}
function showParagraphMenu(idx, x, y){
  closeParagraphMenu();
  const menu = document.createElement('div');
  menu.className = 'para-menu';
  menu.innerHTML = `<button type="button" class="para-menu-btn">Edit this paragraph</button>`;
  document.body.appendChild(menu);
  const rect = menu.getBoundingClientRect();
  const left = Math.min(Math.max(8, x - rect.width / 2), window.innerWidth - rect.width - 8);
  let top = y - rect.height - 14;
  if(top < 8) top = y + 14;
  menu.style.left = left + 'px';
  menu.style.top = top + 'px';
  menu.querySelector('.para-menu-btn').onclick = (e)=>{
    e.stopPropagation();
    closeParagraphMenu();
    editParagraphAt(idx);
  };
  paragraphMenuEl = menu;
  setTimeout(()=>{
    document.addEventListener('touchstart', closeParagraphMenuOnOutside, true);
    document.addEventListener('click', closeParagraphMenuOnOutside, true);
  }, 0);
}
// ---- Draft autosave (v1.31.0) ----
// While the editor is open, the text is written to a draft every few seconds
// (only when it has changed), and immediately when the reader is closed, the
// page is hidden, or another item is opened. Same "fail silently" stance as
// reading-progress autosave — it fires too often to interrupt with an alert.
const DRAFT_INTERVAL_MS = 3000;
let curDraft = null;          // {text, savedAt} loaded when this note was opened, or null
let draftTimer = null;
let draftLastValue = null;    // textarea value as of the last draft write (or edit start)
let editResumedDraft = false; // this edit session began from a draft, not from the saved text
let editBaselineValue = null; // textarea value at edit start when NOT resuming; null when resuming
// v1.70.0: unsaved text of the tabs you switched away from while editing: {tabIndex -> full text with real
// image data}. The tab shown in the editor is NOT in here (its text is the textarea). Tabs can't be added,
// moved, renamed or deleted while any of this exists, so the indexes stay valid.
let tabEdits = new Map();
// v1.70.1: the editor shows ONE tab at a time (editorTabIdx); tabs that are not being edited are shown in reading
// view while the edit session stays open (editSession). v1.70.2: SEVERAL tabs can be in edit mode at once: the one
// in the textarea is editorTabIdx, the others wait in `tabEdits` (even with no changes yet). Clicking a tab that
// is in edit mode shows its editor; clicking one that is not shows reading view; the pencil puts it in edit mode.
let editSession = false, editorTabIdx = 0;
let tabEditsRev = 0, tabEditsSavedRev = 0;   // bumped on every change, so the draft is rewritten even if the textarea itself didn't change
let tabBackFromSwitch = false;               // the notice should say "edits are back" (came from a tab switch), not quote the saved draft's time
let mdViewStale = false;                     // the reading view still shows a different tab than the one now active
function resetTabEdits(){ tabEdits = new Map(); tabEditsRev++; mdViewStale = false; }
function tabEditsObject(){   // only the tabs whose text really differs from what is saved
  const o = {}; tabEdits.forEach((t, i)=>{ if(curTabs && curTabs[i] && t !== curTabs[i].text) o[i] = t; }); return o;
}
function noteEditActive(){
  const w = document.getElementById('mdEditWrap');
  return !!w && w.style.display === 'flex';
}
function startDraftTimer(){
  stopDraftTimer();
  draftTimer = setInterval(draftTick, DRAFT_INTERVAL_MS);
}
function stopDraftTimer(){
  if(draftTimer){ clearInterval(draftTimer); draftTimer = null; }
}
function draftTick(){ flushDraftNow(); }
function flushDraftNow(){
  if(!curId || curType !== 'markdown' || !editSession) return;
  const ta = document.getElementById('mdEditArea');
  if(!ta || (ta.value === draftLastValue && tabEditsRev === tabEditsSavedRev)) return;
  draftLastValue = ta.value;
  tabEditsSavedRev = tabEditsRev;
  putDraft(curId, expandImagesForSave(ta.value), editorTabIdx, tabEditsObject()).catch(()=>{}); // fail silently, see above
}
document.addEventListener('visibilitychange', ()=>{ if(document.hidden) flushDraftNow(); });
window.addEventListener('pagehide', flushDraftNow);
// A draft only counts if it differs from what's saved — one identical to the
// saved text (typed something, then typed it back) is just cleaned up.
async function loadDraftFor(id, savedText){
  const d = await getDraft(id);
  if(!d) return null;
  if(d.win && d.win !== WIN_ID && peerAlive(d.win)) return null;   // v1.84.0: being edited right now in another window
  const t = (curTabs && Number.isInteger(d.tab) && curTabs[d.tab]) ? d.tab : curTabIdx;
  const saved = curTabs ? curTabs[t].text : savedText;
  // v1.70.0: keep only edits for tabs that still exist and really differ from what is saved
  const edits = {};
  if(curTabs && d.edits && typeof d.edits === 'object'){
    Object.keys(d.edits).forEach(k=>{
      const i = Number(k);
      if(Number.isInteger(i) && i !== t && curTabs[i] && typeof d.edits[k] === 'string' && d.edits[k] !== curTabs[i].text) edits[i] = d.edits[k];
    });
  }
  if(d.text === saved && !Object.keys(edits).length){ clearDraft(id).catch(()=>{}); return null; }
  d.tab = t;
  if(Object.keys(edits).length) d.edits = edits; else delete d.edits;
  return d;
}
function fmtDraftTime(ts){
  return new Date(ts).toLocaleString(undefined, { month:'short', day:'numeric', hour:'numeric', minute:'2-digit' });
}
function renderDraftBanner(){
  const old = document.getElementById('draftBanner');
  if(old) old.remove();
  refreshTabDots();
  const view = document.getElementById('mdView');
  if(!curDraft || !view) return;
  const b = document.createElement('div');
  b.id = 'draftBanner';
  b.className = 'draft-banner';
  const names = draftTabNames();
  b.innerHTML = `<span>Unsaved draft${names ? ' in ' + escapeHtml(names) : ''} from ${escapeHtml(fmtDraftTime(curDraft.savedAt))} — your last edits weren't saved.</span>`
    + `<button type="button" data-on-click="continueDraftEdit">Continue editing</button>`
    + `<button type="button" data-on-click="discardDraft">Discard</button>`;
  view.parentNode.insertBefore(b, view);
}
// "Continue editing" on the draft banner: open the editor on the tab the draft was made in.
function continueDraftEdit(){
  if(curDraft && curTabs && curTabs[curDraft.tab] && curDraft.tab !== curTabIdx){
    dropTableUndo();
    curTabIdx = curDraft.tab; curNoteRaw = curTabs[curTabIdx].text;
    mdViewStale = true;
    renderNoteTabs();
    putMetaOnly(curId, { activeTab: curTabIdx }).catch(()=>{});
  }
  startEditNote();
}
// Names of the tabs a saved draft touches (only when the note has several tabs): "Tab 2" or "Tab 2, Notes"
function draftTabNames(){
  if(!curDraft || !curTabs || curTabs.length < 2) return '';
  const idx = [];
  if(curDraft.text !== (curTabs[curDraft.tab] || {}).text) idx.push(curDraft.tab);
  Object.keys(curDraft.edits || {}).forEach(k=>idx.push(Number(k)));
  return idx.sort((a, b)=>a - b).map(i=>'\u201c' + (curTabs[i] ? curTabs[i].name : '?') + '\u201d').join(', ');
}
async function discardDraft(){
  if(!confirm("Discard this unsaved draft? This can't be undone.")) return;
  const id = curId;
  curDraft = null;
  renderDraftBanner();
  if(id) clearDraft(id).catch(()=>{});
}
function updateDraftNotice(){
  const box = document.getElementById('draftNotice');
  if(!box) return;
  box.style.display = editResumedDraft ? 'flex' : 'none';
  if(editResumedDraft){
    document.getElementById('draftNoticeText').textContent = curDraft && !tabBackFromSwitch
      ? 'Resumed your unsaved draft from ' + fmtDraftTime(curDraft.savedAt) + '.'
      : 'Your unsaved edits to this tab are back.';
  }
}
// Not undoable on purpose: collapseImagesForEdit renumbers the picture
// placeholders (img:1, img:2…) for whichever text it's given, so undoing back
// across a revert would restore text whose numbers no longer match the
// picture list — and Save would then attach the wrong pictures.
function revertToSaved(){
  if(!confirm('Replace the text in the editor with the last saved version? Your unsaved draft will be lost.')) return;
  const ta = document.getElementById('mdEditArea');
  ta.value = collapseImagesForEdit(curNoteRaw);
  editResumedDraft = false;
  editBaselineValue = ta.value;
  resetUndoHistory();
  updateDraftNotice();
  findRefresh();
}
// The Cancel button: asks first if that would throw work away, then discards
// the draft too. (Closing the reader instead keeps the draft — see
// closeReader — that's the accidental-back case this whole feature is for.)
function cancelEditNote(){
  const ta = document.getElementById('mdEditArea');
  const nTabs = dirtyTabSet().size;
  const dirty = nTabs > 0 || editResumedDraft || (ta && editBaselineValue !== null && ta.value !== editBaselineValue);
  if(dirty && !confirm(nTabs > 1 ? 'Discard your unsaved changes in ' + nTabs + ' tabs of this note?' : 'Discard your unsaved changes to this note?')) return;
  stopDraftTimer();
  const id = curId;
  curDraft = null;
  renderDraftBanner();
  if(id) clearDraft(id).catch(()=>{});
  const stale = mdViewStale;
  resetTabEdits();
  leaveEditMode();
  if(stale){ rerenderNoteView().then(()=>{ const rc = document.getElementById('rcontent'); if(rc) rc.scrollTop = 0; }).catch(()=>{}); }
  else restoreReadingSpot({ scrollTop: editEnterScroll });
}
function leaveEditMode(){
  editSession = false;
  stopDraftTimer();
  editResumedDraft = false;
  updateDraftNotice();
  closeWikiAutocomplete();
  document.getElementById('mdEditWrap').style.display = 'none';
  document.getElementById('mdView').style.display = 'block';
  tabBackFromSwitch = false;
  refreshTabDots();
  document.getElementById('bmBtn').style.display = 'flex';
  document.getElementById('editNoteBtn').classList.remove('active');
  updateOutlineUI(buildOutline(document.getElementById('mdView')));
  findRefresh(); // back to reading view: re-highlight against the (possibly just re-rendered) text
}
async function saveEditNote(){
  if(!curId) return;
  stopDraftTimer(); // no new draft write may start once Save has (an in-flight one finishes first — see serialized())
  if(editSession && curTabIdx !== editorTabIdx){ curTabIdx = editorTabIdx; curNoteRaw = curTabs[curTabIdx].text; renderNoteTabs(); }   // saving from another tab's reading view: the text belongs to the editor's tab
  const text = expandImagesForSave(document.getElementById('mdEditArea').value);
  const spot = editReturnSpot();   // before anything is re-rendered
  try{
    // v1.70.0: Save writes every tab you changed, not just the one in the editor
    await putNoteSlice(text, tabEditsObject());
  }catch(err){
    startDraftTimer(); // save failed and the editor stays open — keep protecting the text
    alert(isQuotaError(err) ? "Your device's storage is full, so this couldn't be saved. Your edits are still in the text box — free up space and try Save again." : "Couldn't save this note — please try again.");
    return;
  }
  curNoteRaw = text;
  const mdView = document.getElementById('mdView');
  mdView.innerHTML = renderMarkdown(text, await buildLinkTypeMap());
  wireInlineAudio(mdView);
  wireNoteLinks(mdView);
  wireMissingWikiLinks(mdView);
  wireTagPills(mdView);
  wireTaskCheckboxes(mdView);
  wireParagraphEdit(mdView);
  wireHeadingFold(mdView);
  wireTableEdit(mdView);
  await renderBacklinks(curId, mdView); // link targets may have changed
  const it = await getOne(curId);
  updateBookmarkUI(it.bookmarks || []);
  updateOutlineUI(buildOutline(mdView));
  const savedId = curId;
  curDraft = null;
  resetTabEdits();
  renderDraftBanner();
  clearDraft(savedId).catch(()=>{}); // queued after the content write, so it can't resurrect stale text
  leaveEditMode();
  restoreReadingSpot(spot);
}

// ---- Find / replace inside a note (v1.29.0) ----
// One find bar, two modes, because "the text you see" and "the text you edit"
// are different strings in a markdown note:
//  • Reading view: searches the RENDERED text (what you actually see — a
//    match never lands on hidden syntax like `**` or a URL) and highlights
//    hits with <mark>. Read-only: replacing needs the source text, so the
//    bar offers a "Replace…" button that opens the editor with the same
//    query carried over.
//  • Editing view: searches the textarea's own text, selects each match, and
//    Replace / All rewrite it. Every replace goes through pushUndoBeforeEdit,
//    so Replace All is a single Undo step.
// Session-only state, nothing persisted. Matches spanning two rendered
// elements (e.g. across a bold boundary) aren't found in reading view — a
// known limit of walking text nodes; edit-mode search has no such gap.
let findOpen = false;
let findCase = false;
// Set only by openNoteAtTag(): the query is a #tag and should match that WHOLE
// tag ('#idea' must not light up '#ideas'). Deliberately NOT skipping code:
// the tag index and the renderer can disagree about what counts as code (a
// stray or unbalanced backtick shifts which spans pair up), so a tag the Tags
// page lists may show up in the note only inside a code span — skipping code
// then found nothing and the jump looked broken. Cleared the moment the user
// edits the query, so ordinary find stays a plain substring search.
let findTagExact = false;
let findHits = [];       // reading view: the <mark> elements
let findEditMatches = []; // editing view: start offsets into the textarea
let findIdx = -1;
const FIND_MAX_HITS = 2000;
function findIsEditing(){
  const w = document.getElementById('mdEditWrap');
  return !!w && w.style.display === 'flex';
}
function escapeRegExp(str){ return str.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'); }
function findRegex(q){
  if(findTagExact && /^#[\p{L}\p{N}_-]+$/u.test(q))
    return new RegExp('(?<![\\w/#])' + escapeRegExp(q) + '(?![\\p{L}\\p{N}_-])', findCase ? 'gu' : 'giu');
  return new RegExp(escapeRegExp(q), findCase ? 'g' : 'gi');
}
function toggleFindBar(){ findOpen ? closeFindBar() : openFindBar(); }
function openFindBar(noFocus){
  if(curType !== 'markdown') return;
  findOpen = true;
  document.getElementById('findBar').style.display = 'flex';
  document.getElementById('findBtn').classList.add('active');
  updateFindBarMode();
  const inp = document.getElementById('findInput');
  // Pre-fill from a selection in the editor, if there is one — same habit as
  // every desktop editor's Ctrl+F.
  if(findIsEditing()){
    const ta = document.getElementById('mdEditArea');
    const sel = ta.value.slice(ta.selectionStart, ta.selectionEnd);
    if(sel && sel.length < 100 && !sel.includes('\n')) inp.value = sel;
  }
  if(!noFocus){ inp.focus(); inp.select(); } // a programmatic jump shouldn't raise the phone keyboard
  findRefresh();
}
function closeFindBar(){
  findOpen = false;
  findTagExact = false;
  clearFindMarks();
  findHits = []; findEditMatches = []; findIdx = -1;
  const bar = document.getElementById('findBar');
  if(bar) bar.style.display = 'none';
  const btn = document.getElementById('findBtn');
  if(btn) btn.classList.remove('active');
}
function toggleFindCase(){
  findCase = !findCase;
  const b = document.getElementById('findCaseBtn');
  b.classList.toggle('active', findCase);
  b.setAttribute('aria-pressed', findCase ? 'true' : 'false');
  findRefresh();
}
// Shows the replace row only while editing; in reading view shows the
// "Replace…" shortcut into the editor instead.
function updateFindBarMode(){
  const editing = findIsEditing();
  document.getElementById('replaceRow').style.display = editing ? 'flex' : 'none';
  document.getElementById('findEditHint').style.display = editing ? 'none' : 'flex';
}
function clearFindMarks(){
  const view = document.getElementById('mdView');
  if(!view) return;
  view.querySelectorAll('mark.find-hit').forEach(m=>{
    const parent = m.parentNode;
    parent.replaceChild(document.createTextNode(m.textContent), m);
    parent.normalize();
  });
}
// Ranges of the editor text that must never be touched by a match: the
// (img:N) reference that stands in for an embedded picture's data.
function findProtectedRanges(text){
  const out = [];
  const re = /\((?:img|aud):\d+\)/g; let m;
  while((m = re.exec(text))) out.push([m.index, m.index + m[0].length]);
  return out;
}
function findEditOffsets(text, q){
  const prot = findProtectedRanges(text);
  const re = findRegex(q); const out = []; let m;
  while((m = re.exec(text)) && out.length < FIND_MAX_HITS){
    const a = m.index, b = m.index + m[0].length;
    if(!prot.some(([ps, pe]) => a < pe && b > ps)) out.push(a);
    if(m[0].length === 0) re.lastIndex++;
  }
  return out;
}
// A find hit inside a collapsed foldable callout is in the DOM (and counted)
// but not rendered, so scrollIntoView() on it does nothing. Open every
// <details> around it first. Only ever opens, never re-closes: stepping past
// the hit leaves the callout open, which is what you want when reading on.
function revealFindHit(el){
  for(let d = el && el.closest('details'); d; d = d.parentElement && d.parentElement.closest('details')) d.open = true;
  // ...and the same for a hit under a collapsed heading (v1.37.0).
  const blk = el && el.closest && el.closest('.mdblock');
  if(blk) revealBlock(blk);
}
function highlightReader(q){
  clearFindMarks();
  findHits = [];
  const view = document.getElementById('mdView');
  if(!view || !q) return;
  const walker = document.createTreeWalker(view, NodeFilter.SHOW_TEXT, {
    acceptNode(n){
      const tag = n.parentNode && n.parentNode.nodeName;
      // tag pills are <button>s but hold real note text ("#idea"), so they stay searchable
      const pill = n.parentNode.classList && n.parentNode.classList.contains('tag-pill');
      if((tag === 'BUTTON' && !pill) || tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SCRIPT' || tag === 'STYLE') return NodeFilter.FILTER_REJECT;
      return n.nodeValue ? NodeFilter.FILTER_ACCEPT : NodeFilter.FILTER_REJECT;
    }
  });
  const nodes = []; let n;
  while((n = walker.nextNode())) nodes.push(n); // collect first — wrapping mutates the tree
  for(const node of nodes){
    if(findHits.length >= FIND_MAX_HITS) break;
    const text = node.nodeValue;
    const re = findRegex(q); let m, last = 0, frag = null;
    while((m = re.exec(text)) && findHits.length < FIND_MAX_HITS){
      if(m[0].length === 0){ re.lastIndex++; continue; }
      if(!frag) frag = document.createDocumentFragment();
      if(m.index > last) frag.appendChild(document.createTextNode(text.slice(last, m.index)));
      const mark = document.createElement('mark');
      mark.className = 'find-hit';
      mark.textContent = m[0];
      frag.appendChild(mark);
      findHits.push(mark);
      last = m.index + m[0].length;
    }
    if(frag){
      if(last < text.length) frag.appendChild(document.createTextNode(text.slice(last)));
      node.parentNode.replaceChild(frag, node);
    }
  }
}
function updateFindCount(msg){
  const el = document.getElementById('findCount');
  if(!el) return;
  if(msg){ el.textContent = msg; return; }
  const q = document.getElementById('findInput').value;
  const total = findIsEditing() ? findEditMatches.length : findHits.length;
  el.textContent = !q ? '' : (total ? `${findIdx + 1}/${total}` : '0');
}
// Recomputes matches for the current query + mode. Called on every query
// change, mode switch, and after anything that re-renders the note.
function findRefresh(){
  if(!findOpen) return;
  updateFindBarMode();
  const q = document.getElementById('findInput').value;
  if(findIsEditing()){
    clearFindMarks(); findHits = [];
    const ta = document.getElementById('mdEditArea');
    findEditMatches = q ? findEditOffsets(ta.value, q) : [];
    // land on the first match at/after the caret so typing a query doesn't
    // yank you back to the top of a long note
    const at = findEditMatches.findIndex(o => o >= ta.selectionStart);
    findIdx = findEditMatches.length ? (at === -1 ? 0 : at) : -1;
  } else {
    findEditMatches = [];
    highlightReader(q);
    findIdx = findHits.length ? 0 : -1;
    if(findIdx === 0) findHits[0].classList.add('cur');
  }
  updateFindCount();
}
function onFindInput(){
  findTagExact = false; // user is typing their own query now: back to plain substring find
  findRefresh();
  // reading view: bring the first hit into view as you type
  if(!findIsEditing() && findIdx >= 0){ revealFindHit(findHits[findIdx]); findHits[findIdx].scrollIntoView({ block:'center' }); }
}
function goToFindMatch(){
  const editing = findIsEditing();
  const total = editing ? findEditMatches.length : findHits.length;
  if(!total){ updateFindCount(); return; }
  if(editing){
    const q = document.getElementById('findInput').value;
    const ta = document.getElementById('mdEditArea');
    const start = findEditMatches[findIdx];
    ta.focus(); // focusing is what makes the browser scroll the selection into view
    ta.setSelectionRange(start, start + q.length);
  } else {
    findHits.forEach(m=>m.classList.remove('cur','pulse'));
    const curMark = findHits[findIdx];
    curMark.classList.add('cur');
    void curMark.offsetWidth; // restart the animation if this mark was already current
    curMark.classList.add('pulse');
    revealFindHit(curMark);
    curMark.scrollIntoView({ block:'center' });
  }
  updateFindCount();
}
function findStep(dir){
  const total = findIsEditing() ? findEditMatches.length : findHits.length;
  if(!total) return;
  findIdx = (findIdx + dir + total) % total;
  goToFindMatch();
}
function onFindKeydown(e){
  if(e.key === 'Enter'){ e.preventDefault(); findStep(e.shiftKey ? -1 : 1); }
  else if(e.key === 'Escape'){ e.preventDefault(); closeFindBar(); }
}
function onReplaceKeydown(e){
  if(e.key === 'Enter'){ e.preventDefault(); replaceCurrent(); }
  else if(e.key === 'Escape'){ e.preventDefault(); closeFindBar(); }
}
// Replace = two-step, like most editors: the first press selects the match
// you're on (so you see what's about to change); pressing again replaces it
// and hops to the next.
function replaceCurrent(){
  if(!findIsEditing() || !findEditMatches.length) return;
  const q = document.getElementById('findInput').value;
  const rep = document.getElementById('replaceInput').value;
  const ta = document.getElementById('mdEditArea');
  const start = findEditMatches[findIdx];
  const alreadySelected = ta.selectionStart === start && ta.selectionEnd === start + q.length;
  if(!alreadySelected){ goToFindMatch(); return; }
  pushUndoBeforeEdit();
  ta.value = ta.value.slice(0, start) + rep + ta.value.slice(start + q.length);
  const caret = start + rep.length;
  ta.setSelectionRange(caret, caret);
  findEditMatches = findEditOffsets(ta.value, q);
  const next = findEditMatches.findIndex(o => o >= caret);
  findIdx = findEditMatches.length ? (next === -1 ? 0 : next) : -1;
  if(findIdx >= 0) goToFindMatch(); else updateFindCount();
}
function replaceAll(){
  if(!findIsEditing()) return;
  const q = document.getElementById('findInput').value;
  if(!q) return;
  const rep = document.getElementById('replaceInput').value;
  const ta = document.getElementById('mdEditArea');
  const offsets = findEditOffsets(ta.value, q);
  if(!offsets.length){ updateFindCount(); return; }
  pushUndoBeforeEdit(); // the whole batch is one Undo step
  // rebuild from the end so earlier offsets stay valid
  let text = ta.value;
  for(let i = offsets.length - 1; i >= 0; i--){
    text = text.slice(0, offsets[i]) + rep + text.slice(offsets[i] + q.length);
  }
  ta.value = text;
  findRefresh();
  updateFindCount(`${offsets.length} replaced`);
}
// Reading view's "Replace…": replacing edits the note's text, so switch to
// the editor and keep the query.
function startEditFromFind(){
  startEditNote();
  findRefresh();
}
// Ctrl/Cmd+F while a note is open opens this bar instead of the browser's
// own find (which can't see inside the editor and knows nothing of Replace).
document.addEventListener('keydown', (e)=>{
  if((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'f'
     && curType === 'markdown' && document.getElementById('reader').classList.contains('open')){
    e.preventDefault();
    if(!findOpen) openFindBar(); else { const i = document.getElementById('findInput'); i.focus(); i.select(); }
  }
});

// Wires up the play button on every shelf://<id> inline audio widget inside
// a just-rendered note (renderMarkdown only produces markup — it can't
// attach handlers, since it runs before the HTML exists in the DOM).
function wireInlineAudio(container){
  container.querySelectorAll('.md-audio-inline').forEach(el=>{
    const id = el.dataset.audioId;
    const btn = el.querySelector('.inline-play');
    if(btn) btn.onclick = (e)=>{ e.stopPropagation(); toggleShelfPlay(id); };
    const expandBtn = el.querySelector('.expand');
    if(expandBtn) expandBtn.onclick = (e)=>{ e.stopPropagation(); openReader(id); };
  });
  if(shelfPlayingId) refreshShelfAudioRowUI();
}

// Wires up every shelf://<id> note-link widget inside a just-rendered note
// (mirrors wireInlineAudio above, for the note-to-note case added in
// v1.16.0). A tap jumps straight into the linked note; if it's been deleted
// since the link was made, this is where that's actually discovered and
// reported — renderMarkdown itself has no way to know that ahead of time.
function wireNoteLinks(container){
  container.querySelectorAll('.md-note-link, .si-link').forEach(el=>{
    const id = el.dataset.noteId;
    el.onclick = (e)=>{ e.preventDefault(); e.stopPropagation(); openNoteLink(id); };
  });
}
// Wires up every unresolved [[Wiki link]] pill (.wiki-link-missing) inside a
// just-rendered note — tapping one creates a brand-new note titled exactly
// what was written inside the brackets and jumps straight into its editor
// (same as quickNewNote's own header-button shortcut, just pre-titled).
// Closes the "link now, write later" loop: this note's own [[Title]] link,
// and any other note's, resolves to a working .md-note-link the very next
// time it renders, since renderMarkdown looks titles up fresh every render
// (buildLinkTypeMap/__byTitle) rather than freezing to an id up front — no
// separate patch-up step needed once the title exists.
function wireMissingWikiLinks(container){
  container.querySelectorAll('.wiki-link-missing').forEach(el=>{
    el.onclick = (e)=>{
      e.stopPropagation();
      quickNewNote(unescapeHtml(el.dataset.title));
    };
  });
}
// Used both by shelf://<id> note-links (v1.16.0, markdown targets only) and
// by [[Wiki links]] (any target type — see renderMarkdown) sharing the same
// .md-note-link widget: type-agnostic existence check, then just open it.
async function openNoteLink(id){
  const items = await getAll();
  const target = items.find(it=>it.id === id);
  if(!target){
    alert("This linked item isn't on your shelf anymore — it may have been deleted.");
    return;
  }
  openReader(id);
}

// Cheap {id: type} lookup built from item metadata alone (getAll() never
// touches encrypted file content) — renderMarkdown uses this to tell a
// shelf://<id> link's target type apart so it can render an audio widget
// vs. a note-link widget without decrypting anything itself.
// Also carries a title -> item index (as a non-enumerable-looking extra
// property, __byTitle) for [[Wiki links]] below — same getAll() call, no
// extra IndexedDB round trip, and every existing map[id] lookup is
// unaffected since no real item id is ever the literal string "__byTitle".
// Keyed by the ESCAPED, lowercased title (same escapeHtml() the renderer
// already ran on the raw source), so a title containing &, <, >, or quotes
// still matches what a [[Wiki link]] typed against that title looks like
// post-escape. First item wins on a duplicate title, same "first match"
// ambiguity Obsidian itself has.
async function buildLinkTypeMap(){
  const items = await getAll();
  const map = {};
  const byTitle = new Map();
  items.forEach(it=>{
    map[it.id] = it.type;
    const key = escapeHtml((it.title||'').trim()).toLowerCase();
    if(key && !byTitle.has(key)) byTitle.set(key, it);
  });
  map.__byTitle = byTitle;
  map.__all = items; // metadata only (id/title/type/category) — used by ```index blocks
  return map;
}

// ---- Hashtags (#tag) and the Tags browse page ----
// Tags live inline in a note's own markdown text (typed as "#word") rather
// than as a separate field — they coexist with "category" (one category per
// item, set from the Add/Edit sheet) but a note can carry any number of
// tags at once, added or removed just by editing its text. Nothing extra is
// stored: tags are parsed back out of the note content every time they're
// needed, the same way renderBacklinks() re-scans every note's content
// rather than keeping a separate index that could drift out of sync.
//
// Matched syntax: "#" immediately followed by a letter/digit/underscore
// (Unicode-aware, so "#工作" and "#idea" both work), then more of the same
// plus hyphens, up to 50 chars. The lookbehind excludes a "#" that's part of
// a heading ("# Title" / "## Title" — headings always have a space or
// another "#" right after, which the lookbehind/match already rule out) or
// sitting inside a word or URL fragment ("page#section", "C#") by requiring
// the character immediately before "#" to be neither a word character nor
// "/" nor another "#".
// The "&" in the lookbehind matters: convertHashtags runs on text that
// escapeHtml has already processed, where an apostrophe is the entity `&#39;`.
// Without "&" excluded, that "#39" matched as a tag, so every apostrophe in a
// note ("it's") rendered as "it&" + a #39 pill + ";s", and an apostrophe inside
// a link URL/alt text spliced a <button> into the attribute.
const TAG_RE = /(?<![\w/#&])#([\p{L}\p{N}_][\p{L}\p{N}_-]{0,49})/gu;
// Inline code spans (v1.51.12), CommonMark style. A run of N backticks opens a
// span that ends at the next run of EXACTLY N backticks, so ``a ` b`` shows a
// literal backtick. Rules that keep a stray backtick harmless:
//   * a span never crosses a line break (the reading view turns each line into
//     its own list item / <br>, so a <code> that straddled two lines left
//     an unclosed tag that the browser carried through the rest of the note);
//   * a run with no matching closer is plain text and never opens anything;
//   * the tags produced are always balanced <code>...</code> pairs.
// One space just inside both ends is dropped when the span isn't all spaces
// (that is how ``  ` `` is written). `fn` receives the span's text and returns
// what replaces it; text outside spans is returned untouched.
function replaceInlineCode(text, fn){
  return text.split('\n').map(line=>{
    if(line.indexOf('`') === -1) return line;
    let out = '', i = 0;
    while(i < line.length){
      const b = line.indexOf('`', i);
      if(b === -1){ out += line.slice(i); break; }
      out += line.slice(i, b);
      let e = b; while(e < line.length && line[e] === '`') e++;
      const n = e - b;
      let close = -1, k = e;
      while(k < line.length){
        const p = line.indexOf('`', k);
        if(p === -1) break;
        let q = p; while(q < line.length && line[q] === '`') q++;
        if(q - p === n){ close = p; break; }
        k = q;
      }
      if(close === -1){ out += line.slice(b, e); i = e; continue; } // unmatched run: literal
      let inner = line.slice(e, close);
      if(inner.length > 2 && inner[0] === ' ' && inner[inner.length-1] === ' ' && inner.trim() !== '') inner = inner.slice(1, -1);
      out += fn(inner);
      i = close + n;
    }
    return out;
  }).join('\n');
}
// Fenced code blocks (v1.51.14). An opening fence must START a line (leading
// spaces/tabs allowed, so a fence indented inside a list item still works).
// Before this, three backticks ANYWHERE opened a block, so an inline span that
// merely contained them (a note explaining fences, or an old changelog entry)
// swallowed everything up to the next fence and showed it as code. The closer
// is unchanged: the next ``` anywhere after the opener, so an old note that
// ends its code as `foo()```' still closes. An opener with no closer stays
// plain text. renderMarkdown, stripCodeForTags and noteInCodeFence all use
// this one pattern so the reading view, the Tags page and the editor agree.
// v1.55.1: a fence may be 3 OR MORE backticks, and the closer is preferred to be a line of its own with
// at least as many backticks as the opener (CommonMark). So a block whose content itself contains ```
// (a note about fences, a script that writes markdown) is wrapped in ```` and no longer ends early.
// If no own-line closer exists, the old rule applies (next same-length run anywhere) so legacy notes still close.
// Two alternatives = groups 1-4 (strict) or 5-8 (legacy); always go through replaceFences(), which hides that.
const FENCE_SRC = '^([ \\t]*)(`{3,})(\\w*)\\n?([\\s\\S]*?)(?:^|\\n)[ \\t]*\\2`*[ \\t\\r]*$'
                + '|^([ \\t]*)(`{3,})(\\w*)\\n?([\\s\\S]*?)\\6';
function fenceRegex(){ return new RegExp(FENCE_SRC, 'gm'); }
function replaceFences(str, fn){
  return str.replace(fenceRegex(), (m, ...g)=> g[0] !== undefined ? fn(m, g[0], g[2], g[3]) : fn(m, g[4], g[6], g[7]));
}
// Strips fenced and inline code out of the raw text before tag-matching, so
// a "#" typed inside a code sample (e.g. a shell flag or C# in a snippet)
// is never picked up as a tag. Only used for extraction — never written
// back, and never shown to the user.
function stripCodeForTags(raw){
  return replaceInlineCode(replaceFences(raw, (m, indent)=>indent + ' '), ()=>' ');
}
// Every distinct tag in one note, de-duplicated case-insensitively (so
// "#Idea" and "#idea" count as the same tag) — the first-seen casing is
// kept only for display; grouping/lookup always uses the lowercase form.
function extractTags(raw){
  const seen = new Map(); // lowercase -> original casing, in first-seen order
  const stripped = stripCodeForTags(raw || '');
  TAG_RE.lastIndex = 0;
  let m;
  while((m = TAG_RE.exec(stripped))){
    const key = m[1].toLowerCase();
    if(!seen.has(key)) seen.set(key, m[1]);
  }
  return seen;
}
// Scans every note on the shelf and groups them by tag — necessarily
// decrypts each note's content (tags aren't in the unencrypted-per-item
// metadata), same trade-off renderBacklinks already makes: too slow to do
// on every keystroke, fine to do once when the Tags page is opened.
async function buildTagIndex(){
  const metas = (await getAll()).filter(m=>m.type==='markdown');
  const index = new Map(); // lowercase tag -> {display, items:[{id,title,category}]}
  for(const m of metas){
    let full;
    try{ full = await getOne(m.id); } catch(err){ continue; } // skip unreadable/corrupt entries
    if(!full || !full.content) continue;
    for(const [key, display] of extractTags(full.content)){
      if(!index.has(key)) index.set(key, { display, items: [] });
      index.get(key).items.push({ id: full.id, title: full.title, category: full.category });
    }
  }
  return index;
}
// Turns "#tag" runs inside already-HTML-escaped, already-code-converted
// markdown into tappable pills. Must run AFTER the inline-code (`` ` ``)
// pass above so it can skip over already-produced <code> spans wholesale —
// splitting on them and only transforming the text between is the same
// "don't touch what's already code" approach the fenced-code placeholder
// swap uses further up in renderMarkdown.
function convertHashtags(html){
  return html.split(/(<code>[\s\S]*?<\/code>)/).map(part=>{
    if(part.startsWith('<code>')) return part;
    return part.replace(TAG_RE, (whole, tag)=>
      `<button type="button" class="tag-pill" data-tag="${escapeHtml(tag.toLowerCase())}">#${escapeHtml(tag)}</button>`);
  }).join('');
}
// Wires up every tag pill inside a just-rendered note (mirrors
// wireInlineAudio/wireNoteLinks above) — tapping one jumps straight to the
// Tags page, already filtered to that tag.
function wireTagPills(container){
  container.querySelectorAll('.tag-pill').forEach(el=>{
    el.onclick = (e)=>{ e.stopPropagation(); openTagsPage(el.dataset.tag); };
  });
}

let tagsPageTag = null; // null = showing the full tag list; a lowercase tag = showing its notes
async function openTagsPage(tag){
  tagsPageTag = tag || null;
  document.getElementById('tagsPage').classList.add('open');
  await renderTagsPage();
}
function closeTagsPage(){
  document.getElementById('tagsPage').classList.remove('open');
}
// Opens a note scrolled to where a #tag actually sits, with every occurrence
// highlighted and the find bar's ↑/↓ ready to step between them. Built on the
// find bar rather than a separate scroll-to mechanism so highlighting,
// stepping and dismissing all behave exactly as they already do.
async function openNoteAtTag(id, tagKey){
  await openReader(id);
  if(curId !== id || curType !== 'markdown') return;
  findCase = false;
  const cb = document.getElementById('findCaseBtn');
  cb.classList.remove('active'); cb.setAttribute('aria-pressed', 'false');
  document.getElementById('findInput').value = '#' + tagKey;
  findTagExact = true;
  openFindBar(true);
  // Whole-tag mode found nothing (e.g. the tag is glued to other characters
  // in the text): retry as a plain substring so the jump still lands somewhere.
  if(!findHits.length){ findTagExact = false; findRefresh(); }
  goToFindMatch();
}
// Palette "Jump to #tag": one note has it -> go straight to the tag inside
// that note; several -> you have to pick which note, so show the Tags page.
function jumpToTag(tagKey, items){
  if(items.length === 1) openNoteAtTag(items[0].id, tagKey);
  else openTagsPage(tagKey);
}
async function renderTagsPage(){
  const index = await buildTagIndex();
  const titleEl = document.getElementById('tagsPageTitle');
  const body = document.getElementById('tagsPageBody');

  if(!tagsPageTag){
    titleEl.textContent = 'Tags';
    if(!index.size){
      body.innerHTML = `<div class="empty"><div class="serif">No tags yet</div>
        <div>Type "#" followed by a word anywhere in a note to tag it — tagged notes will show up here.</div></div>`;
      return;
    }
    const entries = [...index.entries()].sort((a,b)=>
      b[1].items.length - a[1].items.length || a[0].localeCompare(b[0]));
    body.innerHTML = `<div class="tag-cloud">` + entries.map(([key, v])=>
      `<button type="button" class="tag-chip" data-tag="${escapeHtml(key)}">#${escapeHtml(v.display)}<span class="tag-count">${v.items.length}</span></button>`
    ).join('') + `</div>`;
    body.querySelectorAll('.tag-chip').forEach(btn=>{
      btn.onclick = ()=>{ tagsPageTag = btn.dataset.tag; renderTagsPage(); };
    });
    return;
  }

  const entry = index.get(tagsPageTag);
  titleEl.textContent = '#' + (entry ? entry.display : tagsPageTag);
  const backBtnHtml = `<button type="button" class="tag-back" id="tagBackBtn">&larr; All tags</button>`;
  if(!entry || !entry.items.length){
    body.innerHTML = backBtnHtml + `<div class="empty"><div class="serif">No notes with this tag anymore</div></div>`;
  } else {
    const items = entry.items.slice().sort((a,b)=>a.title.localeCompare(b.title, undefined, {numeric:true, sensitivity:'base'}));
    body.innerHTML = backBtnHtml + `<div class="shelf">` + items.map(it=>
      `<div class="spine tag-result-row" data-id="${escapeHtml(it.id)}" style="--t:var(--md);">
        <div class="meta"><div class="title">${escapeHtml(it.title)}</div>
        <div class="sub">${escapeHtml(it.category || 'Uncategorized')}</div></div>
      </div>`
    ).join('') + `</div>`;
    body.querySelectorAll('.tag-result-row').forEach(row=>{
      const tagForRow = tagsPageTag;
      row.onclick = ()=>{ closeTagsPage(); openNoteAtTag(row.dataset.id, tagForRow); };
    });
  }
  document.getElementById('tagBackBtn').onclick = ()=>{ tagsPageTag = null; renderTagsPage(); };
}

// ---- Linking a note to an audio item, or to another note, already on
// the shelf ----
// Inserts a `[Title](shelf://<id>)` link at the note editor's cursor; render
// turns that into an inline player (audio target), a note-jump widget (note
// target), or a PDF-jump widget (pdf target, v1.26.0) rather than a plain
// outgoing link. Shares one overlay/list markup between all three kinds —
// only the picker's title and the item filter differ.
let mdLinkCursor = null;
async function openAudioLinkPicker(){ return openLinkPicker('audio'); }
async function openNoteLinkPicker(){ return openLinkPicker('markdown'); }
async function openPdfLinkPicker(){ return openLinkPicker('pdf'); }
const LINK_PICKER_LABELS = {
  audio: { title: 'Link a recording', empty: 'No recordings' },
  markdown: { title: 'Link a note', empty: 'No other notes' },
  pdf: { title: 'Link a PDF', empty: 'No PDFs' },
};
async function openLinkPicker(kind){
  const ta = document.getElementById('mdEditArea');
  mdLinkCursor = { start: ta.selectionStart, end: ta.selectionEnd };
  // A note can't usefully link to itself, so it's excluded from its own
  // note-link picker (there's nothing wrong with the audio/pdf pickers ever
  // matching curId — an item can't be both types at once).
  const items = (await getAll()).filter(it=>it.type === kind && it.id !== curId);
  const list = document.getElementById('audioLinkList');
  const titleEl = document.getElementById('audioLinkTitle');
  const labels = LINK_PICKER_LABELS[kind] || LINK_PICKER_LABELS.markdown;
  if(titleEl) titleEl.textContent = labels.title;
  if(!items.length){
    list.innerHTML = `<div class="alink-empty">${labels.empty} on your shelf yet — add one first, then come back here to link it into this note.</div>`;
  } else {
    items.sort((a,b)=>(a.category||'').localeCompare(b.category||'') || a.title.localeCompare(b.title, undefined, {numeric:true, sensitivity:'base'}));
    list.innerHTML = items.map(it=>`
      <button class="alink-row" data-id="${escapeHtml(it.id)}" data-title="${escapeHtml(it.title)}">
        <span class="alink-title">${escapeHtml(it.title)}</span>
        <span class="alink-cat">${escapeHtml(it.category || 'Uncategorized')}</span>
      </button>`).join('');
    list.querySelectorAll('.alink-row').forEach(btn=>{
      btn.onclick = ()=>insertShelfLink(btn.dataset.id, btn.dataset.title);
    });
  }
  document.getElementById('audioLinkOverlay').style.display = 'flex';
}
function closeAudioLinkPicker(){
  document.getElementById('audioLinkOverlay').style.display = 'none';
}

// ---- Markdown formatting help (the ? toolbar button, v1.27.0) ----
// The content is static HTML in index.html (#mdHelpOverlay .help-body), not
// run through renderMarkdown() — it's meant to show the syntax itself (e.g.
// the literal text "**bold**") side by side with the already-rendered
// result, which isn't something a markdown renderer can produce from its own
// output. No network fetch, no separate file: fully consistent with the rest
// of the app being offline-only.
//
// Two ways to show it (v1.36.0). Outside the editor (command palette) it is
// the modal overlay, as before. While editing it is a DOCKED panel instead —
// above the toolbar on narrow screens, beside the text on wide ones — so it
// stays on screen while you type; a modal would cover the very text you are
// trying to format. The dock is a clone of the overlay's .help-body, so
// there is still exactly one copy of the content to maintain.
let helpDockWanted = false; // remembered for the app session: once opened, it reopens in the next edit
function isHelpDockOpen(){
  const w = document.getElementById('mdEditWrap');
  return !!w && w.classList.contains('help-open');
}
function syncHelpToggleBtn(){
  const b = document.getElementById('helpToggleBtn');
  if(!b) return;
  const on = isHelpDockOpen();
  b.classList.toggle('active', on);
  b.setAttribute('aria-pressed', on ? 'true' : 'false');
}
function ensureHelpDock(){
  let dock = document.getElementById('mdHelpDock');
  if(dock) return dock;
  const wrap = document.getElementById('mdEditWrap');
  dock = document.createElement('div');
  dock.id = 'mdHelpDock';
  dock.className = 'help-dock';
  dock.innerHTML = '<div class="help-dock-head"><span>Markdown formatting help</span>'
    + '<button type="button" class="help-dock-close" data-on-click="closeHelpDock" aria-label="Close help">&times;</button></div>';
  dock.appendChild(document.querySelector('#mdHelpOverlay .help-body').cloneNode(true));
  wrap.insertBefore(dock, wrap.querySelector('.ebar'));
  return dock;
}
function openHelpDock(){
  if(!noteEditActive()) return;
  ensureHelpDock();
  document.getElementById('mdEditWrap').classList.add('help-open');
  helpDockWanted = true;
  syncHelpToggleBtn();
}
function closeHelpDock(){
  const w = document.getElementById('mdEditWrap');
  if(w) w.classList.remove('help-open');
  helpDockWanted = false;
  syncHelpToggleBtn();
}
// Always opens (idempotent) — used by the command palette entry.
function openMarkdownHelp(){
  if(noteEditActive()) openHelpDock();
  else document.getElementById('mdHelpOverlay').style.display = 'flex';
}
// The editor's ? button: a real toggle, since the dock stays on screen.
function toggleMarkdownHelp(){
  if(noteEditActive() && isHelpDockOpen()) closeHelpDock();
  else openMarkdownHelp();
}
// Search box at the top of the help (v1.41.0). Inline oninput on the input, and
// it finds its own .help-body via closest(), so it works identically in the
// overlay and in the docked clone (no ids that would be duplicated).
// Every word must appear somewhere in a card (folded "More details" text
// counts); matching cards are shown with their folded parts opened.
function filterHelp(input){
  const body = input.closest('.help-body');
  if(!body) return;
  const terms = input.value.toLowerCase().split(/\s+/).filter(Boolean);
  let shown = 0;
  body.querySelectorAll('.hcard').forEach(card=>{
    const text = card.textContent.toLowerCase();
    const hit = terms.every(w => text.includes(w));
    card.style.display = hit ? '' : 'none';
    if(hit) shown++;
    card.querySelectorAll('details.hc-more').forEach(d=>{ d.open = terms.length > 0 && hit; });
  });
  const none = body.querySelector('.help-none');
  if(none) none.style.display = shown ? 'none' : '';
}
function closeMarkdownHelp(){
  document.getElementById('mdHelpOverlay').style.display = 'none';
}

function insertShelfLink(id, title){
  pushUndoBeforeEdit();
  const ta = document.getElementById('mdEditArea');
  // Square brackets in the title would break the [label] part of the link
  // syntax — strip them from the inserted label only, the stored item title
  // itself is untouched.
  const { start, end } = mdLinkCursor || { start: ta.value.length, end: ta.value.length };
  // v1.46.2: if text was selected when the picker opened, the selection
  // becomes the link label (select "meeting notes" -> [meeting notes](shelf://id))
  // instead of being overwritten by the target's title. A selection that
  // spans lines can't be a link label, so it falls back to the title.
  const sel = start !== end ? ta.value.slice(start, end) : '';
  const useSel = sel.trim() && !sel.includes('\n');
  const safeLabel = (useSel ? sel.trim() : title).replace(/[[\]]/g,'');
  const markdown = `[${safeLabel}](shelf://${id})`;
  ta.value = ta.value.slice(0, start) + markdown + ta.value.slice(end);
  closeAudioLinkPicker();
  ta.focus();
  const newPos = start + markdown.length;
  ta.setSelectionRange(newPos, newPos);
}

// ---- [[Wiki link]] autocomplete ----
// Triggered by typing "[[" in the note editor: a small dropdown of matching
// item titles appears, filtered as you keep typing, navigable with
// Arrow/Enter/Tab/Escape. Distinct from the 🔗 picker above (openLinkPicker)
// — that inserts a `[Title](shelf://<id>)` link via button + full-list
// overlay; this is the lighter, type-to-filter Obsidian-style flow that
// resolves by title at render time (see renderMarkdown) rather than
// freezing to an id the moment it's inserted.
let wikiAC = { open:false, start:-1, items:[], activeIndex:0 };
let wikiACToken = 0;
function closeWikiAutocomplete(){
  wikiACToken++; // invalidate any in-flight query, so it can't land after this
  wikiAC.open = false;
  const el = document.getElementById('wikiAutocomplete');
  if(el) el.remove();
}
async function updateWikiAutocomplete(){
  const ta = document.getElementById('mdEditArea');
  if(!ta) return;
  const pos = ta.selectionStart;
  const value = ta.value;
  // Only the current line, only up to the caret — an already-closed [[..]]
  // earlier in the line (or note) has both brackets and so can't satisfy
  // this pattern, meaning it can never re-open the dropdown.
  const lineStart = value.lastIndexOf('\n', pos-1) + 1;
  const beforeCaret = value.slice(lineStart, pos);
  const m = beforeCaret.match(/\[\[([^\[\]|]*)$/);
  if(!m){ closeWikiAutocomplete(); return; }
  const query = m[1].toLowerCase();
  const start = lineStart + (beforeCaret.length - m[0].length);
  const myToken = ++wikiACToken;
  const items = (await getAll())
    .filter(it => it.title && it.title.toLowerCase().includes(query))
    .sort((a,b)=>{
      const aStarts = a.title.toLowerCase().startsWith(query), bStarts = b.title.toLowerCase().startsWith(query);
      if(aStarts !== bStarts) return aStarts ? -1 : 1;
      return a.title.localeCompare(b.title, undefined, {numeric:true, sensitivity:'base'});
    })
    .slice(0, 8);
  // A faster, later keystroke (or a blur/close) may have already moved on
  // while getAll() was resolving — drop this stale result rather than
  // showing it after the fact.
  if(myToken !== wikiACToken) return;
  if(document.getElementById('mdEditArea') !== ta) return;
  wikiAC = { open:true, start, items, activeIndex:0 };
  renderWikiAutocomplete();
}
function renderWikiAutocomplete(){
  const ta = document.getElementById('mdEditArea');
  let el = document.getElementById('wikiAutocomplete');
  if(!wikiAC.open || !wikiAC.items.length){ if(el) el.remove(); return; }
  if(!el){
    el = document.createElement('div');
    el.id = 'wikiAutocomplete';
    el.className = 'wiki-ac';
    document.body.appendChild(el);
  }
  el.innerHTML = wikiAC.items.map((it,i)=>`
    <div class="wiki-ac-row${i===wikiAC.activeIndex ? ' active' : ''}" data-i="${i}">
      <span class="wiki-ac-title">${escapeHtml(it.title)}</span>
      <span class="wiki-ac-cat">${escapeHtml(it.category || 'Uncategorized')}</span>
    </div>`).join('');
  el.querySelectorAll('.wiki-ac-row').forEach(row=>{
    // mousedown (not click) + preventDefault so picking a row never blurs
    // the textarea first — a blur would otherwise close this dropdown out
    // from under the click before it registers.
    row.onmousedown = (e)=>{ e.preventDefault(); selectWikiAutocomplete(Number(row.dataset.i)); };
  });
  positionWikiAutocomplete(ta, el);
}
// Mirrors the textarea's own text-affecting styles into a hidden div holding
// the text up to the caret, then reads that div's trailing span's offset —
// the standard "textarea caret coordinates" trick, since neither the DOM nor
// CSS otherwise exposes where a caret actually sits inside a <textarea>.
function caretPixelPosition(ta, pos){
  const div = document.createElement('div');
  const cs = window.getComputedStyle(ta);
  ['boxSizing','width','fontFamily','fontSize','fontWeight','lineHeight','letterSpacing',
   'paddingTop','paddingRight','paddingBottom','paddingLeft','borderTopWidth','borderLeftWidth',
   'whiteSpace','wordWrap'].forEach(p=>{ div.style[p] = cs[p]; });
  div.style.whiteSpace = 'pre-wrap';
  div.style.wordWrap = 'break-word';
  div.style.position = 'absolute';
  div.style.visibility = 'hidden';
  div.style.height = 'auto';
  document.body.appendChild(div);
  div.textContent = ta.value.slice(0, pos);
  const span = document.createElement('span');
  span.textContent = ta.value.slice(pos) || '.';
  div.appendChild(span);
  const top = span.offsetTop, left = span.offsetLeft;
  document.body.removeChild(div);
  return { top, left, lineHeight: parseInt(cs.lineHeight) || 20 };
}
function positionWikiAutocomplete(ta, el){
  const rect = ta.getBoundingClientRect();
  const caret = caretPixelPosition(ta, wikiAC.start);
  const top = rect.top - ta.scrollTop + caret.top + caret.lineHeight + 4;
  const left = rect.left - ta.scrollLeft + caret.left;
  el.style.top = Math.min(top, window.innerHeight - 60) + 'px';
  el.style.left = Math.min(left, window.innerWidth - 240) + 'px';
  el.style.width = '220px';
}
function selectWikiAutocomplete(i){
  const item = wikiAC.items[i];
  if(!item) return;
  pushUndoBeforeEdit();
  const ta = document.getElementById('mdEditArea');
  const pos = ta.selectionStart;
  const before = ta.value.slice(0, wikiAC.start);
  const after = ta.value.slice(pos);
  const insertion = `[[${item.title.replace(/[[\]]/g,'')}]]`;
  ta.value = before + insertion + after;
  const newPos = before.length + insertion.length;
  ta.focus();
  ta.setSelectionRange(newPos, newPos);
  closeWikiAutocomplete();
}
function onNoteEditInput(){ updateWikiAutocomplete(); noteTypingForUndo(); }
// ---- Editor keyboard aids (v1.40.0) ----
// List / quote continuation on Enter, Tab inside list lines, and the
// Ctrl/Cmd+B, Ctrl/Cmd+I, Ctrl+Alt+H shortcuts.
//
// NOTE_LIST_RE matches exactly the line prefixes renderMarkdown understands:
//   groups: 1 indent, 2 bullet char (- or *), 3 task box "[ ] ", 4 ordered
//   number, 5 quote marker. (Not "+" bullets or "1)" — the renderer doesn't
//   treat those as lists, so continuing them would just add stray text.)
const NOTE_LIST_RE = /^(\s*)(?:([-*])\s+(\[[ xX]\]\s+)?|(\d+)\.\s+|(>)[ \t]?)/;
// v1.65.1: a toolbar change used to throw the editor to the BOTTOM of the note, so the owner had to scroll back
// to find what he had just changed. Cause: every toolbar action does `ta.value = …` (the caret goes to the end
// of the text) and then `ta.focus()`, and the browser scrolls the caret into view when a textarea gains focus,
// before the selection is put back. Fixed once for all of them (bold, strike, highlight, the Aa menu, heading,
// divider, date, links, table, undo/redo...) on the textarea itself: setting `value` keeps the scroll position,
// and `focus()` never scrolls. Typing, Enter and arrow keys are not affected: they do not go through these.
function guardEditorScroll(ta){
  if(!ta || ta.__scrollGuard) return;
  ta.__scrollGuard = true;
  const proto = Object.getPrototypeOf(ta);
  const desc = Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, 'value');
  Object.defineProperty(ta, 'value', {
    configurable: true,
    get(){ return desc.get.call(this); },
    set(v){ const top = this.scrollTop, left = this.scrollLeft; desc.set.call(this, v); this.scrollTop = top; this.scrollLeft = left; }
  });
  const nativeFocus = proto.focus;
  ta.focus = function(opts){ return nativeFocus.call(this, Object.assign({}, opts, { preventScroll:true })); };
}
let noteShiftEnter = false;  // set by keydown when Shift+Enter is pressed; read once by beforeinput
let noteEnterBusy = false;   // guards against our own edit re-triggering beforeinput
let noteTabFree = false;     // Esc pressed → the next Tab in a list moves focus normally
function noteLineBounds(v, pos){
  const ls = pos ? v.lastIndexOf('\n', pos - 1) + 1 : 0;
  let le = v.indexOf('\n', pos); if(le === -1) le = v.length;
  return { ls, le };
}
// True when the line is inside a fenced code block, where "- foo" / "1. foo"
// are literal code and must not be auto-continued. Uses the same fence rule as
// the reading view (v1.51.14): remove every complete block before the line; if
// a line-start ``` is still left, a block was opened and not yet closed.
function noteInCodeFence(v, lineStart){
  const before = v.slice(0, lineStart);
  if(before.indexOf('```') === -1) return false;
  return /^[ \t]*```/m.test(before.replace(fenceRegex(), ''));
}
// Replace [from,to) with text as ONE undoable step. Goes through
// execCommand so the browser also fires a real `input` event (draft autosave,
// wiki autocomplete, undo debounce all keep working) and keeps the caret in
// view; falls back to setRangeText + a synthetic input event where
// execCommand is unavailable.
function noteReplaceRange(ta, from, to, text){
  pushUndoBeforeEdit();
  ta.focus();
  ta.setSelectionRange(from, to);
  noteEnterBusy = true;
  let ok = false;
  try{ ok = text ? document.execCommand('insertText', false, text) : document.execCommand('delete'); }
  catch(err){ ok = false; }
  noteEnterBusy = false;
  if(!ok){
    ta.setRangeText(text, from, to, 'end');
    ta.dispatchEvent(new Event('input', { bubbles:true }));
  }
}
// Enter is handled on `beforeinput`, not keydown: soft keyboards (Gboard etc.)
// often report keydown as key "Unidentified"/keyCode 229, and an IME that is
// mid-composition must be left alone — beforeinput's inputType tells us
// reliably that a real line break is being inserted.
function onNoteEditBeforeInput(e){
  if(noteEnterBusy || e.isComposing) return;
  if(e.inputType !== 'insertLineBreak' && e.inputType !== 'insertParagraph') return;
  if(wikiAC.open && wikiAC.items.length) return;
  const ta = e.target;
  if(ta.selectionStart !== ta.selectionEnd) return;
  const v = ta.value, pos = ta.selectionStart;
  const { ls, le } = noteLineBounds(v, pos);
  const line = v.slice(ls, le);
  const m = line.match(NOTE_LIST_RE);
  if(!m || pos - ls < m[0].length) return;        // not a list line, or caret is inside the marker
  if(noteInCodeFence(v, ls)) return;
  const shiftEnter = noteShiftEnter; noteShiftEnter = false;
  e.preventDefault();
  // v1.65.0: Shift+Enter on a bullet / numbered item starts a SECOND ROW of the same item: new line, indented
  // under the text, no dot or number. Reading view shows it under the item without a marker.
  if(shiftEnter && !m[5]){
    noteReplaceRange(ta, pos, pos, '\n' + m[1] + (m[4] ? '   ' : '  '));
    return;
  }
  // Enter on an empty item ends the list: clear the line instead of adding another.
  if(!line.slice(m[0].length).trim() && pos === le){
    noteReplaceRange(ta, ls, le, '');
    return;
  }
  let prefix;
  if(m[5]) prefix = m[1] + '> ';
  else if(m[4]) prefix = m[1] + (parseInt(m[4], 10) + 1) + '. ';
  else prefix = m[1] + m[2] + ' ' + (m[3] ? '[ ] ' : '');   // a new task starts unchecked
  noteReplaceRange(ta, pos, pos, '\n' + prefix);
}
// Tab / Shift+Tab in the editor (v1.45.0: any line, not just list lines):
// keep focus in the textarea and indent / outdent by two spaces.
//  - multi-line selection: every selected line is indented / outdented
//  - list line (or a single-line selection, or Shift+Tab): the LINE is
//    indented / outdented, caret stays put relative to the text
//  - any other line, no selection, Tab: two spaces are inserted at the caret
// (Reading view shows the indent as left spacing since v1.45.1; lists are still
// flat <ul>/<ol>, and the indent is kept in the text for export.) Esc → Tab always lets focus out, so it
// is never a keyboard trap. Returns true if the key was handled.
function noteTabInList(e){
  const ta = e.target, v = ta.value, pos = ta.selectionStart, end = ta.selectionEnd;
  if(noteTabFree){ noteTabFree = false; return false; }
  const shift = e.shiftKey;
  const unindent = ln => { const m = ln.match(/^( {1,2}|\t)/); return m ? m[0].length : 0; };
  e.preventDefault();
  if(v.slice(pos, end).includes('\n')){
    const ls = noteLineBounds(v, pos).ls;
    const lastPos = (end > pos && v[end - 1] === '\n') ? end - 1 : end;   // selection ended at a line start → that line isn't included
    const le = noteLineBounds(v, lastPos).le;
    let first = 0, total = 0;
    const out = v.slice(ls, le).split('\n').map((ln, i) => {
      const d = shift ? -unindent(ln) : (ln.trim() ? 2 : 0);
      if(i === 0) first = d;
      total += d;
      return shift ? ln.slice(-d) : (d ? '  ' + ln : ln);
    });
    noteReplaceRange(ta, ls, le, out.join('\n'));
    ta.setSelectionRange(Math.max(ls, pos + first), Math.max(ls, end + total));
    return true;
  }
  const { ls, le } = noteLineBounds(v, pos);
  const line = v.slice(ls, le);
  const m = line.match(NOTE_LIST_RE);
  const isList = !!(m && !m[5]);
  if(!shift && pos === end && !isList){         // plain line: just insert two spaces at the caret
    noteReplaceRange(ta, pos, pos, '  ');
    return true;
  }
  if(!shift){
    noteReplaceRange(ta, ls, ls, '  ');
    ta.setSelectionRange(pos + 2, end + 2);
  } else {
    const k = unindent(line);
    if(!k) return true;
    noteReplaceRange(ta, ls, ls + k, '');
    ta.setSelectionRange(Math.max(ls, pos - k), Math.max(ls, end - k));
  }
  return true;
}
function onNoteEditKeydown(e){
  if(e.key === 'Enter' && e.shiftKey && !e.ctrlKey && !e.metaKey && !e.altKey){ noteShiftEnter = true; setTimeout(()=>{ noteShiftEnter = false; }, 0); }
  const isUndoKey = (e.ctrlKey || e.metaKey) && !e.shiftKey && e.key.toLowerCase() === 'z';
  const isRedoKey = (e.ctrlKey || e.metaKey) && (e.key.toLowerCase() === 'y' || (e.shiftKey && e.key.toLowerCase() === 'z'));
  if(isUndoKey && !(wikiAC.open && wikiAC.items.length)){ e.preventDefault(); undoEdit(); return; }
  if(isRedoKey && !(wikiAC.open && wikiAC.items.length)){ e.preventDefault(); redoEdit(); return; }
  // Formatting shortcuts — same toggles as the toolbar buttons.
  if((e.ctrlKey || e.metaKey) && !e.altKey && !e.shiftKey){
    const k = e.key.toLowerCase();
    if(k === 'b'){ e.preventDefault(); toggleBoldAtSelection(); return; }
    if(k === 'i'){ e.preventDefault(); toggleItalicAtSelection(); return; }
  }
  // Ctrl+Alt+H (Ctrl+Option+H on Mac): heading toggle. Cmd/Ctrl+H and
  // Ctrl+Shift+H are taken by browsers, hence the Alt combo.
  if(e.ctrlKey && e.altKey && !e.metaKey && e.code === 'KeyH'){ e.preventDefault(); toggleHeadingAtLine(); return; }
  const acOpen = wikiAC.open && wikiAC.items.length;
  if(e.key === 'Tab' && !acOpen && !e.ctrlKey && !e.metaKey && !e.altKey){ if(noteTabInList(e)) return; }
  if(e.key === 'Escape' && !acOpen) noteTabFree = true;
  else if(!['Tab','Shift','Control','Alt','Meta'].includes(e.key)) noteTabFree = false;
  if(!wikiAC.open || !wikiAC.items.length) return;
  if(e.key === 'ArrowDown'){ e.preventDefault(); wikiAC.activeIndex = (wikiAC.activeIndex+1) % wikiAC.items.length; renderWikiAutocomplete(); }
  else if(e.key === 'ArrowUp'){ e.preventDefault(); wikiAC.activeIndex = (wikiAC.activeIndex-1+wikiAC.items.length) % wikiAC.items.length; renderWikiAutocomplete(); }
  else if(e.key === 'Enter' || e.key === 'Tab'){ e.preventDefault(); selectWikiAutocomplete(wikiAC.activeIndex); }
  else if(e.key === 'Escape'){ e.preventDefault(); closeWikiAutocomplete(); }
}


// Scans every OTHER note's raw markdown for a shelf://<thisId> reference and
// lists whoever links here, appended under the note body. This has to
// decrypt every other note's content to search it — the same cost the
// v1.7.0 search box deliberately avoided paying on every keystroke — but
// here it only runs once per note-open (or note-save), not per keystroke,
// so the trade-off is different. Purely additive: nothing is written back,
// this only reads.
async function renderBacklinks(id, mountEl){
  document.querySelectorAll('.backlinks-section').forEach(el=>el.remove());
  const others = (await getAll()).filter(it=>it.type === 'markdown' && it.id !== id);
  if(!others.length) return;
  const linkRe = new RegExp(`\\]\\(shelf://${id}\\)`);
  const linkedFrom = [];
  for(const meta of others){
    let full;
    try{ full = await getOne(meta.id); } catch(err){ continue; } // skip unreadable/corrupt entries rather than aborting the whole scan
    if(full && full.content && linkRe.test(full.content)) linkedFrom.push(full);
  }
  if(!linkedFrom.length) return;
  linkedFrom.sort((a,b)=>a.title.localeCompare(b.title, undefined, {numeric:true, sensitivity:'base'}));
  const section = document.createElement('div');
  section.className = 'backlinks-section';
  section.innerHTML = `<div class="backlinks-label">Linked from</div>`
    + linkedFrom.map(n=>`<button class="backlink-row" data-id="${escapeHtml(n.id)}">${escapeHtml(n.title)}</button>`).join('');
  section.querySelectorAll('.backlink-row').forEach(btn=>{
    btn.onclick = ()=>openReader(btn.dataset.id);
  });
  mountEl.appendChild(section);
}

// ---- Copy button on fenced code blocks ----
// Reads straight from the rendered <code> element's textContent rather than
// keeping a separate raw copy anywhere — the browser has already turned any
// escaped entities (&lt; etc.) back into their literal characters by the
// time this runs, so it's just the original code, verbatim.
async function writeClipboardText(text){
  try{
    await navigator.clipboard.writeText(text);
  } catch(err){
    // Clipboard API can be unavailable (e.g. a non-secure context) — fall
    // back to the old select-and-execCommand trick.
    const ta = document.createElement('textarea');
    ta.value = text; ta.style.position = 'fixed'; ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    try{ document.execCommand('copy'); } catch(e2){ /* best-effort only */ }
    document.body.removeChild(ta);
  }
  clipScheduleClear(text);
}
function flashCopied(btn){
  if(btn._copyTimer) clearTimeout(btn._copyTimer);
  else btn._copyOrig = btn.textContent;
  btn.textContent = 'Copied!';
  btn.classList.add('copied');
  btn._copyTimer = setTimeout(()=>{ btn.textContent = btn._copyOrig; btn.classList.remove('copied'); btn._copyTimer = null; }, 1500);
}
async function copyCodeBlock(btn){
  // v1.60.0: a ```lines block has one <code> per row; the top Copy button copies every row, one per line.
  const codes = btn.closest('.code-block').querySelectorAll('code');
  const text = [...codes].map(c=>c.textContent).join('\n');
  await writeClipboardText(text);
  flashCopied(btn);
}
// v1.60.0: the Copy button at the end of one row of a ```lines block — copies just that row.
async function copyCodeLine(btn){
  const codeEl = btn.closest('.cl-row').querySelector('code');
  await writeClipboardText(codeEl.textContent);
  flashCopied(btn);
}

// ---- Inserting a picture into a note ----
// Embedded directly as a resized/compressed data: URI right in the note's
// own (encrypted) markdown text — same idea as the item cover image, just
// bigger, since here it's meant to be read rather than shown as a thumbnail.
// That keeps a note fully self-contained: it survives export/import and
// doesn't break if some other shelf item is later deleted or renamed, unlike
// a shelf://<id> link would. The full data URI never actually appears in the
// textarea itself, though — it's added to curNoteImageRefs and only a short
// `img:N` placeholder is inserted; see collapseImagesForEdit/
// expandImagesForSave above for how that round-trips through Save.
async function onNoteImagePick(e){
  const f = e.target.files[0];
  e.target.value = '';
  await insertNoteImageFile(f);
}
// Shared by the 📷 file picker above and the clipboard-paste handler below —
// both end up with a plain File/Blob to resize and drop into the note the
// same way, so the actual insert logic only needs to live once.
async function insertNoteImageFile(f){
  if(!f) return;
  let dataUrl;
  try{ dataUrl = await resizeCoverImage(f, 900, 0.82); }
  catch(err){ alert("Couldn't use that image \u2014 try a different file."); return; }
  curNoteImageRefs.push(dataUrl);
  pushUndoBeforeEdit();
  const ta = document.getElementById('mdEditArea');
  const start = ta.selectionStart, end = ta.selectionEnd;
  const md = `![image ${curNoteImageRefs.length}](img:${curNoteImageRefs.length})\n`;
  ta.value = ta.value.slice(0, start) + md + ta.value.slice(end);
  ta.focus();
  const newPos = start + md.length;
  ta.setSelectionRange(newPos, newPos);
}
// Ctrl+V (desktop) or the long-press "Paste" menu (mobile) on the note
// textarea — if the clipboard is carrying an image (e.g. a screenshot copied
// straight from the OS, not saved to a file first), insert it the same way
// the 📷 button does instead of pasting nothing/garbage. Falls through to the
// browser's normal text paste when the clipboard has no image on it.
function onNoteEditPaste(e){
  const items = e.clipboardData && e.clipboardData.items;
  if(!items) return;
  for(const item of items){
    if(item.kind === 'file' && item.type && item.type.startsWith('image/')){
      e.preventDefault();
      insertNoteImageFile(item.getAsFile());
      return;
    }
  }
}

// Dragging picture files from the OS file manager onto the note textarea
// (v1.44.0) — same insert path as paste and the 📷 button. Without these
// handlers the browser's default for a dropped file is to navigate away to it,
// which would throw away the open editor. So ANY file drag is claimed here;
// non-pictures are refused with a message instead. While dragging, only the
// item kinds/types are readable (not the files), so dragover just checks for
// "Files". The picture goes in at the caret's last position (a textarea gives
// no way to map the drop point to a text offset), one after another if
// several files are dropped.
function dragHasFiles(e){ return !!(e.dataTransfer && Array.from(e.dataTransfer.types || []).includes('Files')); }
function onNoteEditDragOver(e){
  if(!dragHasFiles(e)) return;              // plain text drags keep the browser's own behaviour
  e.preventDefault();
  e.dataTransfer.dropEffect = 'copy';
  e.currentTarget.classList.add('drag-over');
}
function onNoteEditDragLeave(e){ e.currentTarget.classList.remove('drag-over'); }
const NOTE_AUDIO_EXT = /\.(mp3|m4a|wav|ogg|oga|opus|aac|flac|weba|webm)$/i;
function isDroppedAudio(f){ return (f.type && f.type.startsWith('audio/')) || NOTE_AUDIO_EXT.test(f.name || ''); }
// Dropping an audio file (v1.46.1): the recording is embedded IN THE NOTE,
// exactly like a dropped picture — no shelf item is created. It is read as a
// data: URI, kept in curNoteAudioRefs, and only a short `[name](aud:N)`
// placeholder goes in the textarea; Save expands it back to the real
// `[name](data:audio/...)` link (see collapseImagesForEdit /
// expandImagesForSave), and reading view renders that as a native player.
// Audio is much bigger than a resized picture and cannot be shrunk, so each
// file is capped at NOTE_AUDIO_MAX; longer recordings belong on the shelf
// (+ Add) and can be linked with the toolbar button.
const NOTE_AUDIO_MAX = 15 * 1024 * 1024;
function readFileAsDataUrl(f){
  return new Promise((res, rej)=>{
    const r = new FileReader();
    r.onload = ()=>res(r.result);
    r.onerror = ()=>rej(r.error);
    r.readAsDataURL(f);
  });
}
async function insertNoteAudioFile(f){
  if(f.size > NOTE_AUDIO_MAX){
    alert(`"${f.name}" is ${(f.size / 1048576).toFixed(1)} MB \u2014 too big to embed in a note (limit ${NOTE_AUDIO_MAX / 1048576} MB). Add it to your shelf with + Add instead, then link it with the \u{1F3B5} toolbar button.`);
    return false;
  }
  let dataUrl;
  try{ dataUrl = await readFileAsDataUrl(f); }
  catch(err){ alert("Couldn't read that audio file \u2014 try a different file."); return false; }
  // Some browsers leave the MIME type off for less common extensions
  // ("data:application/octet-stream;..."), which would not render as audio.
  if(!/^data:audio\//i.test(dataUrl)){
    const ext = ((f.name || '').match(/\.(\w+)$/) || [])[1];
    dataUrl = dataUrl.replace(/^data:[^;,]*/, 'data:' + (f.type && f.type.startsWith('audio/') ? f.type : 'audio/' + (ext ? ext.toLowerCase() : 'mpeg')));
  }
  curNoteAudioRefs.push(dataUrl);
  pushUndoBeforeEdit();
  const ta = document.getElementById('mdEditArea');
  const start = ta.selectionStart, end = ta.selectionEnd;
  const label = ((f.name || 'Recording').replace(/\.[^.]+$/, '') || 'Recording').replace(/[[\]]/g, '');
  const md = `[${label}](aud:${curNoteAudioRefs.length})\n`;
  ta.value = ta.value.slice(0, start) + md + ta.value.slice(end);
  ta.focus();
  const newPos = start + md.length;
  ta.setSelectionRange(newPos, newPos);
  ta.dispatchEvent(new Event('input', { bubbles:true }));   // draft autosave, undo grouping
  return true;
}
async function onNoteEditDrop(e){
  if(!dragHasFiles(e)) return;
  e.preventDefault();
  e.currentTarget.classList.remove('drag-over');
  const files = Array.from(e.dataTransfer.files || []);
  let used = 0;
  for(const f of files){
    if(f.type && f.type.startsWith('image/')){ await insertNoteImageFile(f); used++; }
    else if(isDroppedAudio(f)){ if(await insertNoteAudioFile(f)) used++; }
  }
  if(!used) alert('Only picture or audio files can be dropped into a note.');
  else if(used < files.length) alert('Some dropped files were skipped \u2014 only pictures and audio can be added to a note.');
}

// ---- Inserting a table template into a note ----
// Drops a ready-to-edit pipe table at the cursor rather than trying to offer
// a real table-editing UI in a plain <textarea> — the person fills in / adds
// rows and columns as plain markdown text, same as they would in Obsidian or
// any other markdown editor. renderMarkdown() below is what turns this
// syntax back into an actual <table> in the read view.
// ---- Bold / heading toolbar buttons ----
// For people who don't already know Markdown syntax by heart: wraps the
// current selection in ** ** (or, with nothing selected, drops an empty
// **bold text** placeholder with the words pre-selected so typing replaces
// them, same as most rich editors do for an empty bold toggle).
function toggleBoldAtSelection(){ toggleWrapAtSelection('**', 'bold text'); }
function toggleItalicAtSelection(){ toggleWrapAtSelection('*', 'italic text'); }
// ---- Strikethrough / highlight toolbar buttons (v1.33.0) ----
// Same idea as the Bold button, but a real on/off toggle: tapping again on
// text that is already wrapped removes the delimiters (whether the selection
// is just the inside, or includes them). Two details come from the renderer
// (applyInlineMarks): the text between delimiters may not start or end with
// a space, so surrounding whitespace in the selection (a double-tap often
// grabs the trailing space) is kept OUTSIDE the delimiters; and a mark never
// spans a line break, so a multi-line selection is wrapped line by line,
// leaving any list / checkbox / quote / heading prefix in front —
// "- [ ] buy milk" becomes "- [ ] ~~buy milk~~", which still renders as a
// checklist item. With nothing selected it drops a placeholder with the
// words pre-selected, like Bold.
const MARK_LINE_PREFIX = /^\s*(?:[-*+]\s+(?:\[[ xX]\]\s+)?|\d+[.)]\s+|>\s*|#{1,6}\s+)?/;
function markSplitLine(line){
  const prefix = line.match(MARK_LINE_PREFIX)[0];
  const m = line.slice(prefix.length).match(/^(\s*)([\s\S]*?)(\s*)$/);
  return { prefix, lead: m[1], inner: m[2], trail: m[3] };
}
// Bold ("**") and italic ("*") share a character, so a plain startsWith/
// endsWith check can't tell them apart: "**x**" would look italic-wrapped.
// Compare the RUNS of stars instead — italic is present when the shorter run
// is odd (1 or 3, as in "***x***"), bold when it is 2 or more.
function starRun(v, pos, dir){
  let c = 0;
  while(v[dir < 0 ? pos - 1 - c : pos + c] === '*') c++;
  return c;
}
function starDelimPresent(d, before, after){
  const m = Math.min(before, after);
  return d === '**' ? m >= 2 : (m % 2 === 1);
}
function markInnerIsWrapped(inner, d){
  if(d[0] === '*'){
    if(!/[^*]/.test(inner)) return false;
    const lead = inner.length - inner.replace(/^\*+/, '').length;
    const trail = inner.length - inner.replace(/\*+$/, '').length;
    return starDelimPresent(d, lead, trail);
  }
  return inner.length > 2*d.length && inner.startsWith(d) && inner.endsWith(d);
}
function toggleWrapAtSelection(d, placeholder){
  pushUndoBeforeEdit();
  const ta = document.getElementById('mdEditArea');
  const v = ta.value, start = ta.selectionStart, end = ta.selectionEnd, n = d.length;
  const sel = v.slice(start, end);
  if(sel.includes('\n')){
    const ls = start ? v.lastIndexOf('\n', start - 1) + 1 : 0;
    let le = v.indexOf('\n', end); if(le === -1) le = v.length;
    const parts = v.slice(ls, le).split('\n').map(l => ({ l, ...markSplitLine(l) }));
    const live = parts.filter(x => x.inner);
    const allWrapped = live.length > 0 && live.every(x => markInnerIsWrapped(x.inner, d));
    const out = parts.map(x=>{
      if(!x.inner) return x.l;
      if(allWrapped) return x.prefix + x.lead + x.inner.slice(n, -n) + x.trail;
      if(markInnerIsWrapped(x.inner, d)) return x.l;
      return x.prefix + x.lead + d + x.inner + d + x.trail;
    }).join('\n');
    ta.value = v.slice(0, ls) + out + v.slice(le);
    ta.focus();
    ta.setSelectionRange(ls, ls + out.length);
    return;
  }
  const m = sel.match(/^(\s*)([\s\S]*?)(\s*)$/);
  const inner = m[2];
  if(!inner){
    ta.value = v.slice(0, end) + d + placeholder + d + v.slice(end);
    ta.focus();
    ta.setSelectionRange(end + n, end + n + placeholder.length);
    return;
  }
  const is = start + m[1].length, ie = is + inner.length;
  const surrounded = d[0] === '*'
    ? starDelimPresent(d, starRun(v, is, -1), starRun(v, ie, 1))
    : (is >= n && v.slice(is - n, is) === d && v.slice(ie, ie + n) === d);
  if(surrounded){
    ta.value = v.slice(0, is - n) + inner + v.slice(ie + n);
    ta.focus();
    ta.setSelectionRange(is - n, ie - n);
  } else if(markInnerIsWrapped(inner, d)){
    const bare = inner.slice(n, -n);
    ta.value = v.slice(0, is) + bare + v.slice(ie);
    ta.focus();
    ta.setSelectionRange(is, is + bare.length);
  } else {
    ta.value = v.slice(0, is) + d + inner + d + v.slice(ie);
    ta.focus();
    ta.setSelectionRange(is + n, is + n + inner.length);
  }
}
function toggleStrikeAtSelection(){ toggleWrapAtSelection('~~', 'strikethrough'); }
// v1.89.2: super- / subscript in notes. The selected characters, or with nothing selected the number (with its sign) just
// before the cursor, become real Unicode characters (\u00b3\u00b2, H\u2082O, \u207f): they copy, search and export like any text.
function scriptAtSelection(mode){
  const ta = document.getElementById('mdEditArea'); if(!ta) return;
  const v = ta.value; let a = ta.selectionStart, b = ta.selectionEnd;
  if(a === b){ const m = /[+\-]?[0-9]+$/.exec(v.slice(0, a)); if(!m) return; a -= m[0].length; }
  const sel = v.slice(a, b), out = Array.from(sel).map(ch => skMapChar(ch, mode)).join('');
  if(out === sel) return;
  noteReplaceRange(ta, a, b, out);
  ta.setSelectionRange(a + out.length, a + out.length);
}
function toggleHighlightAtSelection(){ toggleWrapAtSelection('==', 'highlight'); }
// ---- Text style menu (v1.65.0): small text, text colour, highlight colour ----
// Writes {small:text} / {red:text} / {bg-yellow:text} / {ff8800:text} around the selection (see
// applyStyleSpans). Same on/off behaviour as the other toolbar buttons: the same style on the same text takes it
// off, another colour of the same kind swaps it. Text colour, highlight colour and small text stack, so
// {red:{small:text}} is small AND red. Several selected lines are styled line by line.
function braceBalanced(str){
  let d = 0;
  for(const ch of str){ if(ch === '{') d++; else if(ch === '}'){ d--; if(d < 0) return false; } }
  return d === 0;
}
// {k:body} wrapped exactly around [is, ie) — either just outside the selection or including the braces.
function styleWrapAround(v, is, ie){
  const head = v.slice(Math.max(0, is - 20), is).match(/\{([^{}:\s]+):$/);
  if(head && STYLE_KEY_RE.test(head[1]) && v[ie] === '}' && braceBalanced(v.slice(is, ie)))
    return { k: head[1], a: is - head[0].length, b: is, c: ie, d: ie + 1 };
  const m = v.slice(is, ie).match(/^\{([^{}:\s]+):([\s\S]*)\}$/);
  if(m && STYLE_KEY_RE.test(m[1]) && braceBalanced(m[2]))
    return { k: m[1], a: is, b: is + m[1].length + 2, c: ie - 1, d: ie };
  return null;
}
function styleTextOnce(inner, key){
  const m = inner.match(/^\{([^{}:\s]+):([\s\S]*)\}$/);
  const w = m && STYLE_KEY_RE.test(m[1]) && braceBalanced(m[2]) ? m : null;
  const group = key === 'clear' ? null : styleGroup(key);
  if(w && (key === 'clear' || styleGroup(w[1]) === group)) return w[1] === key || key === 'clear' ? w[2] : `{${key}:${w[2]}}`;
  return key === 'clear' ? inner : `{${key}:${inner}}`;
}
function applyTextStyle(key){
  closeStyleMenu();
  const ta = document.getElementById('mdEditArea');
  if(!ta || !(key === 'clear' || STYLE_KEY_RE.test(key))) return;
  pushUndoBeforeEdit();
  const v = ta.value, start = ta.selectionStart, end = ta.selectionEnd;
  const sel = v.slice(start, end);
  if(sel.includes('\n')){
    const ls = start ? v.lastIndexOf('\n', start - 1) + 1 : 0;
    let le = v.indexOf('\n', end); if(le === -1) le = v.length;
    const out = v.slice(ls, le).split('\n').map(l=>{
      const x = markSplitLine(l);
      return x.inner ? x.prefix + x.lead + styleTextOnce(x.inner, key) + x.trail : l;
    }).join('\n');
    ta.value = v.slice(0, ls) + out + v.slice(le);
    ta.focus(); ta.setSelectionRange(ls, ls + out.length);
    noteStyleChanged(ta);
    return;
  }
  const m = sel.match(/^(\s*)([\s\S]*?)(\s*)$/);
  const inner = m[2];
  if(!inner){
    if(key === 'clear') return;
    const ph = key === 'small' ? 'small text' : 'text';
    ta.value = v.slice(0, end) + `{${key}:${ph}}` + v.slice(end);
    ta.focus(); ta.setSelectionRange(end + key.length + 2, end + key.length + 2 + ph.length);
    noteStyleChanged(ta);
    return;
  }
  const is = start + m[1].length, ie = is + inner.length;
  const w = styleWrapAround(v, is, ie);
  const group = key === 'clear' ? null : styleGroup(key);
  if(w && (key === 'clear' || styleGroup(w.k) === group)){
    const swap = key !== 'clear' && w.k !== key;
    const open = swap ? `{${key}:` : '', close = swap ? '}' : '';
    const body = v.slice(w.b, w.c);
    ta.value = v.slice(0, w.a) + open + body + close + v.slice(w.d);
    ta.focus(); ta.setSelectionRange(w.a + open.length, w.a + open.length + body.length);
  } else if(key === 'clear'){
    return;
  } else {
    ta.value = v.slice(0, is) + `{${key}:` + inner + '}' + v.slice(ie);
    ta.focus(); ta.setSelectionRange(is + key.length + 2, is + key.length + 2 + inner.length);
  }
  noteStyleChanged(ta);
}
function noteStyleChanged(ta){ ta.dispatchEvent(new Event('input', { bubbles:true })); }
// <input type=color> gives "#rrggbb"; the note stores the six digits without the "#".
function applyCustomStyle(kind){
  const el = document.getElementById(kind === 'bg' ? 'styleCustomBg' : kind === 'line' ? 'styleCustomLine' : 'styleCustomText');
  const hex = el && /^#[0-9a-fA-F]{6}$/.test(el.value) ? el.value.slice(1).toLowerCase() : '';
  if(!hex) return;
  if(kind === 'line') applyLineColor(hex);
  else applyTextStyle(kind === 'bg' ? 'bg-' + hex : hex);
}
// v1.69.0: colour for a divider. If the cursor is on a divider line (---, *** or ___, with or without a
// colour) that line is recoloured ('plain' takes the colour off); otherwise a new coloured divider is inserted
// after the cursor / selection (the selected text is kept). (---, ___ and *** are the markdown divider spellings,
// but *** has always been drawn as emphasis, not as a line, so only --- and ___ count here.)
function applyLineColor(key){
  closeStyleMenu();
  const ta = document.getElementById('mdEditArea');
  if(!ta || !(key === 'plain' || hrKeyOk(key))) return;
  pushUndoBeforeEdit();
  const v = ta.value, pos = ta.selectionStart;
  const suffix = key === 'plain' ? '' : '{' + key + '}';
  const ls = pos ? v.lastIndexOf('\n', pos - 1) + 1 : 0;
  let le = v.indexOf('\n', pos); if(le === -1) le = v.length;
  const m = v.slice(ls, le).match(/^(\s*)(-{3,}|_{3,})\s*(?:\{[^{}\n]*\})?\s*$/);   // *** is not drawn as a divider (it reads as emphasis), so it is not recoloured
  if(m){
    const nl = m[1] + m[2] + suffix;
    ta.value = v.slice(0, ls) + nl + v.slice(le);
    ta.focus(); ta.setSelectionRange(ls + nl.length, ls + nl.length);
    return;
  }
  const end = ta.selectionEnd;
  const block = (end > 0 && v[end - 1] !== '\n' ? '\n\n' : '') + '---' + suffix + '\n\n';
  ta.value = v.slice(0, end) + block + v.slice(end);
  ta.focus(); ta.setSelectionRange(end + block.length, end + block.length);
}
function closeStyleMenu(){
  const menu = document.getElementById('styleMenu'), btn = document.getElementById('styleMenuBtn');
  if(menu) menu.style.display = 'none';
  if(btn) btn.setAttribute('aria-expanded', 'false');
  document.removeEventListener('pointerdown', styleMenuOutside, true);
}
function styleMenuOutside(e){
  const menu = document.getElementById('styleMenu'), btn = document.getElementById('styleMenuBtn');
  if(menu && !menu.contains(e.target) && !(btn && btn.contains(e.target))) closeStyleMenu();
}
function toggleStyleMenu(){
  const menu = document.getElementById('styleMenu'), btn = document.getElementById('styleMenuBtn');
  if(!menu) return;
  if(menu.style.display !== 'none'){ closeStyleMenu(); return; }
  menu.style.display = 'flex';
  if(btn) btn.setAttribute('aria-expanded', 'true');
  document.addEventListener('pointerdown', styleMenuOutside, true);
}
// Toggles a leading "## " on the current line — tapping again on an already-
// headed line removes it rather than stacking another #, so the button
// behaves like an on/off switch rather than only ever adding more.
function toggleHeadingAtLine(){
  pushUndoBeforeEdit();
  const ta = document.getElementById('mdEditArea');
  const value = ta.value;
  const pos = ta.selectionStart;
  const lineStart = value.lastIndexOf('\n', pos - 1) + 1;
  let lineEnd = value.indexOf('\n', pos);
  if(lineEnd === -1) lineEnd = value.length;
  const line = value.slice(lineStart, lineEnd);
  const existing = line.match(/^(#{1,6})\s+/);
  let newLine, delta;
  if(existing){
    newLine = line.slice(existing[0].length);
    delta = -existing[0].length;
  } else {
    newLine = '## ' + line;
    delta = 3;
  }
  ta.value = value.slice(0, lineStart) + newLine + value.slice(lineEnd);
  ta.focus();
  const newPos = Math.max(lineStart, pos + delta);
  ta.setSelectionRange(newPos, newPos);
}
// ---- Divider / timestamp toolbar buttons ----
// A plain "---" on its own line, surrounded by blank lines so renderMarkdown
// (which splits on blank lines) sees it as its own block and turns it into
// an <hr> rather than folding it into a neighboring paragraph.
function insertDivider(){
  pushUndoBeforeEdit();
  const ta = document.getElementById('mdEditArea');
  const start = ta.selectionStart, end = ta.selectionEnd;
  const needsLeadingBreak = start > 0 && ta.value[start-1] !== '\n';
  const block = (needsLeadingBreak ? '\n\n' : '') + '---\n\n';
  ta.value = ta.value.slice(0, start) + block + ta.value.slice(end);
  ta.focus();
  const newPos = start + block.length;
  ta.setSelectionRange(newPos, newPos);
}
// Drops the current date/time as plain text at the cursor — handy for diary
// entries and meeting notes. Only a leading break is forced (not a trailing
// one) so jotting several timestamped lines in a row doesn't leave a blank
// paragraph between every single one.
function insertTimestamp(){
  pushUndoBeforeEdit();
  const ta = document.getElementById('mdEditArea');
  const start = ta.selectionStart, end = ta.selectionEnd;
  const needsLeadingBreak = start > 0 && ta.value[start-1] !== '\n';
  const stamp = new Date().toLocaleString(undefined, {
    year:'numeric', month:'2-digit', day:'2-digit', hour:'2-digit', minute:'2-digit'
  });
  const insert = (needsLeadingBreak ? '\n' : '') + stamp;
  ta.value = ta.value.slice(0, start) + insert + ta.value.slice(end);
  ta.focus();
  const newPos = start + insert.length;
  ta.setSelectionRange(newPos, newPos);
}
function insertTableTemplate(){
  pushUndoBeforeEdit();
  const ta = document.getElementById('mdEditArea');
  const start = ta.selectionStart, end = ta.selectionEnd;
  const needsLeadingBreak = start > 0 && ta.value[start-1] !== '\n';
  const template = (needsLeadingBreak ? '\n\n' : '')
    + '| Column 1 | Column 2 | Column 3 |\n'
    + '| --- | --- | --- |\n'
    + '| Row 1 | Row 1 | Row 1 |\n'
    + '| Row 2 | Row 2 | Row 2 |\n\n';
  ta.value = ta.value.slice(0, start) + template + ta.value.slice(end);
  ta.focus();
  const newPos = start + template.length;
  ta.setSelectionRange(newPos, newPos);
}

let bmPanelOpen = false;
function toggleBookmarkPanel(){
  closeIndexPanel();
  settingsPanelOpen = false;
  document.getElementById('settingsPanel').style.display = 'none';
  outlinePanelOpen = false;
  document.getElementById('outlinePanel').style.display = 'none';
  bmPanelOpen = !bmPanelOpen;
  document.getElementById('bmPanel').style.display = bmPanelOpen ? 'block' : 'none';
}
// A bookmark's `idx` is only reliable until the note is next edited — adding
// or removing a paragraph above it shifts every idx below. `snippet` (the
// paragraph's own text, captured when the bookmark was made) is what
// survives that: findBlockForBookmark prefers an exact idx+snippet hit
// (nothing changed), falls back to hunting for that same text wherever it
// now lives (the paragraph just moved), then a looser prefix match (the
// paragraph was edited but still starts the same way), and only falls back
// to the stale idx — better than nothing — if none of that finds anything.
function bookmarkSnippet(el){ return el ? el.textContent.trim().slice(0,80) : ''; }
function findBlockForBookmark(bookmark){
  if(curTabs && bmTabIdx(bookmark) !== curTabIdx) return null;   // it lives on another tab
  const blocks = Array.from(document.querySelectorAll('.mdblock'));
  const byIdx = blocks.find(el=>Number(el.dataset.idx)===bookmark.idx);
  if(byIdx && bookmarkSnippet(byIdx)===bookmark.snippet) return byIdx;
  if(bookmark.snippet){
    const bySnippet = blocks.find(el=>bookmarkSnippet(el)===bookmark.snippet);
    if(bySnippet) return bySnippet;
    const head = bookmark.snippet.slice(0, 30);
    const byPrefix = head && blocks.find(el=>el.textContent.trim().startsWith(head));
    if(byPrefix) return byPrefix;
  }
  return byIdx || null;
}
async function toggleBookmark(idx){
  const it = await getOne(curId);
  if(!it) return;
  const bookmarks = it.bookmarks || [];
  const el = document.querySelector(`.mdblock[data-idx="${idx}"]`);
  // Same fuzzy match as everywhere else, so tapping the ribbon on a spot
  // that's already bookmarked (even under a shifted idx) removes it instead
  // of adding a duplicate.
  const pos = bookmarks.findIndex(b => findBlockForBookmark(b) === el);
  if(pos>-1){
    bookmarks.splice(pos,1);
  } else {
    const snippet = bookmarkSnippet(el) || ('Paragraph '+(idx+1));
    const bm = {idx, snippet, createdAt:Date.now()};
    if(curTabs) bm.tab = curTabs[curTabIdx].name;
    bookmarks.push(bm);
  }
  try{ await putMetaOnly(curId, { bookmarks }); }
  catch(err){ if(isQuotaError(err)) alert("Your device's storage is full, so this bookmark couldn't be saved."); return; }
  updateBookmarkUI(bookmarks);
}
async function deleteBookmark(createdAt){
  const it = await getOne(curId);
  if(!it) return;
  const bookmarks = (it.bookmarks||[]).filter(b=>b.createdAt!==createdAt);
  try{ await putMetaOnly(curId, { bookmarks }); }
  catch(err){ /* removing a bookmark frees space, extremely unlikely to fail on quota */ }
  updateBookmarkUI(bookmarks);
}
async function jumpBookmark(createdAt){
  const it = await getOne(curId);
  const bm = it && (it.bookmarks||[]).find(b=>b.createdAt===createdAt);
  if(bm && curTabs && bmTabIdx(bm) >= 0 && bmTabIdx(bm) !== curTabIdx){
    await selectNoteTab(String(bmTabIdx(bm)));          // refuses (with a message) while editing / a draft is open
    if(bmTabIdx(bm) !== curTabIdx){ bmPanelOpen = false; document.getElementById('bmPanel').style.display = 'none'; return; }
  }
  const el = bm && findBlockForBookmark(bm);
  if(el){ revealBlock(el); el.scrollIntoView({block:'center', behavior:'smooth'}); }
  else if(bm) alert("Couldn't find that spot anymore — this part of the note may have changed a lot since the bookmark was made.");
  bmPanelOpen = false;
  document.getElementById('bmPanel').style.display = 'none';
}
function updateBookmarkUI(bookmarks){
  document.querySelectorAll('.mdblock').forEach(el=>el.classList.remove('bookmarked'));
  bookmarks.forEach(b=>{
    const el = findBlockForBookmark(b);
    if(el) el.classList.add('bookmarked');
  });
  document.getElementById('bmCount').textContent = bookmarks.length ? ' '+bookmarks.length : '';
  document.getElementById('bmBtn').classList.toggle('active', bookmarks.length>0);
  const panel = document.getElementById('bmPanel');
  if(!bookmarks.length){
    panel.innerHTML = `<div class="bmempty">No bookmarks yet — tap the ribbon next to a paragraph to save your spot.</div>`;
    return;
  }
  const tabRank = b=>{ const i = bmTabIdx(b); return i < 0 ? 9999 : i; };
  panel.innerHTML = bookmarks.slice().sort((a,b)=>tabRank(a)-tabRank(b) || a.idx-b.idx).map(b=>`
    <div class="bmrow">
      <div class="snip" data-on-click="jumpBookmark" data-args-click="[${Number(b.createdAt)}]">${curTabs && curTabs.length > 1 && b.tab != null ? `<small class="bmtab">${escapeHtml(b.tab)} · </small>` : ''}${escapeHtml(b.snippet)}</div>
      <button class="rm" data-on-click="deleteBookmark" data-args-click="[${Number(b.createdAt)}]" data-stop-click title="Remove bookmark">&times;</button>
    </div>`).join('');
}

// ---- Outline / table of contents ----
// Auto-generated from a note's own # to ###### headings — nothing is stored;
// it's rebuilt from the live rendered DOM every time the note (re)renders,
// the same "derive it, don't persist it" approach the Tags feature uses.
// Reuses the bookmark panel's look (.bmpanel/.bmrow chrome) but each row
// jumps to a heading's .mdblock instead of a saved spot, and there's no
// per-row remove button since there's nothing to delete — the note's own
// headings ARE the outline.
// ---- Index dropdown in the reader top bar (v1.54.0) ----
// If the shelf has a note titled "Index" (any case), every OTHER item's reader gets an
// "Index ▾" button. Tapping it drops down that note's own content (the ```index block
// or any hand-written links) so you can jump straight to another item without going
// back to the shelf. Nothing is stored: the button is decided each time an item opens,
// and the panel is rendered fresh each time it's opened, so it never goes stale.
let indexPanelOpen = false, indexNoteId = null, indexPanelToken = 0;
async function refreshIndexBtn(forId){
  const btn = document.getElementById('indexBtn');
  const items = await getAll(); // metadata only, nothing decrypted
  if(curId !== forId) return; // the reader moved on while we were looking
  const ix = items.find(it=>it.type === 'markdown' && (it.title || '').trim().toLowerCase() === 'index');
  if(ix && ix.id !== forId){ indexNoteId = ix.id; btn.style.display = 'flex'; }
  else { indexNoteId = null; btn.style.display = 'none'; }
}
function closeIndexPanel(){
  indexPanelOpen = false;
  indexPanelToken++; // a render still in flight must not reopen it
  const panel = document.getElementById('indexPanel');
  if(panel) panel.style.display = 'none';
  const btn = document.getElementById('indexBtn');
  if(btn){ btn.classList.remove('active'); btn.setAttribute('aria-expanded', 'false'); }
}
async function toggleIndexPanel(){
  if(indexPanelOpen){ closeIndexPanel(); return; }
  if(!indexNoteId) return;
  // only one top-bar panel at a time
  settingsPanelOpen = false; document.getElementById('settingsPanel').style.display = 'none';
  bmPanelOpen = false; document.getElementById('bmPanel').style.display = 'none';
  outlinePanelOpen = false; document.getElementById('outlinePanel').style.display = 'none';
  const token = ++indexPanelToken;
  indexPanelOpen = true;
  const panel = document.getElementById('indexPanel');
  const btn = document.getElementById('indexBtn');
  btn.classList.add('active'); btn.setAttribute('aria-expanded', 'true');
  panel.innerHTML = '<div class="index-loading">Loading…</div>';
  panel.style.display = 'block';
  const ix = await getOne(indexNoteId);
  if(token !== indexPanelToken) return; // closed / superseded while loading
  if(!ix || ix.type !== 'markdown'){ panel.innerHTML = '<div class="index-empty">The Index note is no longer on your shelf.</div>'; return; }
  const map = await buildLinkTypeMap();
  if(token !== indexPanelToken) return;
  const body = document.createElement('div');
  body.className = 'mdbody';
  body.innerHTML = renderMarkdown(parseNoteTabs(ix.content).map(t=>t.text).join('\n\n'), map);
  // The reader's own bookmark / outline / find code looks up ".mdblock[data-idx]" across
  // the whole document. Strip those hooks so this copy can never be matched by them.
  body.querySelectorAll('.mdblock').forEach(b=>{
    b.classList.remove('mdblock');
    b.removeAttribute('data-idx');
    b.querySelectorAll(':scope > .bm-btn').forEach(x=>x.remove());
  });
  wireNoteLinks(body); // tapping an item runs openReader(), which closes this panel
  panel.innerHTML = '';
  panel.appendChild(body);
}

let outlinePanelOpen = false;
// v1.57.0: on a wide screen (PC / tablet landscape, >= 800px) the outline is not a dropdown any
// more — it is docked as a left column beside the note, open by default, and the ☰ button just
// shows / hides that column (remembered in prefs.tocSideHidden). On a narrow screen (phone) nothing
// changes: ☰ still opens the dropdown. The docked look is all CSS (#reader.toc-side); this function
// only decides when the class is on. outlinePanelOpen stays false while docked, so the dropdown's
// outside-click / Escape logic never touches the docked column.
function outlineIsWide(){
  return typeof window.matchMedia === 'function' && !!window.matchMedia('(min-width: 800px)').matches;
}
function applyOutlineDock(){
  const reader = document.getElementById('reader');
  const btn = document.getElementById('outlineBtn');
  if(!reader || !btn) return;
  const has = btn.style.display !== 'none';   // the open note has headings / callouts
  const wide = outlineIsWide();
  const side = wide && has && !prefs.tocSideHidden;
  reader.classList.toggle('toc-side', side);
  btn.classList.toggle('active', side);
  if(wide && has){
    outlinePanelOpen = false;                  // a leftover dropdown from a narrower window
    document.getElementById('outlinePanel').style.display = 'none';
  }
}
if(typeof window.matchMedia === 'function'){
  const mq = window.matchMedia('(min-width: 800px)');
  const onDockChange = ()=>{ outlinePanelOpen = false; document.getElementById('outlinePanel').style.display = 'none'; applyOutlineDock(); };
  if(mq && mq.addEventListener) mq.addEventListener('change', onDockChange);
  else if(mq && mq.addListener) mq.addListener(onDockChange);
}
function toggleOutlinePanel(){
  if(outlineIsWide()){
    prefs.tocSideHidden = !prefs.tocSideHidden;
    applyOutlineDock();
    putPrefs(prefs).catch(()=>{});
    return;
  }
  closeIndexPanel();
  settingsPanelOpen = false;
  document.getElementById('settingsPanel').style.display = 'none';
  bmPanelOpen = false;
  document.getElementById('bmPanel').style.display = 'none';
  outlinePanelOpen = !outlinePanelOpen;
  document.getElementById('outlinePanel').style.display = outlinePanelOpen ? 'block' : 'none';
}

// v1.55.0: the top-bar panels (⚙ settings, ☰ outline, 🔖 bookmarks, Index ▾) used to close only
// when you tapped the SAME button again. Now a tap anywhere outside the open panel closes it too,
// and so does Escape. A tap on a panel's own toggle button is left alone (that button's own
// handler opens/closes it), and a tap inside a panel never closes it. The listener is capture-phase,
// so it runs before the tapped element's own handler and never blocks it (no preventDefault).
function anyTopBarPanelOpen(){
  return !!(settingsPanelOpen || bmPanelOpen || outlinePanelOpen || indexPanelOpen);
}
function closeTopBarPanels(){
  closeIndexPanel();
  settingsPanelOpen = false; document.getElementById('settingsPanel').style.display = 'none';
  bmPanelOpen = false; document.getElementById('bmPanel').style.display = 'none';
  outlinePanelOpen = false; document.getElementById('outlinePanel').style.display = 'none';
}
document.addEventListener('click', (e)=>{
  if(!anyTopBarPanelOpen()) return;
  const t = e.target;
  if(!t || !t.closest) return;
  if(t.closest('#settingsPanel, #bmPanel, #outlinePanel, #indexPanel')) return; // inside a panel
  if(t.closest('#settingsBtn, #bmBtn, #outlineBtn, #indexBtn')) return;         // a toggle button
  closeTopBarPanels();
}, true);
document.addEventListener('keydown', (e)=>{
  if(e.key !== 'Escape' || !anyTopBarPanelOpen()) return;
  if(typeof cmdPaletteOpen !== 'undefined' && cmdPaletteOpen) return; // the palette owns Escape
  closeTopBarPanels();
});
// container is the rendered .mdbody element — h1-h6 tags only ever
// appear as the very first thing in whatever .mdblock they belong to (see
// renderMarkdown's block classification), so each heading's own block
// carries the data-idx that jumpBookmark's scroll-to logic already uses.
function buildOutline(container){
  // v1.56.2: callout cards (\"> [!type] Title\") are listed as a small italic row showing the card's
  // title (v1.57.1: always flush-left, not nested under the heading above). Plain quotes (\"> text\") are NOT listed
  // (they were in v1.56.0/v1.56.1).
  const outline = [];
  let curLevel = 0;
  container.querySelectorAll('h1, h2, h3, h4, h5, h6, .callout').forEach(el=>{
    const block = el.closest('.mdblock');
    if(!block) return;
    if(el.tagName[0] !== 'H'){
      const t = el.querySelector('.callout-title');
      let text = '';
      if(t){
        const clone = t.cloneNode(true);
        clone.querySelectorAll('.callout-icon').forEach(i=>i.remove());
        text = clone.textContent.trim();
      }
      if(text.length > 80) text = text.slice(0, 80).trimEnd() + '…';
      outline.push({ idx: Number(block.dataset.idx), level: 1, text, callout: true }); // v1.57.1: always flush-left
      return;
    }
    curLevel = Number(el.tagName[1]);
    outline.push({ idx: Number(block.dataset.idx), level: curLevel, text: el.textContent.trim() });
  });
  return outline;
}
function jumpOutline(idx){
  const el = document.querySelector(`.mdblock[data-idx="${idx}"]`);
  if(el){ revealBlock(el); el.scrollIntoView({block:'center', behavior:'smooth'}); }
  outlinePanelOpen = false;
  document.getElementById('outlinePanel').style.display = 'none';
}
function updateOutlineUI(outline){
  const btn = document.getElementById('outlineBtn');
  const panel = document.getElementById('outlinePanel');
  if(!outline.length){
    btn.style.display = 'none';
    panel.style.display = 'none';
    outlinePanelOpen = false;
    applyOutlineDock();
    return;
  }
  btn.style.display = 'flex';
  panel.innerHTML = `<div class="outline-tools"><button type="button" data-on-click="foldAllHeadings" data-args-click='[true]'>Collapse all</button>`
    + `<button type="button" data-on-click="foldAllHeadings" data-args-click='[false]'>Expand all</button></div>`
    + outline.map(o=>
    `<button type="button" class="outline-row" data-level="${o.level}"${o.callout ? ' data-kind="callout"' : ''} data-on-click="jumpOutline" data-args-click="[${Number(o.idx)}]">${escapeHtml(o.text) || (o.callout ? '(untitled callout)' : '(untitled heading)')}</button>`
  ).join('');
  applyOutlineDock();
}

// ---- Heading fold (v1.37.0) ----
// Obsidian-style: every heading (H1-H6) that has something under it gets an
// arrow at the right edge of its row; collapsing hides everything up to the
// next heading of the SAME OR HIGHER rank (so an H2 swallows its H3s, but the
// next H2 — or an H1 — ends the section). Collapse state is pure view state:
// the note text is never touched, and a heading's own text/bookmark snippet
// doesn't change either (the arrow is a CSS-drawn, text-less button).
//
// State lives in curFolds — a Set of heading keys ("level|text|nth-with-that-
// level-and-text") — and is saved per note in its encrypted metadata as
// `folds`, so a collapsed note stays collapsed next time. Keys are text-based
// so they survive edits elsewhere in the note; retitle a heading and its
// fold state is dropped (pruned on the next render). Not part of exports.
let curFolds = new Set();
function blockHeadingLevel(block){
  const h = Array.from(block.children).find(c=>/^H[1-6]$/.test(c.tagName));
  return h ? Number(h.tagName[1]) : 0;
}
function saveFoldState(){
  const id = curId;
  if(!id) return;
  // View state, like reading progress: a failed save (e.g. storage full) is silent.
  putMetaOnly(id, { folds: Array.from(curFolds) }).catch(()=>{});
}
// Recomputes which blocks are hidden from the .fold-collapsed classes. A
// collapsed heading nested inside another collapsed one keeps its own state
// (it's simply hidden too), so expanding the outer one restores the inner.
function applyFolds(container){
  let hideLevel = 0; // 0 = not inside a collapsed section
  container.querySelectorAll('.mdblock').forEach(block=>{
    const lvl = blockHeadingLevel(block);
    let hidden = false;
    if(lvl){
      if(hideLevel && lvl > hideLevel) hidden = true;
      else hideLevel = 0;
    } else if(hideLevel){
      hidden = true;
    }
    block.classList.toggle('fold-hidden', hidden);
    if(lvl && !hidden && block.classList.contains('fold-collapsed')) hideLevel = lvl;
  });
  applySectionCards(container);
}
// ---- Section cards (v1.61.0) ----
// With Sections = Cards (⚙ panel), each section is drawn as a card: a heading plus everything under it up
// to the next heading of the same or a higher rank. The blocks stay FLAT siblings (heading fold, bookmarks,
// tap-to-edit, find and the outline all rely on that), so a card is only painted with classes: sec-card on
// every block in it, sec-first / sec-last on its first and last VISIBLE block (a folded card is just its
// heading bar). Pure view state: nothing is stored in the note.
let curSecLevel = 'lv-auto';
function sectionCardLevel(blocks){
  if(curSecLevel !== 'lv-auto') return Number(curSecLevel.slice(2));
  const count = {};
  blocks.forEach(b=>{ const l = blockHeadingLevel(b); if(l) count[l] = (count[l] || 0) + 1; });
  const levels = Object.keys(count).map(Number).sort((a,b)=>a-b);
  // the highest rank that appears at least twice (a lone title above the real sections is not a card)
  return levels.find(l=>count[l] >= 2) || levels[0] || 0;
}
function applySectionCards(container){
  if(!container) return;
  const blocks = Array.from(container.querySelectorAll('.mdblock'));
  blocks.forEach(b=>b.classList.remove('sec-card', 'sec-first', 'sec-last'));
  if(document.documentElement.getAttribute('data-sections') !== 'cards') return;
  const L = sectionCardLevel(blocks);
  if(!L) return;
  let group = [];
  const close = ()=>{
    const vis = group.filter(b=>!b.classList.contains('fold-hidden'));
    vis.forEach(b=>b.classList.add('sec-card'));
    if(vis.length){ vis[0].classList.add('sec-first'); vis[vis.length - 1].classList.add('sec-last'); }
    group = [];
  };
  blocks.forEach(b=>{
    const lvl = blockHeadingLevel(b);
    if(lvl && lvl <= L){
      close();
      if(lvl === L) group.push(b); // a heading ABOVE the card level (e.g. the note's H1 title) stays plain
    } else if(group.length){
      group.push(b);
    }
  });
  close();
}
function setBlockFolded(block, folded){
  block.classList.toggle('fold-collapsed', folded);
  const btn = block.querySelector(':scope > .fold-btn');
  if(btn){
    btn.setAttribute('aria-expanded', folded ? 'false' : 'true');
    btn.title = folded ? 'Expand section' : 'Collapse section';
    btn.setAttribute('aria-label', btn.title);
  }
  if(block.dataset.foldKey){
    if(folded) curFolds.add(block.dataset.foldKey); else curFolds.delete(block.dataset.foldKey);
  }
}
function toggleFold(block){
  setBlockFolded(block, !block.classList.contains('fold-collapsed'));
  applyFolds(block.parentElement);
  saveFoldState();
}
function foldAllHeadings(collapse){
  const container = document.getElementById('mdView');
  if(!container) return;
  container.querySelectorAll('.mdblock.foldable').forEach(b=>setBlockFolded(b, collapse));
  applyFolds(container);
  saveFoldState();
}
// Un-hides a block that sits under a collapsed heading (outline / bookmark
// jump, find hit): opens every collapsed heading above it that governs it.
function revealBlock(block){
  if(!block || !block.classList.contains('fold-hidden')) return;
  let minLevel = blockHeadingLevel(block) || 7;
  for(let p = block.previousElementSibling; p; p = p.previousElementSibling){
    if(!p.classList.contains('mdblock')) continue;
    const lvl = blockHeadingLevel(p);
    if(lvl && lvl < minLevel){
      minLevel = lvl;
      if(p.classList.contains('fold-collapsed')) setBlockFolded(p, false);
    }
  }
  applyFolds(block.parentElement);
  saveFoldState();
}
// Called after every (re)render of a note, next to wireParagraphEdit.
function wireHeadingFold(container){
  const blocks = Array.from(container.querySelectorAll('.mdblock'));
  const seen = new Map();
  const live = new Set();
  blocks.forEach((block, i)=>{
    block.classList.remove('foldable', 'fold-collapsed', 'fold-hidden');
    const old = block.querySelector(':scope > .fold-btn');
    if(old) old.remove();
    delete block.dataset.foldKey;
    const lvl = blockHeadingLevel(block);
    if(!lvl) return;
    // Nothing under it before the next same-or-higher heading (or the end)?
    // Then there is nothing to fold, so no arrow.
    const next = blocks[i + 1];
    const nextLvl = next ? blockHeadingLevel(next) : -1;
    const hasRest = !!block.querySelector(':scope > .heading-rest');
    const hasBelow = !!next && !(nextLvl !== 0 && nextLvl <= lvl);
    if(!hasRest && !hasBelow) return;
    const h = Array.from(block.children).find(c=>/^H[1-6]$/.test(c.tagName));
    const base = lvl + '|' + h.textContent.trim().toLowerCase();
    const nth = seen.get(base) || 0;
    seen.set(base, nth + 1);
    const key = foldPrefix() + base + '|' + nth;
    block.dataset.foldKey = key;
    live.add(key);
    block.classList.add('foldable');
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'fold-btn';
    btn.onclick = (e)=>{ e.stopPropagation(); toggleFold(block); };
    block.appendChild(btn);
    setBlockFolded(block, curFolds.has(key));
  });
  let pruned = false;
  const fpfx = foldPrefix();
  const ownFold = k=>fpfx ? k.startsWith(fpfx) : !k.startsWith('\u00a7');   // only forget keys of THIS tab
  Array.from(curFolds).forEach(k=>{ if(ownFold(k) && !live.has(k)){ curFolds.delete(k); pruned = true; } });
  if(pruned) saveFoldState();
  applyFolds(container);
}


function closeReader(){
  closeExportItemMenu();
  if(!pdfConfirmLeave()) return;   // unsaved PDF edits: stay open if the user says no
  skLeave();
  pdfResetSession();
  dropTableUndo();
  flushDraftNow(); // leaving mid-edit keeps the draft (offered back next time this note is opened)
  stopDraftTimer();
  closeWikiAutocomplete();
  closeFindBar();
  closeIndexPanel();
  document.getElementById('reader').classList.remove('open');
  if(curBlobUrl){ URL.revokeObjectURL(curBlobUrl); curBlobUrl = null; }
  if(curPdfDoc){ curPdfDoc.loadingTask.destroy(); curPdfDoc = null; }
  curPdfRenderToken++; // invalidate any render still in flight for the closed item
  curPdfPage = 1; curPdfNumPages = 0;
  curId = null; curType = null;
  curReadOverride = null; settingsScope = 'app';
  applyPrefs(prefs); // back to the app-wide look
  refreshSettingsUI();
  updateMiniPlayer(); // the mini bar may need to reappear now that the reader isn't showing this track
  render();
}

// A block is a pipe table when its first line contains at least one `|` and
// its second line is a separator row made only of `|`, `-`, `:` and
// whitespace (with at least one dash) — the standard GFM-style table syntax
// that insertTableTemplate() inserts. Deliberately loose (doesn't check
// column counts line-to-line) to stay "minimal", matching the rest of this
// renderer.
function looksLikeTable(block){
  const lines = block.split('\n').filter(l=>l.trim());
  if(lines.length < 2) return false;
  if(!lines[0].includes('|')) return false;
  return /^[\s|:-]+$/.test(lines[1]) && lines[1].includes('-');
}
function splitTableRow(line){
  // "\|" is a literal pipe inside a cell (v1.38.0), so split on unescaped pipes only
  const cells = line.split(/(?<!\\)\|/).map(c=>c.replace(/\\\|/g, '|'));
  if(cells.length && cells[0].trim() === '') cells.shift();
  if(cells.length && cells[cells.length-1].trim() === '') cells.pop();
  return cells.map(c=>c.trim());
}
// A table cell can't hold a real line break in pipe-table syntax, so a
// multi-line cell is stored as "line one<br>line two" (v1.42.0). The note text
// is HTML-escaped before it gets here, so a typed <br> arrives as &lt;br&gt;;
// turn just that back into a real break and leave every other tag escaped.
function cellBreaks(c){ return c.replace(/&lt;br\s*\/?&gt;/gi, '<br>'); }

// ---- Merged cells (v1.43.0) ----
// Pipe tables have no spans, so two marker cells are used (the second is
// MultiMarkdown's own rowspan marker): a cell that is exactly "<<" is merged
// into the cell on its LEFT, and one that is exactly "^^" is merged into the
// cell ABOVE. Following those markers from any cell leads to its "root" (the
// real cell that holds the text); the root's colspan / rowspan is the extent
// of everything that leads back to it. "^^" in the header row or the first
// body row, and "<<" in the first column, have nothing to merge into and are
// kept as ordinary text. isL / isU test a cell's text, so the same code can
// run on raw cells (editing) and on HTML-escaped cells (rendering).
const MERGE_L = '<<', MERGE_U = '^^';
function tableSpans(grid, isL, isU){
  const at = (r, c)=>{ const v = grid[r][c]; return v == null ? '' : v; };
  const find = (r, c)=>{
    for(let g = 0; g < 2000; g++){
      const v = at(r, c);
      if(c > 0 && isL(v)) c--;
      else if(r >= 2 && c < grid[r - 1].length && isU(v)) r--;
      else break;
    }
    return [r, c];
  };
  const info = grid.map(row=>row.map(()=>null));
  const roots = grid.map((row, r)=>row.map((_, c)=>find(r, c)));
  grid.forEach((row, r)=>row.forEach((_, c)=>{
    if(roots[r][c][0] === r && roots[r][c][1] === c) info[r][c] = { covered:false, rs:1, cs:1 };
  }));
  grid.forEach((row, r)=>row.forEach((_, c)=>{
    const [rr, cc] = roots[r][c];
    if(rr === r && cc === c) return;
    info[r][c] = { covered:true };
    const f = info[rr][cc];
    f.rs = Math.max(f.rs, r - rr + 1);
    f.cs = Math.max(f.cs, c - cc + 1);
  }));
  return info;
}
const rawIsL = v => String(v == null ? '' : v).trim() === MERGE_L;
const rawIsU = v => String(v == null ? '' : v).trim() === MERGE_U;
const rawHasText = v => { const t = String(v == null ? '' : v).trim(); return !!t && t !== MERGE_L && t !== MERGE_U; };
// What can the root cell at (m,c) of a padded, rectangular raw matrix do?
// A neighbour can be merged in only if it is itself an unmerged-into root and
// lines up exactly (same rows for "right", same columns for "down"); the
// header row can't be merged downwards into the body.
function tableMergeState(matrix, m, c){
  const info = tableSpans(matrix, rawIsL, rawIsU);
  const f = info[m] && info[m][c];
  if(!f || f.covered) return null;
  let canRight = false, canDown = false, right = null, down = null;
  if(c + f.cs < matrix[m].length){ right = info[m][c + f.cs]; canRight = !!right && !right.covered && right.rs === f.rs; }
  if(m > 0 && m + f.rs < matrix.length){ down = info[m + f.rs][c]; canDown = !!down && !down.covered && down.cs === f.cs; }
  return { rs:f.rs, cs:f.cs, merged: f.rs > 1 || f.cs > 1, canRight, canDown, right, down };
}
// dir 'R' or 'D'. dry=true only reports whether text would be lost.
function tableMerge(matrix, m, c, dir, dry){
  const st = tableMergeState(matrix, m, c);
  if(!st || !(dir === 'R' ? st.canRight : st.canDown)) return { ok:false, lost:false };
  const n = dir === 'R' ? st.right : st.down;
  const r0 = dir === 'R' ? m : m + st.rs, c0 = dir === 'R' ? c + st.cs : c;
  const lost = rawHasText(matrix[r0][c0]);
  if(!dry){
    const rows = dir === 'R' ? st.rs : n.rs, cols = dir === 'R' ? n.cs : st.cs;
    for(let r = r0; r < r0 + rows; r++)
      for(let cc = c0; cc < c0 + cols; cc++) matrix[r][cc] = dir === 'R' ? MERGE_L : MERGE_U;
  }
  return { ok:true, lost };
}
function tableSplit(matrix, m, c){
  const st = tableMergeState(matrix, m, c);
  if(!st || !st.merged) return false;
  for(let r = m; r < m + st.rs; r++)
    for(let cc = c; cc < c + st.cs; cc++) if(r !== m || cc !== c) matrix[r][cc] = '';
  return true;
}
// @@TABLE-FORMULA-START
// ---- Table formulas (v1.71.0) ----
// A table cell whose text starts with "=" is a formula, like in Excel / Google Sheets: =SUM(B2:B5),
// =B2*C2, =IF(D2>100,"big","ok"), =VLOOKUP("pen",A2:C9,3,FALSE) ... The note text keeps the formula
// as typed (so it stays plain Markdown); reading view shows the result, and tapping the cell shows the
// formula again. Addresses count the header row as row 1: A1 is the first header cell, A2 the first
// body cell. Nothing is ever run as code: a small parser + evaluator (no eval / Function), a circular
// reference shows #CIRC!, and every error shows as an Excel-style code (#DIV/0!, #NAME?, #VALUE!, #REF!, #N/A, #NUM!, #ERR!).
class TfError extends Error{ constructor(code){ super(code); this.code = code; } }
const TF_MAXCELLS = 20000;
// What counts as a formula: "=" followed by something a formula can start with. A cell like "=> next" or "== x" stays plain text.
const TF_FSTART = /^=\s*["\-+(A-Za-z0-9_$.]/;
// "1,234.50", "RM 12", "S$3", "(45)", "12%" -> number; anything else -> NaN. Dates stay text (see tfNum).
function tfParseNum(t){
  let s = String(t == null ? '' : t).trim();
  if(!s) return NaN;
  let sign = 1;
  if(/^\(.*\)$/.test(s)){ sign = -1; s = s.slice(1, -1).trim(); }
  const sg = ()=>{ const m = /^([-+])\s*/.exec(s); if(m){ if(m[1] === '-') sign = -sign; s = s.slice(m[0].length); } };
  sg();
  s = s.replace(/^(?:RM|S\$|US\$|MYR|SGD|USD|\$|\u20ac|\u00a3|\u00a5|\uffe5)\s*/i, '');
  sg();
  let pct = false;
  if(s.endsWith('%')){ pct = true; s = s.slice(0, -1).trim(); }
  if(/^\d{1,3}(,\d{3})+(\.\d+)?$/.test(s)) s = s.replace(/,/g, '');
  if(!/^(\d+\.?\d*|\.\d+)([eE][+-]?\d+)?$/.test(s)) return NaN;
  const n = parseFloat(s) * sign;
  return pct ? n / 100 : n;
}
function tfFmtNum(n){ return String(+n.toPrecision(12)); }
function tfDays(v){   // "2026-10-15" (optionally + " 09:30") -> days since 1970-01-01, else null
  const d = /^(\d{4})-(\d{2})-(\d{2})(?:[ T]\d{2}:\d{2})?$/.exec(String(v).trim());
  return d ? Math.round(Date.UTC(+d[1], +d[2] - 1, +d[3]) / 86400000) : null;
}
function tfIso(n){
  const d = new Date(Math.round(n) * 86400000);
  return d.getUTCFullYear() + '-' + String(d.getUTCMonth() + 1).padStart(2, '0') + '-' + String(d.getUTCDate()).padStart(2, '0');
}
function tfNum(v){
  if(v instanceof TfError) throw v;
  if(typeof v === 'number') return v;
  if(typeof v === 'boolean') return v ? 1 : 0;
  if(v === null || v === undefined || v === '') return 0;
  const n = tfParseNum(v);
  if(!isNaN(n)) return n;
  const d = tfDays(v);
  if(d !== null) return d;
  throw new TfError('#VALUE!');
}
function tfStr(v){
  if(v instanceof TfError) throw v;
  if(v === null || v === undefined) return '';
  if(typeof v === 'number') return tfFmtNum(v);
  if(typeof v === 'boolean') return v ? 'TRUE' : 'FALSE';
  return String(v);
}
function tfBool(v){
  if(v instanceof TfError) throw v;
  if(typeof v === 'boolean') return v;
  if(typeof v === 'number') return v !== 0;
  if(v === null || v === '') return false;
  const u = String(v).trim().toUpperCase();
  if(u === 'TRUE') return true;
  if(u === 'FALSE') return false;
  throw new TfError('#VALUE!');
}
function tfCmp(a, b){
  if(a === null) a = typeof b === 'string' ? '' : typeof b === 'boolean' ? false : 0;
  if(b === null) b = typeof a === 'string' ? '' : typeof a === 'boolean' ? false : 0;
  const rank = v=>typeof v === 'number' ? 0 : typeof v === 'string' ? 1 : 2;
  if(rank(a) !== rank(b)) return rank(a) < rank(b) ? -1 : 1;
  if(typeof a === 'string'){ a = a.toLowerCase(); b = b.toLowerCase(); }
  return a < b ? -1 : a > b ? 1 : 0;
}
// Round half away from zero, on the decimal digits (so 1.005 -> 1.01 like Excel, and 3.3000000000000003 stays 3.3).
function tfRound(n, d, mode){
  d = Math.trunc(d);
  const s = +Math.abs(n).toPrecision(15);
  const f = mode === 'up' ? Math.ceil : mode === 'down' ? Math.floor : Math.round;
  let r = Number(f(Number(s + 'e' + d)) + 'e' + (-d));
  if(isNaN(r)){ const k = Math.pow(10, d); r = f(s * k) / k; }
  return n < 0 ? -r : r;
}
function tfColName(c){ let s = ''; c++; while(c > 0){ const k = (c - 1) % 26; s = String.fromCharCode(65 + k) + s; c = Math.floor((c - 1) / 26); } return s; }
function tfColIdx(letters){ let c = 0; for(const ch of letters.toUpperCase()) c = c * 26 + (ch.charCodeAt(0) - 64); return c - 1; }
function tfAddr(a){
  const m = /^([A-Z]{1,3})(\d+)$/.exec(a);
  let c = 0;
  for(const ch of m[1]) c = c * 26 + (ch.charCodeAt(0) - 64);
  const row = parseInt(m[2], 10) - 1;
  if(row < 0) throw new TfError('#REF!');
  return { row, col: c - 1 };
}
// TEXT(value, "0.00") / "#,##0.00" / "RM#,##0.00" / "0%" / "yyyy-mm-dd"
function tfText(v, fmt){
  fmt = String(fmt).replace(/"/g, '');
  if(typeof v === 'string' && /[ymd]/i.test(fmt)){
    const d = tfDays(v);
    if(d !== null) v = d;
  }
  if(typeof v !== 'number') return tfStr(v);
  if(/[ymd]/i.test(fmt) && !/[#0]/.test(fmt)){
    const dt = new Date(Math.round(v) * 86400000);
    const Y = dt.getUTCFullYear(), M = dt.getUTCMonth(), D = dt.getUTCDate();
    const MN = ['January','February','March','April','May','June','July','August','September','October','November','December'];
    return fmt.replace(/yyyy|yy|mmmm|mmm|mm|m|dd|d/gi, t=>{
      switch(t.toLowerCase()){
        case 'yyyy': return String(Y);
        case 'yy': return String(Y).slice(-2);
        case 'mmmm': return MN[M];
        case 'mmm': return MN[M].slice(0, 3);
        case 'mm': return String(M + 1).padStart(2, '0');
        case 'm': return String(M + 1);
        case 'dd': return String(D).padStart(2, '0');
        default: return String(D);
      }
    });
  }
  const m = /^([^#0]*)([#0,]*)(?:\.([0#]*))?([^#0]*)$/.exec(fmt);
  if(!m) return tfFmtNum(v);
  const pct = m[1].includes('%') || m[4].includes('%');
  const x = pct ? v * 100 : v;
  const dec = (m[3] || '').length, minDec = (m[3] || '').replace(/#/g, '').length;
  const r = tfRound(Math.abs(x), dec);
  let [ip, fp = ''] = r.toFixed(dec).split('.');
  while(fp.length > minDec && fp.endsWith('0')) fp = fp.slice(0, -1);
  const zeros = (m[2].replace(/,/g, '').match(/0/g) || []).length;
  ip = ip.padStart(zeros, '0');
  if(zeros === 0 && ip === '0' && fp) ip = (m[2].includes('0') ? '0' : '');
  if(m[2].includes(',')) ip = ip.replace(/\B(?=(\d{3})+(?!\d))/g, ',');
  return (x < 0 && r !== 0 ? '-' : '') + m[1] + ip + (fp ? '.' + fp : '') + m[4];
}
// COUNTIF-style criteria: 5, ">5", "<=10", "<>x", "=abc", "ab*" (wildcards * and ?)
function tfCrit(c){
  if(c instanceof TfError) throw c;
  let s = tfStr(c), op = '=';
  const m = /^(<=|>=|<>|=|<|>)([\s\S]*)$/.exec(s);
  if(m){ op = m[1]; s = m[2]; }
  const n = typeof c === 'number' ? c : (s.trim() === '' ? NaN : tfParseNum(s));
  const isN = !isNaN(n);
  const re = (!isN && /[*?]/.test(s)) ? new RegExp('^' + s.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*').replace(/\?/g, '.') + '$', 'i') : null;
  return v=>{
    if(v instanceof TfError) return false;
    let r;
    if(isN){
      if(typeof v !== 'number') return op === '<>';
      r = v < n ? -1 : v > n ? 1 : 0;
    } else if(op === '=' || op === '<>'){
      const eq = v === null ? s === '' : (re ? re.test(tfStr(v)) : tfStr(v).toLowerCase() === s.toLowerCase());
      return op === '=' ? eq : !eq;
    } else {
      if(typeof v === 'number' || v === null) return false;
      const a = tfStr(v).toLowerCase(), b = s.toLowerCase();
      r = a < b ? -1 : a > b ? 1 : 0;
    }
    return op === '=' ? r === 0 : op === '<>' ? r !== 0 : op === '<' ? r < 0 : op === '>' ? r > 0 : op === '<=' ? r <= 0 : r >= 0;
  };
}
function tfTokens(src){
  const out = [], n = src.length;
  let i = 0, m;
  while(i < n){
    const ch = src[i];
    if(/\s/.test(ch)){ i++; continue; }
    const rest = src.slice(i);
    if(ch === '"'){
      let j = i + 1, s = '';
      for(;;){
        if(j >= n) throw new TfError('#ERR!');
        if(src[j] === '"'){ if(src[j + 1] === '"'){ s += '"'; j += 2; continue; } break; }
        s += src[j++];
      }
      out.push({ t:'s', v:s }); i = j + 1; continue;
    }
    if((m = /^(\d+\.?\d*|\.\d+)([eE][+-]?\d+)?/.exec(rest))){ out.push({ t:'n', v:parseFloat(m[0]) }); i += m[0].length; continue; }
    if((m = /^\$?([A-Za-z]{1,3}):\$?([A-Za-z]{1,3})(?![A-Za-z0-9_.(])/.exec(rest))){ out.push({ t:'col', v:[m[1].toUpperCase(), m[2].toUpperCase()] }); i += m[0].length; continue; }
    if((m = /^\$?[A-Za-z]{1,3}\$?\d+(?![A-Za-z0-9_.(])/.exec(rest))){ out.push({ t:'ref', v:m[0].replace(/\$/g, '').toUpperCase() }); i += m[0].length; continue; }
    if((m = /^[A-Za-z_][A-Za-z0-9_.]*/.exec(rest))){
      const name = m[0].toUpperCase();
      i += m[0].length;
      if(/^\s*\(/.test(src.slice(i))) out.push({ t:'fn', v:name });
      else if(name === 'TRUE' || name === 'FALSE') out.push({ t:'b', v:name === 'TRUE' });
      else throw new TfError('#NAME?');
      continue;
    }
    if((m = /^(<=|>=|<>|[-+*\/^&=<>(),:;%])/.exec(rest))){ out.push({ t:'op', v:m[0] === ';' ? ',' : m[0] }); i += m[0].length; continue; }
    throw new TfError('#ERR!');
  }
  return out;
}
function tfParse(tokens){
  let p = 0;
  const peek = ()=>tokens[p], next = ()=>tokens[p++];
  const isOp = v=>{ const t = tokens[p]; return !!t && t.t === 'op' && t.v === v; };
  const CMP = ['=', '<>', '<', '>', '<=', '>='];
  function cmp(){ let l = cat(); while(peek() && peek().t === 'op' && CMP.includes(peek().v)){ const op = next().v; l = { k:'bin', op, l, r:cat() }; } return l; }
  function cat(){ let l = add(); while(isOp('&')){ next(); l = { k:'bin', op:'&', l, r:add() }; } return l; }
  function add(){ let l = mul(); while(isOp('+') || isOp('-')){ const op = next().v; l = { k:'bin', op, l, r:mul() }; } return l; }
  function mul(){ let l = pow(); while(isOp('*') || isOp('/')){ const op = next().v; l = { k:'bin', op, l, r:pow() }; } return l; }
  function pow(){ let l = unary(); while(isOp('^')){ next(); l = { k:'bin', op:'^', l, r:unary() }; } return l; }
  function unary(){ if(isOp('-')){ next(); return { k:'neg', x:unary() }; } if(isOp('+')){ next(); return unary(); } return post(); }
  function post(){ let x = prim(); while(isOp('%')){ next(); x = { k:'pct', x }; } return x; }
  function prim(){
    const t = next();
    if(!t) throw new TfError('#ERR!');
    if(t.t === 'n') return { k:'num', v:t.v };
    if(t.t === 's') return { k:'str', v:t.v };
    if(t.t === 'b') return { k:'bool', v:t.v };
    if(t.t === 'ref'){
      const a = tfAddr(t.v);
      if(isOp(':')){
        next();
        const t2 = next();
        if(!t2 || t2.t !== 'ref') throw new TfError('#ERR!');
        const b = tfAddr(t2.v);
        return { k:'range', r1:a.row, c1:a.col, r2:b.row, c2:b.col };
      }
      return { k:'ref', row:a.row, col:a.col };
    }
    if(t.t === 'col') return { k:'range', whole:true, r1:0, r2:0, c1:tfColIdx(t.v[0]), c2:tfColIdx(t.v[1]) };
    if(t.t === 'fn'){
      next();   // "("
      const args = [];
      if(isOp(')')) next();
      else for(;;){
        if(!peek()) break;   // a missing ")" at the very end is forgiven, like when typing in Excel
        if(isOp(',') || isOp(')')) args.push({ k:'empty' }); else args.push(cmp());
        if(isOp(',')){ next(); continue; }
        if(isOp(')')){ next(); break; }
        if(!peek()) break;
        throw new TfError('#ERR!');
      }
      return { k:'fn', name:t.v, args };
    }
    if(t.t === 'op' && t.v === '('){
      const e = cmp();
      if(isOp(')')) next(); else if(peek()) throw new TfError('#ERR!');
      return e;
    }
    throw new TfError('#ERR!');
  }
  const ast = cmp();
  if(p < tokens.length) throw new TfError('#ERR!');
  return ast;
}
function tfScalar(v){
  if(v && v.rng){
    if(v.rows.length === 1 && v.rows[0].length === 1) v = v.rows[0][0]; else throw new TfError('#VALUE!');
  }
  if(v instanceof TfError) throw v;
  return v;
}
function tfRun(n, X){
  switch(n.k){
    case 'num': case 'str': case 'bool': return n.v;
    case 'empty': return null;
    case 'ref': { const v = X.cell(n.row, n.col); if(v instanceof TfError) throw v; return v; }
    case 'range': return X.rg(n);
    case 'neg': return -tfNum(tfScalar(tfRun(n.x, X)));
    case 'pct': return tfNum(tfScalar(tfRun(n.x, X))) / 100;
    case 'bin': {
      const a = tfScalar(tfRun(n.l, X)), b = tfScalar(tfRun(n.r, X));
      switch(n.op){
        case '+': return tfNum(a) + tfNum(b);
        case '-': return tfNum(a) - tfNum(b);
        case '*': return tfNum(a) * tfNum(b);
        case '/': { const d = tfNum(b); if(d === 0) throw new TfError('#DIV/0!'); return tfNum(a) / d; }
        case '^': { const r = Math.pow(tfNum(a), tfNum(b)); if(!isFinite(r)) throw new TfError('#NUM!'); return r; }
        case '&': return tfStr(a) + tfStr(b);
        default: {
          const c = tfCmp(a, b);
          return n.op === '=' ? c === 0 : n.op === '<>' ? c !== 0 : n.op === '<' ? c < 0 : n.op === '>' ? c > 0 : n.op === '<=' ? c <= 0 : c >= 0;
        }
      }
    }
    case 'fn': { const f = TF_FN[n.name]; if(!f) throw new TfError('#NAME?'); return f(n.args, X); }
  }
  throw new TfError('#ERR!');
}
// Numbers from the arguments. Cells / ranges: only real numbers count (text and blanks are skipped, like Excel);
// an error in them is passed on. A typed-in argument must be a number. lenient = skip errors instead (COUNT).
function tfNums(a, X, lenient){
  const o = [];
  const add = v=>{ if(v instanceof TfError){ if(lenient) return; throw v; } if(typeof v === 'number') o.push(v); };
  for(const n of a){
    if(n.k === 'empty') continue;
    if(n.k === 'ref' || n.k === 'range'){ X.rg(n).rows.forEach(r=>r.forEach(add)); continue; }
    let v;
    try{ v = tfScalar(tfRun(n, X)); }catch(e){ if(lenient && e instanceof TfError) continue; throw e; }
    if(lenient){ if(typeof v === 'number') o.push(v); } else o.push(tfNum(v));
  }
  return o;
}
// every value of every argument, ranges flattened (blank = null, errors stay TfError objects)
function tfItems(a, X){
  const o = [];
  for(const n of a){
    if(n.k === 'empty') continue;
    if(n.k === 'ref' || n.k === 'range') X.rg(n).rows.forEach(r=>r.forEach(v=>o.push(v)));
    else o.push(tfScalar(tfRun(n, X)));
  }
  return o;
}
const tfS = (n, X)=>tfScalar(tfRun(n, X));
function tfArg(a, i, X, dflt){ return a[i] === undefined || a[i].k === 'empty' ? dflt : tfS(a[i], X); }
function tfMatches(X, rangeNodes, critNodes){   // [{i,j}] of the cells that pass every (range, criterion) pair
  const rgs = rangeNodes.map(n=>X.rg(n)), crits = critNodes.map(n=>tfCrit(tfS(n, X)));
  const out = [];
  rgs[0].rows.forEach((row, i)=>row.forEach((_, j)=>{
    if(rgs.every((rg, k)=>{ const v = rg.rows[i] && rg.rows[i][j]; return crits[k](v === undefined ? null : v); })) out.push([i, j]);
  }));
  return out;
}
const tfAt = (rg, ij)=>{ const v = rg.rows[ij[0]] && rg.rows[ij[0]][ij[1]]; return v === undefined ? null : v; };
const tfPad2 = n=>String(n).padStart(2, '0');
const TF_FN = {
  // --- maths ---
  SUM:(a, X)=>tfNums(a, X).reduce((s, v)=>s + v, 0),
  AVERAGE:(a, X)=>{ const v = tfNums(a, X); if(!v.length) throw new TfError('#DIV/0!'); return v.reduce((s, x)=>s + x, 0) / v.length; },
  MIN:(a, X)=>{ const v = tfNums(a, X); return v.length ? Math.min(...v) : 0; },
  MAX:(a, X)=>{ const v = tfNums(a, X); return v.length ? Math.max(...v) : 0; },
  COUNT:(a, X)=>tfNums(a, X, true).length,
  COUNTA:(a, X)=>tfItems(a, X).filter(v=>v !== null && v !== '').length,
  COUNTBLANK:(a, X)=>tfItems(a, X).filter(v=>v === null || v === '').length,
  PRODUCT:(a, X)=>{ const v = tfNums(a, X); return v.length ? v.reduce((s, x)=>s * x, 1) : 0; },
  MEDIAN:(a, X)=>{ const v = tfNums(a, X).sort((x, y)=>x - y); if(!v.length) throw new TfError('#NUM!'); const h = v.length >> 1; return v.length % 2 ? v[h] : (v[h - 1] + v[h]) / 2; },
  STDEV:(a, X)=>{ const v = tfNums(a, X); if(v.length < 2) throw new TfError('#DIV/0!'); const m = v.reduce((s, x)=>s + x, 0) / v.length; return Math.sqrt(v.reduce((s, x)=>s + (x - m) * (x - m), 0) / (v.length - 1)); },
  LARGE:(a, X)=>{ const v = tfNums([a[0]], X).sort((x, y)=>y - x), k = Math.trunc(tfNum(tfS(a[1], X))); if(k < 1 || k > v.length) throw new TfError('#NUM!'); return v[k - 1]; },
  SMALL:(a, X)=>{ const v = tfNums([a[0]], X).sort((x, y)=>x - y), k = Math.trunc(tfNum(tfS(a[1], X))); if(k < 1 || k > v.length) throw new TfError('#NUM!'); return v[k - 1]; },
  ROUND:(a, X)=>tfRound(tfNum(tfS(a[0], X)), tfNum(tfArg(a, 1, X, 0))),
  ROUNDUP:(a, X)=>tfRound(tfNum(tfS(a[0], X)), tfNum(tfArg(a, 1, X, 0)), 'up'),
  ROUNDDOWN:(a, X)=>tfRound(tfNum(tfS(a[0], X)), tfNum(tfArg(a, 1, X, 0)), 'down'),
  TRUNC:(a, X)=>tfRound(tfNum(tfS(a[0], X)), tfNum(tfArg(a, 1, X, 0)), 'down'),
  INT:(a, X)=>Math.floor(tfNum(tfS(a[0], X))),
  ABS:(a, X)=>Math.abs(tfNum(tfS(a[0], X))),
  SIGN:(a, X)=>Math.sign(tfNum(tfS(a[0], X))),
  SQRT:(a, X)=>{ const v = tfNum(tfS(a[0], X)); if(v < 0) throw new TfError('#NUM!'); return Math.sqrt(v); },
  POWER:(a, X)=>{ const r = Math.pow(tfNum(tfS(a[0], X)), tfNum(tfS(a[1], X))); if(!isFinite(r)) throw new TfError('#NUM!'); return r; },
  MOD:(a, X)=>{ const x = tfNum(tfS(a[0], X)), d = tfNum(tfS(a[1], X)); if(d === 0) throw new TfError('#DIV/0!'); return x - d * Math.floor(x / d); },
  EXP:(a, X)=>Math.exp(tfNum(tfS(a[0], X))),
  LN:(a, X)=>{ const v = tfNum(tfS(a[0], X)); if(v <= 0) throw new TfError('#NUM!'); return Math.log(v); },
  LOG:(a, X)=>{ const v = tfNum(tfS(a[0], X)), b = tfNum(tfArg(a, 1, X, 10)); if(v <= 0 || b <= 0 || b === 1) throw new TfError('#NUM!'); return Math.log(v) / Math.log(b); },
  PI:()=>Math.PI,
  CEILING:(a, X)=>{ const v = tfNum(tfS(a[0], X)), s = tfNum(tfArg(a, 1, X, 1)); return s === 0 ? 0 : Math.ceil(+(v / s).toPrecision(15)) * s; },
  FLOOR:(a, X)=>{ const v = tfNum(tfS(a[0], X)), s = tfNum(tfArg(a, 1, X, 1)); if(s === 0) throw new TfError('#DIV/0!'); return Math.floor(+(v / s).toPrecision(15)) * s; },
  SUMPRODUCT:(a, X)=>{
    const rs = a.map(n=>X.rg(n));
    const h = rs[0].rows.length, w = rs[0].rows[0].length;
    if(rs.some(r=>r.rows.length !== h || r.rows[0].length !== w)) throw new TfError('#VALUE!');
    let s = 0;
    for(let i = 0; i < h; i++) for(let j = 0; j < w; j++){
      let p = 1;
      for(const r of rs){ const v = r.rows[i][j]; if(v instanceof TfError) throw v; p *= typeof v === 'number' ? v : 0; }
      s += p;
    }
    return s;
  },
  SUMIF:(a, X)=>{ const rg = X.rg(a[0]), sr = a[2] ? X.rg(a[2]) : rg; let s = 0; for(const ij of tfMatches(X, [a[0]], [a[1]])){ const v = tfAt(sr, ij); if(typeof v === 'number') s += v; } return s; },
  COUNTIF:(a, X)=>tfMatches(X, [a[0]], [a[1]]).length,
  AVERAGEIF:(a, X)=>{ const sr = a[2] ? X.rg(a[2]) : X.rg(a[0]); const v = tfMatches(X, [a[0]], [a[1]]).map(ij=>tfAt(sr, ij)).filter(x=>typeof x === 'number'); if(!v.length) throw new TfError('#DIV/0!'); return v.reduce((s, x)=>s + x, 0) / v.length; },
  SUMIFS:(a, X)=>{ const sr = X.rg(a[0]); const rn = [], cn = []; for(let i = 1; i + 1 < a.length; i += 2){ rn.push(a[i]); cn.push(a[i + 1]); } return tfMatches(X, rn, cn).map(ij=>tfAt(sr, ij)).filter(x=>typeof x === 'number').reduce((s, x)=>s + x, 0); },
  COUNTIFS:(a, X)=>{ const rn = [], cn = []; for(let i = 0; i + 1 < a.length; i += 2){ rn.push(a[i]); cn.push(a[i + 1]); } return tfMatches(X, rn, cn).length; },
  AVERAGEIFS:(a, X)=>{ const sr = X.rg(a[0]); const rn = [], cn = []; for(let i = 1; i + 1 < a.length; i += 2){ rn.push(a[i]); cn.push(a[i + 1]); } const v = tfMatches(X, rn, cn).map(ij=>tfAt(sr, ij)).filter(x=>typeof x === 'number'); if(!v.length) throw new TfError('#DIV/0!'); return v.reduce((s, x)=>s + x, 0) / v.length; },
  // --- logic ---
  IF:(a, X)=>{
    if(a.length < 2 || a.length > 3) throw new TfError('#ERR!');
    const c = tfBool(tfS(a[0], X));
    const pick = n=>n === undefined ? false : n.k === 'empty' ? 0 : tfRun(n, X);
    return c ? pick(a[1]) : pick(a[2]);
  },
  IFS:(a, X)=>{ for(let i = 0; i + 1 < a.length; i += 2) if(tfBool(tfS(a[i], X))) return tfRun(a[i + 1], X); throw new TfError('#N/A'); },
  IFERROR:(a, X)=>{ try{ return tfRun(a[0], X); }catch(e){ if(e instanceof TfError) return a[1] ? tfRun(a[1], X) : ''; throw e; } },
  AND:(a, X)=>{ const v = tfItems(a, X).filter(x=>x !== null && x !== ''); if(!v.length) throw new TfError('#VALUE!'); return v.every(x=>tfBool(x)); },
  OR:(a, X)=>{ const v = tfItems(a, X).filter(x=>x !== null && x !== ''); if(!v.length) throw new TfError('#VALUE!'); return v.some(x=>tfBool(x)); },
  NOT:(a, X)=>!tfBool(tfS(a[0], X)),
  TRUE:()=>true, FALSE:()=>false,
  ISNUMBER:(a, X)=>{ try{ return typeof tfS(a[0], X) === 'number'; }catch(e){ if(e instanceof TfError) return false; throw e; } },
  ISTEXT:(a, X)=>{ try{ const v = tfS(a[0], X); return typeof v === 'string' && v !== ''; }catch(e){ if(e instanceof TfError) return false; throw e; } },
  ISBLANK:(a, X)=>{ const n = a[0]; if(n.k === 'ref') return X.cell(n.row, n.col) === null; try{ return tfS(n, X) === null; }catch(e){ if(e instanceof TfError) return false; throw e; } },
  ISERROR:(a, X)=>{ try{ tfS(a[0], X); return false; }catch(e){ if(e instanceof TfError) return true; throw e; } },
  // --- text ---
  CONCAT:(a, X)=>tfItems(a, X).map(tfStr).join(''),
  CONCATENATE:(a, X)=>tfItems(a, X).map(tfStr).join(''),
  TEXTJOIN:(a, X)=>{ const d = tfStr(tfS(a[0], X)), ig = tfBool(tfS(a[1], X)); let v = tfItems(a.slice(2), X); if(ig) v = v.filter(x=>x !== null && x !== ''); return v.map(tfStr).join(d); },
  LEN:(a, X)=>tfStr(tfS(a[0], X)).length,
  UPPER:(a, X)=>tfStr(tfS(a[0], X)).toUpperCase(),
  LOWER:(a, X)=>tfStr(tfS(a[0], X)).toLowerCase(),
  PROPER:(a, X)=>tfStr(tfS(a[0], X)).toLowerCase().replace(/(^|[^a-z\u00c0-\u024f])([a-z\u00c0-\u024f])/g, (m, p, c)=>p + c.toUpperCase()),
  TRIM:(a, X)=>tfStr(tfS(a[0], X)).trim().replace(/\s+/g, ' '),
  LEFT:(a, X)=>tfStr(tfS(a[0], X)).slice(0, Math.max(0, Math.trunc(tfNum(tfArg(a, 1, X, 1))))),
  RIGHT:(a, X)=>{ const s = tfStr(tfS(a[0], X)), n = Math.max(0, Math.trunc(tfNum(tfArg(a, 1, X, 1)))); return n === 0 ? '' : s.slice(-n); },
  MID:(a, X)=>{ const s = tfStr(tfS(a[0], X)), st = Math.trunc(tfNum(tfS(a[1], X))), n = Math.trunc(tfNum(tfS(a[2], X))); if(st < 1 || n < 0) throw new TfError('#VALUE!'); return s.substr(st - 1, n); },
  FIND:(a, X)=>{ const f = tfStr(tfS(a[0], X)), s = tfStr(tfS(a[1], X)), i = s.indexOf(f, Math.trunc(tfNum(tfArg(a, 2, X, 1))) - 1); if(i < 0) throw new TfError('#VALUE!'); return i + 1; },
  SEARCH:(a, X)=>{ const f = tfStr(tfS(a[0], X)).toLowerCase(), s = tfStr(tfS(a[1], X)).toLowerCase(), i = s.indexOf(f, Math.trunc(tfNum(tfArg(a, 2, X, 1))) - 1); if(i < 0) throw new TfError('#VALUE!'); return i + 1; },
  SUBSTITUTE:(a, X)=>{
    const s = tfStr(tfS(a[0], X)), o = tfStr(tfS(a[1], X)), nw = tfStr(tfS(a[2], X));
    if(o === '') return s;
    if(a[3] === undefined) return s.split(o).join(nw);
    let k = Math.trunc(tfNum(tfS(a[3], X))), at = -1;
    while(k-- > 0){ at = s.indexOf(o, at + 1); if(at < 0) return s; }
    return s.slice(0, at) + nw + s.slice(at + o.length);
  },
  REPT:(a, X)=>{ const n = Math.trunc(tfNum(tfS(a[1], X))); if(n < 0 || n > 1000) throw new TfError('#VALUE!'); return tfStr(tfS(a[0], X)).repeat(n); },
  TEXT:(a, X)=>tfText(tfS(a[0], X), tfStr(tfS(a[1], X))),
  VALUE:(a, X)=>tfNum(tfS(a[0], X)),
  FIXED:(a, X)=>{ const d = Math.trunc(tfNum(tfArg(a, 1, X, 2))); return tfText(tfNum(tfS(a[0], X)), (tfBool(tfArg(a, 2, X, false)) ? '0' : '#,##0') + (d > 0 ? '.' + '0'.repeat(d) : '')); },
  // --- lookup ---
  VLOOKUP:(a, X)=>{
    const key = tfS(a[0], X), rg = X.rg(a[1]), col = Math.trunc(tfNum(tfS(a[2], X)));
    if(col < 1 || col > rg.rows[0].length) throw new TfError('#REF!');
    const exact = a[3] !== undefined && a[3].k !== 'empty' ? !tfBool(tfS(a[3], X)) : typeof key !== 'number';
    let hit = -1;
    if(exact) rg.rows.forEach((r, i)=>{ if(hit < 0 && !(r[0] instanceof TfError) && r[0] !== null && tfCmp(r[0], key) === 0) hit = i; });
    else rg.rows.forEach((r, i)=>{ if(typeof r[0] === 'number' && typeof key === 'number' && r[0] <= key) hit = i; });
    if(hit < 0) throw new TfError('#N/A');
    const v = rg.rows[hit][col - 1];
    if(v instanceof TfError) throw v;
    return v;
  },
  INDEX:(a, X)=>{
    const rg = X.rg(a[0]); let r = Math.trunc(tfNum(tfArg(a, 1, X, 1))), c = Math.trunc(tfNum(tfArg(a, 2, X, 1)));
    if(rg.rows.length === 1 && a[2] === undefined){ c = r; r = 1; }
    if(r < 1 || c < 1 || r > rg.rows.length || c > rg.rows[0].length) throw new TfError('#REF!');
    const v = rg.rows[r - 1][c - 1];
    if(v instanceof TfError) throw v;
    return v;
  },
  MATCH:(a, X)=>{
    const key = tfS(a[0], X), rg = X.rg(a[1]), t = Math.trunc(tfNum(tfArg(a, 2, X, 1)));
    const flat = rg.rows.length === 1 ? rg.rows[0] : rg.rows.map(r=>r[0]);
    let hit = -1;
    if(t === 0) flat.forEach((v, i)=>{ if(hit < 0 && !(v instanceof TfError) && v !== null && tfCmp(v, key) === 0) hit = i; });
    else flat.forEach((v, i)=>{ if(v instanceof TfError || v === null) return; const c = tfCmp(v, key); if(t > 0 ? c <= 0 : c >= 0) hit = i; });
    if(hit < 0) throw new TfError('#N/A');
    return hit + 1;
  },
  XLOOKUP:(a, X)=>{
    const key = tfS(a[0], X), look = X.rg(a[1]), ret = X.rg(a[2]);
    const lf = look.rows.length === 1 ? look.rows[0] : look.rows.map(r=>r[0]);
    const rf = ret.rows.length === 1 ? ret.rows[0] : ret.rows.map(r=>r[0]);
    const i = lf.findIndex(v=>!(v instanceof TfError) && v !== null && tfCmp(v, key) === 0);
    if(i < 0){ if(a[3] !== undefined && a[3].k !== 'empty') return tfRun(a[3], X); throw new TfError('#N/A'); }
    if(rf[i] instanceof TfError) throw rf[i];
    return rf[i] === undefined ? null : rf[i];
  },
  // --- dates (a date is text like 2026-10-15; arithmetic on dates counts days) ---
  TODAY:()=>{ const d = new Date(); return d.getFullYear() + '-' + tfPad2(d.getMonth() + 1) + '-' + tfPad2(d.getDate()); },
  NOW:()=>{ const d = new Date(); return d.getFullYear() + '-' + tfPad2(d.getMonth() + 1) + '-' + tfPad2(d.getDate()) + ' ' + tfPad2(d.getHours()) + ':' + tfPad2(d.getMinutes()); },
  DATE:(a, X)=>{ const t = Date.UTC(tfNum(tfS(a[0], X)), tfNum(tfS(a[1], X)) - 1, tfNum(tfS(a[2], X))); if(isNaN(t)) throw new TfError('#NUM!'); return tfIso(t / 86400000); },
  YEAR:(a, X)=>new Date(tfNum(tfS(a[0], X)) * 86400000).getUTCFullYear(),
  MONTH:(a, X)=>new Date(tfNum(tfS(a[0], X)) * 86400000).getUTCMonth() + 1,
  DAY:(a, X)=>new Date(tfNum(tfS(a[0], X)) * 86400000).getUTCDate(),
  DAYS:(a, X)=>Math.round(tfNum(tfS(a[0], X)) - tfNum(tfS(a[1], X)))
};
TF_FN.AVG = TF_FN.AVERAGE; TF_FN['STDEV.S'] = TF_FN.STDEV;
// Copy / paste inside a table (v1.72.0): move the cell references of a formula by (dr rows, dc columns), like Excel.
// $A$1 stays put, A1 and A$1 / $A1 move on the part without "$"; strings are left alone; off the table = #REF!.
function tfShiftFormula(raw, dr, dc){
  if(!TF_FSTART.test(String(raw).trim()) || (!dr && !dc)) return raw;
  return String(raw).split(/("(?:[^"]|"")*")/).map((seg, i)=>{
    if(i % 2) return seg;
    seg = seg.replace(/(?<![A-Za-z0-9_.$])(\$?)([A-Za-z]{1,3}):(\$?)([A-Za-z]{1,3})(?![A-Za-z0-9_.(])/g, (m, d1, a, d2, b)=>{
      const ca = tfColIdx(a) + (d1 ? 0 : dc), cb = tfColIdx(b) + (d2 ? 0 : dc);
      return ca < 0 || cb < 0 ? '#REF!' : d1 + tfColName(ca) + ':' + d2 + tfColName(cb);
    });
    return seg.replace(/(?<![A-Za-z0-9_.$])(\$?)([A-Za-z]{1,3})(\$?)(\d+)(?![A-Za-z0-9_.(])/g, (m, d1, a, d2, num)=>{
      const c = tfColIdx(a) + (d1 ? 0 : dc), r = +num + (d2 ? 0 : dr);
      return c < 0 || r < 1 ? '#REF!' : d1 + tfColName(c) + d2 + r;
    });
  }).join('');
}
// Column settings live in the header cell as small tags: "Price {fmt:RM#,##0.00} {w:fit}" (v1.72.0)
function tfHeaderTag(raw, name, val){
  const base = String(raw == null ? '' : raw).replace(new RegExp('\\s*\\{' + name + ':[^}]*\\}', 'g'), '').trim();
  val = String(val == null ? '' : val).replace(/[{}|\n]/g, '').trim();
  return val ? (base + ' {' + name + ':' + val + '}').trim() : base;
}
function tfHeaderTagValue(raw, name){
  const m = new RegExp('\\{' + name + ':([^}]*)\\}').exec(String(raw == null ? '' : raw));
  return m ? m[1] : '';
}
// value shown in a column that has a number format
function tfFormatVal(v, fmt){
  if(typeof v === 'number') return tfText(v, fmt);
  if(typeof v === 'string' && /[ymd]/i.test(fmt) && !/[#0]/.test(fmt) && tfDays(v) !== null) return tfText(v, fmt);
  return null;
}
// Function names offered by the ƒx menu in the table bar (and listed in the Help card)
const TF_MENU = [
  ['Maths', ['SUM','AVERAGE','MIN','MAX','COUNT','COUNTA','ROUND','ROUNDUP','ROUNDDOWN','INT','ABS','SQRT','POWER','MOD','PRODUCT','MEDIAN','STDEV','LARGE','SMALL','CEILING','FLOOR','SUMPRODUCT','LOG','LN','EXP','PI']],
  ['If / count', ['IF','IFS','IFERROR','AND','OR','NOT','SUMIF','COUNTIF','AVERAGEIF','SUMIFS','COUNTIFS','AVERAGEIFS','ISNUMBER','ISBLANK','ISERROR']],
  ['Text', ['CONCAT','TEXTJOIN','LEN','UPPER','LOWER','PROPER','TRIM','LEFT','RIGHT','MID','FIND','SEARCH','SUBSTITUTE','REPT','TEXT','VALUE','FIXED']],
  ['Lookup', ['VLOOKUP','XLOOKUP','INDEX','MATCH']],
  ['Dates', ['TODAY','NOW','DATE','YEAR','MONTH','DAY','DAYS']]
];
// Evaluates a whole table. grid = rows of PLAIN cell text (a formula still starts with "="; row 0 = header = row 1).
// Returns { isF(r,c), get(r,c) } where get() gives the cell's value (null | number | string | boolean) or a TfError.
function tfEvalGrid(grid){
  const text = (r, c)=>{ const row = grid[r]; return row && row[c] != null ? String(row[c]) : ''; };
  const memo = new Map(), busy = new Set();
  const isF = (r, c)=>TF_FSTART.test(text(r, c).trim());
  function cell(r, c){
    if(r < 0 || c < 0) return new TfError('#REF!');
    const t = text(r, c).trim();
    if(t === '' || t === '<<' || t === '^^') return null;
    if(!TF_FSTART.test(t)){ const n = tfParseNum(t); return isNaN(n) ? t : n; }
    const k = r * 4096 + c;
    if(memo.has(k)) return memo.get(k);
    if(busy.has(k)) return new TfError('#CIRC!');
    busy.add(k);
    let out;
    try{
      out = tfRun(tfParse(tfTokens(t.replace(/^=\s*/, ''))), X);
      if(out && out.rng) out = tfScalar(out);
      if(typeof out === 'number' && !isFinite(out)) out = new TfError('#NUM!');
    }catch(e){
      if(e instanceof TfError) out = e;
      else if(e instanceof RangeError) out = new TfError('#ERR!');
      else throw e;
    }
    busy.delete(k);
    memo.set(k, out);
    return out;
  }
  const X = {
    cell,
    rg(n){
      if(n.k === 'ref') return { rng:true, rows:[[cell(n.row, n.col)]] };
      if(n.k !== 'range') throw new TfError('#VALUE!');
      // B:B (whole column, v1.72.0) = every row of the table; a cell that is being worked out right now
      // (the formula's own cell, e.g. a total at the bottom of the column) is left out instead of #CIRC!
      const ra = n.whole ? 0 : Math.min(n.r1, n.r2), rb = n.whole ? Math.max(grid.length - 1, 0) : Math.max(n.r1, n.r2), ca = Math.min(n.c1, n.c2), cb = Math.max(n.c1, n.c2);
      if((rb - ra + 1) * (cb - ca + 1) > TF_MAXCELLS) throw new TfError('#REF!');
      const rows = [];
      for(let r = ra; r <= rb; r++){ const row = []; for(let c = ca; c <= cb; c++) row.push(n.whole && busy.has(r * 4096 + c) ? null : cell(r, c)); rows.push(row); }
      return { rng:true, rows };
    }
  };
  return { isF, get:cell };
}
function tfShow(v){   // a value as it is shown in the table
  if(v instanceof TfError) return v.code;
  if(v === null || v === undefined) return '';
  return tfStr(v);
}
// Plain text of one table cell from rendered (escaped / inline-formatted) HTML, for evaluation.
function tfPlainCell(html, store){
  const m = /^\u0003F(\d+)\u0003$/.exec(html);
  if(m) return unescapeHtml(store[+m[1]] || '');
  return unescapeHtml(html.replace(/<[^>]*>/g, '')).replace(/<br\s*\/?>/gi, '\n');
}
// renderMarkdown pre-pass: lifts "= ..." cells of pipe tables out of the text (so the bold/italic/highlight passes
// can't mangle =A1*B1*C1) into `store`, leaving a \u0003F<n>\u0003 token. tableToHtml turns each token into its result.
function tfShieldTables(s, store){
  return s.split(/(\n{2,})/).map((blk, i)=>{
    if(i % 2 || !(blk.includes('=') || blk.includes('{fmt:') || blk.includes('{w:') || blk.includes('{pos:')) || !looksLikeTable(blk)) return blk;
    let headerDone = false;
    return blk.split('\n').map(line=>{
      if(!line.includes('|')) return line;
      if(!headerDone && line.trim()){
        headerDone = true;   // column tags {fmt:..} {w:..} in the header row are set aside too
        line = line.split(/(?<!\\)\|/).map(part=>part.replace(/\s*\{(fmt|w|pos):([^}]*)\}/g, (m, k, v)=>{ store.push(k + ':' + v); return '\u0003M' + (store.length - 1) + '\u0003'; })).join('|');
      }
      return line.split(/(?<!\\)\|/).map(part=>{
        const m = /^(\s*)(=[\s\S]*?)(\s*)$/.exec(part);
        if(!m || !TF_FSTART.test(unescapeHtml(m[2]))) return part;
        store.push(m[2].replace(/\\\|/g, '|'));
        return m[1] + '\u0003F' + (store.length - 1) + '\u0003' + m[3];
      }).join('|');
    }).join('\n');
  }).join('');
}
// Values of a RAW table matrix (formulas computed) as rows of strings — used for "Copy" (paste into Excel).
function tfGridValues(matrix){
  const ev = tfEvalGrid(matrix);
  return matrix.map((row, r)=>row.map((raw, c)=>{
    const t = String(raw == null ? '' : raw).trim();
    if(t === '<<' || t === '^^') return '';
    return ev.isF(r, c) ? tfShow(ev.get(r, c)) : String(raw == null ? '' : raw).replace(/<br\s*\/?>/gi, '\n');
  }));
}
// Excel / Sheets copy = tab-separated text, cells with line breaks or quotes wrapped in "..."
function tfParseTSV(t){
  t = String(t).replace(/\r\n?/g, '\n').replace(/\n+$/, '');
  const rows = []; let row = [], cell = '', q = false;
  for(let i = 0; i < t.length; i++){
    const ch = t[i];
    if(q){ if(ch === '"'){ if(t[i + 1] === '"'){ cell += '"'; i++; } else q = false; } else cell += ch; }
    else if(ch === '"' && cell === '') q = true;
    else if(ch === '\t'){ row.push(cell); cell = ''; }
    else if(ch === '\n'){ row.push(cell); rows.push(row); row = []; cell = ''; }
    else cell += ch;
  }
  row.push(cell); rows.push(row);
  return rows.map(r=>r.map(c=>c.trim()));
}
function tfToTSV(values){
  return values.map(r=>r.map(c=>/[\t\n"]/.test(c) ? '"' + c.replace(/"/g, '""') + '"' : c).join('\t')).join('\n');
}
// @@TABLE-FORMULA-END

function tableToHtml(block, fStore){
  const lines = block.split('\n').filter(l=>l.trim());
  const grid = [splitTableRow(lines[0]), ...lines.slice(2).map(splitTableRow)];
  // v1.72.0: column settings. Alignment = the separator row (:--- ---: :---:); number format and width = tags in
  // the header cell ("Price {fmt:RM#,##0.00} {w:fit}"), set aside by tfShieldTables as \u0003M<n>\u0003 tokens.
  const align = splitTableRow(lines[1]).map(x=>x.startsWith(':') && x.endsWith(':') && x.length > 1 ? 'c' : x.endsWith(':') ? 'r' : x.startsWith(':') ? 'l' : '');
  const colFmt = [], colW = []; let tpos = '';
  grid[0] = grid[0].map((c, ci)=>c.replace(/\u0003M(\d+)\u0003/g, (m, i)=>{
    const t = unescapeHtml((fStore && fStore[+i]) || '');
    const k = /^(fmt|w|pos):([\s\S]*)$/.exec(t);
    if(k){
      if(k[1] === 'pos'){ if(tblParsePos(k[2])) tpos = k[2].trim(); }   // v1.90.0: where the table was parked (see wireTableMove)
      else if(k[1] === 'fmt'){ if(k[2].trim()) colFmt[ci] = k[2].trim(); }
      else if(k[2].trim()) colW[ci] = k[2].trim().toLowerCase();
    }
    return '';
  }).trim());
  // rendering runs on HTML-escaped text, where "<<" has become "&lt;&lt;"
  const info = tableSpans(grid, v=>v === '&lt;&lt;', v=>v === '^^');
  // v1.71.0: cells that are formulas (lifted out as \u0003F<n>\u0003 tokens by tfShieldTables) show their result
  const hasF = !!fStore && grid.some(r=>r.some(c=>/^\u0003F\d+\u0003$/.test(c)));
  const calc = hasF ? tfEvalGrid(grid.map(r=>r.map(c=>tfPlainCell(c, fStore)))) : null;
  const rowHtml = r => grid[r].map((c, ci)=>{
    const f = info[r][ci];
    if(f.covered) return '';
    const tag = r === 0 ? 'th' : 'td';
    const span = (f.cs > 1 ? ` colspan="${f.cs}"` : '') + (f.rs > 1 ? ` rowspan="${f.rs}"` : '');
    const attrs = ` data-a="${tfColName(ci)}${r + 1}" data-r="${r}" data-c="${ci}"`;
    const cls = [];
    let inner, title = '';
    const fm = hasF ? /^\u0003F(\d+)\u0003$/.exec(c) : null;
    if(fm){
      const v = calc.get(r, ci);
      cls.push('tf');
      title = ` title="${fStore[+fm[1]]}"`;
      if(v instanceof TfError){ cls.push('tf-bad'); inner = escapeHtml(v.code); }
      else {
        if(typeof v === 'number') cls.push('tf-num');
        const shown = r > 0 && colFmt[ci] ? tfFormatVal(v, colFmt[ci]) : null;
        inner = escapeHtml(shown !== null ? shown : tfShow(v));
      }
    } else {
      inner = cellBreaks(c);
      if(r > 0 && colFmt[ci] && c && !/</.test(c)){
        const plain = tfPlainCell(c, fStore), n = tfParseNum(plain);
        const shown = !isNaN(n) ? tfText(n, colFmt[ci]) : tfFormatVal(plain, colFmt[ci]);
        if(shown !== null){ inner = escapeHtml(shown); if(!isNaN(n)) cls.push('tf-num'); }
      }
    }
    if(align[ci]) cls.push('ta-' + align[ci]);
    if(colW[ci] === 'fit') cls.push('wfit');
    const w = r === 0 && f.cs === 1 && /^\d{2,3}$/.test(colW[ci] || '') ? ` style="width:${colW[ci]}px;min-width:${colW[ci]}px"` : '';
    return `<${tag}${span}${attrs}${cls.length ? ` class="${cls.join(' ')}"` : ''}${title}${w}>${inner}</${tag}>`;
  }).join('');
  const thead = `<tr>${rowHtml(0)}</tr>`;
  const tbody = grid.slice(1).map((_, i)=>`<tr>${rowHtml(i + 1)}</tr>`).join('');
  const tw = colW.some(x=>x) ? ' class="tw"' : '';
  return `<div class="md-table-wrap"${tpos ? ` data-pos="${tpos}"` : ''}><table${tw}><thead>${thead}</thead><tbody>${tbody}</tbody></table></div>`;
}

// minimal markdown renderer
// linkTypes: optional {id: type} map (from buildLinkTypeMap()) used to tell
// a shelf://<id> link's target type apart at render time — renderMarkdown
// itself never touches IndexedDB, so callers that want shelf:// links to
// render correctly must build and pass this first. An id missing from the
// map (deleted item, or map omitted entirely) renders as the generic jump
// widget rather than an audio player, since a dead link can't play anything
// anyway — the click handler wired in later (wireNoteLinks/wireInlineAudio)
// is what actually reports "no longer on your shelf" once the user taps it.
// Icon shown on a generic (non-audio) shelf://<id> jump widget, matched to
// the type colors/emoji used elsewhere in the app (shelf rows, Add sheet).
// 'markdown' keeps the pre-v1.26.0 look (a plain note-link always rendered
// this way); 'pdf' is new in v1.26.0; anything else (e.g. 'image', or a
// deleted item linkTypes has no entry for) falls back to the note glyph
// rather than guessing — it's still a working jump widget either way, since
// openNoteLink()/openReader() don't care what the icon looked like.
// Scheme allowlist for note links/images (v1.51.3). A note's markdown can
// come from an unencrypted backup import or a linked external folder, so it
// is untrusted input, not just the user's own typing. Before this, any
// scheme was accepted — `[x](javascript:...)` rendered a real, clickable
// `<a>` in the app's own origin, which (combined with an in-memory or
// non-extractable IndexedDB key) could reach the decrypted shelf. Only
// http(s)/mailto/tel are allowed as *links*; only data:/blob:/http(s) are
// allowed as image/audio *sources*. Anything else renders as inert text.
// Markdown link/image destination scanner (v1.51.5). Replaces the old
// non-greedy `\((.+?)\)` capture, which ended the URL at the FIRST ")" and so
// cut `[a](https://en.wikipedia.org/wiki/Foo_(bar))` short, leaving a stray
// ")" as visible text.
//
// `s` here is already HTML-escaped by renderMarkdown, so a typed "<" / ">" /
// quote arrive as &lt; / &gt; / &quot; / &#39;, and "(" / ")" are untouched.
// parseMdLinkTail(s, i) is called with i just past the "(" and returns
// { url, end } (end = index just past the closing ")"), or null. It tries, in
// order:
//   1. <angle form>  — `[a](<my file (v2).pdf>)`: everything up to the closing
//      angle bracket, so spaces and unbalanced parens are fine.
//   2. bare form      — walks forward counting "(" and ")" and stops at the
//      first ")" that has no matching "(" — so one level (or more) of nested
//      parens is kept in the URL. The URL ends at the first space. An optional
//      "title" or 'title' may follow before the ")"; it is parsed and thrown
//      away (never rendered, so it adds no new attribute to escape).
//   3. legacy fallback — if neither fits (e.g. `[a](https://x.com/foo(bar)` with
//      an unbalanced "(", or a raw space inside the URL), behave exactly as
//      before: the URL runs to the first ")" on the line. Nothing that used to
//      render as a link stops rendering as one.
// Everything is same-line only, as before.
function parseMdLinkTail(s, i){
  const n = s.length;
  const isSp = c => c === 32 || c === 9;
  let j = i;
  while(j < n && isSp(s.charCodeAt(j))) j++;
  const lineEnd = (() => { const k = s.indexOf('\n', i); return k === -1 ? n : k; })();

  // 1. <angle form>
  if(s.startsWith('&lt;', j)){
    const close = s.indexOf('&gt;', j + 4);
    if(close !== -1 && close < lineEnd && close > j + 4){
      const url = s.slice(j + 4, close);
      const end = mdLinkClose(s, close + 4, lineEnd);
      if(end !== -1) return { url, end };
    }
  }

  // 2. bare form with balanced parentheses
  {
    const start = j;
    let depth = 0, k = j;
    for(; k < lineEnd; k++){
      const c = s.charCodeAt(k);
      if(c === 32 || c === 9) break;
      if(c === 40) depth++;                       // (
      else if(c === 41){ if(depth === 0) break; depth--; }   // )
    }
    if(k > start && depth === 0){
      const end = mdLinkClose(s, k, lineEnd);
      if(end !== -1) return { url: s.slice(start, k), end };
    }
  }

  // 3. legacy fallback: first ")" on the line, at least one character in
  const close = s.indexOf(')', i + 1);
  if(close !== -1 && close < lineEnd) return { url: s.slice(i, close), end: close + 1 };
  return null;
}
// After a destination: optional spaces, optional "title" / 'title', optional
// spaces, then ")". Returns the index just past ")" or -1.
function mdLinkClose(s, k, lineEnd){
  const isSp = c => c === 32 || c === 9;
  let j = k;
  while(j < lineEnd && isSp(s.charCodeAt(j))) j++;
  if(j > k){                                       // a title needs a space before it
    for(const q of ['&quot;', '&#39;']){
      if(s.startsWith(q, j)){
        const e = s.indexOf(q, j + q.length);
        if(e !== -1 && e < lineEnd){
          j = e + q.length;
          while(j < lineEnd && isSp(s.charCodeAt(j))) j++;
        }
        break;
      }
    }
  }
  return (j < lineEnd || j === s.length) && s.charCodeAt(j) === 41 ? j + 1 : -1;
}
// Finds `[label](dest)` (or `![alt](dest)` when isImage) and calls
// fn(label, url, whole) for each, where `whole` is the exact source text of
// the match, so a caller that decides not to render it can hand it back
// unchanged. A "[...](" whose destination doesn't parse is left as plain text.
function replaceMdLinks(s, isImage, fn){
  const head = isImage ? /!\[(.*?)\]\(/g : /\[(.+?)\]\(/g;
  let out = '', last = 0, m;
  while((m = head.exec(s))){
    const tail = parseMdLinkTail(s, head.lastIndex);
    if(!tail){ head.lastIndex = m.index + 1; continue; }
    out += s.slice(last, m.index) + fn(m[1], tail.url, s.slice(m.index, tail.end));
    last = head.lastIndex = tail.end;
  }
  return out + s.slice(last);
}
function isSafeLinkUrl(url){
  return /^(https?:|mailto:|tel:)/i.test(url.trim());
}
function isSafeMediaUrl(url){
  return /^(https?:|data:|blob:)/i.test(url.trim());
}
// data:/blob: are always local (a pasted-in picture, an on-shelf audio link);
// http(s) points off the device and is never loaded inside a note.
function isRemoteMediaUrl(url){
  return /^https?:/i.test(url.trim());
}
// Not an <img>/<audio>: no request is made when a note is shown. It is an ordinary link that
// opens in a new tab only when tapped. `url` and `label` arrive already HTML-escaped from
// renderMarkdown, exactly like the URL and label of a normal [text](url) link.
function remoteMediaPlaceholder(kind, url, label){
  const text = label || (kind === 'audio' ? 'Remote audio' : 'Remote image');
  return `<div class="md-remote-blocked"><span class="remote-icon">${kind === 'audio' ? '&#127925;' : '&#128444;&#65039;'}</span>`
       + `<a class="remote-label" href="${url}" target="_blank" rel="noopener noreferrer">${text}</a></div>`;
}
function shelfLinkIcon(type){
  if(type === 'pdf') return '&#128196;';
  return '&#128220;';
}
// ~~strikethrough~~ and ==highlight== (v1.32.0). Runs late in renderMarkdown
// (after inline code, images, links and widgets are already real HTML) so it
// can't corrupt them: every <code>…</code> span and every HTML tag is swapped
// for a placeholder first, the two regexes run on what's left, then the
// placeholders go back. That matters most for "==": base64 padding in a
// data: image URI or a query string in a link URL would otherwise pair up
// into a stray <mark> inside an attribute, and `a == b == c` in an inline
// code span would get highlighted. Placeholders (not a split on tags) also
// let a mark wrap other formatting, e.g. ==**bold**==. The content must not
// start or end with whitespace or the delimiter character, so "a == b" and a
// bare "======" line are left alone.
// v1.65.0: {small:text}, {red:text}, {bg-yellow:text}, {ff8800:text}, {bg-ffe08a:text}. Words are palette
// names (STYLE_TEXT / STYLE_BG); six hex digits (no #, which would read as a #tag) are any colour. They nest
// ({red:{small:text}}), stay on one line, and anything unrecognised ({foo:bar} in plain text) is left alone.
const STYLE_TEXT = ['red','orange','green','blue','purple','pink','gray'];
// v1.69.0: a divider may carry a colour: ---{red} (a text-colour name) or ---{d6453d} (six hex digits, no #),
// the same names as {red:text}. A plain --- is unchanged. A name that is not a colour is not a divider at all
// (the line stays ordinary text), so a typo never silently disappears.
const HR_BLOCK_RE = /^\s*(?:-{3,}|\*{3,}|_{3,})\s*(?:\{([a-z]+|[0-9a-f]{6})\})?\s*$/;
function hrKeyOk(k){ return STYLE_TEXT.includes(k) || /^[0-9a-f]{6}$/.test(k); }
function hrBlockHtml(block){
  const m = HR_BLOCK_RE.exec(block);
  if(!m) return null;
  const k = m[1];
  if(!k) return '<hr>';
  if(!hrKeyOk(k)) return null;
  return /^[0-9a-f]{6}$/.test(k) ? `<hr class="hr-c" style="border-top-color:#${k}">` : `<hr class="hr-c hr-${k}">`;
}
const STYLE_BG = ['yellow','green','blue','pink','orange','purple','gray'];
const STYLE_KEY_RE = /^(small|(?:bg-)?(?:[a-z]+|[0-9a-f]{6}))$/;
function styleKeyKind(k){
  if(k === 'small') return 'small';
  const bg = k.startsWith('bg-'), name = bg ? k.slice(3) : k;
  if(/^[0-9a-f]{6}$/.test(name)) return bg ? 'bg-hex' : 'text-hex';
  if(bg) return STYLE_BG.includes(name) ? 'bg' : null;
  return STYLE_TEXT.includes(name) ? 'text' : null;
}
function styleGroup(k){ return k === 'small' ? 'small' : k.startsWith('bg-') ? 'bg' : 'text'; }
function applyStyleSpans(html){
  const re = /\{(small|(?:bg-)?(?:[a-z]+|[0-9a-f]{6})):([^{}\n]*)\}/g;
  for(let i = 0; i < 4; i++){
    const next = html.replace(re, (whole, k, body)=>{
      const kind = styleKeyKind(k);
      if(!kind || !body.trim()) return whole;
      if(kind === 'small') return `<span class="ts-small">${body}</span>`;
      if(kind === 'text-hex') return `<span style="color:#${k}">${body}</span>`;
      if(kind === 'bg-hex') return `<span class="ts-bgx" style="background:#${k.slice(3)}">${body}</span>`;
      return `<span class="ts-${k}">${body}</span>`;
    });
    if(next === html) break;
    html = next;
  }
  return html;
}
function applyInlineMarks(html){
  const held = [];
  let s = html.replace(/<code>[\s\S]*?<\/code>|<[^>]+>/g, m=>{
    held.push(m);
    return `\u0000T${held.length - 1}\u0000`;
  });
  s = s.replace(/~~([^\s~](?:.*?[^\s~])?)~~/g,'<del>$1</del>');
  s = s.replace(/==([^\s=](?:.*?[^\s=])?)==/g,'<mark class="md-mark">$1</mark>');
  s = applyStyleSpans(s);
  return s.replace(/\u0000T(\d+)\u0000/g, (_, i)=>held[+i] !== undefined ? held[+i] : '');
}
// Indentation in reading view (v1.45.1). Leading spaces/tabs used to vanish
// because HTML collapses them, so the editor's Tab indent looked like it did
// nothing. Now each leading space is worth 0.75em (a tab counts as 4 spaces,
// so the editor's 2-space Tab step = 1.5em). Paragraph / heading-body lines get an
// inline spacer span; list items get a margin-left (lists stay flat <ul>/<ol>
// — no real nesting — so block/line indices used by checkboxes are unchanged).
function mdIndentEm(line){
  const m = line.match(/^[ \t]+/);
  return m ? m[0].replace(/\t/g, '    ').length * 0.75 : 0;
}
function mdBrLines(text){
  return text.split('\n').map(l=>{
    if(!l.trim()) return l;
    const em = mdIndentEm(l);
    return em ? `<span class="md-ind" style="width:${em}em"></span>` + l.replace(/^[ \t]+/, '') : l;
  }).join('<br>');
}
function mdLiOpen(line, cls){
  const em = mdIndentEm(line);
  return `<li${cls ? ` class="${cls}"` : ''}${em ? ` style="margin-left:${em}em"` : ''}>`;
}

// ---- Live category index: ```index (v1.48.0) --------------------------------
// The Obsidian "one note that lists every folder and what's in it" page. Put
//   ```index
//   ```
// in a note and reading view shows a table: one row per category (in the same
// order as the shelf, Uncategorized last) with a count in the header, and a
// tappable link to every item in that category. It's rebuilt from the shelf
// every time the note is opened, so nothing is stored and it never goes stale.
// Optional lines inside the block (all case-insensitive, all optional):
//   types: notes, pdf, pictures, recordings   (default: everything)
//   exclude: Category A, Category B
//   columns: Category | Items                 (header labels; any language)
const SHELF_INDEX_TYPE_ALIASES = {
  note:'markdown', notes:'markdown', markdown:'markdown', md:'markdown', text:'markdown',
  pdf:'pdf', pdfs:'pdf',
  image:'image', images:'image', picture:'image', pictures:'image', photo:'image', photos:'image',
  audio:'audio', recording:'audio', recordings:'audio', sound:'audio'
};
const SHELF_INDEX_ICON = { markdown:'', pdf:'&#128196; ', image:'&#128444;&#65039; ', audio:'&#127925; ' };
function renderShelfIndex(optText, linkTypes){
  const all = linkTypes && linkTypes.__all;
  if(!all) return '<div class="shelf-index"><div class="si-note">The index is available when you open the note.</div></div>';
  let types = null, exclude = new Set(), colCat = 'Category', colItems = 'Items';
  for(const line of optText.split('\n')){
    const m = line.match(/^\s*([A-Za-z]+)\s*:\s*(.*)$/);
    if(!m) continue;
    const key = m[1].toLowerCase(), val = m[2].trim();
    if(key === 'types' || key === 'type'){
      const t = val.split(/[,，]/).map(x=>SHELF_INDEX_TYPE_ALIASES[x.trim().toLowerCase()]).filter(Boolean);
      if(t.length) types = new Set(t);
    } else if(key === 'exclude'){
      val.split(/[,，]/).map(x=>x.trim().toLowerCase()).filter(Boolean).forEach(x=>exclude.add(x));
    } else if(key === 'columns' || key === 'column'){
      const parts = val.split('|').map(x=>x.trim());
      if(parts[0]) colCat = parts[0];
      if(parts[1]) colItems = parts[1];
    }
  }
  const groups = new Map();
  for(const it of all){
    if(types && !types.has(it.type)) continue;
    const cat = it.category || 'Uncategorized';
    if(exclude.has(cat.toLowerCase())) continue;
    if(!groups.has(cat)) groups.set(cat, []);
    groups.get(cat).push(it);
  }
  const real = [...groups.keys()].filter(c=>c!=='Uncategorized');
  let order = (prefs.categoryOrder||[]).filter(c=>real.includes(c));
  const known = new Set(order);
  order = [...order, ...real.filter(c=>!known.has(c)).sort((a,b)=>a.localeCompare(b))];
  if(groups.has('Uncategorized')) order.push('Uncategorized');
  const byTitle = (a,b)=>(a.title||'').localeCompare(b.title||'', undefined, {numeric:true, sensitivity:'base'});
  const head = `<thead><tr><th>${escapeHtml(colCat)} <span class="si-count">(${order.length})</span></th><th>${escapeHtml(colItems)}</th></tr></thead>`;
  if(!order.length) return `<div class="shelf-index"><div class="si-note">Nothing to list yet — add something to your shelf.</div></div>`;
  const rows = order.map(cat=>{
    const list = groups.get(cat).slice().sort(byTitle);
    const links = list.map(it=>`<li><a href="#" class="si-link" data-note-id="${escapeHtml(String(it.id))}">${SHELF_INDEX_ICON[it.type] || ''}${escapeHtml(it.title || 'Untitled')}</a></li>`).join('');
    return `<tr><td class="si-cat">${escapeHtml(cat)} <span class="si-count">${list.length}</span></td><td><ul>${links}</ul></td></tr>`;
  }).join('');
  return `<div class="shelf-index"><table>${head}<tbody>${rows}</tbody></table></div>`;
}

function renderMarkdown(src, linkTypes){
  linkTypes = linkTypes || {};
  // v1.51.10: a literal NUL in the note is removed first. NUL is the marker
  // used for the placeholders below, so a crafted note (a backup file, a synced
  // .md) containing "\u0000CODEBLOCK3\u0000" could otherwise splice another
  // block's HTML into the page, or print "undefined".
  let s = escapeHtml(src).replace(/[\u0000\u0003]/g, '');
  // Fenced code blocks are pulled out into placeholder tokens FIRST, before
  // any other regex runs, and only spliced back in as real HTML at the very
  // end (see the `codeBlocks` replace below). Otherwise a snippet containing
  // "**" or a stray backtick — completely normal in real code — would get
  // mangled by the bold/italic/inline-code passes that run on the rest of
  // `s` afterwards. `\u0000` can't appear in normal note text, so it's a
  // safe marker.
  const codeBlocks = [];
  // v1.55.2: blank lines INSIDE a block used to cut it in two — the `split(/\n{2,}/)` at the bottom of this
  // function ran on the spliced-in HTML, so the Copy button only covered the part above the first blank line
  // and the rest rendered as loose paragraphs. Each blank-line run inside the finished HTML is swapped for
  // \u0001 (put back as a real blank line at the very end), and the reader's block numbers still count those
  // runs, so bookmarks / paragraph edit / task checkboxes keep matching the raw source. \u0002 stands for a
  // run that trimming removed at a block edge: it counts but prints nothing.
  const shield = (html, whole)=>{
    let n = (whole.match(/\n{2,}/g) || []).length;
    const out = html.replace(/\n{2,}/g, ()=>{ n--; return '\u0001'; });
    return out + (n > 0 ? '\u0002'.repeat(n) : '');
  };
  s = replaceFences(s, (whole, indent, lang, code)=>{
    // ```index — a live category index (v1.48.0), not a code sample.
    if(lang === 'index'){
      codeBlocks.push(shield(renderShelfIndex(unescapeHtml(code), linkTypes), whole));
      return indent + `\u0000CODEBLOCK${codeBlocks.length - 1}\u0000`;
    }
    // v1.60.0: ```lines — same card, but every non-empty line is its own row with its own Copy button
    // (the top Copy still copies all of them). Meant for lists of separate things to paste one at a time.
    if(lang === 'lines'){
      // v1.64.0: a line starting with "# " is a LABEL for the line right below it: shown as small text
      // above that line in the same row, and left out of both Copy buttons. A label with nothing
      // below it (or two labels in a row) is shown as a small text-only row with no Copy button.
      const src = code.trim().split('\n').map(l=>l.replace(/\r$/, '')).filter(l=>l.trim());
      const labelOf = l=>{ const m = /^\s*#[ \t]+(\S.*?)\s*$/.exec(l); return m ? m[1] : null; };
      const copyBtn = `<button class="code-copy cl-copy" data-on-click="copyCodeLine" data-args-click='["$el"]'>Copy</button>`;
      let rows = '';
      for(let i = 0; i < src.length; i++){
        const lab = labelOf(src[i]);
        if(lab === null){ rows += `<div class="cl-row"><code>${src[i]}</code>${copyBtn}</div>`; continue; }
        const next = i + 1 < src.length ? src[i + 1] : null;
        if(next !== null && labelOf(next) === null){
          rows += `<div class="cl-row"><div class="cl-main"><span class="cl-label">${lab}</span><code>${next}</code></div>${copyBtn}</div>`;
          i++;
        } else {
          rows += `<div class="cl-row cl-labelonly"><span class="cl-label">${lab}</span></div>`;
        }
      }
      codeBlocks.push(shield(
        `<div class="code-block code-lines">`
        + `<div class="code-bar"><span class="code-lang">lines</span>`
        + `<button class="code-copy" data-on-click="copyCodeBlock" data-args-click='["$el"]'>Copy all</button></div>`
        + `<div class="cl-body">${rows}</div></div>`
      , whole));
      return indent + `\u0000CODEBLOCK${codeBlocks.length - 1}\u0000`;
    }
    const langLabel = lang ? escapeHtml(lang) : '';
    codeBlocks.push(shield(
      `<div class="code-block">`
      + `<div class="code-bar"><span class="code-lang">${langLabel}</span>`
      + `<button class="code-copy" data-on-click="copyCodeBlock" data-args-click='["$el"]'>Copy</button></div>`
      + `<pre><code>${code.trim()}</code></pre></div>`
    , whole));
    return indent + `\u0000CODEBLOCK${codeBlocks.length - 1}\u0000`;
  });
  // v1.71.0: formula cells of pipe tables ("=SUM(B2:B5)") are set aside before the inline passes below, which
  // would otherwise turn =A1*B1*C1 into italics; tableToHtml puts in each result.
  const fStore = [];
  s = tfShieldTables(s, fStore);
  // H1-H6 (v1.37.0; was H1-H3 only, so "#### x" used to show as literal text).
  // One pass, so the marker length alone decides the level.
  s = s.replace(/^(#{1,6}) (.*)$/gm, (_, hashes, text)=>`<h${hashes.length}>${text}</h${hashes.length}>`);
  s = s.replace(/\*\*(.+?)\*\*/g,'<strong>$1</strong>').replace(/\*(.+?)\*/g,'<em>$1</em>');
  s = replaceInlineCode(s, code=>'<code>' + code + '</code>');
  // #tags: converted to tappable pills right after inline code above (so a
  // "#" typed inside a code span, e.g. `C#`, is skipped) and before the
  // image/link passes below (so a tag never gets mixed up with `[label](url)`
  // syntax — see convertHashtags for why splitting on <code> spans is safe
  // here even though fenced code is still just placeholder tokens).
  s = convertHashtags(s);
  // [[Wiki links]] — Obsidian-style: link by the OTHER item's exact title
  // (case-insensitive), not its id, with an optional [[Title|Alias]] display
  // override. Resolved fresh against linkTypes.__byTitle on every render, so
  // — unlike a `[Title](shelf://<id>)` link, which is frozen to that id the
  // moment it's inserted — renaming the TARGET item never breaks it; only
  // renaming/deleting the title the link itself refers to does, and that's
  // shown as a distinct "missing" pill rather than silently looking fine.
  // Must run before the `[label](url)` pass below only as a precaution —
  // `[[Title]]` has no trailing `(url)` so that regex was never actually
  // going to match it, but resolving wiki-links to real widget HTML first
  // keeps the two passes clearly separated.
  s = s.replace(/\[\[([^\[\]]+)\]\]/g, (_, inner)=>{
    const bar = inner.indexOf('|');
    const rawTitle = (bar === -1 ? inner : inner.slice(0, bar)).trim();
    const label = (bar === -1 ? inner : inner.slice(bar+1)).trim();
    const match = linkTypes.__byTitle && linkTypes.__byTitle.get(rawTitle.toLowerCase());
    if(!match){
      return `<button type="button" class="wiki-link-missing" data-title="${rawTitle}" title="No item titled &quot;${rawTitle}&quot; on your shelf — tap to create it">[[${label}]]</button>`;
    }
    if(match.type === 'audio'){
      return `<div class="md-audio-inline" data-audio-id="${match.id}">`
           + `<button class="inline-play">&#9658;</button>`
           + `<div class="meta"><div class="title">${label}</div>`
           + `<div class="inline-bar"><div class="inline-bar-fill"></div></div>`
           + `<div class="inline-time"></div></div>`
           + `<button class="expand" title="Open full player">&#8599;</button></div>`;
    }
    return `<div class="md-note-link${match.type === 'pdf' ? ' pdf-target' : ''}" data-note-id="${match.id}">`
         + `<span class="note-link-icon">${shelfLinkIcon(match.type)}</span>`
         + `<span class="note-link-title">${label}</span>`
         + `<span class="note-link-go">&#8594;</span></div>`;
  });
  // Two special link targets get their own inline widget instead of a plain
  // <a>: an audio-file URL plays via a native <audio> element (fetches live
  // over the network — the one place in Shelfmark that does); a shelf://<id>
  // link points at an audio item already stored on this shelf and reuses
  // the same on-shelf player/decrypt-on-play code path as the shelf list
  // (wireInlineAudio() attaches its click handler once this HTML is in the
  // DOM — see openReader/saveEditNote).
  // Images: `![alt](url)` — almost always a data: URI inserted by the
  // "insert picture" toolbar button (see onNoteImagePick), but any image URL
  // works. Must run BEFORE the plain-link pass below, since a leftover
  // `[alt](url)` after stripping the leading `!` would otherwise also match
  // the link regex and get turned into a stray `!<a>...</a>`.
  s = replaceMdLinks(s, true, (alt, url, whole)=>{
    const trimmed = url.trim();
    if(!isSafeMediaUrl(trimmed)) return whole;
    if(isRemoteMediaUrl(trimmed)) return remoteMediaPlaceholder('image', trimmed, alt);
    return `<img class="md-img" src="${trimmed}" alt="${alt}">`;
  });
  const AUDIO_EXT = /\.(mp3|m4a|wav|ogg|oga|opus|aac|flac|weba)(\?.*)?$/i;
  const SHELF_LINK = /^shelf:\/\/(.+)$/;
  s = replaceMdLinks(s, false, (label, url, whole)=>{
    const trimmedUrl = url.trim();
    const shelfMatch = trimmedUrl.match(SHELF_LINK);
    if(shelfMatch){
      const id = shelfMatch[1];
      // Only an audio target gets the inline player widget; everything else
      // (markdown, pdf, image, or an id missing from linkTypes entirely —
      // most likely a deleted item) gets the generic jump widget instead.
      // Before v1.26.0 this branched on `linkTypes[id] === 'markdown'` only,
      // so a shelf://<id> link to a PDF (or an image) fell through to the
      // audio-inline branch below and rendered a play button that could
      // never actually play anything.
      if(linkTypes[id] !== 'audio'){
        return `<div class="md-note-link${linkTypes[id] === 'pdf' ? ' pdf-target' : ''}" data-note-id="${id}">`
             + `<span class="note-link-icon">${shelfLinkIcon(linkTypes[id])}</span>`
             + `<span class="note-link-title">${label}</span>`
             + `<span class="note-link-go">&#8594;</span></div>`;
      }
      return `<div class="md-audio-inline" data-audio-id="${id}">`
           + `<button class="inline-play">&#9658;</button>`
           + `<div class="meta"><div class="title">${label}</div>`
           + `<div class="inline-bar"><div class="inline-bar-fill"></div></div>`
           + `<div class="inline-time"></div></div>`
           + `<button class="expand" title="Open full player">&#8599;</button></div>`;
    }
    if(AUDIO_EXT.test(trimmedUrl) || /^data:audio\//i.test(trimmedUrl)){
      if(!isSafeMediaUrl(trimmedUrl)) return whole;
      if(isRemoteMediaUrl(trimmedUrl)) return remoteMediaPlaceholder('audio', trimmedUrl, label);
      return `<div class="md-audio"><div class="md-audio-label">${label}</div>`
           + `<audio controls preload="none" src="${trimmedUrl}"></audio></div>`;
    }
    if(!isSafeLinkUrl(trimmedUrl)) return whole;
    return `<a href="${trimmedUrl}" target="_blank" rel="noopener">${label}</a>`;
  });
  // ~~strike~~ / ==highlight==: last inline pass, once links/images/widgets
  // are already HTML (see applyInlineMarks for why the order matters).
  s = applyInlineMarks(s);
  // Splice the real code-block HTML back in now that every other pass —
  // which would have mangled ** / ` / [..](..) if they'd appeared inside a
  // code sample — has already run.
  // One pass with a replacer FUNCTION. The old loop used a plain string as the
  // replacement, and JS reads "$&", "$'" and "$`" in it as instructions, so a
  // code sample containing them (a regex, a shell line; note that an escaped
  // "$'" becomes "$&#39;") came out garbled. A single pass also never
  // re-reads inserted HTML, so nothing inside a block can pose as a placeholder.
  s = s.replace(/\u0000CODEBLOCK(\d+)\u0000/g, (m, i)=> codeBlocks[+i] !== undefined ? codeBlocks[+i] : '').replace(/\u0000/g, '');
  let blockNo = 0; // raw-source block number: one per blank-line-separated chunk, incl. runs hidden inside code
  // v1.61.2: one block can hold several chunks. A line that LOOKS blank but holds a space, a tab, a
  // full-width space, a non-breaking space or a stray \r (typical of text pasted from a web chat) does not end the
  // block in the raw text, so the block numbers stay the same, but it does end a chunk here: each chunk is drawn
  // on its own (paragraph, numbered list, bullets...) inside the same .mdblock. lineBase is the chunk's first line
  // inside the block, so a task-list checkbox still points at the right raw line.
  const chunkHtml = (block, idx, lineBase)=>{
    let html;
    if(/^<h[1-6]/.test(block)){
      // A heading with text on the lines right under it (no blank line) is
      // ONE block. Split it into the heading row and a .heading-rest wrapper
      // so folding the heading can hide that text too (v1.37.1). Blocks are
      // never split or renumbered, so paragraph edit / bookmarks / task
      // checkboxes keep addressing the same source blocks. If the rest holds
      // real HTML (code block, table...), don't touch its newlines.
      const nl = block.indexOf('\n');
      const rest = nl === -1 ? '' : block.slice(nl + 1);
      if(!rest.trim()) html = nl === -1 ? block : block.slice(0, nl);
      else html = block.slice(0, nl) + `<div class="heading-rest">${/<(div|pre|table|ul|ol)\b/.test(rest) ? rest : mdBrLines(rest)}</div>`;
    }
    else if(/^<pre/.test(block)) html = block;
    else if(/^<div class="md-audio/.test(block)) html = block;
    else if(/^<div class="md-note-link/.test(block)) html = block;
    else if(/^<div class="code-block"/.test(block)) html = block;
    else if(/^<div class="shelf-index"/.test(block)) html = block;
    else if(/^<img class="md-img"/.test(block)) html = block;
    else if(looksLikeTable(block)) html = tableToHtml(block, fStore);
    else if(hrBlockHtml(block) !== null) html = hrBlockHtml(block);
    else if(/^\s*&gt;/.test(block) && block.split('\n').every(l=>!l.trim() || /^\s*&gt;/.test(l))){
      const lines = block.split('\n').filter(l=>l.trim()).map(l=>l.replace(/^\s*&gt;\s?/,''));
      // Obsidian-style callout: a blockquote whose first line is
      // "[!type] Optional title" (type may be any word, incl. Chinese) renders as a colored card instead of a
      // plain quote. Reuses the same --pdf/--md/--img/--audio palette the
      // rest of the app already uses for item-type accents, so callouts
      // read as part of the same visual system rather than a new one.
      const calloutMatch = lines[0] && lines[0].match(/^\[!([^\]\s]+)\]([+-]?)\s*(.*)$/);
      if(calloutMatch){
        const kind = calloutMatch[1].toLowerCase();
        const CALLOUT_INFO = {
          note:    { icon:'&#128221;', label:'Note' },
          warning: { icon:'&#9888;&#65039;', label:'Warning' },
          idea:    { icon:'&#128161;', label:'Idea' }
        };
        const info = CALLOUT_INFO[kind] || { icon:'&#128204;', label: calloutMatch[1] };  // v1.57.1: keep the type as typed (was lowercased + capitalised)
        const fold = calloutMatch[2];  // '' = static card, '-' = foldable starting closed, '+' = foldable starting open
        const titleText = calloutMatch[3].trim() || info.label;
        const bodyHtml = lines.slice(1).join('<br>');
        const cls = `callout callout-${/^(note|warning|idea)$/.test(kind) ? kind : 'other'}`;
        const titleInner = `<span class="callout-icon">${info.icon}</span>${titleText}`;
        // Foldable callout (Obsidian's `[!type]-` / `[!type]+`): a native
        // <details>, so the browser owns the open/closed state — no JS, and
        // it works with keyboard and screen readers for free. A callout with
        // no body has nothing to fold, so it stays a plain card.
        if(fold && bodyHtml){
          html = `<details class="${cls} callout-fold"${fold === '+' ? ' open' : ''}>`
               + `<summary class="callout-title">${titleInner}</summary>`
               + `<div class="callout-body">${bodyHtml}</div>`
               + `</details>`;
        } else {
          html = `<div class="${cls}">`
               + `<div class="callout-title">${titleInner}</div>`
               + (bodyHtml ? `<div class="callout-body">${bodyHtml}</div>` : '')
               + `</div>`;
        }
      } else {
        html = `<blockquote>${lines.join('<br>')}</blockquote>`;
      }
    }
    else if(/^\s*\d+[.)]\s+/.test(block)){
      // v1.61.1: a numbered block is read line by line. "N. text" starts a numbered item (the typed number is
      // kept: a list that continues in the next block no longer restarts at 1); "- text" / "* text" lines under
      // it are bullets, in their own <ul>; any other line (a wrapped line, a pasted "•" line, a path) belongs
      // to the item above it instead of becoming a numbered item of its own.
      const runs = [];
      block.split('\n').filter(l=>l.trim()).forEach(l=>{
        const om = l.match(/^\s*(\d+)[.)]\s+(.*)$/);
        const bm = !om && l.match(/^\s*[-*]\s+(.*)$/);
        if(om || bm){
          const kind = om ? 'ol' : 'ul';
          let run = runs[runs.length - 1];
          if(!run || run.kind !== kind){ run = { kind, start: om ? Number(om[1]) : 0, items: [] }; runs.push(run); }
          run.items.push({ open: mdLiOpen(l), text: om ? om[2] : bm[1] });
        } else if(runs.length){
          const run = runs[runs.length - 1];
          run.items[run.items.length - 1].text += '<br>' + l.trim();
        } else {
          runs.push({ kind:'ol', start:1, items:[{ open: mdLiOpen(l), text: l.trim() }] });
        }
      });
      html = runs.map(r=>{
        const li = r.items.map(it=>`${it.open}${it.text}</li>`).join('');
        return r.kind === 'ol' ? `<ol${r.start > 1 ? ` start="${r.start}"` : ''}>${li}</ol>` : `<ul>${li}</ul>`;
      }).join('');
    }
    else if(/^\s*[-*]\s+/m.test(block)){
      // A checklist ("- [ ] text" / "- [x] text") is a plain unordered list
      // with a checkbox per line. data-block-idx/data-line-idx address the
      // exact raw-source line to flip on click (toggleTaskCheckbox below) —
      // line indices come from the UNFILTERED split so they still line up
      // with curNoteRaw.split(/\n{2,}/)[blockIdx].split('\n')[lineIdx].
      const lines = block.split('\n');
      let isTaskList = false;
      // v1.65.0: an INDENTED line that is not itself a bullet, right under a bullet, is a second row of that
      // item: same item, line break, no dot. (Before, every such line got a dot of its own.) Raw line numbers
      // still come from the unfiltered split, so checkboxes keep pointing at the right line.
      const built = [];
      lines.forEach((l,li)=>{
        if(!l.trim()) return;
        if(built.length && /^[ \t]/.test(l) && !/^\s*[-*]\s+/.test(l)){ built[built.length - 1].rows.push(l.trim()); return; }
        const stripped = l.replace(/^\s*[-*]\s+/,'');
        const taskMatch = stripped.match(/^\[( |x|X)\]\s*(.*)$/);
        if(taskMatch){
          isTaskList = true;
          const checked = /x/i.test(taskMatch[1]);
          built.push({ open: mdLiOpen(l, 'task-item'), inner: `<label><input type="checkbox" data-block-idx="${idx}" data-line-idx="${lineBase + li}"${checked ? ' checked' : ''}><span${checked ? ' class="done"' : ''}>${taskMatch[2]}</span></label>`, rows: [] });
        } else built.push({ open: mdLiOpen(l), inner: stripped, rows: [] });
      });
      const items = built.map(b=>`${b.open}${b.inner}${b.rows.map(r=>`<br><span class="li-row">${r}</span>`).join('')}</li>`).join('');
      html = `<ul${isTaskList ? ' class="task-list"' : ''}>${items}</ul>`;
    } else html = `<p>${mdBrLines(block)}</p>`;
    return html;
  };
  return s.split(/\n{2,}/).map(block=>{
    const idx = blockNo;
    blockNo += 1 + (block.match(/[\u0001\u0002]/g) || []).length;
    let html;
    if(!/^\s*</.test(block) && /\n[^\S\n]+\n/.test(block)){
      const groups = []; let cur = null;
      block.split('\n').forEach((l, i)=>{
        if(!l.trim()){ cur = null; return; }
        if(!cur){ cur = { start:i, lines:[] }; groups.push(cur); }
        cur.lines.push(l);
      });
      html = groups.map(g=>chunkHtml(g.lines.join('\n'), idx, g.start)).join('');
    } else html = chunkHtml(block, idx, 0);
    return `<div class="mdblock" data-idx="${idx}"><button class="bm-btn" data-on-click="toggleBookmark" data-args-click="[${Number(idx)}]" title="Bookmark this spot">&#128278;</button>${html}</div>`;
  }).join('\n').replace(/\u0001/g, '\n\n').replace(/\u0002/g, '').replace(/\u0003F(\d+)\u0003/g, (m, i)=>fStore[+i] || '').replace(/\u0003M\d+\u0003/g, '');
}

// A tap on a checklist checkbox re-splits curNoteRaw the same way
// renderMarkdown did (by blank-line blocks, then by line) to find the exact
// source line, flips its [ ]/[x], and saves — rather than trying to map
// back through the rendered HTML, which renderMarkdown has already
// transformed away from the raw source. This does mean multiple blank
// lines between blocks collapse to exactly one blank line on save, since
// the block separator isn't preserved once split.
async function toggleTaskCheckbox(blockIdx, lineIdx){
  if(!curId || curNoteRaw == null) return;
  const blocks = curNoteRaw.split(/\n{2,}/);
  if(blocks[blockIdx] == null) return;
  const lines = blocks[blockIdx].split('\n');
  const line = lines[lineIdx];
  if(line == null) return;
  const m = line.match(/^(\s*[-*]\s+\[)( |x|X)(\].*)$/);
  if(!m) return;
  lines[lineIdx] = m[1] + (m[2].trim() === '' ? 'x' : ' ') + m[3];
  blocks[blockIdx] = lines.join('\n');
  const newText = blocks.join('\n\n');
  try{ await putNoteSlice(newText); }
  catch(err){ alert("Couldn't save that change — please try again."); return; }
  curNoteRaw = newText;
  const mdView = document.getElementById('mdView');
  if(mdView){
    mdView.innerHTML = renderMarkdown(newText, await buildLinkTypeMap());
    wireInlineAudio(mdView);
    wireNoteLinks(mdView);
    wireMissingWikiLinks(mdView);
    wireTagPills(mdView);
    wireTaskCheckboxes(mdView);
    wireParagraphEdit(mdView);
    wireHeadingFold(mdView);
    wireTableEdit(mdView);
    await renderBacklinks(curId, mdView);
    updateOutlineUI(buildOutline(mdView));
    findRefresh(); // the re-render wiped the highlights
  }
}
function wireTaskCheckboxes(container){
  container.querySelectorAll('input[type=checkbox][data-block-idx]').forEach(cb=>{
    cb.onclick = (e)=>{
      e.stopPropagation();
      // v1.84.4: un-ticking asks first, naming the item, so a stray tap can't silently undo a done item
      // (ticking stays one tap). Cancel puts the tick back; nothing is saved.
      if(!cb.checked){
        const label = cb.closest('label');
        const txt = ((label && label.textContent) || '').trim().replace(/\s+/g, ' ');
        const shown = txt.length > 80 ? txt.slice(0, 80) + '\u2026' : txt;
        if(!confirm('Untick this item?\n\n\u201c' + shown + '\u201d')){ cb.checked = true; return; }
      }
      toggleTaskCheckbox(Number(cb.dataset.blockIdx), Number(cb.dataset.lineIdx));
    };
  });
}

// @@TABLE-EDIT-START
// ---- Edit tables in reading view (v1.38.0) ----
// Tap a cell to edit its text in place (Obsidian-style) instead of dropping
// into the source editor. The cell shows its RAW markdown while you type
// (so **bold** is editable as **bold**), and is saved back into that exact
// table row of the note: only rows whose cells actually changed are
// rewritten, everything else in the note (including untouched table rows and
// the blank lines between blocks) stays byte-for-byte as it was.
//   Enter = save   Esc = cancel   Tab / Shift+Tab = next / previous cell
//   (Tab in the very last cell adds a row)   tapping another cell saves and moves.
// While a cell is open a small bar under the table offers + Row / + Col /
// Delete row / Delete col, acting on the open cell. Cells holding a picture
// are left to the source editor. The table's block is found by the same
// blank-line split renderMarkdown uses (as toggleTaskCheckbox does); if the
// raw text no longer lines up, nothing is changed and the user is told.
let tableEdit = null;          // {td, blockIdx, m, c, orig, done} — the open cell
let pendingTableEdit = null;   // cell to open once the current save lands (user tapped another cell)
let tableBusy = false;
let tableBarPress = false;     // a bar button is being pressed: its blur must not save the cell yet
// Multi-line cells (v1.42.0). Editing shows the stored "<br>" as real line
// breaks; on save the lines are joined back with "<br>". tableCellText reads
// the editing cell by walking its nodes (text, <br>, browser-made <div>s)
// instead of using textContent, which would silently drop breaks.
function cellRawToEdit(raw){ return String(raw == null ? '' : raw).replace(/<br\s*\/?>/gi, '\n'); }
function tableCellText(td){
  let out = '';
  (function walk(n){
    n.childNodes.forEach(ch=>{
      if(ch.nodeType === 3) out += ch.nodeValue;
      else if(ch.nodeName === 'BR') out += '\n';
      else if(ch.nodeType === 1){
        if(/^(DIV|P)$/.test(ch.nodeName) && out && !out.endsWith('\n')) out += '\n';
        walk(ch);
      }
    });
  })(td);
  return out.replace(/\u200b/g, '').replace(/\r\n?/g, '\n').split('\n').map(l=>l.trim()).join('\n').trim();
}
// Enter inside a cell: insert a line break at the caret. A break at the very
// end of a pre-wrap block isn't drawn by browsers, so in that case a zero-width
// space goes after it to give the caret a visible new line (stripped on read).
function cellInsertNewline(td){
  const sel = window.getSelection();
  if(!sel.rangeCount) return;
  const r = sel.getRangeAt(0);
  const tail = document.createRange();
  tail.selectNodeContents(td);
  tail.setStart(r.endContainer, r.endOffset);
  const atEnd = tail.toString().replace(/\u200b/g, '') === '';
  r.deleteContents();
  const nl = document.createTextNode('\n');
  r.insertNode(nl);
  let caretNode = nl;
  if(atEnd){
    const z = document.createTextNode('\u200b');
    nl.after(z);
  }
  const nr = document.createRange();
  nr.setStartAfter(caretNode); nr.collapse(true);
  sel.removeAllRanges(); sel.addRange(nr);
  // keep the new line in view inside a scrolled wrapper
  const b = td.getBoundingClientRect();
  if(b.bottom > window.innerHeight - 8) td.scrollIntoView({ block:'nearest' });
}
function tableArraysEqual(a, b){ return a.length === b.length && a.every((v,i)=>v === b[i]); }
function serializeTableRow(cells){
  return '| ' + cells.map(c=>String(c).replace(/\r?\n/g,' ').replace(/\|/g,'\\|').trim()).join(' | ') + ' |';
}
function readTableModel(blockIdx){
  if(curNoteRaw == null) return null;
  const parts = curNoteRaw.split(/(\n{2,})/);   // [block, sep, block, sep, ...]
  const block = parts[blockIdx * 2];
  if(block == null || !looksLikeTable(block)) return null;
  const lines = block.split('\n').filter(l=>l.trim());
  return { parts, block, lines, header: splitTableRow(lines[0]), sep: splitTableRow(lines[1]), rows: lines.slice(2).map(splitTableRow) };
}
function buildTableBlock(model, matrix, sep){
  const orig = [model.header, ...model.rows];
  const out = [];
  matrix.forEach((cells, i)=>{
    const ol = model.lines[i === 0 ? 0 : i + 1];
    out.push(ol != null && i < orig.length && tableArraysEqual(orig[i], cells) ? ol : serializeTableRow(cells));
    if(i === 0) out.push(tableArraysEqual(model.sep, sep) ? model.lines[1] : serializeTableRow(sep));
  });
  return out.join('\n');
}
// ---- Note sub-tabs UI (v1.62.0) ----
function renderNoteTabs(){
  const bar = document.getElementById('noteTabs');
  if(!bar || !curTabs) return;
  closeNoteTabMenu();
  bar.innerHTML = curTabs.map((t, i)=>{
    const act = i === curTabIdx;
    const col = NOTE_TAB_COLORS[t.color];
    return `<span class="ntab${act ? ' active' : ''}${col ? ' colored' : ''}"${col ? ` style="--tc:${col}"` : ''}>`
      + `<button type="button" class="ntab-name" data-on-click="selectNoteTab" data-arg-click="${i}" title="${act ? 'Tap again to rename · hold and drag to reorder' : escapeHtml(t.name) + ' · hold and drag to reorder'}">${escapeHtml(t.name)}</button>`
      + (act ? `<button type="button" class="ntab-more" data-on-click="openNoteTabMenu" data-args-click='["$el"]' title="Tab options: rename, colour, move, delete" aria-label="Tab options">&#8943;</button>` : '')
      + `</span>`;
  }).join('') + `<button type="button" class="ntab-add" data-on-click="addNoteTab" title="New tab" aria-label="New tab">+</button>`;
  const act = bar.querySelector('.ntab.active');
  if(act && act.scrollIntoView) act.scrollIntoView({ block:'nearest', inline:'nearest' });
  refreshTabDots();
}
// ---- Tab options menu: rename / colour / move / delete ----
function closeNoteTabMenu(){
  const m = document.getElementById('noteTabMenu');
  if(m) m.remove();
  document.removeEventListener('click', onNoteTabMenuOutside, true);
}
function onNoteTabMenuOutside(e){
  const m = document.getElementById('noteTabMenu');
  if(!m) return;
  if(m.contains(e.target) || (e.target.closest && e.target.closest('.ntab-more'))) return;
  closeNoteTabMenu();
}
function openNoteTabMenu(el){
  if(document.getElementById('noteTabMenu')){ closeNoteTabMenu(); return; }
  if(!curTabs || !el || !el.getBoundingClientRect) return;
  const cur = curTabs[curTabIdx];
  const m = document.createElement('div');
  m.id = 'noteTabMenu';
  m.className = 'ntab-menu';
  const clipName = tabClipboard ? tabClipLabel(tabClipboard.name) : '';
  m.innerHTML = `<button type="button" data-on-click="openTabInNewWindow" title="Open this tab in a second window, to compare, copy or move text side by side">Open in new window</button>`
    + `<button type="button" data-on-click="renameNoteTab">Rename…</button>`
    + `<button type="button" data-on-click="copyNoteTab">Copy tab</button>`
    + (curTabs.length > 1 ? `<button type="button" data-on-click="cutNoteTab">Cut tab…</button>` : '')
    + `<button type="button" data-on-click="pasteNoteTab"${tabClipboard ? '' : ' disabled'} title="${tabClipboard ? 'Paste a copy of the tab ' + escapeHtml(clipName) + ' after this tab' : 'Nothing copied yet. Use Copy tab or Cut tab first'}">Paste tab${tabClipboard ? ' \u201c' + escapeHtml(clipName) + '\u201d' : ''}</button>`
    + `<button type="button" data-on-click="moveNoteTab" data-arg-click="L"${curTabIdx === 0 ? ' disabled' : ''}>&larr; Move left</button>`
    + `<button type="button" data-on-click="moveNoteTab" data-arg-click="R"${curTabIdx === curTabs.length - 1 ? ' disabled' : ''}>Move right &rarr;</button>`
    + `<div class="ntab-colors" role="group" aria-label="Tab colour">`
    + `<button type="button" class="ntab-sw none${cur.color ? '' : ' on'}" data-on-click="setNoteTabColor" data-arg-click="none" title="No colour" aria-label="No colour">&#8416;</button>`
    + Object.keys(NOTE_TAB_COLORS).map(k=>`<button type="button" class="ntab-sw${cur.color === k ? ' on' : ''}" style="background:${NOTE_TAB_COLORS[k]}" data-on-click="setNoteTabColor" data-arg-click="${k}" title="${k}" aria-label="${k}"></button>`).join('')
    + `</div>`
    + (curTabs.length > 1 ? `<button type="button" class="danger" data-on-click="closeNoteTab">Delete tab…</button>` : '');
  document.body.appendChild(m);
  const r = el.getBoundingClientRect();
  m.style.top = Math.min(r.bottom + 4, window.innerHeight - m.offsetHeight - 8) + 'px';
  m.style.left = Math.max(8, Math.min(r.left, window.innerWidth - m.offsetWidth - 8)) + 'px';
  setTimeout(()=>document.addEventListener('click', onNoteTabMenuOutside, true), 0);
}
async function setNoteTabColor(arg){
  closeNoteTabMenu();
  if(!curTabs) return;
  const col = (arg === 'none' || !NOTE_TAB_COLORS[arg]) ? '' : String(arg);
  const old = curTabs[curTabIdx].color || '';
  if(col === old) return;
  curTabs[curTabIdx].color = col;
  try{ await putNoteSlice(); }
  catch(err){ curTabs[curTabIdx].color = old; alert("Couldn't change the colour — please try again."); }
  renderNoteTabs();
}
async function moveNoteTabTo(from, to){
  if(!curTabs || from === to || from < 0 || to < 0 || from >= curTabs.length || to >= curTabs.length) return;
  return withEditsKept(()=>moveNoteTabToCore(from, to));
}
async function moveNoteTabToCore(from, to){
  const prevTabs = curTabs.slice(), prevIdx = curTabIdx, activeObj = curTabs[curTabIdx];
  const moved = curTabs.splice(from, 1)[0];
  curTabs.splice(to, 0, moved);
  curTabIdx = curTabs.indexOf(activeObj);
  try{ await putNoteSlice(); }
  catch(err){
    curTabs = prevTabs; curTabIdx = prevIdx;
    alert("Couldn't reorder the tabs — please try again.");
    renderNoteTabs();
    return;
  }
  renderNoteTabs();
  putMetaOnly(curId, { activeTab: curTabIdx }).catch(()=>{});
}
function moveNoteTab(dir){
  closeNoteTabMenu();
  if(!curTabs) return;
  moveNoteTabTo(curTabIdx, curTabIdx + (dir === 'L' ? -1 : 1));
}
// Hold-and-drag reordering. Mouse: drag after a few px. Touch: press and hold ~0.35 s, then drag
// (a quick swipe still just scrolls the strip). Pointer events, so one code path for both.
let noteTabDrag = null, noteTabDragSuppressClick = false;
(function installNoteTabDrag(){
  window.addEventListener('click', e=>{
    if(noteTabDragSuppressClick){ e.stopPropagation(); e.preventDefault(); noteTabDragSuppressClick = false; }
  }, true);
  const bar = ()=>document.getElementById('noteTabs');
  const clear = ()=>{
    if(noteTabDrag){
      clearTimeout(noteTabDrag.timer);
      if(noteTabDrag.el){ noteTabDrag.el.classList.remove('dragging'); noteTabDrag.el.style.transform = ''; }
    }
    const b = bar();
    if(b){ b.classList.remove('dragging-any'); b.querySelectorAll('.drop-l,.drop-r').forEach(x=>x.classList.remove('drop-l','drop-r')); }
    noteTabDrag = null;
  };
  const begin = ()=>{
    const st = noteTabDrag; if(!st || st.on) return;
    st.on = true;
    st.el.classList.add('dragging');
    const b = bar(); if(b) b.classList.add('dragging-any');
    try{ if(navigator.vibrate) navigator.vibrate(15); }catch(e){}
  };
  document.addEventListener('pointerdown', e=>{
    if(e.button > 0 || !e.target.closest) return;
    const nameBtn = e.target.closest('#noteTabs .ntab-name');
    if(!nameBtn || !curTabs || curTabs.length < 2 || tabsBusyMessage()) return;
    closeNoteTabMenu();
    const el = nameBtn.closest('.ntab');
    const idx = Array.prototype.indexOf.call(bar().querySelectorAll('.ntab'), el);
    noteTabDrag = { idx, el, x0: e.clientX, x: e.clientX, on: false, touch: e.pointerType !== 'mouse', timer: null };
    if(noteTabDrag.touch) noteTabDrag.timer = setTimeout(begin, 350);
  });
  document.addEventListener('pointermove', e=>{
    const st = noteTabDrag; if(!st) return;
    const dx = e.clientX - st.x0;
    st.x = e.clientX;
    if(!st.on){
      if(st.touch){ if(Math.abs(dx) > 8){ clearTimeout(st.timer); noteTabDrag = null; } }   // the finger moved first: it's a scroll
      else if(Math.abs(dx) > 6) begin();
      if(!st.on) return;
    }
    const b = bar(); if(!b){ clear(); return; }
    // edge auto-scroll
    const br = b.getBoundingClientRect();
    if(e.clientX < br.left + 28) b.scrollLeft -= 10; else if(e.clientX > br.right - 28) b.scrollLeft += 10;
    st.el.style.transform = 'translateX(' + (e.clientX - st.x0 + (st.scroll0 || 0)) + 'px)';
    const tabs = Array.from(b.querySelectorAll('.ntab'));
    const mr = st.el.getBoundingClientRect(), mid = mr.left + mr.width / 2;
    let target = 0;
    tabs.forEach((t, i)=>{ if(i === st.idx) return; const r = t.getBoundingClientRect(); if(r.left + r.width / 2 < mid) target++; });
    st.target = target;
    tabs.forEach(t=>t.classList.remove('drop-l', 'drop-r'));
    if(target > st.idx) tabs[target].classList.add('drop-r');
    else if(target < st.idx) tabs[target].classList.add('drop-l');
  });
  const finish = e=>{
    const st = noteTabDrag; if(!st) return;
    const was = st.on, from = st.idx, to = st.target;
    clear();
    if(was){
      noteTabDragSuppressClick = true;
      setTimeout(()=>{ noteTabDragSuppressClick = false; }, 60);
      if(e.type === 'pointerup' && to != null && to !== from) moveNoteTabTo(from, to);
    }
  };
  document.addEventListener('pointerup', finish);
  document.addEventListener('pointercancel', finish);
  // once a touch drag is armed, stop the strip from scrolling under the finger
  document.addEventListener('touchmove', e=>{ if(noteTabDrag && noteTabDrag.on && e.cancelable) e.preventDefault(); }, { passive:false });
  document.addEventListener('contextmenu', e=>{ if(noteTabDrag && noteTabDrag.touch && e.target.closest && e.target.closest('#noteTabs')) e.preventDefault(); });
})();
// v1.83.0: tab changes (add, move, delete, cut, paste) no longer need Save / Cancel first. withEditsKept() below
// parks the unsaved text of every tab, lets the operation run as it always did (it only ever writes the SAVED
// text), then puts each unsaved text back on its tab (found by identity, so a moved tab keeps its edits).
function tabsBusyMessage(){ return ''; }
async function withEditsKept(op){
  if(!curTabs || curType !== 'markdown' || !(editSession || curDraft)) return op();
  const keep = new Map();   // tab object -> unsaved text
  let editorObj = null;
  if(editSession){
    const ta = document.getElementById('mdEditArea');
    editorObj = curTabs[editorTabIdx] || null;
    if(ta && editorObj) keep.set(editorObj, expandImagesForSave(ta.value));
    tabEdits.forEach((t, i)=>{ if(curTabs[i]) keep.set(curTabs[i], t); });
    stopDraftTimer(); resetTabEdits(); curDraft = null; leaveEditMode();
  } else if(curDraft){
    editorObj = curTabs[curDraft.tab] || null;
    if(editorObj) keep.set(editorObj, curDraft.text);
    Object.keys(curDraft.edits || {}).forEach(k=>{ if(curTabs[Number(k)]) keep.set(curTabs[Number(k)], curDraft.edits[k]); });
    curDraft = null; renderDraftBanner();
  }
  let res;
  try{ res = await op(); }
  finally{
    try{ await restoreKeptEdits(keep, editorObj); }catch(err){ console.error('[tabs] restoring unsaved edits', err); }
  }
  return res;
}
async function restoreKeptEdits(keep, editorObj){
  if(!curTabs) return;
  const changed = [];   // [index, text] for tabs that still exist and really differ from what is saved
  keep.forEach((t, obj)=>{ const i = curTabs.indexOf(obj); if(i >= 0 && t !== curTabs[i].text) changed.push([i, t]); });
  if(!changed.length) return;
  if(editSession){   // the operation itself opened the editor (a new empty tab): park the rest beside it
    changed.forEach(([i, t])=>{ if(i !== editorTabIdx) tabEdits.set(i, t); });
    tabEditsRev++; refreshTabDots(); flushDraftNow();
    return;
  }
  const showIdx = Math.max(0, Math.min(curTabs.length - 1, curTabIdx));   // the tab the operation left active (new, pasted, neighbour, moved)
  const ei = editorObj && curTabs.indexOf(editorObj) >= 0 ? curTabs.indexOf(editorObj) : (curTabIdx || 0);
  const mine = changed.find(c=>c[0] === ei);
  const edits = {};
  changed.forEach(([i, t])=>{ if(i !== ei) edits[i] = t; });
  curTabIdx = ei; curNoteRaw = curTabs[ei].text;
  curDraft = { text: mine ? mine[1] : curTabs[ei].text, tab: ei, savedAt: Date.now() };
  if(Object.keys(edits).length) curDraft.edits = edits;
  startEditNote();
  tabEditsRev++;
  if(showIdx !== ei) await switchTabWhileEditing(showIdx);
  refreshTabDots();
  flushDraftNow();   // the draft now carries the new tab numbers
}
async function selectNoteTab(arg){
  if(!curTabs || curType !== 'markdown') return;
  const i = Number(arg);
  if(!(i >= 0 && i < curTabs.length)) return;
  if(i === curTabIdx) return renameNoteTab();
  if(editSession){ await switchTabWhileEditing(i); return; }   // v1.70.0: no prompt, nothing is lost
  dropTableUndo();
  curTabIdx = i; curNoteRaw = curTabs[i].text;
  renderNoteTabs();
  const c = document.getElementById('rcontent'); if(c) c.scrollTop = 0;
  await rerenderNoteView();
  putMetaOnly(curId, { activeTab: i }).catch(()=>{});
}
// v1.70.0: switching tabs while the editor is open. The tab you leave keeps its unsaved text in `tabEdits`
// (and in the draft), the tab you open shows its own unsaved text if it has any, else its saved text. Nothing
// is saved or discarded; Save writes every changed tab, Cancel drops them all.
// Clicking a tab while the editor is open (v1.70.1): the editor's own tab shows the editor again, any other
// tab shows in READING view. Nothing is saved or discarded; the editor keeps its text and undo history.
async function switchTabWhileEditing(i){
  if(!curTabs || !curTabs[i]) return;
  dropTableUndo();
  curTabIdx = i; curNoteRaw = curTabs[i].text;
  mdViewStale = true;   // the reading view may now show a different tab than the one that ends up active
  if(i === editorTabIdx){
    enterEditorUI();
    renderNoteTabs();
    updateDraftNotice();
    findRefresh();
    putMetaOnly(curId, { activeTab: i }).catch(()=>{});
    return;
  }
  if(tabEdits.has(i)){ moveEditorTo(i); return; }   // v1.70.2: this tab is in edit mode too: show its editor
  exitEditorUI();
  renderNoteTabs();
  const c = document.getElementById('rcontent'); if(c) c.scrollTop = 0;
  await rerenderNoteView();
  putMetaOnly(curId, { activeTab: i }).catch(()=>{});
}
// Show the editor on tab i: either a tab that is in edit mode (its text waits in `tabEdits`, changed or not), or a
// tab being read that the pencil just put into edit mode. The tab leaving the textarea stays in edit mode: its
// text goes into `tabEdits` as it is (v1.70.2: several tabs can be edited at the same time).
function moveEditorTo(i){
  const ta = document.getElementById('mdEditArea');
  if(!ta || i === editorTabIdx || !curTabs || !curTabs[i]) return;
  const leaving = editorTabIdx;
  const leavingText = expandImagesForSave(ta.value);   // before the image placeholders are rebuilt for the next tab
  tabEdits.set(leaving, leavingText);
  const incoming = tabEdits.has(i) ? tabEdits.get(i) : curTabs[i].text;
  tabEdits.delete(i);
  const back = incoming !== curTabs[i].text;            // it has unsaved changes
  if(back || leavingText !== curTabs[leaving].text) tabEditsRev++;
  editorTabIdx = i; curTabIdx = i; curNoteRaw = curTabs[i].text;
  mdViewStale = true;
  ta.value = collapseImagesForEdit(incoming);
  editResumedDraft = back;
  tabBackFromSwitch = back;
  editBaselineValue = back ? null : ta.value;
  resetUndoHistory();
  draftLastValue = ta.value;
  enterEditorUI();
  ta.scrollTop = 0; ta.setSelectionRange(0, 0);
  updateDraftNotice();
  renderNoteTabs();
  findRefresh();
  flushDraftNow();   // a draft that now spans two tabs is written straight away, not at the next 3 s tick
  putMetaOnly(curId, { activeTab: i }).catch(()=>{});
}
// Which tabs have unsaved changes (a Set of indexes): other tabs from `tabEdits`, the open one from the editor,
// and, in reading view, the tabs a restored draft touches.
function dirtyTabSet(){
  const out = new Set();
  if(curTabs) tabEdits.forEach((t, i)=>{ if(curTabs[i] && t !== curTabs[i].text) out.add(i); });
  if(editSession){
    const ta = document.getElementById('mdEditArea');
    if(editResumedDraft || (ta && editBaselineValue !== null && ta.value !== editBaselineValue)) out.add(editorTabIdx);
  } else if(curDraft && curTabs){
    if(curDraft.text !== (curTabs[curDraft.tab] || {}).text) out.add(curDraft.tab);
    Object.keys(curDraft.edits || {}).forEach(k=>out.add(Number(k)));
  }
  return out;
}
function refreshTabDots(){
  const bar = document.getElementById('noteTabs');
  if(!bar || !curTabs) return;
  const dirty = dirtyTabSet();
  const editing = new Set(tabEdits.keys());
  if(editSession) editing.add(editorTabIdx);
  bar.querySelectorAll('.ntab').forEach((el, i)=>{
    el.classList.toggle('dirty', dirty.has(i));
    el.classList.toggle('editing', editing.has(i));
    const nm = el.querySelector('.ntab-name');
    if(nm && curTabs[i]){
      const base = nm.getAttribute('title').replace(/ · unsaved changes$/, '');
      nm.setAttribute('title', dirty.has(i) ? base + ' · unsaved changes' : base);
    }
  });
}
document.addEventListener('input', e=>{ if(e.target && e.target.id === 'mdEditArea') refreshTabDots(); });
async function renameNoteTab(){
  closeNoteTabMenu();
  if(!curTabs) return;
  const old = curTabs[curTabIdx].name;
  const n = prompt('Rename this tab:', old);
  if(n === null) return;
  const typed = cleanTabName(n);
  if(!typed || typed === old) return;
  const name = uniqueTabName(typed, curTabIdx);
  if(name === old) return;
  const oldPfx = foldPrefix(old);
  curTabs[curTabIdx].name = name;
  try{ await putNoteSlice(); }
  catch(err){ curTabs[curTabIdx].name = old; alert("Couldn't rename this tab — please try again."); renderNoteTabs(); return; }
  // bookmarks and fold state follow the tab to its new name
  try{
    const it = await getOne(curId);
    const bms = ((it && it.bookmarks) || []).map(b=> b.tab === old ? Object.assign({}, b, { tab: name }) : b);
    if(bms.some((b, i)=>b !== it.bookmarks[i])){ await putMetaOnly(curId, { bookmarks: bms }); updateBookmarkUI(bms); }
    const newPfx = foldPrefix(name);
    if(oldPfx && oldPfx !== newPfx){ curFolds = new Set(Array.from(curFolds).map(k=>k.startsWith(oldPfx) ? newPfx + k.slice(oldPfx.length) : k)); saveFoldState(); }
  }catch(err){ /* view state only */ }
  renderNoteTabs();
}
async function addNoteTab(){
  if(!curTabs || curType !== 'markdown') return;
  const n = prompt('Name for the new tab:', 'Tab ' + (curTabs.length + 1));
  if(n === null) return;
  return withEditsKept(()=>addNoteTabCore(n));
}
async function addNoteTabCore(n){
  const prevIdx = curTabIdx, prevRaw = curNoteRaw, wasSingle = curTabs.length === 1;
  const firstName = curTabs[0].name;
  curTabs.push({ name: uniqueTabName(cleanTabName(n) || ('Tab ' + (curTabs.length + 1)), -1), text: '', color: '' });
  curTabIdx = curTabs.length - 1; curNoteRaw = '';
  try{ await putNoteSlice(); }
  catch(err){
    curTabs.pop(); curTabIdx = prevIdx; curNoteRaw = prevRaw;
    alert(isQuotaError(err) ? "Your device's storage is full, so the new tab couldn't be saved." : "Couldn't add the tab — please try again.");
    return;
  }
  if(wasSingle){   // bookmarks made before tabs existed belong to the original (first) tab: say so by name
    try{
      const it = await getOne(curId);
      const bms = ((it && it.bookmarks) || []).map(b=> b.tab == null ? Object.assign({}, b, { tab: firstName }) : b);
      if(bms.some((b, i)=>b !== it.bookmarks[i])) await putMetaOnly(curId, { bookmarks: bms });
    }catch(err){ /* view state only */ }
  }
  renderNoteTabs();
  await rerenderNoteView();
  putMetaOnly(curId, { activeTab: curTabIdx }).catch(()=>{});
  startEditNote(); // a new empty tab: go straight to typing
}
async function closeNoteTab(){
  closeNoteTabMenu();
  if(!curTabs || curTabs.length < 2) return;
  const t = curTabs[curTabIdx];
  if(!confirm('Delete the tab "' + t.name + '"' + (t.text.trim() ? ' and everything written in it' : '') + "? This can't be undone.")) return;
  await removeCurrentNoteTab();
}
// The removal itself (shared by Delete tab and, since v1.80.0, Cut tab): takes the active tab out of the note,
// writes the note, and moves its bookmarks and fold state away with it. Returns true when the tab is gone.
async function removeCurrentNoteTab(){
  if(!curTabs || curTabs.length < 2) return false;
  return withEditsKept(()=>removeCurrentNoteTabCore());
}
async function removeCurrentNoteTabCore(){
  const removed = curTabs.splice(curTabIdx, 1)[0];
  const oldIdx = curTabIdx;
  curTabIdx = Math.min(oldIdx, curTabs.length - 1);
  const prevRaw = curNoteRaw;
  curNoteRaw = curTabs[curTabIdx].text;
  try{ await putNoteSlice(); }
  catch(err){
    curTabs.splice(oldIdx, 0, removed); curTabIdx = oldIdx; curNoteRaw = prevRaw;
    alert("Couldn't delete the tab — please try again.");
    return false;
  }
  // its bookmarks and fold state go with it
  try{
    const it = await getOne(curId);
    const bms = ((it && it.bookmarks) || []).filter(b=> b.tab !== removed.name);
    if(it && bms.length !== (it.bookmarks || []).length) await putMetaOnly(curId, { bookmarks: bms });
    const rp = foldPfxFor(removed.name);   // always prefixed, even if only one tab is left now
    Array.from(curFolds).forEach(k=>{ if(k.startsWith(rp)) curFolds.delete(k); });
    saveFoldState();
  }catch(err){ /* view state only */ }
  renderNoteTabs();
  await rerenderNoteView();
  putMetaOnly(curId, { activeTab: curTabIdx }).catch(()=>{});
  updateBookmarkUI(((await getOne(curId)) || {}).bookmarks || []);
  return true;
}
// ---- Copy / cut / paste a tab between notes (v1.80.0) ----
// The clipboard lives in memory only: it is never written to the database or to the system clipboard, so a tab
// from a private note cannot leak out of the encrypted shelf. It is gone when the shelf locks (the page reloads)
// or the app is closed. It survives opening other notes, and one copy can be pasted into several notes.
let tabClipboard = null;   // { name, color, text, from }
function tabClipLabel(n){ n = String(n || ''); return n.length > 28 ? n.slice(0, 27) + '\u2026' : n; }
let tabToastTimer = null;
function tabToast(msg){
  let el = document.getElementById('ntabToast');
  if(!el){ el = document.createElement('div'); el.id = 'ntabToast'; el.className = 'ntab-toast'; el.setAttribute('role', 'status'); document.body.appendChild(el); }
  el.textContent = msg;
  el.classList.add('show');
  clearTimeout(tabToastTimer);
  tabToastTimer = setTimeout(()=>{ el.classList.remove('show'); }, 3200);
}
// What the tab shows right now, including text typed in the editor but not saved yet (Copy only reads it).
function liveTabText(i){
  if(editSession && i === editorTabIdx){
    const ta = document.getElementById('mdEditArea');
    if(ta) return expandImagesForSave(ta.value);
  }
  if(tabEdits.has(i)) return tabEdits.get(i);
  return curTabs[i].text;
}
function copyNoteTab(){
  closeNoteTabMenu();
  if(!curTabs || curType !== 'markdown') return;
  const t = curTabs[curTabIdx];
  tabClipboard = { name: t.name, color: t.color || '', text: liveTabText(curTabIdx), from: curId };
  syncPost({ t:'clip', clip: tabClipboard });
  tabToast('Copied the tab \u201c' + tabClipLabel(t.name) + '\u201d. Open another note, tap \u22EF, then Paste tab.');
}
async function cutNoteTab(){
  closeNoteTabMenu();
  if(!curTabs || curType !== 'markdown' || curTabs.length < 2) return;
  const t = curTabs[curTabIdx];
  if(!confirm('Cut the tab "' + t.name + '"?\n\nIt is taken out of this note and kept on the clipboard until you paste it into a note (it is lost if you lock the shelf or close the app first).')) return;
  const clip = { name: t.name, color: t.color || '', text: liveTabText(curTabIdx), from: curId };   // unsaved edits go with the tab
  if(!(await removeCurrentNoteTab())) return;   // it could not be removed: nothing was cut, the clipboard is left as it was
  tabClipboard = clip;
  syncPost({ t:'clip', clip });
  tabToast('Cut the tab \u201c' + tabClipLabel(clip.name) + '\u201d. Open a note, tap \u22EF, then Paste tab.');
}
async function pasteNoteTab(){
  closeNoteTabMenu();
  if(!curTabs || curType !== 'markdown') return;
  const clip = tabClipboard;
  if(!clip){ tabToast('Nothing to paste yet. Use Copy tab or Cut tab first.'); return; }
  return withEditsKept(()=>pasteNoteTabCore(clip));
}
async function pasteNoteTabCore(clip){
  const prevIdx = curTabIdx, prevRaw = curNoteRaw, wasSingle = curTabs.length === 1;
  const firstName = curTabs[0].name;
  const at = curTabIdx + 1;
  const name = uniqueTabName(cleanTabName(clip.name) || ('Tab ' + (curTabs.length + 1)), -1);
  curTabs.splice(at, 0, { name, text: clip.text, color: NOTE_TAB_COLORS[clip.color] ? clip.color : '' });
  curTabIdx = at; curNoteRaw = clip.text;
  try{ await putNoteSlice(); }
  catch(err){
    curTabs.splice(at, 1); curTabIdx = prevIdx; curNoteRaw = prevRaw;
    alert(isQuotaError(err) ? "Your device's storage is full, so the tab couldn't be pasted." : "Couldn't paste the tab — please try again.");
    return;
  }
  if(wasSingle){   // bookmarks made before tabs existed belong to the original (first) tab: say so by name
    try{
      const it = await getOne(curId);
      const bms = ((it && it.bookmarks) || []).map(b=> b.tab == null ? Object.assign({}, b, { tab: firstName }) : b);
      if(bms.some((b, i)=>b !== it.bookmarks[i])) await putMetaOnly(curId, { bookmarks: bms });
    }catch(err){ /* view state only */ }
  }
  dropTableUndo();
  renderNoteTabs();
  const c = document.getElementById('rcontent'); if(c) c.scrollTop = 0;
  await rerenderNoteView();
  putMetaOnly(curId, { activeTab: curTabIdx }).catch(()=>{});
  tabToast('Pasted the tab \u201c' + tabClipLabel(name) + '\u201d.');
}
async function rerenderNoteView(){
  const mdView = document.getElementById('mdView');
  if(!mdView) return;
  mdView.innerHTML = renderMarkdown(curNoteRaw, await buildLinkTypeMap());
  wireInlineAudio(mdView);
  wireNoteLinks(mdView);
  wireMissingWikiLinks(mdView);
  wireTagPills(mdView);
  wireTaskCheckboxes(mdView);
  wireParagraphEdit(mdView);
  wireHeadingFold(mdView);
  wireTableEdit(mdView);
  await renderBacklinks(curId, mdView);
  updateOutlineUI(buildOutline(mdView));
  const it = await getOne(curId);
  if(it) updateBookmarkUI(it.bookmarks || []);
  findRefresh(); // the re-render wiped the highlights
}
function removeTableBar(){
  const b = document.getElementById('tableBar'); if(b) b.remove();
  const f = document.getElementById('tableFx'); if(f) f.remove();
}
function closeTableCell(edit){
  const td = edit.td;
  td.onkeydown = td.onblur = td.onpaste = td.oninput = null;
  td.removeAttribute('contenteditable');
  td.classList.remove('editing');
  const tw = td.closest('.md-table-wrap'); if(tw) tw.classList.remove('show-addr');
  removeTableBar();
}
function cancelTableEdit(edit){
  if(edit.done) return;
  edit.done = true;
  edit.td.innerHTML = edit.orig;
  closeTableCell(edit);
  if(tableEdit === edit) tableEdit = null;
  pendingTableEdit = null;
}
// Saves the open cell and (optionally) restructures the table in the same
// write. op: {type:'none'} | {type:'move', target} | {type:'rowAfter'|'colAfter'|'rowDel'|'colDel', target?}
async function applyTableEdit(edit, op){
  if(edit.done) return;
  edit.done = true;
  tableBusy = true;
  let target = null, failed = false, selAfter = null;
  try{
    const model = readTableModel(edit.blockIdx);
    const row0 = model && (edit.m === 0 ? model.header : model.rows[edit.m - 1]);
    if(!model || !row0){
      failed = true;
      alert("Couldn't match this table to the note text, so nothing was changed. Use the pencil button to edit it as text.");
    } else {
      const matrix = [model.header, ...model.rows].map(r=>r.slice());
      const sep = model.sep.slice();
      const ncols = Math.max(model.header.length, sep.length);
      const pad = (r, n)=>{ while(r.length < n) r.push(''); };
      pad(matrix[edit.m], edit.c + 1);
      // Untouched cell → keep its stored text byte-for-byte (e.g. "<br/>" stays).
      const curText = tableCellText(edit.td);
      if(curText !== edit.loaded) matrix[edit.m][edit.c] = curText.split('\n').join('<br>');
      let cancelled = false;
      let undoLabel = null;   // set when this write deletes/merges/unmerges, so the user gets an Undo (v1.66.0)
      if(op.type === 'rowAfter'){
        // A merged cell that continues into the row below keeps continuing
        // through the new row ("^^" / "<<" are copied down), so inserting a
        // row inside a merged block never tears it apart.
        const below = matrix[edit.m + 1];
        const nr = [];
        for(let cc = 0; cc < ncols; cc++){
          const bv = below && edit.m >= 1 ? below[cc] : '';
          const prev = nr[cc - 1];
          nr[cc] = rawIsU(bv) ? MERGE_U : (rawIsL(bv) && cc > 0 && (prev === MERGE_U || prev === MERGE_L) ? MERGE_L : '');
        }
        matrix.splice(edit.m + 1, 0, nr);
        target = { m: edit.m + 1, c: edit.c };
      } else if(op.type === 'colAfter'){
        const nc = [];
        matrix.forEach((r, ri)=>{
          pad(r, ncols);
          const rv = r[edit.c + 1], prev = nc[ri - 1];
          nc[ri] = rawIsL(rv) ? MERGE_L : (rawIsU(rv) && ri >= 2 && (prev === MERGE_L || prev === MERGE_U) ? MERGE_U : '');
        });
        matrix.forEach((r, ri)=>r.splice(edit.c + 1, 0, nc[ri]));
        pad(sep, ncols); sep.splice(edit.c + 1, 0, '---');
        target = { m: edit.m, c: edit.c + 1 };
      } else if(op.type === 'rowDel'){
        const has = matrix[edit.m].some(rawHasText);
        if(edit.m === 0 || (has && !confirm('Delete this row?'))) cancelled = true;
        else {
          // The row below may be merged INTO this one; hand the text (or the
          // "<<" of a wider merge) down so that merged block survives.
          const o = matrix[edit.m], n = matrix[edit.m + 1];
          if(n) for(let cc = 0; cc < n.length; cc++){
            if(rawIsU(n[cc]) && !rawIsU(o[cc])) n[cc] = rawIsL(o[cc]) ? MERGE_L : (o[cc] == null ? '' : o[cc]);
          }
          matrix.splice(edit.m, 1); target = { m: Math.min(edit.m, matrix.length - 1), c: edit.c };
          undoLabel = 'Row deleted';
        }
      } else if(op.type === 'colDel'){
        const has = matrix.some(r=>rawHasText(r[edit.c]));
        if(ncols <= 1 || (has && !confirm('Delete this column?'))) cancelled = true;
        else {
          matrix.forEach(r=>{
            pad(r, ncols);
            const o = r[edit.c], n = r[edit.c + 1];
            if(rawIsL(n) && !rawIsL(o)) r[edit.c + 1] = rawIsU(o) ? MERGE_U : (o == null ? '' : o);
            r.splice(edit.c, 1);
          });
          pad(sep, ncols); sep.splice(edit.c, 1);
          target = { m: edit.m, c: Math.min(edit.c, ncols - 2) };
          undoLabel = 'Column deleted';
        }
      } else if(op.type === 'mergeR' || op.type === 'mergeD' || op.type === 'split'){
        const nw = Math.max(ncols, ...matrix.map(r=>r.length));
        matrix.forEach(r=>pad(r, nw));
        if(op.type === 'split'){ tableSplit(matrix, edit.m, edit.c); undoLabel = 'Cells unmerged'; }
        else {
          const dir = op.type === 'mergeR' ? 'R' : 'D';
          const dry = tableMerge(matrix, edit.m, edit.c, dir, true);
          if(!dry.ok) alert("These cells can't be merged: the neighbour has to line up exactly with this cell (same rows / columns), and the header row can't merge downwards.");
          else if(!dry.lost || confirm("Merging keeps only this cell's text and discards the other cell's text. Continue?")){ tableMerge(matrix, edit.m, edit.c, dir, false); undoLabel = 'Cells merged'; }
        }
        target = { m: edit.m, c: edit.c };
      } else if(op.type === 'paste'){
        const g = op.grid, gw = Math.max(...g.map(r=>r.length));
        const nw = Math.max(ncols, edit.c + gw, ...matrix.map(r=>r.length));
        matrix.forEach(r=>pad(r, nw));
        while(sep.length < nw) sep.push('---');
        g.forEach((row, i)=>{
          const r = edit.m + i;
          while(matrix.length <= r) matrix.push(new Array(nw).fill(''));
          row.forEach((v, j)=>{ matrix[r][edit.c + j] = v.replace(/\r?\n/g, '<br>'); });
        });
        target = { m: edit.m, c: edit.c };
        undoLabel = 'Pasted from spreadsheet';
      } else if(op.type === 'align' || op.type === 'fmt' || op.type === 'width'){
        // column formatting (v1.72.0): alignment -> separator row, number format / width -> tag in the header cell
        const nw = Math.max(ncols, ...matrix.map(r=>r.length));
        matrix.forEach(r=>pad(r, nw));
        while(sep.length < nw) sep.push('---');
        if(op.type === 'align') sep[edit.c] = { l:':---', c:':---:', r:'---:' }[op.v] || '---';
        else {
          const cols = op.all ? matrix[0].map((_, i)=>i) : [edit.c];
          cols.forEach(cc=>{ if(!rawIsL(matrix[0][cc]) && !rawIsU(matrix[0][cc])) matrix[0][cc] = tfHeaderTag(matrix[0][cc], op.type === 'fmt' ? 'fmt' : 'w', op.v); });
        }
        target = { m: edit.m, c: edit.c };
      } else if(op.type === 'sort'){
        const nw = Math.max(ncols, ...matrix.map(r=>r.length));
        matrix.forEach(r=>pad(r, nw));
        if(matrix.length < 3) cancelled = true;
        else if(matrix.some(r=>r.some(v=>rawIsL(v) || rawIsU(v)))){
          cancelled = true;
          alert("This table has merged cells, so it can't be sorted.");
        } else {
          // rows with a range formula (a total: =SUM(B2:B5)) stay where they are; the others are sorted by this column
          // (blank cells last). Formulas move with their row: references to other rows shift like in a copy-paste.
          const evg = tfEvalGrid(matrix);
          const summary = r=>matrix[r].some(v=>TF_FSTART.test(String(v).trim()) && String(v).includes(':'));
          const slots = []; for(let r = 1; r < matrix.length; r++) if(!summary(r)) slots.push(r);
          const keyOf = r=>{ const v = evg.get(r, edit.c); return v instanceof TfError || v === '' ? null : v; };
          const order = slots.slice().sort((x, y)=>{
            const a = keyOf(x), b = keyOf(y);
            if(a === null || b === null) return a === b ? x - y : a === null ? 1 : -1;
            return (op.dir === 'desc' ? -tfCmp(a, b) : tfCmp(a, b)) || x - y;
          });
          const out = matrix.map(r=>r.slice());
          slots.forEach((slot, k)=>{ const from = order[k]; out[slot] = matrix[from].map(v=>tfShiftFormula(v, slot - from, 0)); });
          matrix.splice(0, matrix.length, ...out);
          undoLabel = 'Table sorted';
        }
        target = { m: edit.m, c: edit.c };
      } else if(op.type === 'select'){
        selAfter = { a: { m: edit.m, c: edit.c }, b: op.to || null };
      } else if(op.type === 'move'){
        target = op.target;
      }
      if(op.target && (op.type === 'rowAfter')) target = op.target;
      if(cancelled){
        // nothing structural happened: still keep what was typed
        if(op.type === 'rowDel' || op.type === 'colDel') target = { m: edit.m, c: edit.c };
      }
      const newBlock = buildTableBlock(model, matrix, sep);
      if(newBlock !== model.block){
        model.parts[edit.blockIdx * 2] = newBlock;
        const full = model.parts.join('');
        try{
          await putNoteSlice(full);
          curNoteRaw = full;
          await rerenderNoteView();
          if(undoLabel) offerTableUndo(undoLabel, edit.blockIdx, model.block, newBlock);
        }catch(err){
          failed = true;
          alert(isQuotaError(err) ? "Your device's storage is full, so this table change couldn't be saved." : "Couldn't save this table change — please try again.");
        }
      }
    }
  } finally {
    if(document.body.contains(edit.td)){ // still the live cell: nothing was re-rendered
      edit.td.innerHTML = edit.orig;
      closeTableCell(edit);
    }
    removeTableBar();
    tableBusy = false; tableBarPress = false;
    if(tableEdit === edit) tableEdit = null;
  }
  if(selAfter && !failed){ pendingTableEdit = null; startTableSel(edit.blockIdx, selAfter.a, selAfter.b); return; }
  const next = failed ? null : (target ? { blockIdx: edit.blockIdx, ...target } : pendingTableEdit);
  pendingTableEdit = null;
  if(next) openTableCellAt(next);
}
// ---- Undo for table delete / merge / unmerge (v1.66.0) ----
// One slot, like the shelf-item undo. It stores the table block's text from
// before and after the change; Undo only goes ahead if that block still reads
// exactly as it did right after the change, so it can never overwrite later
// edits. The slot is dropped when the note closes or another tab is opened.
let tableUndo = null;   // {noteId, tabIdx, blockIdx, before, after, timeoutId}
function hideTableUndoToast(){ const t = document.getElementById('tableUndoToast'); if(t) t.classList.remove('show'); }
function dropTableUndo(keepSel){
  if(tableUndo){ clearTimeout(tableUndo.timeoutId); tableUndo = null; }
  hideTableUndoToast();
  if(keepSel !== true) clearTableSel();   // selection (v1.72.0) ends with the note / tab / an Undo
}
function offerTableUndo(label, blockIdx, before, after){
  dropTableUndo(true);
  const timeoutId = setTimeout(()=>dropTableUndo(true), 10000);
  tableUndo = { noteId: curId, tabIdx: curTabs ? curTabIdx : 0, blockIdx, before, after, timeoutId };
  document.getElementById('tableUndoText').textContent = label;
  document.getElementById('tableUndoToast').classList.add('show');
}
async function undoTableChange(){
  const u = tableUndo;
  if(!u) return;
  dropTableUndo();
  if(tableBusy) return;
  if(tableEdit) cancelTableEdit(tableEdit);   // a cell was open: its unsaved typing is dropped
  const cantUndo = ()=>alert("Couldn't undo: the note has changed since. Use Undo in the note editor instead.");
  if(curId !== u.noteId || curType !== 'markdown' || (curTabs ? curTabIdx : 0) !== u.tabIdx || curNoteRaw == null){ cantUndo(); return; }
  const parts = curNoteRaw.split(/(\n{2,})/);
  if(parts[u.blockIdx * 2] !== u.after){ cantUndo(); return; }
  parts[u.blockIdx * 2] = u.before;
  const full = parts.join('');
  try{
    await putNoteSlice(full);
    curNoteRaw = full;
    await rerenderNoteView();
  }catch(err){
    alert(isQuotaError(err) ? "Your device's storage is full, so this couldn't be undone." : "Couldn't undo — please try again.");
  }
}
(function wireTableUndoToast(){
  const t = document.getElementById('tableUndoToast');
  // keep focus where it is, so pressing Undo doesn't first blur-save an open cell
  if(t) t.addEventListener('pointerdown', e=>e.preventDefault());
})();
function openTableCellAt(pos){
  const block = document.querySelector(`.mdblock[data-idx="${pos.blockIdx}"]`);
  const table = block && block.querySelector('table');
  // Cells carry their logical position (data-r / data-c) because merged cells
  // make DOM row/cell indexes differ from it. A target inside a merged block
  // resolves to the nearest cell to its left in that row.
  let cell = table && table.querySelector(`[data-r="${pos.m}"][data-c="${pos.c}"]`);
  if(!cell && table){
    const same = [...table.querySelectorAll(`[data-r="${pos.m}"]`)].filter(x=>Number(x.dataset.c) <= pos.c);
    cell = same[same.length - 1] || null;
  }
  if(cell) startTableCellEdit(cell);
}
let tfShowAddr = false;   // "A1" button: label every cell with its address while editing
// ƒx menu under the table bar: quick sums of the cells above / to the left, and every function (v1.71.0)
// v1.89.2: the same for a table cell (selected characters, or the number just before the caret)
function tableScriptInCell(td, mode){
  if(document.activeElement !== td) td.focus();
  const sel = window.getSelection();
  if(!sel || !sel.rangeCount) return;
  if(sel.isCollapsed){
    const pre = document.createRange(); pre.selectNodeContents(td);
    try{ pre.setEnd(sel.anchorNode, sel.anchorOffset); }catch(e){ return; }
    const m = /[+\-]?[0-9]+$/.exec(pre.toString());
    if(!m || typeof sel.modify !== 'function') return;
    for(let i = 0; i < m[0].length; i++) sel.modify('extend', 'backward', 'character');
  }
  const txt = sel.toString(); if(!txt) return;
  const out = Array.from(txt).map(ch => skMapChar(ch, mode)).join('');
  if(out !== txt) tfInsertInCell(td, out, false);
}
function tfInsertInCell(td, text, replaceAll){
  td.focus();
  const sel = window.getSelection();
  if(replaceAll){ const r = document.createRange(); r.selectNodeContents(td); sel.removeAllRanges(); sel.addRange(r); }
  let ok = false;
  try{ ok = document.execCommand('insertText', false, text); }catch(e){}
  if(!ok){
    td.textContent = replaceAll ? text : tableCellText(td) + text;
    const r = document.createRange(); r.selectNodeContents(td); r.collapse(false);
    sel.removeAllRanges(); sel.addRange(r);
  }
  if(typeof td.oninput === 'function') td.oninput();
}
// Little panel under the table bar (one at a time): chips are buttons that keep the cell focused, like the bar's.
function tfBarMenu(edit){
  const old = document.getElementById('tableFx');
  if(old){ old.remove(); return null; }
  const td = edit.td;
  const box = document.createElement('div');
  box.id = 'tableFx'; box.className = 'table-fx';
  const chip = (row, label, title, fn, on)=>{
    const b = document.createElement('button');
    b.type = 'button'; b.textContent = label; if(title) b.title = title;
    if(on) b.classList.add('on');
    b.onpointerdown = (e)=>{ e.preventDefault(); tableBarPress = true; };
    const release = ()=>setTimeout(()=>{ tableBarPress = false; if(tableEdit === edit && !edit.done && document.activeElement !== td) td.focus(); }, 400);
    b.onpointerup = release; b.onpointercancel = release;
    b.onclick = (e)=>{ e.stopPropagation(); fn(); };
    row.appendChild(b);
  };
  const mkRow = (label)=>{
    const row = document.createElement('div'); row.className = 'fx-row';
    const l = document.createElement('span'); l.className = 'fx-label'; l.textContent = label;
    row.appendChild(l); box.appendChild(row); return row;
  };
  const hint = (text)=>{ const h = document.createElement('div'); h.className = 'fx-hint'; h.textContent = text; box.appendChild(h); };
  const bar = document.getElementById('tableBar');
  if(bar) bar.insertAdjacentElement('afterend', box);
  return { box, chip, mkRow, hint };
}
function toggleFxMenu(edit, model, wrap){
  const mn = tfBarMenu(edit);
  if(!mn) return;
  const { chip, mkRow, hint } = mn, td = edit.td, m = edit.m, c = edit.c;
  const grid = [model.header, ...model.rows];
  const numish = (r, cc)=>{ const v = String((grid[r] && grid[r][cc]) || '').trim(); return TF_FSTART.test(v) || !isNaN(tfParseNum(v)); };
  let r = m - 1; while(r >= 1 && numish(r, c)) r--;
  const above = (m >= 2 && r + 1 <= m - 1) ? tfColName(c) + (r + 2) + ':' + tfColName(c) + m : null;
  let k = c - 1; while(k >= 0 && numish(m, k)) k--;
  const left = (c >= 1 && k + 1 <= c - 1) ? tfColName(k + 1) + (m + 1) + ':' + tfColName(c - 1) + (m + 1) : null;
  if(above || left){
    const row = mkRow('Quick');
    if(above) ['SUM', 'AVERAGE', 'MIN', 'MAX', 'COUNT'].forEach(f=>chip(row, f + ' \u2191', '=' + f + '(' + above + ')', ()=>tfInsertInCell(td, '=' + f + '(' + above + ')', true)));
    if(left) ['SUM', 'AVERAGE'].forEach(f=>chip(row, f + ' \u2190', '=' + f + '(' + left + ')', ()=>tfInsertInCell(td, '=' + f + '(' + left + ')', true)));
  }
  const col = tfColName(c) + ':' + tfColName(c);
  const rw = mkRow('Column');
  ['SUM', 'AVERAGE', 'COUNT'].forEach(f=>chip(rw, f + ' ' + col, '=' + f + '(' + col + ')  \u2014 the whole column; this cell is left out', ()=>tfInsertInCell(td, '=' + f + '(' + col + ')', true)));
  TF_MENU.forEach(([label, names])=>{
    const row = mkRow(label);
    names.forEach(n=>chip(row, n, n + '(...)', ()=>{
      const cur = tableCellText(td);
      if(/^=/.test(cur)) tfInsertInCell(td, n + '(', false); else tfInsertInCell(td, '=' + n + '(', true);
    }));
  });
  hint('Type = then a formula, e.g. =B2*C2 or =SUM(B2:B5). Column letters + row numbers (header row = 1) \u2014 tap A1 to show them. Ctrl/\u2318+Enter or \u2713 Done saves.');
}
// "Format" menu (v1.72.0): number format of this column, alignment, width (auto-fit)
const TF_NUM_FORMATS = [['General', ''], ['1235', '0'], ['1234.5', '0.0'], ['1234.50', '0.00'], ['1,235', '#,##0'], ['1,234.50', '#,##0.00'], ['RM1,234.50', 'RM#,##0.00'], ['S$1,234.50', 'S$#,##0.00'], ['$1,234.50', '$#,##0.00'], ['12%', '0%'], ['12.5%', '0.0%'], ['2026-10-15', 'yyyy-mm-dd'], ['15 Oct 2026', 'dd mmm yyyy']];
function toggleFormatMenu(edit, model){
  const mn = tfBarMenu(edit);
  if(!mn) return;
  const { chip, mkRow, hint } = mn, c = edit.c;
  const hdr = model.header[c] || '';
  const curFmt = tfHeaderTagValue(hdr, 'fmt'), curW = tfHeaderTagValue(hdr, 'w');
  const sp = model.sep[c] || '';
  const curA = sp.startsWith(':') && sp.endsWith(':') && sp.length > 1 ? 'c' : sp.endsWith(':') ? 'r' : sp.startsWith(':') ? 'l' : '';
  const go = (op)=>applyTableEdit(edit, op);
  let row = mkRow('Number');
  TF_NUM_FORMATS.forEach(([label, f])=>chip(row, label, f ? 'Format ' + f : 'Show numbers as typed', ()=>go({ type:'fmt', v:f }), curFmt === f));
  chip(row, 'Custom\u2026', 'Type your own format, e.g. 0.00 or RM#,##0.00 or yyyy-mm-dd', ()=>{
    const v = prompt('Number format for this column (e.g. 0.00, #,##0.00, RM#,##0.00, 0%, yyyy-mm-dd):', curFmt);
    if(v !== null) go({ type:'fmt', v });
  });
  row = mkRow('Align');
  [['Default', ''], ['\u2b05 Left', 'l'], ['\u2194 Centre', 'c'], ['\u27a1 Right', 'r']].forEach(([label, v])=>chip(row, label, '', ()=>go({ type:'align', v }), curA === v));
  row = mkRow('Width');
  [['Auto', ''], ['Fit', 'fit'], ['80', '80'], ['120', '120'], ['160', '160'], ['240', '240']].forEach(([label, v])=>chip(row, label === 'Fit' ? 'Fit to text' : label === 'Auto' ? 'Auto' : label + ' px', label === 'Fit' ? 'Shrink this column to its longest text (no wrapping)' : '', ()=>go({ type:'width', v }), curW === v));
  chip(row, 'Fit all columns', 'Auto-fit every column to its text', ()=>go({ type:'width', v:'fit', all:true }));
  chip(row, 'Reset widths', 'Back to automatic widths for every column', ()=>go({ type:'width', v:'', all:true }));
  hint('Applies to this whole column. Formats only change how numbers look \u2014 the cell text stays as typed. They are kept as small tags in the header cell (e.g. {fmt:0.00}); alignment uses the table\'s --- row.');
}

// ---- Select / copy / cut / paste / fill / clear cells inside a table (v1.72.0) ----
// "Select" in the bar (or Shift+click on desktop) starts a selection; tap or Shift+click another cell to stretch it.
// Copy / Cut keep the cells' real text (formulas included) in tableClip, and put their values on the system clipboard as
// tab-separated text for Excel. Paste moves formula references like Excel does (a copy of =B2*C2 one row down is
// =B3*C3; $B$2 stays); Cut + Paste moves cells unchanged. One cell pasted onto a bigger selection fills it.
let tableSel = null;    // {blockIdx, a:{m,c}, b:{m,c}} — a = where it started, b = the other corner
let tableClip = null;   // {grid, origin:{m,c}, cut, blockIdx, rect, tsv}
function selRect(){
  const { a, b } = tableSel;
  return { r1: Math.min(a.m, b.m), r2: Math.max(a.m, b.m), c1: Math.min(a.c, b.c), c2: Math.max(a.c, b.c) };
}
function selLabel(){
  const q = selRect(), A = tfColName(q.c1) + (q.r1 + 1), B = tfColName(q.c2) + (q.r2 + 1);
  return A === B ? A : A + ':' + B;
}
function paintTableSel(){
  document.querySelectorAll('.tsel, .tsel-a').forEach(x=>x.classList.remove('tsel', 'tsel-a'));
  if(!tableSel) return;
  const blk = document.querySelector('.mdblock[data-idx="' + tableSel.blockIdx + '"]');
  if(!blk) return;
  const q = selRect();
  blk.querySelectorAll('td[data-r], th[data-r]').forEach(x=>{
    const r = +x.dataset.r, c = +x.dataset.c;
    if(r >= q.r1 && r <= q.r2 && c >= q.c1 && c <= q.c2) x.classList.add('tsel');
    if(r === tableSel.a.m && c === tableSel.a.c) x.classList.add('tsel-a');
  });
}
function clearTableSel(){
  if(!tableSel) return;
  tableSel = null;
  paintTableSel();
  const b = document.getElementById('tableBar'); if(b && b.dataset.sel) b.remove();
}
function startTableSel(blockIdx, a, b){
  tableSel = { blockIdx, a, b: b || a };
  paintTableSel();
  showTableSelBar();
}
function showTableSelBar(){
  if(!tableSel) return;
  const blk = document.querySelector('.mdblock[data-idx="' + tableSel.blockIdx + '"]');
  const wrap = blk && blk.querySelector('.md-table-wrap');
  if(!wrap) return;
  removeTableBar();
  const bar = document.createElement('div');
  bar.id = 'tableBar'; bar.className = 'table-bar'; bar.dataset.sel = '1';
  const lab = document.createElement('span');
  lab.className = 'table-addr'; lab.id = 'tableSelLabel'; lab.textContent = selLabel();
  bar.appendChild(lab);
  const add = (label, title, fn)=>{
    const b = document.createElement('button');
    b.type = 'button'; b.textContent = label; if(title) b.title = title;
    b.onclick = (e)=>{ e.stopPropagation(); fn(b); };
    bar.appendChild(b);
  };
  add('Copy', 'Copy the selected cells (Ctrl/\u2318+C)', ()=>tableSelCopy(false));
  add('Cut', 'Cut the selected cells (Ctrl/\u2318+X)', ()=>tableSelCopy(true));
  add('Paste', 'Paste at the top-left of the selection (Ctrl/\u2318+V)', ()=>tableSelPasteBtn());
  add('Fill \u2193', 'Copy the top row of the selection down (formulas adjust)', ()=>tableSelFill('down'));
  add('Fill \u2192', 'Copy the left column of the selection right (formulas adjust)', ()=>tableSelFill('right'));
  add('Clear', 'Empty the selected cells (Delete)', ()=>tableSelClear());
  add('\u2715 Done', 'Leave selection mode (Esc)', ()=>clearTableSel());
  wrap.insertAdjacentElement('afterend', bar);
}
function tableFullMatrix(model){
  const mx = [model.header, ...model.rows].map(r=>r.slice());
  const w = Math.max(...mx.map(r=>r.length), model.sep.length);
  mx.forEach(r=>{ while(r.length < w) r.push(''); });
  return mx;
}
async function tableSelCopy(cut){
  if(!tableSel) return;
  const model = readTableModel(tableSel.blockIdx);
  if(!model) return;
  const full = tableFullMatrix(model), q = selRect();
  const raw = [], vals = tfGridValues(full), out = [];
  for(let r = q.r1; r <= q.r2; r++){
    const a = [], v = [];
    for(let c = q.c1; c <= q.c2; c++){ a.push((full[r] && full[r][c]) || ''); v.push((vals[r] && vals[r][c]) || ''); }
    raw.push(a); out.push(v);
  }
  const tsv = tfToTSV(out);
  tableClip = { grid: raw, origin: { m: q.r1, c: q.c1 }, cut: !!cut, blockIdx: tableSel.blockIdx, rect: q, tsv };
  try{ await writeClipboardText(tsv); }catch(e){}
  const lab = document.getElementById('tableSelLabel');
  if(lab){ lab.textContent = cut ? 'Cut \u2014 now Paste' : 'Copied'; setTimeout(()=>{ const l2 = document.getElementById('tableSelLabel'); if(l2 && tableSel) l2.textContent = selLabel(); }, 1400); }
}
// generic write: fn(matrix, sep) edits the table in place (or returns false to cancel); afterSel = new selection
async function tableSelOp(label, fn, afterSel){
  const sel = tableSel;
  if(!sel || tableBusy || tableEdit) return;
  tableBusy = true;
  try{
    const model = readTableModel(sel.blockIdx);
    if(!model){ alert("Couldn't match this table to the note text, so nothing was changed. Use the pencil button to edit it as text."); return; }
    const matrix = tableFullMatrix(model);
    const sep = model.sep.slice();
    while(sep.length < matrix[0].length) sep.push('---');
    if(fn(matrix, sep) === false) return;
    const nw = Math.max(...matrix.map(r=>r.length), sep.length);
    matrix.forEach(r=>{ while(r.length < nw) r.push(''); });
    while(sep.length < nw) sep.push('---');
    // rows that did not change keep their stored text byte-for-byte
    const orig = [model.header, ...model.rows];
    matrix.forEach((r, i)=>{
      if(!orig[i]) return;
      const o = orig[i].slice(); while(o.length < nw) o.push('');
      if(tableArraysEqual(o, r)) matrix[i] = orig[i];
    });
    const newBlock = buildTableBlock(model, matrix, sep);
    if(afterSel){ tableSel = { blockIdx: sel.blockIdx, a: afterSel.a, b: afterSel.b }; }
    if(newBlock !== model.block){
      model.parts[sel.blockIdx * 2] = newBlock;
      const full = model.parts.join('');
      try{
        await putNoteSlice(full);
        curNoteRaw = full;
        await rerenderNoteView();
        offerTableUndo(label, sel.blockIdx, model.block, newBlock);
      }catch(err){
        alert(isQuotaError(err) ? "Your device's storage is full, so this table change couldn't be saved." : "Couldn't save this table change \u2014 please try again.");
      }
    }
  } finally {
    tableBusy = false;
    paintTableSel(); showTableSelBar();
  }
}
function tableGrow(matrix, sep, rows, cols){
  const nw = Math.max(cols, ...matrix.map(r=>r.length), sep.length);
  matrix.forEach(r=>{ while(r.length < nw) r.push(''); });
  while(sep.length < nw) sep.push('---');
  while(matrix.length < rows) matrix.push(new Array(nw).fill(''));
}
function tableSelPaste(clip, ext){
  if(!tableSel) return;
  const q = selRect();
  const grid = clip ? clip.grid : ext;
  const gh = grid.length, gw = Math.max(...grid.map(r=>r.length), 1);
  const one = gh === 1 && gw === 1;
  const th = one ? q.r2 - q.r1 + 1 : gh, tw = one ? q.c2 - q.c1 + 1 : gw;
  const cutHere = !!(clip && clip.cut && clip.blockIdx === tableSel.blockIdx);
  tableSelOp(clip ? (cutHere ? 'Cells moved' : 'Pasted') : 'Pasted from spreadsheet', (matrix, sep)=>{
    if(cutHere){ const o = clip.rect; for(let r = o.r1; r <= o.r2; r++) for(let c = o.c1; c <= o.c2; c++) if(matrix[r]) matrix[r][c] = ''; }
    tableGrow(matrix, sep, q.r1 + th, q.c1 + tw);
    for(let i = 0; i < th; i++) for(let j = 0; j < tw; j++){
      const src = (grid[i % gh] && grid[i % gh][j % gw]) || '';
      matrix[q.r1 + i][q.c1 + j] = clip
        ? (clip.cut ? src : tfShiftFormula(src, (q.r1 + i) - (clip.origin.m + i % gh), (q.c1 + j) - (clip.origin.c + j % gw)))
        : String(src).replace(/\r?\n/g, '<br>');
    }
  }, { a: { m: q.r1, c: q.c1 }, b: { m: q.r1 + th - 1, c: q.c1 + tw - 1 } });
  if(clip && clip.cut) tableClip = null;
}
async function tableSelPasteBtn(){
  if(tableClip){ tableSelPaste(tableClip); return; }
  let t = '';
  try{ t = await navigator.clipboard.readText(); }catch(e){}
  if(!t){ alert('Nothing to paste yet \u2014 select cells and tap Copy first (or copy cells in Excel and press Ctrl/\u2318+V here).'); return; }
  tableSelPaste(null, tfParseTSV(t));
}
function tableSelFill(dir){
  if(!tableSel) return;
  const q = selRect();
  if(dir === 'down' ? q.r1 === q.r2 : q.c1 === q.c2){ alert(dir === 'down' ? 'Select two or more rows first: the top row is copied down.' : 'Select two or more columns first: the left column is copied right.'); return; }
  tableSelOp(dir === 'down' ? 'Filled down' : 'Filled right', (matrix)=>{
    for(let r = q.r1; r <= q.r2; r++) for(let c = q.c1; c <= q.c2; c++){
      if(dir === 'down' && r > q.r1) matrix[r][c] = tfShiftFormula(matrix[q.r1][c], r - q.r1, 0);
      if(dir === 'right' && c > q.c1) matrix[r][c] = tfShiftFormula(matrix[r][q.c1], 0, c - q.c1);
    }
  });
}
function tableSelClear(){
  if(!tableSel) return;
  const q = selRect();
  tableSelOp('Cells cleared', (matrix)=>{ for(let r = q.r1; r <= q.r2; r++) for(let c = q.c1; c <= q.c2; c++) matrix[r][c] = ''; });
}
(function wireTableSelKeys(){
  const typing = (e)=>!!(e.target && e.target.closest && e.target.closest('textarea, input, select, [contenteditable]'));
  document.addEventListener('keydown', (e)=>{
    if(!tableSel || tableEdit || typing(e)) return;
    const mod = e.ctrlKey || e.metaKey, k = e.key.toLowerCase();
    if(e.key === 'Escape'){ e.preventDefault(); e.stopPropagation(); clearTableSel(); }
    else if(mod && (k === 'c' || k === 'x')){ e.preventDefault(); tableSelCopy(k === 'x'); }
    else if(e.key === 'Delete' || e.key === 'Backspace'){ e.preventDefault(); tableSelClear(); }
    else if(mod && k === 'd'){ e.preventDefault(); tableSelFill('down'); }
  }, true);
  document.addEventListener('paste', (e)=>{
    if(!tableSel || tableEdit || typing(e)) return;
    const t = ((e.clipboardData || window.clipboardData).getData('text') || '');
    e.preventDefault();
    const norm = x=>String(x).replace(/\r\n?/g, '\n').replace(/\n+$/, '');
    if(tableClip && (!t || norm(t) === norm(tableClip.tsv))) tableSelPaste(tableClip);
    else if(t) tableSelPaste(null, /[\t\n]/.test(t) ? tfParseTSV(t) : [[t.trim()]]);
  });
})();
function startTableCellEdit(td){
  clearTableSel();
  if(tableEdit || tableBusy) return;
  const block = td.closest('.mdblock');
  if(!block) return;
  if(td.querySelector('img')){ alert('This cell holds a picture — use the pencil button to edit it as text.'); return; }
  const blockIdx = Number(block.dataset.idx);
  const m = Number(td.dataset.r), c = Number(td.dataset.c);
  const model = readTableModel(blockIdx);
  const row = model && (m === 0 ? model.header : model.rows[m - 1]);
  if(!row){ alert("Couldn't match this table to the note text — use the pencil button to edit it as text."); return; }
  const edit = tableEdit = { td, blockIdx, m, c, orig: td.innerHTML, done: false };
  td.classList.add('editing');
  try{ td.contentEditable = 'plaintext-only'; }catch(e){}
  if(td.contentEditable !== 'plaintext-only') td.contentEditable = 'true';
  td.textContent = cellRawToEdit(row[c]);
  edit.loaded = tableCellText(td);
  td.onpaste = (e)=>{
    e.preventDefault();
    const t = (e.clipboardData || window.clipboardData).getData('text').replace(/\r\n?/g, '\n').replace(/\n+$/, '');
    // v1.71.0: text copied from Excel / Sheets is tab-separated: fill the table from this cell on
    if(t.includes('\t')){ applyTableEdit(edit, { type:'paste', grid: tfParseTSV(t) }); return; }
    if(!t.includes('\n')){ document.execCommand('insertText', false, t); return; }
    // multi-line paste: each line becomes a line in the cell
    const sel = window.getSelection();
    if(!sel.rangeCount) return;
    const r = sel.getRangeAt(0); r.deleteContents();
    const node = document.createTextNode(t); r.insertNode(node);
    const nr = document.createRange(); nr.setStartAfter(node); nr.collapse(true);
    sel.removeAllRanges(); sel.addRange(nr);
  };
  td.onblur = ()=>{ if(!tableBarPress) applyTableEdit(edit, { type:'none' }); };
  td.onkeydown = (e)=>{
    // Enter = new line inside the cell (v1.42.0); Ctrl/Cmd+Enter, the Done
    // button, or tapping elsewhere saves. (IME composition Enter is left alone.)
    if(e.key === 'Enter' && !e.isComposing){
      e.preventDefault();
      if(e.ctrlKey || e.metaKey) applyTableEdit(edit, { type:'none' });
      else cellInsertNewline(td);
    }
    else if(e.key === 'Escape'){ e.preventDefault(); cancelTableEdit(edit); }
    else if(e.key === 'Tab'){
      e.preventDefault();
      const cellsInOrder = [...td.closest('table').querySelectorAll('th, td')];
      const i = cellsInOrder.indexOf(td);
      const at = x=>({ m: Number(x.dataset.r), c: Number(x.dataset.c) });
      let t = null, type = 'move';
      if(!e.shiftKey){
        if(i + 1 < cellsInOrder.length) t = at(cellsInOrder[i + 1]);
        else { type = 'rowAfter'; t = { m: m + 1, c: 0 }; }
      } else if(i > 0) t = at(cellsInOrder[i - 1]);
      applyTableEdit(edit, t ? { type, target: t } : { type:'none' });
    }
  };
  // structure bar under the table
  removeTableBar();
  const wrap = td.closest('.md-table-wrap');
  const table = td.closest('table');
  const bar = document.createElement('div');
  bar.id = 'tableBar';
  bar.className = 'table-bar';
  const nw = Math.max(model.header.length, model.sep.length, ...model.rows.map(r=>r.length));
  const grid = [model.header, ...model.rows].map(r=>{ const x = r.slice(); while(x.length < nw) x.push(''); return x; });
  const ms = tableMergeState(grid, m, c) || { canRight:false, canDown:false, merged:false };
  const defs = [['none','\u2713 Done', false], ['rowAfter','+ Row below', false], ['colAfter','+ Col right', false],
                ['rowDel','Delete row', m === 0], ['colDel','Delete col', nw <= 1],
                ['mergeR','Merge \u2192', !ms.canRight], ['mergeD','Merge \u2193', !ms.canDown], ['split','Unmerge', !ms.merged]];
  const addr = document.createElement('span');
  addr.className = 'table-addr';
  addr.title = 'This cell\'s address (column letter + row number; the header row is row 1)';
  addr.textContent = tfColName(c) + (m + 1);
  bar.appendChild(addr);
  const addBtn = (label, off, onclick, title)=>{
    const b = document.createElement('button');
    b.type = 'button'; b.textContent = label; b.disabled = off;
    if(title) b.title = title;
    b.onpointerdown = (e)=>{ e.preventDefault(); tableBarPress = true; };
    const release = ()=>setTimeout(()=>{
      tableBarPress = false;
      if(tableEdit === edit && !edit.done && document.activeElement !== td) td.focus(); // pressed but never clicked
    }, 400);
    b.onpointerup = release; b.onpointercancel = release;
    b.onclick = (e)=>{ e.stopPropagation(); onclick(b); };
    bar.appendChild(b);
    return b;
  };
  defs.forEach(([type, label, off])=>addBtn(label, off, ()=>applyTableEdit(edit, { type })));
  // v1.71.0: formulas — \u0192x menu, cell-address labels, copy for Excel
  addBtn('\u0192x', false, ()=>toggleFxMenu(edit, model, wrap), 'Insert a formula or function');
  addBtn('Format', false, ()=>toggleFormatMenu(edit, model), 'Number format, alignment and width (auto-fit) of this column');
  addBtn('Sort \u2191', false, ()=>applyTableEdit(edit, { type:'sort', dir:'asc' }), 'Sort the rows by this column, A\u2192Z / small\u2192large (total rows stay put)');
  addBtn('Sort \u2193', false, ()=>applyTableEdit(edit, { type:'sort', dir:'desc' }), 'Sort the rows by this column, Z\u2192A / large\u2192small');
  addBtn('Select', false, ()=>applyTableEdit(edit, { type:'select' }), 'Select cells to copy, cut, paste, fill or clear (Shift+click on a computer)');
  const aBtn = addBtn('A1', false, ()=>{ tfShowAddr = !tfShowAddr; syncAddr(); }, 'Show every cell\'s address (A1, B2...) while editing');
  addBtn('x\u00b2', false, ()=>tableScriptInCell(td, 'sup'), 'Raise: the selected characters, or the number just before the cursor, become raised characters (\u00b3\u00b2)');
  addBtn('x\u2082', false, ()=>tableScriptInCell(td, 'sub'), 'Lower: the selected characters, or the number just before the cursor, become lowered characters (H\u2082O)');
  addBtn('x', false, ()=>tableScriptInCell(td, 'norm'), 'Back to normal characters');
  addBtn('Copy table', false, async (b)=>{
    const mdl = readTableModel(edit.blockIdx);
    if(!mdl) return;
    const mx = [mdl.header, ...mdl.rows].map(r=>r.slice());
    const w = Math.max(...mx.map(r=>r.length));
    mx.forEach(r=>{ while(r.length < w) r.push(''); });
    await writeClipboardText(tfToTSV(tfGridValues(mx)));
    flashCopied(b);
  }, 'Copy the whole table (formulas as their results) to paste into Excel / Sheets');
  const syncAddr = ()=>{
    const on = tfShowAddr || /^=/.test(tableCellText(td));
    if(wrap) wrap.classList.toggle('show-addr', on);
    aBtn.classList.toggle('on', tfShowAddr);
  };
  td.oninput = syncAddr;
  if(wrap) wrap.insertAdjacentElement('afterend', bar);
  syncAddr();
  td.focus();
  const range = document.createRange();
  range.selectNodeContents(td); range.collapse(false);
  const sel = window.getSelection(); sel.removeAllRanges(); sel.addRange(range);
}
// ---- Move a table anywhere (v1.90.0) ----
// In reading view every table has a small "Move" handle on its top edge (hover; always faintly visible on touch).
// Drag it and the table can be parked anywhere in the note — e.g. beside another table. It snaps to the edges of
// other tables (hold Alt to turn that off). The spot is kept in the note text as a tag in the table's first header
// cell, like the column tags: "Name {pos:320,-140}" = 320 px right and 140 px up from where it would normally sit;
// "{pos:320,-140,k}" = the same but the gap it left behind is kept (by default the text below moves up to fill it).
// Drag far enough back to its normal place, or press Reset, and the tag is removed. Positions are clamped to the
// reading column, so a table parked for a wide screen never ends up off-screen on a phone.
const TBL_POS_RE = /^(-?\d{1,5}(?:\.\d+)?),(-?\d{1,5}(?:\.\d+)?)(,k)?$/;
function tblParsePos(str){ const m = TBL_POS_RE.exec(String(str == null ? '' : str).trim()); return m ? { x: +m[1], y: +m[2], keep: !!m[3] } : null; }
function tblPosStr(p){ return Math.round(p.x) + ',' + Math.round(p.y) + (p.keep ? ',k' : ''); }
function tblBlockPos(block){ return { x: parseFloat(block.style.left) || 0, y: parseFloat(block.style.top) || 0, keep: !block.classList.contains('tbl-float') }; }
function tblGap(block){   // "close the gap": the block takes no room in the text flow (its height is cancelled by a negative margin)
  if(block._tblRO){ try{ block._tblRO.disconnect(); }catch(e){} block._tblRO = null; }
  if(!block.classList.contains('tbl-float')){ block.style.marginBottom = ''; return; }
  const set = ()=>{ block.style.marginBottom = (-block.offsetHeight) + 'px'; };
  set();
  if(typeof ResizeObserver === 'function'){ block._tblRO = new ResizeObserver(set); block._tblRO.observe(block); }
}
function tblApply(block, pos){   // pos = {x, y, keep} or null (back to normal)
  if(!pos || (!pos.x && !pos.y)){
    block.classList.remove('tbl-free', 'tbl-float');
    block.style.left = block.style.top = '';
    tblGap(block);
    return;
  }
  block.classList.add('tbl-free');
  block.classList.toggle('tbl-float', !pos.keep);
  block.style.left = pos.x + 'px'; block.style.top = pos.y + 'px';
  tblGap(block);
}
// Keep the table inside the reading column: returns the offsets limited so the block stays within .mdbody.
function tblClamp(block, x, y){
  const body = block.closest('.mdbody'); if(!body) return { x, y };
  const br = body.getBoundingClientRect(), r = block.getBoundingClientRect(), cur = tblBlockPos(block);
  const natL = r.left - cur.x, natT = r.top - cur.y;
  const padL = parseFloat(getComputedStyle(body).paddingLeft) || 0;
  const minX = br.left + padL - natL, maxX = br.right - natL - r.width;
  const minY = br.top - natT, maxY = Math.max(0, br.bottom - natT - r.height);
  return { x: Math.max(minX, Math.min(Math.max(minX, maxX), x)), y: Math.max(Math.min(minY, 0), Math.min(maxY, y)) };
}
function tblSnap(my, others){   // how far (dx, dy) to nudge a table at rect `my` so its edges meet a neighbour's
  const GAP = 14, NEAR = 12;
  let sx = 0, sy = 0, bx = NEAR, by = NEAR;
  for(const o of others){
    const vOver = my.top < o.bottom + 40 && my.bottom > o.top - 40, hOver = my.left < o.right + 40 && my.right > o.left - 40;
    if(vOver) for(const [a, b] of [[my.left, o.right + GAP], [my.right, o.left - GAP], [my.left, o.left], [my.right, o.right]]){ const d = b - a; if(Math.abs(d) < bx){ bx = Math.abs(d); sx = d; } }
    if(hOver) for(const [a, b] of [[my.top, o.top], [my.top, o.bottom + GAP], [my.bottom, o.top - GAP], [my.bottom, o.bottom]]){ const d = b - a; if(Math.abs(d) < by){ by = Math.abs(d); sy = d; } }
  }
  return { dx: sx, dy: sy };
}
async function tblSave(blockIdx, pos){   // write (or remove) the {pos:} tag in the table's first header cell
  const model = readTableModel(blockIdx);
  if(!model){ alert("Couldn't match this table to the note text, so it wasn't moved. Use the pencil button to edit the note as text."); return false; }
  const matrix = [model.header, ...model.rows].map(r=>r.slice());
  if(!matrix[0].length) matrix[0].push('');
  matrix[0][0] = tfHeaderTag(matrix[0][0], 'pos', pos && (pos.x || pos.y) ? tblPosStr(pos) : '');
  const newBlock = buildTableBlock(model, matrix, model.sep.slice());
  if(newBlock === model.block) return true;
  model.parts[blockIdx * 2] = newBlock;
  const full = model.parts.join('');
  try{
    tableBusy = true;
    await putNoteSlice(full);
    curNoteRaw = full;
    await rerenderNoteView();
    return true;
  }catch(err){
    alert(isQuotaError(err) ? "Your device's storage is full, so the table couldn't be moved." : "Couldn't save the table's new place — please try again.");
    return false;
  }finally{ tableBusy = false; }
}
function tblStartDrag(e, block){
  if(e.button !== undefined && e.button !== 0) return;
  e.preventDefault(); e.stopPropagation();
  if(tableEdit){ applyTableEdit(tableEdit, { type:'none' }); return; }   // first press just finishes the open cell
  if(tableBusy) return;
  clearTableSel();
  const grip = e.currentTarget, idx = Number(block.dataset.idx);
  try{ grip.setPointerCapture(e.pointerId); }catch(err){}
  const sx = e.clientX, sy = e.clientY, wasFree = block.classList.contains('tbl-free');
  const start = wasFree ? tblBlockPos(block) : { x: 0, y: 0, keep: false };   // a table that was never moved starts by closing its gap
  let began = false, cl0 = null, others = [], last = { x: start.x, y: start.y };
  const begin = ()=>{
    began = true;
    block.classList.add('tbl-free', 'tbl-dragging');
    if(!wasFree){ block.classList.add('tbl-float'); tblGap(block); }
    const r = block.getBoundingClientRect();
    cl0 = { left: r.left, top: r.top, w: r.width, h: r.height };
    others = [...document.querySelectorAll('#mdView .mdblock.tbl-free, #mdView .mdblock > .md-table-wrap')]
      .map(el=>el.classList.contains('mdblock') ? el : el.parentElement).filter((b, i, a)=>b !== block && a.indexOf(b) === i)
      .map(b=>b.getBoundingClientRect()).filter(r2=>r2.width > 0 && r2.height > 0);
  };
  const move = (ev)=>{
    if(ev.pointerId !== e.pointerId) return;
    const dx = ev.clientX - sx, dy = ev.clientY - sy;
    if(!began){ if(Math.hypot(dx, dy) < 5) return; begin(); }
    ev.preventDefault();
    const r = block.getBoundingClientRect();
    const natL = r.left - last.x, natT = r.top - last.y;       // where it would sit with no offset (follows page scrolling)
    let x = cl0.left + dx - natL, y = cl0.top + dy - natT;
    if(!ev.altKey){
      const sn = tblSnap({ left: natL + x, top: natT + y, right: natL + x + r.width, bottom: natT + y + r.height }, others);
      x += sn.dx; y += sn.dy;
    }
    const c = tblClamp(block, x, y);
    last = { x: c.x, y: c.y };
    block.style.left = c.x + 'px'; block.style.top = c.y + 'px';
  };
  const done = async (ev)=>{
    if(ev.pointerId !== e.pointerId) return;
    grip.removeEventListener('pointermove', move); grip.removeEventListener('pointerup', done); grip.removeEventListener('pointercancel', done);
    try{ grip.releasePointerCapture(e.pointerId); }catch(err){}
    block.classList.remove('tbl-dragging');
    if(!began) return;
    if(ev.type === 'pointercancel'){ tblApply(block, wasFree ? start : null); return; }   // (tblApply with no position = normal place)
    const pos = { x: Math.round(last.x), y: Math.round(last.y), keep: start.keep };
    if(Math.abs(pos.x) < 6 && Math.abs(pos.y) < 6){ pos.x = 0; pos.y = 0; }   // dropped (almost) back home
    if(!await tblSave(idx, pos.x || pos.y ? pos : null)) tblApply(block, wasFree ? start : null);
  };
  grip.addEventListener('pointermove', move); grip.addEventListener('pointerup', done); grip.addEventListener('pointercancel', done);
}
function wireTableMove(container){
  if(!container || !container.querySelectorAll) return;
  container.querySelectorAll('.mdblock > .md-table-wrap').forEach(wrap=>{
    const block = wrap.parentElement;
    if(!block || block.dataset.idx == null || block.querySelector(':scope > .tbl-move')) return;
    const pos = tblParsePos(wrap.dataset.pos), idx = Number(block.dataset.idx);
    const bar = document.createElement('div');
    bar.className = 'tbl-move';
    const mk = (cls, label, title)=>{ const b = document.createElement('button'); b.type = 'button'; b.className = cls; b.textContent = label; b.title = title; b.setAttribute('aria-label', title); bar.appendChild(b); return b; };
    const grip = mk('tbl-grip', '\u2834 Move', 'Drag to park this table anywhere, e.g. beside another table (hold Alt to switch off snapping)');
    grip.addEventListener('pointerdown', ev=>tblStartDrag(ev, block));
    grip.addEventListener('click', ev=>ev.stopPropagation());
    if(pos){
      const gap = mk('tbl-gap', pos.keep ? 'Fill gap' : 'Keep gap', pos.keep ? 'The space this table left behind is kept. Tap to let the text below move up instead' : 'The text below has moved up into the space this table left. Tap to keep the empty space instead');
      gap.addEventListener('click', async ev=>{ ev.stopPropagation(); if(tableEdit || tableBusy) return; await tblSave(idx, { x: pos.x, y: pos.y, keep: !pos.keep }); });
      const rs = mk('tbl-reset', 'Reset', 'Put this table back in its normal place');
      rs.addEventListener('click', async ev=>{ ev.stopPropagation(); if(tableEdit || tableBusy) return; await tblSave(idx, null); });
    }
    bar.addEventListener('click', ev=>ev.stopPropagation());
    block.appendChild(bar);
    if(pos){
      tblApply(block, pos);
      const c = tblClamp(block, pos.x, pos.y);   // a table parked on a wide screen is pulled back into a narrow one
      if(c.x !== pos.x || c.y !== pos.y) tblApply(block, { x: c.x, y: c.y, keep: pos.keep });
    }
  });
}
function wireTableEdit(container){
  wireTableMove(container);
  container.querySelectorAll('.md-table-wrap td, .md-table-wrap th').forEach(cell=>{
    cell.classList.add('tcell');
    // Shift+click (v1.72.0) extends a selection: keep the open cell focused so it is saved by the click, not by a blur
    cell.onmousedown = (e)=>{ if(e.shiftKey && (tableEdit || tableSel)) e.preventDefault(); };
    cell.onpointerdown = (e)=>{
      // Tapping another cell while one is open: blur is about to save the open
      // one; remember where to go next.
      if(tableEdit && tableEdit.td !== cell && !tableBarPress && !(e && e.shiftKey)){
        const b = cell.closest('.mdblock');
        pendingTableEdit = { blockIdx: Number(b.dataset.idx), m: Number(cell.dataset.r), c: Number(cell.dataset.c) };
      }
    };
    cell.onclick = (e)=>{
      if(e.target.closest('a, button, input, img.md-img, .md-audio-inline, .md-note-link')) return;
      if(tableBusy || !cell.isConnected) return;
      const blk = cell.closest('.mdblock'), bi = blk ? Number(blk.dataset.idx) : -1;
      const pos = { m: Number(cell.dataset.r), c: Number(cell.dataset.c) };
      if(e.shiftKey && tableEdit && tableEdit.blockIdx === bi && tableEdit.td !== cell){ applyTableEdit(tableEdit, { type:'select', to: pos }); return; }
      if(tableSel && !tableEdit){
        if(tableSel.blockIdx === bi){ tableSel.b = pos; paintTableSel(); showTableSelBar(); return; }
        clearTableSel();
      }
      if(tableEdit) return;
      const sel = window.getSelection();
      if(sel && sel.toString().length > 0) return; // dragging to select text to copy
      startTableCellEdit(cell);
    };
  });
  if(tableSel){ paintTableSel(); showTableSelBar(); }
}
// @@TABLE-EDIT-END

// @@IMGZOOM-START
// ---- Picture thumbnails + tap to enlarge (v1.39.0) ----
// In reading view a picture in a note is shown as a small thumbnail (CSS,
// .mdbody img.md-img); tapping it opens it full-screen here. Tap the picture
// again to switch between "fit to screen" and actual size (scrolls); tap the
// backdrop, the x, or press Esc to close. Display only — the note text and
// the stored / exported picture data are untouched. One delegated listener
// (not per-render wiring) because mdView is re-rendered often.
let imgZoomEl = null;
function imgZoomKey(e){
  if(e.key === 'Escape'){ e.preventDefault(); e.stopPropagation(); closeImageZoom(); }
}
function closeImageZoom(){
  if(!imgZoomEl) return;
  imgZoomEl.remove();
  imgZoomEl = null;
  document.removeEventListener('keydown', imgZoomKey, true);
}
function openImageZoom(src, alt){
  closeImageZoom();
  const ov = document.createElement('div');
  ov.className = 'img-zoom';
  ov.setAttribute('role', 'dialog');
  ov.setAttribute('aria-label', alt || 'Picture');
  const img = document.createElement('img');
  img.src = src;
  img.alt = alt || '';
  img.onclick = (e)=>{ e.stopPropagation(); ov.classList.toggle('actual'); };
  const x = document.createElement('button');
  x.type = 'button';
  x.className = 'img-zoom-x';
  x.textContent = '\u00d7';
  x.setAttribute('aria-label', 'Close');
  x.onclick = (e)=>{ e.stopPropagation(); closeImageZoom(); };
  ov.onclick = closeImageZoom;
  ov.append(img, x);
  document.body.appendChild(ov);
  imgZoomEl = ov;
  document.addEventListener('keydown', imgZoomKey, true);
}
document.addEventListener('click', (e)=>{
  const img = e.target.closest && e.target.closest('#mdView img.md-img');
  if(!img) return;
  e.preventDefault();
  openImageZoom(img.currentSrc || img.src, img.alt);
});
// @@IMGZOOM-END

// ---- Start page (v1.59.1) ---------------------------------------------------
// What opens after unlocking. prefs.startPage is absent until the person picks one, and absent
// means "the Shelf", exactly as it always was. Modes: 'last' (the page opened most recently),
// 'item' (one chosen page, prefs.startPage.id) and 'tags' (the Tags page). A page that has since
// been deleted falls back to the Shelf silently. Applied once per app start, never on re-render.
const START_MODES = ['shelf', 'last', 'item', 'tags'];
let startPageApplied = false;
function startPageMode(){
  const sp = prefs.startPage;
  return (sp && START_MODES.includes(sp.mode)) ? sp.mode : 'shelf';
}
function rememberLastOpened(id){
  if(startPageMode() !== 'last' || prefs.lastOpenId === id) return; // nothing extra is written unless 'last' is chosen
  prefs.lastOpenId = id;
  putPrefs(prefs).catch(()=>{});
}
async function applyStartPage(){
  if(startPageApplied) return;
  startPageApplied = true;
  const mode = startPageMode();
  if(mode === 'shelf') return;
  if(mode === 'tags'){ await openTagsPage(); return; }
  const id = mode === 'last' ? prefs.lastOpenId : (prefs.startPage && prefs.startPage.id);
  if(!id || typeof id !== 'string') return;
  const it = await getMeta(id).catch(()=>null);
  if(!it) return; // gone: stay on the Shelf
  await openReader(id);
}
function startPageHint(){
  const m = startPageMode();
  return m === 'last' ? 'last page opened' : m === 'item' ? 'a chosen page' : m === 'tags' ? 'tags page' : 'shelf (default)';
}
async function openStartPage(){
  await fillStartPageItems();
  refreshStartPageUI();
  document.getElementById('startPageOverlay').style.display = 'flex';
}
function closeStartPage(){ document.getElementById('startPageOverlay').style.display = 'none'; }
async function fillStartPageItems(){
  const sel = document.getElementById('startPageItem');
  sel.textContent = '';
  let items = [];
  try{ items = await getAll(); }catch(e){ items = []; }
  items.sort((a, b) => String(a.category || '').localeCompare(String(b.category || '')) || String(a.title || '').localeCompare(String(b.title || '')));
  let cat = null, group = null;
  for(const it of items){
    const c = it.category || 'Uncategorized';
    if(c !== cat){ group = document.createElement('optgroup'); group.label = c; sel.appendChild(group); cat = c; }
    const o = document.createElement('option');
    o.value = it.id; o.textContent = it.title || 'Untitled';
    group.appendChild(o);
  }
  const want = prefs.startPage && prefs.startPage.id;
  if(want && items.some(it => it.id === want)) sel.value = want;
  else if(items.length) sel.selectedIndex = 0;
  sel.disabled = !items.length;
}
function refreshStartPageUI(){
  const mode = startPageMode();
  const set = (id, on) => { const b = document.getElementById(id); if(b) b.setAttribute('aria-pressed', on ? 'true' : 'false'); };
  set('spOptShelf', mode === 'shelf'); set('spOptLast', mode === 'last');
  set('spOptItem', mode === 'item');   set('spOptTags', mode === 'tags');
  document.getElementById('startPageItemRow').style.display = mode === 'item' ? 'block' : 'none';
  const sel = document.getElementById('startPageItem');
  const note = document.getElementById('startPageNote');
  let msg = '';
  if(mode === 'item' && prefs.startPage && prefs.startPage.id && ![...sel.options].some(o => o.value === prefs.startPage.id)){
    msg = 'The page you picked is no longer on the shelf, so the Shelf opens instead. Choose another above.';
  }else if(mode === 'last' && !prefs.lastOpenId){
    msg = 'No page opened yet, so the Shelf opens until you open one.';
  }
  note.textContent = msg; note.style.display = msg ? 'block' : 'none';
}
function saveStartPage(sp){
  if(!sp || sp.mode === 'shelf') delete prefs.startPage;   // back to the untouched default
  else prefs.startPage = sp;
  putPrefs(prefs).catch(()=>{});
  refreshStartPageUI();
}
function setStartPageMode(mode){
  if(!START_MODES.includes(mode)) return;
  if(mode === 'item'){
    const sel = document.getElementById('startPageItem');
    if(!sel || !sel.value) return;                          // nothing on the shelf to pick yet
    saveStartPage({ mode: 'item', id: sel.value });
  }else{
    saveStartPage({ mode });
  }
}
function setStartPageItem(sel){
  if(!sel || !sel.value) return;
  saveStartPage({ mode: 'item', id: sel.value });
}

// ---- Command palette (Ctrl+K) ----
// Header used to carry one icon per action (storage/sort/loop/tags/select/
// import/export/quick-note) plus Add — enough to wrap to two rows on a
// narrow phone. This is the replacement: one 🔍 button (or Ctrl+K) opens a
// fuzzy-searchable list of the same actions, plus a live "jump to #tag"
// entry per tag on the shelf. The old buttons are still in the DOM (see
// #legacyHeaderIcons in index.html) just hidden, so every existing
// toggleX()/showX() function keeps working exactly as before — this only
// changes how they're reached.
let cmdPaletteOpen = false;
let cmdPalActiveIndex = 0;
let cmdPalFiltered = [];
let cmdPalTagCommands = [];
function buildStaticCommands(){
  const storageBtn = document.getElementById('storageBtn');
  const storageHint = (storageBtn && storageBtn.style.display !== 'none') ? storageBtn.textContent : '';
  const THEME_LABEL = {auto:'Auto (match device)', light:'Light', white:'White', dark:'Dark', sepia:'Sepia'};
  const themeCmds = ['auto','light','white','dark','sepia'].map(t=>({
    id:'theme-'+t, icon:'&#9681;', label:'Theme: '+THEME_LABEL[t],
    hint: prefs.theme === t ? 'current' : '', action: ()=>setPref('theme', t)
  }));
  return [
    { id:'new-note', icon:'&#128221;', label:'New note', hint:'', action: ()=>quickNewNote() },
    { id:'new-sketch', icon:'&#9997;&#xFE0E;', label:'New handwriting page (S Pen)', hint:'tall A4', action: ()=>quickNewSketch(false) },
    { id:'new-sketch-wide', icon:'&#9997;&#xFE0E;', label:'New handwriting page \u2014 wide', hint:'landscape', action: ()=>quickNewSketch(true) },
    { id:'new-index', icon:'&#128450;&#65039;', label:'New index note (all categories)', hint:'', action: ()=>quickNewNote('Index', NOTE_TEMPLATES.index.content()) },
    { id:'add-item', icon:'&#10133;', label:'Add item\u2026', hint:'pdf / note / image / audio', action: ()=>openAdd() },
    { id:'import', icon:'&#8681;', label:'Import from JSON', hint:'', action: ()=>{ importOnlyNewNext = false; document.getElementById('importPick').click(); } },
    { id:'import-new', icon:'&#8681;', label:'Import from JSON \u2014 only new items', hint:'skips what is already on the shelf', action: ()=>{ importOnlyNewNext = true; document.getElementById('importPick').click(); } },
    ...(EXT_SUPPORTED ? [
      ...(extAllRoots().length < 2 ? [{ id:'ext-open', icon:'&#128193;', label: extRootName ? 'Change notes folder\u2026' : 'Open a notes folder\u2026', hint: extRootName || 'Obsidian-style', action: ()=>extPickFolder() }] : []),
      ...(extAllRoots().length ? [{ id:'ext-add', icon:'&#10133;', label:'Add another notes folder\u2026', hint:'link more than one folder', action: ()=>extAddFolder() },
                         { id:'ext-rm-on-del', icon:'&#128465;&#65039;', label:'Folder sync: also remove items whose file I delete \u2014 turn '+(prefs.extRemoveOnDelete ? 'off' : 'on'), hint: prefs.extRemoveOnDelete ? 'on' : 'off', action: ()=>toggleExtRemoveOnDelete() },
                         ...(Object.keys(extIgnMap()).length ? [{ id:'ext-forget-removed', icon:'&#8634;', label:'Bring back files I removed from the shelf', hint: Object.keys(extIgnMap()).length+' still in the folder', action: ()=>extForgetRemoved() }] : []),
                         { id:'ext-sync', icon:'&#128260;', label: extAllRoots().length > 1 ? 'Sync all notes folders now' : 'Sync notes folder now', hint: extAllRoots().map(r=>r.name).join(', '), action: ()=>extSync(true).catch(e=>extAlert('Sync failed: ' + ((e && e.message) || e))) },
                         { id:'ext-skip', icon:'&#128683;', label:'Folders to skip when syncing\u2026', hint: (Array.isArray(prefs.extSkip) && prefs.extSkip.length) ? prefs.extSkip.join(', ') : 'none set', action: ()=>extEditSkip() },
                         ...extAllRoots().map(r => ({ id:'ext-unlink-'+r.id, icon:'&#128279;', label: extAllRoots().length > 1 ? 'Unlink notes folder \u201c'+r.name+'\u201d' : 'Unlink notes folder', hint:'keeps files on disk', action: ()=>extUnlinkOne(r.id) }))] : [])
    ] : []),
    { id:'quick-backup', icon:'&#128190;', label:'Save backup now', hint: authMode === 'passcode' ? 'uses your shelf passcode' : 'no passcode: plain file', action: ()=>quickBackup() },
    { id:'export', icon:'&#8679;', label:'Export shelf as JSON', hint:'', action: ()=>openExportModal() },
    { id:'shelf-name', icon:'&#127991;&#65039;', label:'Shelf name\u2026', hint: prefs.shelfName || 'not set', action: ()=>renameShelf() },
    { id:'start-page', icon:'&#127968;', label:'Start page\u2026', hint: startPageHint(), action: ()=>openStartPage() },
    { id:'tags', icon:'#', label:'Browse tags', hint:'', action: ()=>openTagsPage() },
    { id:'select', icon: selectMode ? '&times;' : '&#9745;', label: selectMode ? 'Exit selection mode' : 'Select multiple items', hint:'', action: ()=>toggleSelectMode() },
    { id:'sort', icon:'&#8645;', label:'Sort: switch to '+(itemSortMode === 'newest' ? 'A\u2013Z' : 'Newest first'), hint:'now '+(itemSortMode === 'newest' ? 'Newest' : 'A\u2013Z'), action: ()=>toggleSortMode() },
    { id:'shelf-thumbs', icon:'&#9638;', label: shelfViewMode() === 'thumbs' ? 'Shelf view: leave Thumbnails' : 'Shelf view: Thumbnails (PDF first pages)', hint:'', action: ()=>toggleThumbsView() },
    { id:'shelf-books', icon:'&#128218;', label: shelfViewMode() === 'books' ? 'Shelf view: leave Bookshelf' : 'Shelf view: Bookshelf (books standing on shelves)', hint:'', action: ()=>toggleBooksView() },
    { id:'shelf-view', icon:'&#9776;', label:'Shelf view: switch to '+(shelfViewMode() === 'compact' ? 'Cards' : 'Compact'), hint:'now '+(shelfViewMode() === 'compact' ? 'Compact' : 'Cards'), action: ()=>toggleShelfView() },
    { id:'fold-all', icon:'&#8661;', label:'Categories: collapse all / expand all', hint:'', action: ()=>toggleAllCats() },
    { id:'clip-clear', icon:'&#128203;', label:'Clipboard: auto-clear after Copy \u2014 turn '+(clipClearOn() ? 'off' : 'on'), hint: clipClearOn() ? 'on, 30 s' : 'off', action: ()=>toggleClipClear() },
    { id:'loop', icon:'&#128257;', label:'Audio loop: turn '+(prefs.loopAudio ? 'off' : 'on'), hint: prefs.loopAudio ? 'on' : 'off', action: ()=>toggleLoopAudio() },
    ...(curId ? [ { id:'new-window', icon:'&#10697;', label:'Open this in a new window', hint: curTabs && curTabs.length > 1 ? 'this tab' : '', action: ()=>openItemInNewWindow() } ] : []),
    ...(authMode === 'passcode' ? [ { id:'lock-now', icon:'&#128274;', label:'Lock now', hint:'', action: ()=>lockNowAsk() } ] : []),
    authMode === 'device'
      ? { id:'passcode-set', icon:'&#128274;', label:'Set a passcode\u2026', hint:'currently none', action: ()=>openAuthModal('set') }
      : { id:'passcode-remove', icon:'&#128275;', label:'Remove passcode\u2026', hint:'', action: ()=>openAuthModal('remove') },
    { id:'guide', icon:'&#128218;', label:'App guide: index, passcode & tips', hint:'', action: ()=>openGuide() },
    { id:'erase-shelf', icon:'&#128465;&#65039;', label:'Erase this shelf and start over\u2026', hint:'deletes everything', action: ()=>eraseShelfFromApp() },
    { id:'passcode-info', icon:'&#128272;', label:'Passcode & lock: info and settings', hint: authMode === 'device' ? 'no passcode' : 'passcode on', action: ()=>openSecInfo() },
    { id:'storage', icon:'&#128190;', label:'Storage used', hint: storageHint, action: ()=>showStorageDetail() },
    { id:'md-help', icon:'?', label:'Markdown formatting help', hint:'', action: ()=>openMarkdownHelp() },
    ...themeCmds
  ];
}
// Tag commands need buildTagIndex(), which decrypts every note to find its
// tags — the same cost the Tags page already pays once per open, not
// something worth blocking the palette's own opening on. So the palette
// opens instantly with just the static commands, and tag entries fade in a
// moment later once this resolves (re-rendering only if still open).
async function loadCommandPaletteTags(){
  let index;
  try{ index = await buildTagIndex(); } catch(err){ cmdPalTagCommands = []; return; }
  cmdPalTagCommands = Array.from(index.entries())
    .map(([key, info])=>({
      id:'tag-'+key, icon:'#', label:'Jump to #'+info.display,
      hint: info.items.length + (info.items.length === 1 ? ' note' : ' notes'),
      action: ()=>jumpToTag(key, info.items)
    }))
    .sort((a,b)=>a.label.localeCompare(b.label, undefined, {numeric:true, sensitivity:'base'}));
  if(cmdPaletteOpen) renderCommandPalette();
}
function openCommandPalette(){
  if(!cryptoKey) return; // nothing to search while locked
  cmdPaletteOpen = true;
  cmdPalActiveIndex = 0;
  const input = document.getElementById('cmdPalInput');
  input.value = '';
  document.getElementById('cmdPalette').classList.add('open');
  renderCommandPalette();
  setTimeout(()=>input.focus(), 0);
  loadCommandPaletteTags();
}
function closeCommandPalette(){
  cmdPaletteOpen = false;
  document.getElementById('cmdPalette').classList.remove('open');
}
// Subsequence fuzzy match: every character of the query must appear in
// order somewhere in the target, scored higher for consecutive runs and
// for matches near the start — enough to let "nn" find "New note" or
// "drk" find "Theme: Dark" without a real fuzzy-match library.
function fuzzyScore(query, target){
  query = query.toLowerCase(); target = target.toLowerCase();
  let qi = 0, score = 0, lastMatch = -1;
  for(let ti = 0; ti < target.length && qi < query.length; ti++){
    if(target[ti] === query[qi]){
      score += (lastMatch === ti - 1) ? 3 : 1;
      if(ti === 0) score += 2;
      lastMatch = ti;
      qi++;
    }
  }
  return qi === query.length ? score : -1;
}
function onCmdPalInput(){ cmdPalActiveIndex = 0; renderCommandPalette(); }
function renderCommandPalette(){
  const query = document.getElementById('cmdPalInput').value.trim();
  // "Jump to #tag" rows are NOT listed by default: with many tags they buried
  // the real commands, and "Browse tags" already covers browsing. They only
  // appear when you ask for them — start the query with "#" (only tags,
  // matched on the tag name itself), or type anything else and they compete
  // with the commands as before.
  const statics = buildStaticCommands();
  if(!query){
    cmdPalFiltered = statics;
  } else if(query.startsWith('#')){
    const tagQ = query.slice(1);
    cmdPalFiltered = !tagQ ? cmdPalTagCommands.slice() : cmdPalTagCommands
      .map(c=>({ c, score: fuzzyScore(tagQ, c.label.replace(/^Jump to #/, '')) }))
      .filter(x=>x.score >= 0)
      .sort((a,b)=>b.score - a.score)
      .map(x=>x.c);
  } else {
    cmdPalFiltered = statics.concat(cmdPalTagCommands)
      .map(c=>({ c, score: fuzzyScore(query, c.label) }))
      .filter(x=>x.score >= 0)
      .sort((a,b)=>b.score - a.score)
      .map(x=>x.c);
  }
  if(cmdPalActiveIndex >= cmdPalFiltered.length) cmdPalActiveIndex = 0;
  const list = document.getElementById('cmdPalList');
  if(!cmdPalFiltered.length){
    list.innerHTML = `<div class="cmdpal-empty">No matching command</div>`;
    return;
  }
  list.innerHTML = cmdPalFiltered.map((c,i)=>`
    <button type="button" class="cmdpal-row${i === cmdPalActiveIndex ? ' active' : ''}" data-i="${i}">
      <span class="cmdpal-icon">${c.icon}</span>
      <span class="cmdpal-label">${escapeHtml(c.label)}</span>
      ${c.hint ? `<span class="cmdpal-hint">${escapeHtml(c.hint)}</span>` : ''}
    </button>`).join('');
  list.querySelectorAll('.cmdpal-row').forEach(row=>{
    row.onclick = ()=>runCommandPaletteItem(Number(row.dataset.i));
  });
}
function runCommandPaletteItem(i){
  const c = cmdPalFiltered[i];
  if(!c) return;
  closeCommandPalette();
  c.action();
}
function onCmdPalKeydown(e){
  if(e.key === 'Escape'){ e.preventDefault(); closeCommandPalette(); }
  else if(e.key === 'ArrowDown'){ e.preventDefault(); if(cmdPalFiltered.length){ cmdPalActiveIndex = (cmdPalActiveIndex + 1) % cmdPalFiltered.length; renderCommandPalette(); } }
  else if(e.key === 'ArrowUp'){ e.preventDefault(); if(cmdPalFiltered.length){ cmdPalActiveIndex = (cmdPalActiveIndex - 1 + cmdPalFiltered.length) % cmdPalFiltered.length; renderCommandPalette(); } }
  else if(e.key === 'Enter'){ e.preventDefault(); runCommandPaletteItem(cmdPalActiveIndex); }
}
// Global Ctrl+K (Cmd+K on Mac) opens the palette from anywhere — the shelf
// list, a note, the tags page, mid-edit, wherever focus happens to be.
document.addEventListener('keydown', (e)=>{
  if((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k'){
    e.preventDefault();
    if(!cryptoKey) return;
    if(cmdPaletteOpen) document.getElementById('cmdPalInput').focus();
    else openCommandPalette();
  }
});

// ---- boot -------------------------------------------------------------------
(async function init(){
  db = await openDB();
  await initLockScreen(); // shows setup or unlock screen; render() runs after unlockApp()
})();

if('serviceWorker' in navigator){
  window.addEventListener('load', ()=>{
    navigator.serviceWorker.register('service-worker.js').catch(()=>{});
  });
}


// ---- External notes folder (v1.50.0) ---------------------------------------
// Pick a folder (e.g. an Obsidian vault). Every .md inside becomes a "linked"
// note: reading refreshes it from the file, saving writes the file back. The
// app keeps an encrypted mirror so list/search/tags/backlinks keep working;
// the files on disk are ordinary plain text. Chromium browsers only.
const EXT_SUPPORTED = typeof window.showDirectoryPicker === 'function';
let extRoot = null, extRootName = '', extSyncing = false, extSyncStart = 0;
// v1.77.0: more than one linked folder. extRoot / extRootName stay the FIRST ("main") folder exactly as before (items
// from it carry no extRoot field); every further folder is an entry of extMore ({id, name, handle}) and its items
// carry extRoot = that id. Category for items of a further folder is "<folder name> / <subfolder>".
let extMore = [];
function extEditSkip(){
  const cur = Array.isArray(prefs.extSkip) ? prefs.extSkip.join(', ') : '';
  const v = prompt('Folder names to skip when syncing, separated by commas (the name only, anywhere in the notes folder).\n\nAlways skipped: ' + EXT_SKIP_DEFAULT.join(', ') + '.\n\nLeave empty to skip nothing extra.', cur);
  if(v === null) return;
  prefs.extSkip = v.split(',').map(x => x.trim()).filter(Boolean).slice(0, 50);
  putPrefs(prefs).catch(() => {});
  extSay(prefs.extSkip.length ? 'Sync will skip: ' + prefs.extSkip.join(', ') : 'No extra folders skipped', 4000);
}
function extAllRoots(){ return (extRoot ? [{ id:'main', name: extRootName, handle: extRoot }] : []).concat(extMore); }
function extHandleFor(id){ if(!id || id === 'main') return extRoot; const r = extMore.find(x => x.id === id); return r ? r.handle : null; }
function extRootIdOf(m){ return (m && m.extRoot) || 'main'; }
function extCatOf(root, path){ const d = extDirOf(path); return root.id === 'main' ? (d || 'Uncategorized') : root.name + (d ? ' / ' + d : ''); }
function extDb(){
  return new Promise((res,rej)=>{
    const r = indexedDB.open('shelfmark-ext',1);
    r.onupgradeneeded = ()=> r.result.createObjectStore('h');
    r.onsuccess = ()=>res(r.result); r.onerror = ()=>rej(r.error);
  });
}
async function extIdb(mode, fn){
  const d = await extDb();
  // v1.51.6: close the connection when done. It used to stay open forever,
  // which made indexedDB.deleteDatabase('shelfmark-ext') wait ("blocked").
  d.onversionchange = ()=>d.close();
  return new Promise((res,rej)=>{
    let t;
    try{ t = d.transaction('h', mode); }catch(e){ d.close(); rej(e); return; }
    const out = fn(t.objectStore('h'));
    t.oncomplete = ()=>{ d.close(); res(out && out.result); };
    t.onerror = ()=>{ d.close(); rej(t.error); };
    t.onabort = ()=>{ d.close(); rej(t.error); };
  });
}
// Drop the in-memory folder AND delete the whole 'shelfmark-ext' database.
// Used by wipeAllData (erase). extUnlink() only removes the 'root' key because
// it is a deliberate, reversible action that keeps the database itself.
async function extForget(){
  extRoot = null; extRootName = ''; extMore = [];
  await new Promise(res=>{ const r = indexedDB.deleteDatabase('shelfmark-ext'); r.onsuccess=r.onerror=r.onblocked=()=>res(); });
}
async function extLoad(){
  if(!EXT_SUPPORTED) return;
  try{ extRoot = (await extIdb('readonly', st=>st.get('root'))) || null; extRootName = extRoot ? extRoot.name : ''; }catch(e){}
  try{ const m = await extIdb('readonly', st=>st.get('more')); extMore = Array.isArray(m) ? m.filter(r => r && r.id && r.handle) : []; }catch(e){}
}
async function extPerm(ask, h){
  if(h === undefined) h = extRoot;          // v1.77.0: pass the folder's handle for an item of a further folder
  if(!h) return false;
  const o = { mode:'readwrite' };
  if((await h.queryPermission(o)) === 'granted') return true;
  return ask ? (await h.requestPermission(o)) === 'granted' : false;
}
async function extPickFolder(){
  try{
    const h = await window.showDirectoryPicker({ mode:'readwrite' });
    extRoot = h; extRootName = h.name;
    await extIdb('readwrite', st=>st.put(h,'root'));
    await extSync(true);
  }catch(e){ if(e && e.name !== 'AbortError') alert('Could not open that folder: '+e.message); }
}
// v1.77.0: link one more folder (the first one linked is the main folder, as before).
async function extAddFolder(){
  if(!extRoot) return extPickFolder();
  try{
    const h = await window.showDirectoryPicker({ mode:'readwrite' });
    for(const r of extAllRoots()){
      let same = false, inside = null, holds = null;
      try{ same = await r.handle.isSameEntry(h); }catch(e){}
      if(same){ alert(`"${r.name}" is already linked.`); return; }
      try{ inside = await r.handle.resolve(h); }catch(e){}     // the new folder is inside r
      if(inside){ alert(`That folder is inside "${r.name}", which is already linked.`); return; }
      try{ holds = await h.resolve(r.handle); }catch(e){}      // r is inside the new folder
      if(holds){ alert(`"${r.name}", which is already linked, is inside that folder. Unlink it first, or pick a different folder.`); return; }
    }
    let name = h.name, k = 2;
    while(extAllRoots().some(r => r.name === name)) name = h.name + ' (' + (k++) + ')';
    extMore.push({ id: 'f' + Date.now().toString(36) + Math.random().toString(36).slice(2, 6), name, handle: h });
    await extIdb('readwrite', st=>st.put(extMore, 'more'));
    await extSync(true);
  }catch(e){ if(e && e.name !== 'AbortError') alert('Could not open that folder: '+e.message); }
}
async function extUnlinkOne(id){
  if(id === 'main') return extUnlink();
  const r = extMore.find(x => x.id === id); if(!r) return;
  if(!confirm(`Unlink the notes folder "${r.name}"?\n\nFiles on disk are not touched. Items already imported stay on your shelf as ordinary items.`)) return;
  const all = await getAll();
  for(const m of all){ if(m.extRoot === id) await putMetaOnly(m.id, { extPath:null, extMtime:null, extSize:null, extRoot:null }); }
  extMore = extMore.filter(x => x.id !== id);
  extIgnoreClearRoot(id);
  await extIdb('readwrite', st=>st.put(extMore, 'more'));
  render();
}
async function extUnlink(){
  if(!confirm('Unlink the notes folder?\n\nFiles on disk are not touched. Notes already imported stay on your shelf as ordinary notes.')) return;
  const all = await getAll();
  for(const m of all){ if(m.extPath && extRootIdOf(m) === 'main') await putMetaOnly(m.id, { extPath:null, extMtime:null, extSize:null }); }
  extRoot = null; extRootName = '';
  extIgnoreClearRoot('main');
  await extIdb('readwrite', st=>st.delete('root'));
  render();
}
// v1.88.3: a notes folder can be huge (project folders, extracted sites). The scan now skips folders that never hold notes
// (node_modules and friends, plus any names you list under "Folders to skip when syncing"), stops at 12 levels, reports
// progress through st.tick and can be stopped (extCancel).
const EXT_SKIP_DEFAULT = ['node_modules', '__pycache__', 'site-packages', 'venv', '$recycle.bin', 'system volume information'];
let extCancel = false;
function extSkipSet(){
  const mine = Array.isArray(prefs.extSkip) ? prefs.extSkip : [];
  return new Set(EXT_SKIP_DEFAULT.concat(mine).map(x => String(x).trim().toLowerCase()).filter(Boolean));
}
async function extWalk(dir, prefix, out, st){
  st = st || { dirs: 0, skip: extSkipSet(), tick: null };
  st.dirs++;
  extSetStage('listing ' + (prefix || 'the top folder'));
  if(prefix.split('/').length > 13) return;   // 12 levels down is far beyond any notes folder
  let seen = 0;
  for await (const [name, h] of dir.entries()){
    if(extCancel) throw Object.assign(new Error('Sync stopped.'), { extCancelled: true });
    if(name.startsWith('.')) continue; // .obsidian, .git, .trash …
    if(h.kind === 'directory'){ if(!st.skip.has(name.toLowerCase())) await extWalk(h, prefix+name+'/', out, st); }
    else if(/\.(md|pdf)$/i.test(name)) out.push({ path: prefix+name, handle: h });
    if(st.tick && (++seen % 20) === 0) st.tick(st.dirs, out.length);
  }
  if(st.tick) st.tick(st.dirs, out.length);
}
async function extFileHandle(path, create, rootId){
  const parts = path.split('/'); let d = extHandleFor(rootId);
  if(!d) throw new Error('That notes folder is no longer linked.');
  for(let i=0;i<parts.length-1;i++) d = await d.getDirectoryHandle(parts[i], { create });
  return d.getFileHandle(parts[parts.length-1], { create });
}
async function extWriteFile(path, text, rootId){
  if(!(await extPerm(true, extHandleFor(rootId)))) throw new Error('Permission to the notes folder was not granted.');
  const fh = await extFileHandle(path, false, rootId);
  const w = await fh.createWritable(); await w.write(text); await w.close();
  return (await fh.getFile()).lastModified;
}
// v1.74.0: PDFs in the linked folder. Write raw bytes to a linked file / store bytes without writing back.
async function extWriteBytes(path, bytes, rootId){
  if(!(await extPerm(true, extHandleFor(rootId)))) throw new Error('Permission to the notes folder was not granted.');
  const fh = await extFileHandle(path, false, rootId);
  const w = await fh.createWritable(); await w.write(bytes); await w.close();
  return (await fh.getFile()).lastModified;
}
async function putContentOnlyRawBytes(id, buf){
  return serialized(async ()=>{
    const rec = await getOneRaw(id); if(!rec) return;
    await sealItemBlob(cryptoKey, rec, 'content', buf);
    await putRaw(rec);
  });
}
async function extRefreshOne(id){
  const rec = await getOneRaw(id); if(!rec) return;
  const meta = await decryptMeta(rec);
  if(!meta.extPath) return;
  const h = extHandleFor(meta.extRoot);
  if(!h || !(await extPerm(false, h))) return;
  let file; try{ file = await (await extFileHandle(meta.extPath, false, meta.extRoot)).getFile(); }catch(e){ return; }
  if(file.lastModified === meta.extMtime) return;
  if(meta.type === 'pdf'){
    await putContentOnlyRawBytes(id, await file.arrayBuffer());
    await putMetaOnly(id, { extMtime: file.lastModified, extSize: file.size, updatedAt: Date.now() });
    return;
  }
  await putContentOnlyRaw(id, await file.text());
  await putMetaOnly(id, { extMtime: file.lastModified, updatedAt: Date.now() });
}
// Store text without writing back to disk (used only when the disk is the source).
async function putContentOnlyRaw(id, text){
  return serialized(async ()=>{
    const rec = await getOneRaw(id); if(!rec) return;
    await sealItemBlob(cryptoKey, rec, 'content', new TextEncoder().encode(text));
    await putRaw(rec);
  });
}
// ---- Folder-sync identity (v1.51.7) -----------------------------------------
// A linked note is still keyed by its path, but a path that disappears is no
// longer left silently stale: the sync now tells three cases apart.
//   renamed / moved  -> a file with IDENTICAL text appeared at a new path: the
//                       existing item follows it (extPath, and title/category
//                       when they were still the auto-derived ones)
//   deleted          -> the file is really gone: the item stays on the shelf
//                       as an ordinary note (extPath cleared), nothing is lost
//   already on shelf -> a new file has the same title and identical text as an
//                       ordinary (unlinked) note: adopt it instead of creating
//                       a duplicate (also what makes unlink -> relink safe)
// Deliberately NOT guessed: a file that was renamed/moved AND edited before the
// next sync looks like "old file deleted + new file added". Guessing there
// could overwrite the only shelf copy of a deleted note.
function extDirOf(path){ return path.includes('/') ? path.slice(0, path.lastIndexOf('/')) : ''; }
function extTitleOf(path){ return path.split('/').pop().replace(/\.(md|pdf)$/i,''); }
// Pure matcher (no I/O, unit-tested). orphans: [{id,path,content}] linked items
// whose file is missing; fresh: [{path,text}] files with no linked item.
// Returns Map(fresh.path -> orphan). Empty files never pair (nothing to compare).
function extPairMoves(orphans, fresh){
  const out = new Map(), used = new Set();
  const base = p=>p.split('/').pop().toLowerCase();
  const pass = match=>{
    for(const f of fresh){
      if(out.has(f.path) || !f.text.trim()) continue;
      const hit = orphans.find(o=>!used.has(o) && o.content === f.text && match(o,f));
      if(hit){ out.set(f.path, hit); used.add(hit); }
    }
  };
  pass((o,f)=>base(o.path) === base(f.path)); // same file name first (a move)
  pass(()=>true);                             // then any identical text (a rename)
  return out;
}
// Pure matcher for "this new file is already on the shelf as an ordinary note".
// cands: [{id,title,content}] unlinked markdown notes; fresh: [{path,text}].
// Returns Map(fresh.path -> cand). Pass 1: same title and identical text. Pass 2:
// identical non-empty text, but only when exactly one note and one file have it
// (a custom title survives unlink -> relink, yet two look-alike notes are never guessed).
function extPairAdopt(cands, fresh){
  const out = new Map(), used = new Set();
  for(const f of fresh){
    const hit = cands.find(c=>!used.has(c) && c.title === extTitleOf(f.path) && c.content === f.text);
    if(hit){ out.set(f.path, hit); used.add(hit); }
  }
  for(const f of fresh){
    if(out.has(f.path) || !f.text.trim()) continue;
    const cs = cands.filter(c=>!used.has(c) && c.content === f.text);
    const fs = fresh.filter(x=>!out.has(x.path) && x.text === f.text);
    if(cs.length === 1 && fs.length === 1){ out.set(f.path, cs[0]); used.add(cs[0]); }
  }
  return out;
}
// True only when the browser positively says the file/folder does not exist.
// Permission errors, a disconnected drive, etc. are NOT "gone" -> never unlink.
// ============================================================================
// v1.78.0 — removing items that are linked to a file in a notes folder
//   * Removing asks once: remove from the shelf only, also delete the file(s) in the folder, or cancel.
//   * A file left in the folder is put on a small ignore list (kept in the encrypted settings) so the next sync does
//     not import it again. It is imported again only when the file is edited, or from the Ctrl+K command.
//   * Optional setting: a file you delete in the folder also removes its item from the shelf (off by default).
// ============================================================================
let extDelResolve = null, extIgnDirty = false;
function extIgnKey(rootId, path){ return (rootId || 'main') + '|' + path; }
function extIgnMap(){ if(!prefs.extIgnored || typeof prefs.extIgnored !== 'object') prefs.extIgnored = {}; return prefs.extIgnored; }
function extIgnoreSave(){ return putPrefs(prefs).catch(()=>{}); }
// true: this file was removed from the shelf on purpose and has not changed since, so sync leaves it alone.
function extIgnored(rootId, path, mtime){
  const m = extIgnMap(), k = extIgnKey(rootId, path);
  if(!Object.prototype.hasOwnProperty.call(m, k)) return false;
  if(m[k] === mtime) return true;
  delete m[k]; extIgnDirty = true; return false;   // edited since: it is a new file again
}
// Forget entries whose file is gone from the disk (only called when the folder listing was not empty).
function extIgnPrune(rootId, onDisk){
  const m = extIgnMap(), pre = extIgnKey(rootId, '');
  for(const k of Object.keys(m)) if(k.startsWith(pre) && !onDisk.has(k.slice(pre.length))){ delete m[k]; extIgnDirty = true; }
}
function extIgnoreClearRoot(rootId){
  const m = extIgnMap(), pre = extIgnKey(rootId, ''); let ch = false;
  for(const k of Object.keys(m)) if(k.startsWith(pre)){ delete m[k]; ch = true; }
  if(ch) extIgnoreSave();
}
async function extRemoveFile(path, rootId){
  const parts = path.split('/'); let d = extHandleFor(rootId);
  if(!d) throw new Error('That notes folder is no longer linked.');
  for(let i = 0; i < parts.length - 1; i++) d = await d.getDirectoryHandle(parts[i]);
  await d.removeEntry(parts[parts.length - 1]);
}
function askExtDelete(linked){
  if(extDelResolve){ const r = extDelResolve; extDelResolve = null; r('cancel'); }
  const shown = linked.slice(0, 3).map(m => m.extPath), more = linked.length - shown.length;
  document.getElementById('extDelTitle').textContent = linked.length === 1 ? 'Remove this linked item' : `Remove ${linked.length} linked items`;
  document.getElementById('extDelInfo').textContent = shown.join('\n') + (more > 0 ? `\n\u2026and ${more} more` : '');
  document.getElementById('extDelBoth').textContent = linked.length === 1 ? 'Also delete the file from the folder' : 'Also delete the files from the folder';
  document.getElementById('extDelOverlay').style.display = 'flex';
  return new Promise(res => { extDelResolve = res; });
}
function extDelChoice(c){
  const o = document.getElementById('extDelOverlay'); if(o) o.style.display = 'none';
  const r = extDelResolve; extDelResolve = null; if(r) r(c);
}
function closeExtDel(){ extDelChoice('cancel'); }
// Returns false when the person cancelled (nothing was removed).
async function removeItemsFlow(ids){
  const linked = [];
  for(const id of ids){ const m = await getMeta(id); if(m && m.extPath && extHandleFor(m.extRoot)) linked.push(m); }
  let choice = 'shelf';
  if(linked.length){ choice = await askExtDelete(linked); if(choice === 'cancel') return false; }
  const opts = { ignoreKeys: [], unlinkOnUndo: [] }, failed = [];
  if(choice === 'both'){
    const perm = new Map();
    for(const m of linked){
      const rid = m.extRoot || 'main';
      try{
        if(!perm.has(rid)) perm.set(rid, await extPerm(true, extHandleFor(m.extRoot)));
        if(!perm.get(rid)) throw new Error('Permission to the notes folder was not granted.');
        try{ await extRemoveFile(m.extPath, rid); }
        catch(e){ if(!(e && (e.name === 'NotFoundError' || e.name === 'TypeMismatchError'))) throw e; }   // already gone is fine
        opts.unlinkOnUndo.push(m.id);
      }catch(e){ failed.push(m); }
    }
    if(!failed.length) opts.msg = ids.length === 1 ? 'Removed from your shelf and the folder (Undo brings back the shelf copy only)'
                                  : `Removed ${ids.length} items and their files (Undo brings back the shelf copies only)`;
  }
  // A file that stays in the folder must not come back on the next sync.
  for(const m of linked){
    if(opts.unlinkOnUndo.includes(m.id) || m.extMtime == null) continue;
    const k = extIgnKey(m.extRoot, m.extPath); extIgnMap()[k] = m.extMtime; opts.ignoreKeys.push(k);
  }
  if(opts.ignoreKeys.length) await extIgnoreSave();
  await deleteItemsWithUndo(ids, opts);
  if(failed.length) alert(`Couldn't delete ${failed.length === 1 ? 'this file' : failed.length + ' files'} from the folder:\n${failed.slice(0, 3).map(m => m.extPath).join('\n')}\n\nThe item${failed.length === 1 ? ' was' : 's were'} removed from the shelf, and the file${failed.length === 1 ? ' is' : 's are'} left alone (it will not be added again unless it is edited).`);
  return true;
}
function toggleExtRemoveOnDelete(){
  if(!prefs.extRemoveOnDelete && !confirm('Turn this on?\n\nWhen you delete a file in the notes folder, its item is removed from the shelf the next time the folder syncs (you get a few seconds to Undo). Off by default: today the item stays on the shelf as an ordinary item.')) return;
  setPref('extRemoveOnDelete', !prefs.extRemoveOnDelete);
}
async function extForgetRemoved(){
  const n = Object.keys(extIgnMap()).length; if(!n) return;
  if(!confirm(`Bring back ${n} file${n === 1 ? '' : 's'} you removed from the shelf?\n\nThey are still in the notes folder; the next sync adds them to the shelf again.`)) return;
  prefs.extIgnored = {}; await extIgnoreSave();
  await extSync(true);
}

// ---- Clipboard auto-clear (v1.78.0) ----
// After a Copy button puts text on the clipboard, it is cleared ~30 s later, but only if it still holds that same
// text (so something copied elsewhere in the meantime is never wiped) and only while the app is in the foreground.
// If the browser will not let the app read the clipboard, nothing is cleared. Clipboard history tools (Windows
// Win+V, phone keyboards) are outside the page's reach.
let clipClearTimer = null, clipLast = null;
function clipClearOn(){ return prefs.clipClear !== false; }
function clipScheduleClear(text){
  if(clipClearTimer){ clearTimeout(clipClearTimer); clipClearTimer = null; }
  clipLast = null;
  if(!clipClearOn() || !text) return;
  clipLast = { text, at: Date.now() };
  clipClearTimer = setTimeout(clipTryClear, 30000);
}
async function clipTryClear(){
  clipClearTimer = null;
  const c = clipLast; if(!c) return;
  if(!clipClearOn() || Date.now() - c.at > 10 * 60 * 1000){ clipLast = null; return; }
  if(!document.hasFocus()) return;                    // tried again when the window gets focus back
  clipLast = null;
  try{
    const cur = await navigator.clipboard.readText();
    if(cur === c.text) await navigator.clipboard.writeText('');
  }catch(e){ /* not allowed here: leave the clipboard alone */ }
}
window.addEventListener('focus', ()=>{ if(clipLast && !clipClearTimer) clipClearTimer = setTimeout(clipTryClear, 200); });
function toggleClipClear(){ setPref('clipClear', !clipClearOn()); }
// v1.78.1: locking the shelf also clears what the app's Copy button put on the clipboard, if it is still there.
// Best effort and bounded by lockNow: a browser that will not let the page read the clipboard (for example when the
// app is in the background during an auto-lock) leaves it alone.
async function clipClearForLock(){
  const c = clipLast; if(!c || !clipClearOn()) return;
  if(clipClearTimer){ clearTimeout(clipClearTimer); clipClearTimer = null; }
  clipLast = null;
  try{
    const cur = await navigator.clipboard.readText();
    if(cur === c.text) await navigator.clipboard.writeText('');
  }catch(e){ /* not allowed here: leave the clipboard alone */ }
}

async function extIsGone(path, rootId){
  try{ await (await extFileHandle(path, false, rootId)).getFile(); return false; }
  catch(e){ return !!e && (e.name === 'NotFoundError' || e.name === 'TypeMismatchError'); }
}
// One folder (v1.77.0: the body of the old extSync). Only items that belong to this folder are looked at.
async function extSyncRoot(root, interactive){
  const n = { added:0, updated:0, moved:0, adopted:0, unlinked:0, removed:0 }, addedNames = [];
  let lastSay = 0;
  const say = txt => { if(interactive && Date.now() - lastSay > 150){ lastSay = Date.now(); extSay(txt + '\nTap this message to stop.'); } };
  const step = (what, i, of, path) => { if(extCancel) throw Object.assign(new Error('Sync stopped.'), { extCancelled: true }); extSetStage(what + ' ' + (path || '')); say(`${what} \u201c${root.name}\u201d: ${i}/${of}\u2026`); };
  const rootTag = root.id === 'main' ? null : root.id, tagFld = rootTag ? { extRoot: rootTag } : {};
  let total = 0;
  try{
    const allFiles = []; await extWalk(root.handle, '', allFiles, { dirs: 0, skip: extSkipSet(), tick: (d, f) => say(`Scanning \u201c${root.name}\u201d\u2026 ${d} folders, ${f} notes / PDFs found.`) });
    const files = allFiles.filter(f=>!/\.pdf$/i.test(f.path)), pdfFiles = allFiles.filter(f=>/\.pdf$/i.test(f.path));
    total = files.length;
    const all = await getAll();
    const byPath = new Map(all.filter(m=>m.extPath && extRootIdOf(m) === root.id).map(m=>[m.extPath, m]));
    const onDisk = new Set(allFiles.map(f=>f.path));
    if(allFiles.length) extIgnPrune(root.id, onDisk);   // v1.78.0: an empty listing never clears the ignore list
    const fresh = [];
    let fi = 0;
    for(const f of files){
      step('Reading', fi++, files.length, f.path);
      const file = await f.handle.getFile(); const cur = byPath.get(f.path);
      if(cur){
        if(cur.extMtime !== file.lastModified){
          await putContentOnlyRaw(cur.id, await file.text());
          await putMetaOnly(cur.id, { extMtime: file.lastModified, updatedAt: Date.now() }); n.updated++;
        }
      } else if(!extIgnored(root.id, f.path, file.lastModified)) fresh.push({ path:f.path, file, text: await file.text() });
    }
    // Linked items whose path is no longer in the folder listing.
    const orphanMetas = all.filter(m=>m.extPath && extRootIdOf(m) === root.id && !onDisk.has(m.extPath));
    const orphans = [];
    if(fresh.length){ // their text is only needed to pair renames with new files
      for(const m of orphanMetas){
        if(m.type !== 'markdown') continue;   // PDFs are matched by size / name below, never by text
        const rec = await getOneRaw(m.id); if(!rec) continue;
        orphans.push({ meta:m, id:m.id, path:m.extPath, content: await decryptContent(rec, 'markdown') });
      }
    }
    const pairs = extPairMoves(orphans, fresh);
    const claimed = new Set();
    const left = fresh.filter(f=>!pairs.has(f.path));
    const cands = [];
    if(left.length){ // decrypt ordinary notes only when a new file needs a match
      for(const m of all){
        if(m.extPath || m.type !== 'markdown') continue;
        const rec = await getOneRaw(m.id); if(!rec) continue;
        cands.push({ id:m.id, title:m.title, content: await decryptContent(rec, 'markdown') });
      }
    }
    const adoptPairs = extPairAdopt(cands, left);
    let ai = 0;
    for(const f of fresh){
      step('Adding', ai++, fresh.length, f.path);
      const o = pairs.get(f.path);
      if(o){                                   // renamed or moved
        const m = o.meta, upd = { extPath:f.path, extMtime:f.file.lastModified };
        if(m.category === extCatOf(root, o.path)) upd.category = extCatOf(root, f.path);
        if(m.title === extTitleOf(o.path)) upd.title = extTitleOf(f.path);
        await putMetaOnly(m.id, upd); claimed.add(m.id); n.moved++;
        continue;
      }
      const hit = adoptPairs.get(f.path);
      if(hit){                                 // same note already on the shelf, unlinked
        await putMetaOnly(hit.id, { extPath:f.path, extMtime:f.file.lastModified, ...(rootTag ? { extRoot: rootTag } : {}) });
        n.adopted++;
        continue;
      }
      const title = extTitleOf(f.path);
      await put({
        id: Date.now()+'-'+Math.random().toString(36).slice(2),
        title, category: extCatOf(root, f.path), type:'markdown', mime:'text/markdown',
        content: f.text, addedAt: f.file.lastModified, updatedAt: f.file.lastModified, progress: null,
        extPath: f.path, extMtime: f.file.lastModified, ...tagFld
      }); n.added++; addedNames.push(f.path);
    }
    // ---- PDFs in the folder (v1.74.0): shown on the shelf, refreshed when the file changes, never matched by text ----
    const pdfFresh = [];
    let pi = 0;
    for(const f of pdfFiles){
      step('Checking PDF', pi++, pdfFiles.length, f.path);
      const file = await f.handle.getFile(), cur = byPath.get(f.path);
      if(cur){
        if(cur.type === 'pdf' && cur.extMtime !== file.lastModified){
          await putContentOnlyRawBytes(cur.id, await file.arrayBuffer());
          await putMetaOnly(cur.id, { extMtime: file.lastModified, extSize: file.size, updatedAt: Date.now() }); n.updated++;
        }
      } else if(!extIgnored(root.id, f.path, file.lastModified)) pdfFresh.push({ path: f.path, file });
    }
    const pdfOrphans = orphanMetas.filter(m=>m.type === 'pdf'), pdfUsed = new Set();
    const baseOf = p=>p.split('/').pop().toLowerCase();
    let pj = 0;
    for(const f of pdfFresh){
      step('Adding PDF', pj++, pdfFresh.length, f.path);
      const sz = f.file.size;
      const hit = pdfOrphans.find(o=>!pdfUsed.has(o) && o.extSize === sz && baseOf(o.extPath) === baseOf(f.path))
               || pdfOrphans.find(o=>!pdfUsed.has(o) && o.extSize === sz && o.extMtime === f.file.lastModified);
      if(hit){                                  // renamed or moved
        pdfUsed.add(hit);
        const upd = { extPath: f.path, extMtime: f.file.lastModified, extSize: sz };
        if(hit.category === extCatOf(root, hit.extPath)) upd.category = extCatOf(root, f.path);
        if(hit.title === extTitleOf(hit.extPath)) upd.title = extTitleOf(f.path);
        await putMetaOnly(hit.id, upd); claimed.add(hit.id); n.moved++;
        continue;
      }
      await put({
        id: Date.now()+'-'+Math.random().toString(36).slice(2),
        title: extTitleOf(f.path), category: extCatOf(root, f.path), type:'pdf', mime:'application/pdf',
        content: f.file, addedAt: f.file.lastModified, updatedAt: f.file.lastModified, progress: null,
        extPath: f.path, extMtime: f.file.lastModified, extSize: sz, ...tagFld
      }); n.added++; addedNames.push(f.path);
    }
    // Still missing and confirmed gone: keep the note, drop the link.
    const goneMetas = [];
    for(const m of orphanMetas){
      if(claimed.has(m.id)) continue;
      if(!(await extIsGone(m.extPath, root.id))) continue;
      goneMetas.push(m);
    }
    // v1.78.0 (optional setting, off by default): a file deleted in the folder also removes its item. Never when the
    // listing came back empty; a big batch (more than 3 and over half of this folder's linked items) is only removed
    // after the person confirms, and a background sync never removes such a batch on its own.
    let removeIds = [];
    if(prefs.extRemoveOnDelete && goneMetas.length && allFiles.length > 0){
      let okRemove = true;
      if(goneMetas.length > 3 && goneMetas.length * 2 > byPath.size){
        okRemove = !!interactive && confirm(`${goneMetas.length} files that were linked to your shelf are gone from the notes folder \u201c${root.name}\u201d.\n\nOK = also remove those ${goneMetas.length} items from the shelf (Undo is offered for a few seconds)\nCancel = keep them as ordinary items`);
      }
      if(okRemove) removeIds = goneMetas.filter(m => m.id !== curId).map(m => m.id);   // an item that is open is only unlinked
    }
    for(const m of goneMetas){
      if(removeIds.includes(m.id)) continue;
      await putMetaOnly(m.id, { extPath:null, extMtime:null, ...(rootTag ? { extRoot:null } : {}) }); n.unlinked++;
    }
    if(removeIds.length){
      await deleteItemsWithUndo(removeIds, { unlinkOnUndo: removeIds,
        msg: removeIds.length === 1 ? 'Removed from your shelf: its file was deleted in the folder' : `Removed ${removeIds.length} items from your shelf: their files were deleted in the folder` });
      n.removed = removeIds.length;
    }
    if(extIgnDirty){ extIgnDirty = false; await extIgnoreSave(); }
    if(n.added || n.updated || n.moved || n.adopted || n.unlinked || n.removed) await render();
    if(interactive){
      const extra = [];
      if(n.moved) extra.push(`${n.moved} renamed/moved`);
      if(n.adopted) extra.push(`${n.adopted} matched to existing notes`);
      if(n.unlinked) extra.push(`${n.unlinked} unlinked (file no longer on disk, item kept)`);
      if(n.removed) extra.push(`${n.removed} removed (file deleted in the folder)`);
      return `Notes folder \"${root.name}\": ${n.added} added, ${n.updated} updated${extra.length ? ', '+extra.join(', ') : ''}, ${total} notes and ${pdfFiles.length} PDFs in total.${addedNames.length ? '\n\nAdded: ' + addedNames.slice(0, 6).join(', ') + (addedNames.length > 6 ? ', \u2026' : '') : ''}`;
    }
  }catch(e){ if(e && e.extCancelled){ if(interactive) return `Notes folder \u201c${root.name}\u201d: sync stopped. Whatever was already read was kept; nothing else was added.`; return; } if(interactive) return `Notes folder \"${root.name}\": sync failed: ${e.message}`; }
  return null;
}
// All linked folders, one after the other. Permission is asked for every folder first, while the tap that started
// the sync is still fresh (a browser may refuse a later prompt); a folder that is not allowed is skipped, not unlinked.
// v1.88.2: progress and the result are also shown in a small banner, not only in a dialog. A browser can silently
// suppress repeated alert() boxes ("prevent this page from creating more dialogs"), which made a manual sync look as
// if nothing had happened. A permission request that nobody answers no longer waits for ever either.
let extSayEl = null, extSayTimer = 0, EXT_PERM_WAIT_MS = 25000, EXT_QUERY_WAIT_MS = 8000, EXT_STALL_MS = 5000;
let extAbortFn = null, extStage = '', extStageAt = 0, extStartAt = 0;
function extSetStage(t){ extStage = t; extStageAt = Date.now(); }
function extSay(msg, ms){
  if(!extSayEl){
    extSayEl = document.createElement('div'); extSayEl.setAttribute('role', 'status');
    Object.assign(extSayEl.style, { position:'fixed', left:'50%', bottom:'60px', transform:'translateX(-50%)', maxWidth:'88vw', background:'#222', color:'#fff', padding:'10px 16px', borderRadius:'10px', zIndex:'9999', fontSize:'14px', lineHeight:'1.4', whiteSpace:'pre-wrap', boxShadow:'0 4px 18px rgba(0,0,0,.35)', cursor:'pointer' });
    extSayEl.addEventListener('click', () => { if(extAbortFn){ extCancel = true; extAbortFn(); extSay('Stopping\u2026'); } else extSayHide(); });
    document.body.appendChild(extSayEl);
  }
  clearTimeout(extSayTimer); extSayEl.textContent = msg; extSayEl.style.display = 'block';
  if(ms) extSayTimer = setTimeout(() => { if(extSayEl) extSayEl.style.display = 'none'; }, ms);
}
function extSayHide(){ clearTimeout(extSayTimer); if(extSayEl) extSayEl.style.display = 'none'; }
function extAlert(msg){
  const t0 = performance.now();
  alert(msg);
  if(performance.now() - t0 < 100) extSay(msg, 20000);   // it came back at once: the browser did not show the box
}
async function extSync(interactive){
  if(!cryptoKey){ if(interactive) extAlert('The shelf is locked. Unlock it first.'); return; }
  // v1.88.1: a manual sync must always say something. Before, a click while a background sync was still running (or had
  // never come back) did nothing at all, and a sync stuck for good blocked every later one until the app was reloaded.
  if(extSyncing){
    if(Date.now() - extSyncStart > 90000) extSyncing = false;
    else { if(interactive) extAlert('A notes-folder sync is already running. Wait a moment, then try again.'); return; }
  }
  const roots = extAllRoots();
  if(!roots.length){ if(interactive) extAlert('No notes folder is linked yet. Use "Change notes folder\u2026" (Ctrl+K) to pick one.'); return; }
  const ready = [], msgs = [];
  // v1.88.4: every step that waits on the browser / the disk can be given up on: tapping the banner stops the sync at ANY
  // point (even inside a call that never returns), and when a step stalls the banner names it ("listing Ai APP/").
  let watchdog = 0, stopped = false, repick = false;
  const aborted = new Promise(r => { extAbortFn = () => { stopped = true; r('aborted'); }; });
  const guard = p => Promise.race([p, aborted]);
  extCancel = false; extStartAt = Date.now(); extSetStage('starting');
  if(interactive){
    extSay('Syncing notes folder\u2026\nTap this message to stop.');
    watchdog = setInterval(() => { if(Date.now() - extStageAt > EXT_STALL_MS) extSay(`Still on: ${extStage} (${Math.round((Date.now() - extStartAt) / 1000)} s)\nIf the browser is asking to allow access to the folder, answer it at the top of the window.\nTap this message to stop.`); }, Math.max(50, EXT_STALL_MS / 2));
  }
  try{
    for(const root of roots){
      if(stopped) break;
      let st = '?';
      extSetStage(`checking access to \u201c${root.name}\u201d`);
      try{ st = await guard(Promise.race([root.handle.queryPermission({ mode:'readwrite' }), new Promise(r => setTimeout(() => r('no answer'), EXT_QUERY_WAIT_MS))])); }
      catch(e){ st = 'error: ' + ((e && e.message) || e); }
      if(st === 'aborted') break;
      if(st === 'no answer'){   // v1.88.5: the saved folder link no longer gets any answer from the browser (stale handle, drive asleep): asking again would only wait
        if(interactive){
          msgs.push(`Notes folder \u201c${root.name}\u201d: the browser is not answering for this folder, so the saved link to it has probably gone stale (a drive that was unplugged or asleep, or a revoked permission).`);
          if(root.id === 'main') repick = true;
        }
        continue;
      }
      if(interactive) extSay(`Notes folder \u201c${root.name}\u201d: access is "${st}"\u2026\nTap this message to stop.`);
      extSetStage(`asking for access to \u201c${root.name}\u201d (${st})`);
      let ok = false;
      try{
        ok = await guard(Promise.race([extPerm(interactive, root.handle), new Promise(r => setTimeout(() => r('timeout'), EXT_PERM_WAIT_MS))]));
      }catch(e){
        if(interactive) msgs.push(`Notes folder \u201c${root.name}\u201d: the permission check failed (${(e && e.message) || e}). Use "Change notes folder\u2026" to pick it again.`);
        continue;
      }
      if(ok === 'aborted') break;
      if(ok === 'timeout'){
        if(interactive) msgs.push(`Notes folder \u201c${root.name}\u201d: no answer to the permission request after ${Math.round(EXT_PERM_WAIT_MS / 1000)} seconds, skipped. Run Sync again and answer the prompt at the top of the window.`);
        continue;
      }
      if(ok === true) ready.push(root);
      else if(interactive) msgs.push(`Notes folder \u201c${root.name}\u201d: permission was not granted (it is "${st}"), skipped. Run Sync again to allow it.`);
    }
    if(ready.length && !stopped){
      extSyncing = true; extSyncStart = Date.now();
      try{
        for(const root of ready){
          if(stopped) break;
          if(interactive) extSay(`Reading \u201c${root.name}\u201d\u2026\nTap this message to stop.`);
          const m = await guard(extSyncRoot(root, interactive));
          if(m === 'aborted') break;
          if(m) msgs.push(m);
        }
      } finally { extSyncing = false; }
    }
    if(stopped && interactive) msgs.push(`Sync stopped at: ${extStage}. Whatever was already read was kept.`);
  } finally { clearInterval(watchdog); extAbortFn = null; extCancel = stopped; if(interactive) extSayHide(); }
  if(interactive && msgs.length){
    if(repick){   // offer to pick the folder again right here: that makes a fresh link (the confirm click is the user gesture the picker needs)
      const text = msgs.join('\n\n'), t0 = performance.now();
      const yes = confirm(text + '\n\nPick the notes folder again now? (Items already on your shelf stay linked.)');
      if(yes) await extPickFolder();
      else if(performance.now() - t0 < 100) extSay(text + '\n\nUse Ctrl+K \u2192 "Change notes folder\u2026" to pick it again.', 25000);   // a suppressed box answers "no" at once
    } else extAlert(msgs.join('\n\n'));
  }
}
// ============================================================================
// v1.85.0 — Handwriting notebook ("sketch" items): ink with an S Pen / stylus.
//
// An item of type 'sketch' stores a small JSON document (inside the normal
// encrypted content blob, so backup / import / export treat it like any other
// file): { v:1, pw, ph, bg, pages:[ { s:[ stroke, ... ] } ] } where a stroke is
// { k:'pen'|'mk'|'hl', c:'#rrggbb', w:width, p:[[x,y,pressure], ...] } in
// page units (pw x ph, tall A4 = 1000 x 1414, wide = 1414 x 1000). Strokes are
// vectors, so zooming never blurs them and the eraser removes whole strokes.
//
// Input rules (Pointer Events):
//   - pen (S Pen)  : always draws; pressure sets the width of the pen tool; the
//                    pen's side button (or the eraser end) erases while held.
//   - touch        : scrolls (1 finger) / pans + pinch-zooms (2 fingers); it never
//                    draws, so a resting palm cannot leave marks. Touches are also
//                    ignored while the pen is near the screen and for big contact
//                    areas. "Finger draws" turns finger drawing on for devices
//                    without a pen (two fingers then pan / zoom).
//   - mouse        : left button draws, right button erases.
// ============================================================================
const SK_COLORS = ['#111111','#5a5a5a','#d6453d','#e07b2a','#2f9e55','#1f6fd6','#7a4fc2','#d65a9b','#8a5a2b'];
const SK_HL_COLORS = ['#ffe14d','#9bf06b','#6fd8ff','#ff9ecb','#ffb066','#c8a7ff'];
const SK_TOOLS = {
  pen:{ label:'Pen', min:0.5, max:12, step:0.5 },
  mk:{ label:'Marker', min:2, max:30, step:0.5 },
  hl:{ label:'Highlighter', min:8, max:60, step:1 },
  tx:{ label:'Text', min:14, max:160, step:2 },
  im:{ label:'Image', min:1, max:1, step:1 },
  pl:{ label:'Place', min:1, max:1, step:1 },
  er:{ label:'Eraser', min:6, max:80, step:1 }
};
const SK_BGS = { plain:'Plain', grid:'Grid', lined:'Lined', dot:'Dots' };
const SK_MAX_PAGES = 300, SK_MAX_POINTS = 3000000, SK_MAX_PIXELS = 16e6, SK_ZMIN = 0.5, SK_ZMAX = 3;
const SK_HEX_RE = /^#[0-9a-fA-F]{6}$/;
let sk = null;      // the open handwriting notebook, or null
let skGlobalsOn = false;

function skNewDocBlob(wide){
  const doc = { v:1, pw: wide ? 1414 : 1000, ph: wide ? 1000 : 1414, bg:'grid', imgs:{}, pages:[{ s:[], t:[], i:[], c:[], d:'', p:'' }] };
  return new Blob([JSON.stringify(doc)], { type:'application/json' });
}
// A backup is untrusted input: only well-formed numbers, colours and sizes get through, and the amount is capped.
function skCleanDoc(raw){
  const d = { v:1, pw:1000, ph:1414, bg:'grid', imgs:{}, pages:[] };
  if(raw && typeof raw === 'object'){
    if(raw.pw === 1414 && raw.ph === 1000){ d.pw = 1414; d.ph = 1000; }
    if(typeof raw.bg === 'string' && Object.prototype.hasOwnProperty.call(SK_BGS, raw.bg)) d.bg = raw.bg;
    if(raw.imgs && typeof raw.imgs === 'object' && !Array.isArray(raw.imgs)){   // only real JPEG / PNG / WebP data, never SVG or anything with script
      let n = 0;
      for(const id of Object.keys(raw.imgs)){
        const u = raw.imgs[id];
        if(n >= 200) break;
        if(!/^[a-z0-9]{6,40}$/i.test(id) || typeof u !== 'string' || u.length > 12e6 || !SK_IMG_RE.test(u)) continue;
        d.imgs[id] = u; n++;
      }
    }
    const pages = Array.isArray(raw.pages) ? raw.pages.slice(0, SK_MAX_PAGES) : [];
    let budget = SK_MAX_POINTS;
    const cl = (v, lo, hi) => Math.min(hi, Math.max(lo, v));
    for(const pg of pages){
      const strokes = [];
      const src = pg && Array.isArray(pg.s) ? pg.s : [];
      for(const st of src){
        if(!st || !Array.isArray(st.p) || budget <= 0) continue;
        const k = (st.k === 'mk' || st.k === 'hl') ? st.k : 'pen';
        const c = (typeof st.c === 'string' && SK_HEX_RE.test(st.c)) ? st.c : '#111111';
        const w = Number.isFinite(st.w) ? cl(st.w, 0.3, 200) : 2.5;
        const p = [];
        for(const q of st.p){
          if(budget <= 0) break;
          if(!Array.isArray(q) || !Number.isFinite(q[0]) || !Number.isFinite(q[1])) continue;
          p.push([cl(q[0], -100, d.pw + 100), cl(q[1], -100, d.ph + 100), Number.isFinite(q[2]) ? cl(q[2], 0, 1) : 0.5]);
          budget--;
        }
        if(p.length) strokes.push({ k, c, w, p });
      }
      const texts = [], srcT = pg && Array.isArray(pg.t) ? pg.t.slice(0, 2000) : [];
      for(const tx of srcT){
        if(!tx || typeof tx.t !== 'string' || !tx.t.trim() || !Number.isFinite(tx.x) || !Number.isFinite(tx.y)) continue;
        texts.push({ x: cl(tx.x, -100, d.pw + 100), y: cl(tx.y, -100, d.ph + 100), c: (typeof tx.c === 'string' && SK_HEX_RE.test(tx.c)) ? tx.c : '#111111', f: Number.isFinite(tx.f) ? cl(tx.f, 8, 400) : 36, t: tx.t.slice(0, 5000), ...((tx.e === 1 || tx.e === true) ? { e: 1 } : {}) });
      }
      const pics = [], srcI = pg && Array.isArray(pg.i) ? pg.i.slice(0, 100) : [];
      for(const m of srcI){
        if(!m || typeof m.id !== 'string' || !Object.prototype.hasOwnProperty.call(d.imgs, m.id)) continue;
        if(![m.x, m.y, m.w, m.h].every(Number.isFinite)) continue;
        pics.push({ id: m.id, x: cl(m.x, -2000, d.pw * 3), y: cl(m.y, -2000, d.ph * 3), w: cl(m.w, 10, d.pw * 3), h: cl(m.h, 10, d.pw * 3), ...((typeof m.cap === 'string' && m.cap.trim()) ? { cap: m.cap.slice(0, 200) } : {}) });
      }
      const cards = [], srcC = pg && Array.isArray(pg.c) ? pg.c.slice(0, 300) : [];
      for(const c of srcC){
        if(!c || !Number.isFinite(c.x) || !Number.isFinite(c.y)) continue;
        const n = typeof c.n === 'string' ? c.n.slice(0, 120) : '', a = typeof c.a === 'string' ? c.a.slice(0, 300) : '', m = typeof c.m === 'string' ? c.m.slice(0, 300) : '';
        const u = (typeof c.u === 'string' && /^https:\/\/[^\s]{4,480}$/i.test(c.u)) ? c.u : '';   // only https links
        if(!n.trim() && !a.trim() && !u) continue;
        cards.push({ x: cl(c.x, -100, d.pw + 100), y: cl(c.y, -100, d.ph + 100), k: Object.prototype.hasOwnProperty.call(SK_KINDS, c.k) ? c.k : 'other', n, a, m, ...(u ? { u } : {}) });
      }
      const label = (pg && typeof pg.d === 'string') ? pg.d.slice(0, 60) : '';
      const tpl = (pg && typeof pg.p === 'string' && Object.prototype.hasOwnProperty.call(SK_TPLS, pg.p)) ? pg.p : '';
      d.pages.push({ s: strokes, t: texts, i: pics, c: cards, d: label, p: tpl });
    }
  }
  if(!d.pages.length) d.pages.push({ s: [], t: [], i: [], c: [], d: '', p: '' });
  return d;
}

// ---- drawing ----
function skWidths(st){   // per-point widths: the pen follows pressure (smoothed), the other tools are constant
  const n = st.p.length, out = new Array(n);
  if(st.k !== 'pen'){ out.fill(st.w); return out; }
  let prev = 0;
  for(let i = 0; i < n; i++){
    const raw = st.w * (0.35 + 1.3 * st.p[i][2]);
    prev = i ? prev * 0.65 + raw * 0.35 : raw;
    out[i] = prev;
  }
  return out;
}
function skDrawStroke(ctx, st, s){   // s = canvas pixels per page unit
  const p = st.p, n = p.length;
  if(!n) return;
  ctx.save();
  ctx.lineCap = 'round'; ctx.lineJoin = 'round';
  ctx.strokeStyle = st.c; ctx.fillStyle = st.c;
  ctx.globalAlpha = st.k === 'hl' ? 0.35 : 1;
  const W = skWidths(st);
  if(n === 1){
    ctx.beginPath(); ctx.arc(p[0][0] * s, p[0][1] * s, Math.max(0.5, W[0] * s / 2), 0, Math.PI * 2); ctx.fill();
  } else if(st.k !== 'pen'){
    ctx.lineWidth = st.w * s;
    ctx.beginPath(); ctx.moveTo(p[0][0] * s, p[0][1] * s);
    for(let i = 1; i < n - 1; i++) ctx.quadraticCurveTo(p[i][0] * s, p[i][1] * s, (p[i][0] + p[i+1][0]) * s / 2, (p[i][1] + p[i+1][1]) * s / 2);
    ctx.lineTo(p[n-1][0] * s, p[n-1][1] * s);
    ctx.stroke();
  } else {
    let ax = p[0][0] * s, ay = p[0][1] * s;
    for(let i = 1; i < n; i++){
      const last = i === n - 1;
      const bx = last ? p[i][0] * s : (p[i][0] + p[i+1][0]) * s / 2, by = last ? p[i][1] * s : (p[i][1] + p[i+1][1]) * s / 2;
      ctx.lineWidth = Math.max(0.4, (W[i-1] + W[i]) / 2 * s);
      ctx.beginPath(); ctx.moveTo(ax, ay);
      if(last) ctx.lineTo(bx, by); else ctx.quadraticCurveTo(p[i][0] * s, p[i][1] * s, bx, by);
      ctx.stroke();
      ax = bx; ay = by;
    }
  }
  ctx.restore();
}
function skPaintBg(ctx, doc, s){
  const bg = doc.bg;
  if(bg === 'plain') return;
  ctx.save();
  ctx.strokeStyle = 'rgba(60,90,140,0.22)'; ctx.fillStyle = 'rgba(60,90,140,0.35)';
  ctx.lineWidth = Math.max(0.8, s * 0.8);
  const W = doc.pw * s, H = doc.ph * s, step = 40 * s;
  ctx.beginPath();
  if(bg === 'grid'){
    for(let x = step; x < W; x += step){ ctx.moveTo(x, 0); ctx.lineTo(x, H); }
    for(let y = step; y < H; y += step){ ctx.moveTo(0, y); ctx.lineTo(W, y); }
    ctx.stroke();
  } else if(bg === 'lined'){
    for(let y = step * 2; y < H; y += step){ ctx.moveTo(0, y); ctx.lineTo(W, y); }
    ctx.stroke();
    ctx.strokeStyle = 'rgba(214,69,61,0.35)'; ctx.beginPath(); ctx.moveTo(110 * s, 0); ctx.lineTo(110 * s, H); ctx.stroke();
  } else if(bg === 'dot'){
    const r = Math.max(1, s * 1.3);
    for(let x = step; x < W; x += step) for(let y = step; y < H; y += step){ ctx.beginPath(); ctx.arc(x, y, r, 0, Math.PI * 2); ctx.fill(); }
  }
  ctx.restore();
}
function skPaintPage(ctx, doc, pi, s, hide, sel){
  ctx.setTransform(1, 0, 0, 1, 0, 0);
  ctx.fillStyle = '#ffffff'; ctx.fillRect(0, 0, doc.pw * s + 1, doc.ph * s + 1);
  const pg = doc.pages[pi];
  if(pg.p) skPaintTpl(ctx, doc, pg.p, s); else skPaintBg(ctx, doc, s);
  skDrawLabel(ctx, doc, pg, s);
  skDrawImgs(ctx, doc, pi, s);
  for(const st of pg.s) skDrawStroke(ctx, st, s);
  for(const tx of pg.t) if(tx !== hide) skDrawText(ctx, tx, s);
  for(const c of pg.c) skDrawCard(ctx, c, s);
  if(sel) skDrawSel(ctx, sel, s);
}
function skRenderToCanvas(doc, pi, widthPx){
  const s = widthPx / doc.pw, cv = document.createElement('canvas');
  cv.width = Math.max(1, Math.round(widthPx)); cv.height = Math.max(1, Math.round(doc.ph * s));
  skPaintPage(cv.getContext('2d'), doc, pi, s);
  return cv;
}
function skThumb(doc){
  try{
    const w = THUMB_W, s = w / doc.pw, cv = document.createElement('canvas');
    cv.width = w; cv.height = Math.max(1, Math.round(Math.min(doc.ph * s, w * 4 / 3)));
    const ctx = cv.getContext('2d'); if(!ctx) return '';
    skPaintPage(ctx, doc, 0, s);
    const url = cv.toDataURL('image/jpeg', 0.8); cv.width = cv.height = 0;
    return url.startsWith('data:image/') ? url : '';
  }catch(e){ return ''; }
}
async function skThumbFromBlob(blob){
  let raw = null;
  try{ raw = JSON.parse(await blob.text()); }catch(e){ return ''; }
  const doc = skCleanDoc(raw);
  try{ await skPreloadPage(doc, 0); }catch(e){}
  const url = skThumb(doc);
  skForget(doc);
  return url;
}

// ---- eraser geometry ----
const skBoxes = new WeakMap();
function skBBox(st){
  let b = skBoxes.get(st);
  if(!b){
    b = [Infinity, Infinity, -Infinity, -Infinity];
    for(const q of st.p){ if(q[0] < b[0]) b[0] = q[0]; if(q[1] < b[1]) b[1] = q[1]; if(q[0] > b[2]) b[2] = q[0]; if(q[1] > b[3]) b[3] = q[1]; }
    skBoxes.set(st, b);
  }
  return b;
}
function skHit(st, x, y, r){
  const b = skBBox(st), m = r + st.w / 2;
  if(x < b[0] - m || x > b[2] + m || y < b[1] - m || y > b[3] + m) return false;
  const p = st.p, m2 = m * m;
  if(p.length === 1){ const dx = p[0][0] - x, dy = p[0][1] - y; return dx * dx + dy * dy <= m2; }
  for(let i = 1; i < p.length; i++){
    const ax = p[i-1][0], ay = p[i-1][1], vx = p[i][0] - ax, vy = p[i][1] - ay, L = vx * vx + vy * vy;
    let t = L ? ((x - ax) * vx + (y - ay) * vy) / L : 0; t = t < 0 ? 0 : t > 1 ? 1 : t;
    const dx = ax + vx * t - x, dy = ay + vy * t - y;
    if(dx * dx + dy * dy <= m2) return true;
  }
  return false;
}

// ---- settings (colour, size, tool per device, kept in the encrypted app prefs) ----
function skCfgLoad(){
  const c = (prefs.skCfg && typeof prefs.skCfg === 'object') ? prefs.skCfg : {};
  const hex = (v, d) => (typeof v === 'string' && SK_HEX_RE.test(v)) ? v : d;
  const num = (v, t, d) => Number.isFinite(v) ? Math.min(SK_TOOLS[t].max, Math.max(SK_TOOLS[t].min, v)) : d;
  const cw = c.widths || {}, cc = c.colors || {};
  return {
    tool: ['pen','mk','hl','tx','er'].includes(c.tool) ? c.tool : 'pen',
    stamp: ['off','date','gps'].includes(c.stamp) ? c.stamp : 'off',
    colors: { pen: hex(cc.pen, '#111111'), mk: hex(cc.mk, '#d6453d'), hl: hex(cc.hl, '#ffe14d'), tx: hex(cc.tx, '#111111') },
    widths: { pen: num(cw.pen, 'pen', 2.5), mk: num(cw.mk, 'mk', 9), hl: num(cw.hl, 'hl', 26), tx: num(cw.tx, 'tx', 36), er: num(cw.er, 'er', 18) },
    finger: c.finger === true,
    recent: Array.isArray(c.recent) ? c.recent.filter(v => typeof v === 'string' && SK_HEX_RE.test(v)).slice(0, 8) : []
  };
}
let skCfgTimer = 0;
function skCfgSave(){
  if(!sk) return;
  clearTimeout(skCfgTimer);
  skCfgTimer = setTimeout(() => {
    if(!sk) return;
    prefs.skCfg = { tool: sk.tool, colors: { ...sk.colors }, widths: { ...sk.widths }, finger: sk.finger, stamp: sk.stamp, recent: sk.recent.slice(0, 8) };
    try{ putPrefs(prefs).catch(() => {}); }catch(e){}
  }, 700);
}

// ---- open / close ----
async function skOpen(id, it, c){
  let raw = null;
  try{ raw = JSON.parse(await it.content.text()); }catch(e){ raw = null; }
  const cfg = skCfgLoad();
  sk = {
    id, title: it.title, doc: skCleanDoc(raw), undo: [], redo: [],
    tool: cfg.tool, colors: cfg.colors, widths: cfg.widths, finger: cfg.finger, recent: cfg.recent, stamp: cfg.stamp, stSize: 100,
    zoom: 1, k0: 1, dirty: false, saveTimer: 0, saving: null, pageEls: [], io: null, cur: null,
    edit: null, selImg: null, selPi: -1, touches: new Map(), pan: null, g: null, lastPen: -1e9, curPage: 0, rerender: 0, fling: 0, raf: 0, scroller: null, ring: null
  };
  c.className = 'sk-mode';
  c.innerHTML = '<div class="sk-bar" id="skBar"></div><div class="sk-scroll" id="skScroll"><div class="sk-pages" id="skPages"></div></div><div class="sk-ring" id="skRing"></div><input type="file" id="skFileCam" accept="image/*" capture="environment" hidden data-on-change="skImgFiles" data-args-change=\'["$el"]\'><input type="file" id="skFilePick" accept="image/*" multiple hidden data-on-change="skImgFiles" data-args-change=\'["$el"]\'>';
  sk.scroller = document.getElementById('skScroll');
  sk.ring = document.getElementById('skRing');
  sk.pagesEl = document.getElementById('skPages');
  skRefreshBar();
  document.getElementById('skBar').addEventListener('mousedown', e => { if(sk && sk.edit && e.target.closest && e.target.closest('button')) e.preventDefault(); });
  skAttach(sk.scroller);
  skGlobals();
  skBuildPages();
}
function skGlobals(){
  if(skGlobalsOn) return;
  skGlobalsOn = true;
  window.addEventListener('resize', () => { if(sk){ skLayout(); skScheduleRerender(); } });
  document.addEventListener('visibilitychange', () => { if(document.hidden && sk) skFlushNow(); });
  window.addEventListener('pagehide', () => { if(sk) skFlushNow(); });
  document.addEventListener('keydown', e => {
    if(!sk) return;
    const tg = e.target, tag = tg && tg.tagName;
    if(tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT') return;
    if((e.key === 'Delete' || e.key === 'Backspace') && sk.tool === 'im' && sk.selImg && !e.ctrlKey && !e.metaKey){ e.preventDefault(); skDelImg(); return; }
    if(!(e.ctrlKey || e.metaKey)) return;
    const k = (e.key || '').toLowerCase();
    if(k === 'z' && !e.shiftKey){ e.preventDefault(); skUndo(); }
    else if(k === 'y' || (k === 'z' && e.shiftKey)){ e.preventDefault(); skRedo(); }
  });
}
function skLeave(){
  if(!sk) return Promise.resolve();
  skCommitText(); skCloseDlg(); skCloseStickers();
  const p = skFlushNow();
  const s = sk;
  sk = null;
  clearTimeout(s.saveTimer); clearTimeout(s.rerender); clearTimeout(skCfgTimer);
  cancelAnimationFrame(s.fling); cancelAnimationFrame(s.raf);
  if(s.cur) cancelAnimationFrame(s.cur.raf);
  if(s.io) s.io.disconnect();
  for(const el of s.pageEls){ const cv = el.firstElementChild; if(cv){ cv.width = cv.height = 0; } }
  for(const id of Object.keys(s.doc.imgs)) skImgCache.delete(id);
  // the last settings change may still be waiting for its timer
  prefs.skCfg = { tool: s.tool, colors: { ...s.colors }, widths: { ...s.widths }, finger: s.finger, stamp: s.stamp, recent: s.recent.slice(0, 8) };
  try{ putPrefs(prefs).catch(() => {}); }catch(e){}
  return p;
}

// ---- save (autosave 1.5 s after the last change, and whenever the notebook is left) ----
function skStatus(t){ const el = document.getElementById('skStatus'); if(el) el.textContent = t; }
function skDirty(){
  const s = sk; if(!s) return;
  s.dirty = true;
  skStatus('Unsaved\u2026');
  clearTimeout(s.saveTimer);
  s.saveTimer = setTimeout(() => { skSaveNow(); }, 1500);
}
function skSaveNow(){
  const s = sk; if(!s) return Promise.resolve();
  return skSaveState(s);
}
function skSaveState(s){
  clearTimeout(s.saveTimer);
  if(!s.dirty) return s.saving || Promise.resolve();
  s.dirty = false;
  const id = s.id, doc = s.doc;
  s.saving = (s.saving || Promise.resolve()).then(async () => {
    try{
      const blob = new Blob([skSerialize(doc)], { type:'application/json' });
      await putContentOnly(id, 'sketch', blob);
      const now = Date.now(), thumb = skThumb(doc);
      await putMetaOnly(id, thumb ? { updatedAt: now, thumb, thumbAt: now, thumbFail: null } : { updatedAt: now });
      if(sk === s) skStatus('Saved');
    }catch(err){
      s.dirty = true;
      if(sk === s){
        skStatus('Not saved');
        if(isQuotaError(err)) alert("Your device's storage is full, so this handwriting couldn't be saved. Free up space or export a backup, then keep writing — it will try again.");
      }
    }
  });
  return s.saving;
}
function skFlushNow(){ if(sk) skCommitText(); return sk ? skSaveState(sk) : Promise.resolve(); }

// ---- toolbar ----
function skRefreshBar(){
  const bar = document.getElementById('skBar');
  if(bar){ bar.innerHTML = skBarHTML(); skUpdateDot(); skUpdatePageNo(); skSyncBtns(); }
}
function skBarHTML(){
  const s = sk, t = s.tool, er = t === 'er' || t === 'im' || t === 'pl';
  const tool = (k, ic) => `<button type="button" class="sk-b${t === k ? ' on' : ''}" data-on-click="skTool" data-arg-click="${k}" title="${SK_TOOLS[k].label}" aria-label="${SK_TOOLS[k].label}">${ic}<small>${SK_TOOLS[k].label}</small></button>`;
  const cur = er ? '#999999' : s.colors[t];
  const pal = t === 'hl' ? SK_HL_COLORS : SK_COLORS;
  const sw = c => `<button type="button" class="sk-sw${c.toLowerCase() === cur.toLowerCase() ? ' on' : ''}" style="background:${c}" data-on-click="skColor" data-arg-click="${c}" aria-label="Ink ${c}"></button>`;
  const rec = s.recent.filter(c => !pal.includes(c)).slice(0, 5);
  const cfg = SK_TOOLS[t];
  const bgOpts = Object.keys(SK_BGS).map(k => `<option value="${k}"${s.doc.bg === k ? ' selected' : ''}>${SK_BGS[k]}</option>`).join('');
  return `<div class="sk-grp">${tool('pen', '&#10002;&#xFE0E;')}${tool('mk', '&#9998;&#xFE0E;')}${tool('hl', '&#9644;&#xFE0E;')}${tool('tx', '<b class="sk-T">T</b>')}${tool('im', '&#10021;&#xFE0E;')}${tool('pl', '&#128205;&#xFE0E;')}${tool('er', '&#9003;&#xFE0E;')}</div>`
    + `<div class="sk-grp"><button type="button" class="sk-b" data-on-click="skPickCamera" title="Take a photo and put it on the page" aria-label="Camera">&#128247;&#xFE0E;<small>Camera</small></button><button type="button" class="sk-b" data-on-click="skPickGallery" title="Put a photo from your gallery on the page" aria-label="Photo">&#128444;&#xFE0E;<small>Photo</small></button><button type="button" class="sk-b" data-on-click="skStickers" title="Add a sticker (plane, hotel, food, weather...)" aria-label="Sticker">&#9733;&#xFE0E;<small>Sticker</small></button>`
    + (t === 'im' ? `<button type="button" class="sk-b" data-on-click="skImgCaption" title="Edit or remove the caption under the selected photo">&#9998;&#xFE0E;<small>Caption</small></button><button type="button" class="sk-b" data-on-click="skRotateImg" title="Turn the selected picture 90 degrees">&#10227;&#xFE0E;<small>Turn</small></button><button type="button" class="sk-b" data-on-click="skFitImg" title="Make the selected picture fill the page width">&#8644;&#xFE0E;<small>Fit</small></button><button type="button" class="sk-b" data-on-click="skDelImg" title="Delete the selected picture (Delete key)">&#128465;&#xFE0E;<small>Delete</small></button>` : '')
    + `</div>`
    + (t === 'tx' ? `<div class="sk-grp"><button type="button" class="sk-b" data-on-click="skScript" data-arg-click="sup" title="Raise: turn the selected characters (or the number just before the cursor) into raised ones, like \u00b3\u00b2" aria-label="Superscript">x&sup2;<small>Raise</small></button><button type="button" class="sk-b" data-on-click="skScript" data-arg-click="sub" title="Lower: turn the selected characters (or the number just before the cursor) into lowered ones, like H\u2082O" aria-label="Subscript">x&#8322;<small>Lower</small></button><button type="button" class="sk-b" data-on-click="skScript" data-arg-click="norm" title="Back to normal characters" aria-label="Normal">x<small>Normal</small></button></div>` : '')
    + `<div class="sk-grp"><button type="button" class="sk-b" data-on-click="skDayLabel" title="Set a day label (Day 3 · 11/30) at the top of this page" aria-label="Day label">&#128197;&#xFE0E;<small>Day</small></button><select data-on-change="skAddTemplate" data-args-change='["$el"]' aria-label="Add a template page"><option value="">Template page&hellip;</option><option value="blank">Blank page</option>${Object.keys(SK_TPLS).map(k => `<option value="${k}">${SK_TPLS[k]}</option>`).join('')}</select>`
    + `<button type="button" class="sk-b${s.stamp !== 'off' ? ' on' : ''}" data-on-click="skCycleStamp" title="Stamp new photos with their date (and GPS position) taken from the photo. Off by default." aria-label="Photo stamp">&#128339;&#xFE0E;<small>Stamp: ${s.stamp === 'off' ? 'off' : s.stamp === 'date' ? 'date' : 'date+GPS'}</small></button></div>`
    + (er ? '' : `<div class="sk-grp">${pal.map(sw).join('')}${rec.map(sw).join('')}<label class="sk-sw sk-custom" title="Pick any colour"><input type="color" value="${cur}" data-on-input="skColorLive" data-args-input='["$el"]' data-on-change="skColorDone" data-args-change='["$el"]' aria-label="Custom ink colour"></label></div>`)
    + (t === 'im' || t === 'pl' ? '' : `<div class="sk-grp"><input type="range" class="sk-range" min="${cfg.min}" max="${cfg.max}" step="${cfg.step}" value="${s.widths[t]}" data-on-input="skWidth" data-args-input='["$el"]' aria-label="${cfg.label} size"><span class="sk-dot" id="skDot"></span></div>`)
    + `<div class="sk-grp"><button type="button" class="sk-b" id="skUndoBtn" data-on-click="skUndo" title="Undo (Ctrl+Z)" aria-label="Undo">&#8630;</button><button type="button" class="sk-b" id="skRedoBtn" data-on-click="skRedo" title="Redo (Ctrl+Y)" aria-label="Redo">&#8631;</button>`
    + `<button type="button" class="sk-b${s.finger ? ' on' : ''}" data-on-click="skToggleFinger" title="Off: only the pen writes and a finger scrolls. On: a finger writes too (two fingers scroll and zoom)">&#9757;&#xFE0E;<small>${s.finger ? 'Finger writes' : 'Finger scrolls'}</small></button></div>`
    + `<div class="sk-grp"><button type="button" class="sk-b" data-on-click="skAddPage" title="Add a page after this one" aria-label="Add page">+<small>Page</small></button><span class="sk-pageno" id="skPageNo"></span><button type="button" class="sk-b" data-on-click="skDelPage" title="Delete this page" aria-label="Delete page">&#128465;&#xFE0E;<small>Page</small></button>`
    + `<select data-on-change="skSetBg" data-args-change='["$el"]' aria-label="Page background">${bgOpts}</select></div>`
    + `<div class="sk-grp"><button type="button" class="sk-b" data-on-click="skZoomStep" data-arg-click="-1" aria-label="Zoom out">&minus;</button><button type="button" class="sk-b" data-on-click="skZoomFit" title="Fit width" aria-label="Fit width">&#8596;&#xFE0E;</button><button type="button" class="sk-b" data-on-click="skZoomStep" data-arg-click="1" aria-label="Zoom in">+</button></div>`
    + `<div class="sk-grp"><button type="button" class="sk-b" data-on-click="skExportPng" title="Save this page as a picture">PNG</button><button type="button" class="sk-b" data-on-click="skExportPdf" title="Save every page as one PDF">PDF</button></div><span class="sk-status" id="skStatus"></span>`;
}
function skUpdateDot(){
  const d = document.getElementById('skDot'); if(!d || !sk) return;
  const t = sk.tool, px = Math.min(30, Math.max(4, sk.widths[t] * sk.k0 * sk.zoom));
  d.style.width = d.style.height = px + 'px';
  d.style.background = t === 'er' ? 'transparent' : sk.colors[t];
  d.style.border = t === 'er' ? '1.5px solid var(--ink-soft)' : 'none';
  d.style.opacity = t === 'hl' ? '0.5' : '1';
}
function skSyncBtns(){
  if(!sk) return;
  const u = document.getElementById('skUndoBtn'), r = document.getElementById('skRedoBtn');
  if(u) u.disabled = !sk.undo.length;
  if(r) r.disabled = !sk.redo.length;
}
function skUpdatePageNo(){
  const el = document.getElementById('skPageNo');
  if(el && sk) el.textContent = (sk.curPage + 1) + ' / ' + sk.doc.pages.length;
}
function skTool(k){
  if(!sk || !SK_TOOLS[k]) return;
  skCommitText(); if(k !== 'im' && sk.selImg) skSelect(null, -1); sk.tool = k; skRefreshBar(); skCfgSave();
  if(k === 'im' && sk.selImg) skRenderPageNow(sk.selPi);
}
function skColor(c){
  if(!sk || sk.tool === 'er' || !SK_HEX_RE.test(c)) return;
  sk.colors[sk.tool] = c; skEditStyle(); skRefreshBar(); skCfgSave();
}
function skColorLive(el){
  if(!sk || sk.tool === 'er' || !el || !SK_HEX_RE.test(el.value)) return;
  sk.colors[sk.tool] = el.value; skEditStyle(); skUpdateDot();
}
function skColorDone(el){
  if(!sk || sk.tool === 'er' || !el || !SK_HEX_RE.test(el.value)) return;
  const c = el.value.toLowerCase();
  sk.colors[sk.tool] = c;
  const all = SK_COLORS.concat(SK_HL_COLORS);
  if(!all.includes(c)) sk.recent = [c, ...sk.recent.filter(x => x !== c)].slice(0, 8);
  skEditStyle(); skRefreshBar(); skCfgSave();
}
function skWidth(el){
  if(!sk || !el) return;
  const cfg = SK_TOOLS[sk.tool], v = Number(el.value);
  if(!Number.isFinite(v)) return;
  sk.widths[sk.tool] = Math.min(cfg.max, Math.max(cfg.min, v));
  skEditStyle(); skUpdateDot(); skCfgSave();
}
function skToggleFinger(){ if(!sk) return; sk.finger = !sk.finger; skRefreshBar(); skCfgSave(); }
function skSetBg(el){
  if(!sk || !el || !Object.prototype.hasOwnProperty.call(SK_BGS, el.value)) return;
  sk.doc.bg = el.value; skRerenderVisible(); skDirty();
}

// ---- pages: layout, lazy canvases ----
function skBuildPages(){
  const s = sk;
  skCommitText();
  s.selImg = null; s.selPi = -1;
  if(s.io){ s.io.disconnect(); s.io = null; }
  s.pagesEl.textContent = '';
  s.pageEls = s.doc.pages.map((_, i) => {
    const el = document.createElement('div');
    el.className = 'sk-page'; el.dataset.i = String(i);
    s.pagesEl.appendChild(el);
    return el;
  });
  if(s.curPage >= s.pageEls.length) s.curPage = s.pageEls.length - 1;
  skLayout();
  if(typeof IntersectionObserver === 'function'){
    s.io = new IntersectionObserver(es => {
      if(sk !== s) return;
      for(const en of es){
        const el = en.target;
        if(en.isIntersecting) skShowPage(el);
        else if(!(s.cur && s.cur.el === el)){ const cv = el.firstElementChild; if(cv){ cv.width = cv.height = 0; el.removeChild(cv); } }
      }
    }, { root: s.scroller, rootMargin: '60% 0px 60% 0px' });
    s.pageEls.forEach(el => s.io.observe(el));
  } else {
    s.pageEls.forEach(skShowPage);
  }
  skUpdatePageNo();
}
function skLayout(){
  const s = sk; if(!s) return;
  s.k0 = Math.max(200, s.scroller.clientWidth - 24) / s.doc.pw;
  const w = s.doc.pw * s.k0 * s.zoom, h = s.doc.ph * s.k0 * s.zoom;
  for(const el of s.pageEls){ el.style.width = w + 'px'; el.style.height = h + 'px'; }
  skTextPlace();
  skUpdateDot();
}
function skBacking(cssW, cssH){
  let bs = Math.min(window.devicePixelRatio || 1, 2.5);
  if(cssW * cssH * bs * bs > SK_MAX_PIXELS) bs = Math.sqrt(SK_MAX_PIXELS / (cssW * cssH));
  return bs;
}
function skShowPage(el){
  const s = sk; if(!s) return;
  const pi = Number(el.dataset.i);
  if(!s.doc.pages[pi]) return;
  let cv = el.firstElementChild;
  if(!cv){ cv = document.createElement('canvas'); el.appendChild(cv); }
  const cssW = parseFloat(el.style.width) || el.clientWidth || 1, cssH = parseFloat(el.style.height) || el.clientHeight || 1;
  const bs = skBacking(cssW, cssH);
  cv.width = Math.max(1, Math.round(cssW * bs)); cv.height = Math.max(1, Math.round(cssH * bs));
  let ctx = null;
  try{ ctx = cv.getContext('2d', { desynchronized: true }); }catch(e){}
  if(!ctx) ctx = cv.getContext('2d');
  if(ctx) skPaintPage(ctx, s.doc, pi, cv.width / s.doc.pw, s.edit ? s.edit.obj : null, skSelFor(pi));
}
function skRerenderVisible(){
  const s = sk; if(!s) return;
  for(const el of s.pageEls) if(el.firstElementChild) skShowPage(el);
}
function skScheduleRerender(){
  const s = sk; if(!s) return;
  clearTimeout(s.rerender);
  s.rerender = setTimeout(() => { if(sk === s && !s.cur) skRerenderVisible(); }, 200);
}
function skOnScroll(){
  const s = sk; if(!s || s.raf) return;
  s.raf = requestAnimationFrame(() => {
    s.raf = 0; if(sk !== s) return;
    const r = s.scroller.getBoundingClientRect(), mid = r.top + r.height / 2;
    let best = 0, bd = Infinity;
    s.pageEls.forEach((el, i) => {
      const b = el.getBoundingClientRect();
      const d = mid < b.top ? b.top - mid : mid > b.bottom ? mid - b.bottom : 0;
      if(d < bd){ bd = d; best = i; }
    });
    if(best !== s.curPage){ s.curPage = best; skUpdatePageNo(); }
  });
}
function skSetZoom(z, ax, ay, panX, panY){
  const s = sk; if(!s) return;
  z = Math.min(SK_ZMAX, Math.max(SK_ZMIN, z));
  const sc = s.scroller, ratio = z / s.zoom;
  const sl = sc.scrollLeft + ax, st = sc.scrollTop + ay;
  s.zoom = z; skLayout();
  sc.scrollLeft = sl * ratio - ax - (panX || 0);
  sc.scrollTop = st * ratio - ay - (panY || 0);
  skScheduleRerender();
}
function skZoomStep(dir){
  const s = sk; if(!s) return;
  skSetZoom(s.zoom * (Number(dir) > 0 ? 1.25 : 0.8), s.scroller.clientWidth / 2, s.scroller.clientHeight / 2);
}
function skZoomFit(){
  const s = sk; if(!s) return;
  skSetZoom(1, s.scroller.clientWidth / 2, s.scroller.clientHeight / 2);
  s.scroller.scrollLeft = 0;
}

// ---- undo / redo (a snapshot is a copy of the page -> strokes lists; strokes themselves are shared) ----
function skSnap(){ return { pages: sk.doc.pages.map(skCopyPage) }; }
function skPushUndo(){
  const s = sk;
  s.undo.push(skSnap());
  if(s.undo.length > 80) s.undo.shift();
  s.redo.length = 0;
  skSyncBtns();
}
function skRestore(snap){
  const s = sk, same = snap.pages.length === s.doc.pages.length;
  s.selImg = null; s.selPi = -1;
  s.doc.pages = snap.pages.map(skCopyPage);
  if(same) skRerenderVisible(); else skBuildPages();
  skSyncBtns(); skUpdatePageNo(); skDirty();
}
function skUndo(){ const s = sk; if(!s || s.cur) return; skCommitText(); if(!s.undo.length) return; s.redo.push(skSnap()); skRestore(s.undo.pop()); }
function skRedo(){ const s = sk; if(!s || s.cur) return; skCommitText(); if(!s.redo.length) return; s.undo.push(skSnap()); skRestore(s.redo.pop()); }
function skAddPage(){
  const s = sk; if(!s || s.cur) return;
  skCommitText();
  if(s.doc.pages.length >= SK_MAX_PAGES){ alert('This notebook already has ' + SK_MAX_PAGES + ' pages.'); return; }
  skPushUndo();
  const at = s.curPage + 1;
  s.doc.pages.splice(at, 0, skNewPage());
  s.curPage = at;
  skBuildPages(); skDirty();
  const el = s.pageEls[at]; if(el) s.scroller.scrollTop = el.offsetTop - 8;
}
function skDelPage(){
  const s = sk; if(!s || s.cur) return;
  skCommitText();
  const n = s.doc.pages.length, at = s.curPage;
  const msg = n === 1 ? 'Clear everything on this page? (Undo brings it back.)' : 'Delete page ' + (at + 1) + '? (Undo brings it back.)';
  if(!confirm(msg)) return;
  skPushUndo();
  s.selImg = null; s.selPi = -1;
  if(n === 1) s.doc.pages[0] = skNewPage(); else s.doc.pages.splice(at, 1);
  if(s.curPage >= s.doc.pages.length) s.curPage = s.doc.pages.length - 1;
  skBuildPages(); skDirty();
}

// ---- pointer input ----
function skAttach(sc){
  sc.addEventListener('pointerdown', skDown);
  sc.addEventListener('pointermove', skMove);
  sc.addEventListener('pointerup', skUp);
  sc.addEventListener('pointercancel', skUp);
  sc.addEventListener('contextmenu', e => {   // the S Pen button / a right click on the page must not open a menu ...
    if(e.target && e.target.closest && e.target.closest('.sk-tx')) return;   // ... but inside a text box (v1.90.0) the normal Cut / Copy / Paste / Select all menu is welcome
    e.preventDefault();
  });
  sc.addEventListener('scroll', skOnScroll, { passive: true });
  sc.addEventListener('wheel', e => {
    if(!e.ctrlKey || !sk) return;
    e.preventDefault();
    const r = sc.getBoundingClientRect();
    skSetZoom(sk.zoom * (e.deltaY < 0 ? 1.1 : 0.9), e.clientX - r.left, e.clientY - r.top);
  }, { passive: false });
}
function skDown(e){
  const s = sk; if(!s) return;
  if(skCtxEl) skCloseCtx();
  if(e.target && e.target.closest && e.target.closest('.sk-tx')) return;   // typing / placing the caret in a text box
  if(s.edit) skCommitText();                                                // a tap anywhere else finishes the text
  const pt = e.pointerType || 'mouse';
  if(pt === 'pen') s.lastPen = e.timeStamp;
  if(pt === 'touch'){
    if(s.cur && s.cur.pt !== 'touch') return;                 // the pen is writing: a resting palm is ignored
    if(e.timeStamp - s.lastPen < 600){ e.preventDefault(); return; }   // the pen is hovering / just lifted: that touch is the hand
    if((e.width || 0) > 45 || (e.height || 0) > 45) return;   // a very large contact area is a palm, not a finger
    if(!s.cur && s.touches.size === 0 && skTouchOnObject(e)){ skBegin(e); return; }   // a finger drags the text / place card / selected picture of the active tool
    if(s.finger && !s.cur && s.touches.size === 0){ skBegin(e); return; }
    if(s.cur) skCancelStroke();                               // a second finger: that was a pinch, not a stroke
    skTouchDown(e);
    return;
  }
  if(pt === 'mouse' && e.button !== 0 && e.button !== 2) return;
  if(s.cur) return;
  skBegin(e);
}
function skMove(e){
  const s = sk; if(!s) return;
  const pt = e.pointerType || 'mouse';
  if(pt === 'pen') s.lastPen = e.timeStamp;
  const cur = s.cur;
  if(cur && cur.pid === e.pointerId){
    e.preventDefault();
    if(cur.erase) skEraseAt(cur, e);
    else if(cur.text) skTextMove(cur, e);
    else if(cur.img) skImgMove(cur, e);
    else if(cur.card) skCardMove(cur, e);
    else { skAddPts(cur, e); skScheduleLive(cur); }
    return;
  }
  if(pt === 'touch' && s.touches.has(e.pointerId)) skTouchMove(e);
}
function skUp(e){
  const s = sk; if(!s) return;
  const pt = e.pointerType || 'mouse';
  if(pt === 'pen') s.lastPen = e.timeStamp;
  if(s.cur && s.cur.pid === e.pointerId){ skEnd(s.cur); return; }
  if(pt === 'touch' && s.touches.has(e.pointerId)) skTouchUp(e);
}
function skBegin(e){
  const s = sk;
  const pageEl = e.target && e.target.closest ? e.target.closest('.sk-page') : null;
  if(!pageEl) return;                                       // the grey margin between pages
  const pt = e.pointerType || 'mouse';
  if(!pageEl.firstElementChild) skShowPage(pageEl);
  const cv = pageEl.firstElementChild; if(!cv) return;
  if(pt === 'mouse' && e.button === 2 && s.tool === 'tx'){   // v1.90.0: right-click with the Text tool = Cut / Copy / Paste menu (not the eraser)
    e.preventDefault();
    const r = pageEl.getBoundingClientRect(), k = s.doc.pw / r.width, pi = Number(pageEl.dataset.i);
    skTextRightClick(e.clientX, e.clientY, pi, (e.clientX - r.left) * k, (e.clientY - r.top) * k);
    return;
  }
  e.preventDefault();
  try{ s.scroller.setPointerCapture(e.pointerId); }catch(err){}
  const erase = s.tool === 'er' || ((pt === 'pen' || pt === 'mouse') && (e.buttons & 34) !== 0);   // pen side button / eraser end / right click
  if(!erase && s.tool === 'im'){   // Image tool: tap = select, drag = move, drag the corner dot = resize
    const r = pageEl.getBoundingClientRect(), k = s.doc.pw / r.width, pi = Number(pageEl.dataset.i);
    const x = (e.clientX - r.left) * k, y = (e.clientY - r.top) * k, sel = s.selImg;
    let mode = 'none', hit = null;
    if(sel && s.selPi === pi && skNearHandle(sel, x, y)){ mode = 'resize'; hit = sel; }
    else { hit = skImgAt(pi, x, y); if(hit){ mode = 'move'; if(hit !== s.selImg || s.selPi !== pi) skSelect(hit, pi); } }
    s.cur = { pid: e.pointerId, pt, pi, el: pageEl, erase: false, img: true, mode, hit, obj: hit, cx: e.clientX, cy: e.clientY, moved: false, raf: 0, snap: null };
    return;
  }
  if(!erase && s.tool === 'pl'){   // Place tool: tap = new card / edit it / press its buttons, drag = move the card
    const r = pageEl.getBoundingClientRect(), k = s.doc.pw / r.width, pi = Number(pageEl.dataset.i);
    const x = (e.clientX - r.left) * k, y = (e.clientY - r.top) * k;
    s.cur = { pid: e.pointerId, pt, pi, el: pageEl, erase: false, card: true, hit: skCardAt(pi, x, y), obj: null, cx: e.clientX, cy: e.clientY, x0: x, y0: y, moved: false, raf: 0, snap: null };
    return;
  }
  if(!erase && s.tool === 'tx'){   // Text tool: tap = new text / edit the text under the pen, drag = move that text
    const r = pageEl.getBoundingClientRect(), k = s.doc.pw / r.width, pi = Number(pageEl.dataset.i);
    const x = (e.clientX - r.left) * k, y = (e.clientY - r.top) * k;
    s.cur = { pid: e.pointerId, pt, pi, el: pageEl, erase: false, text: true, hit: skTextAt(pi, x, y), obj: null, cx: e.clientX, cy: e.clientY, x0: x, y0: y, moved: false, raf: 0, snap: null };
    return;
  }
  const cur = { pid: e.pointerId, pt, pi: Number(pageEl.dataset.i), el: pageEl, cv, erase, stroke: null, snap: null, ctx: null, raf: 0, undoDone: false, removedAny: false, lx: null, ly: null, bb: null };
  s.cur = cur;
  if(erase){
    skEraseAt(cur, e);
  } else {
    cur.ctx = cv.getContext('2d');
    cur.snap = document.createElement('canvas'); cur.snap.width = cv.width; cur.snap.height = cv.height;
    cur.snap.getContext('2d').drawImage(cv, 0, 0);
    cur.stroke = { k: s.tool, c: s.colors[s.tool], w: s.widths[s.tool], p: [] };
    skAddPts(cur, e);
    skScheduleLive(cur);
  }
}
function skEvPoints(e){
  const list = (e.type === 'pointermove' && typeof e.getCoalescedEvents === 'function') ? e.getCoalescedEvents() : null;
  return list && list.length ? list : [e];
}
function skAddPts(cur, e){
  const s = sk, rect = cur.el.getBoundingClientRect(), k = s.doc.pw / rect.width, st = cur.stroke, p = st.p;
  const min2 = (0.8 * k) * (0.8 * k);
  for(const ev of skEvPoints(e)){
    const x = (ev.clientX - rect.left) * k, y = (ev.clientY - rect.top) * k;
    const pr = cur.pt === 'pen' ? (ev.pressure > 0 ? ev.pressure : 0.5) : 0.5;
    if(p.length){ const q = p[p.length - 1], dx = x - q[0], dy = y - q[1]; if(dx * dx + dy * dy < min2) continue; }
    p.push([Math.round(x * 10) / 10, Math.round(y * 10) / 10, Math.round(pr * 100) / 100]);
    if(!cur.bb) cur.bb = [x, y, x, y];
    else { if(x < cur.bb[0]) cur.bb[0] = x; if(y < cur.bb[1]) cur.bb[1] = y; if(x > cur.bb[2]) cur.bb[2] = x; if(y > cur.bb[3]) cur.bb[3] = y; }
  }
}
function skScheduleLive(cur){
  if(cur.raf) return;
  cur.raf = requestAnimationFrame(() => { cur.raf = 0; skLiveDraw(cur); });
}
function skLiveDraw(cur){
  if(!cur.snap || !cur.bb || !sk) return;
  const ctx = cur.ctx, cv = cur.cv, s = cv.width / sk.doc.pw, st = cur.stroke;
  const pad = (st.w * 1.6 + 3) * s;
  const x0 = Math.max(0, Math.floor(cur.bb[0] * s - pad)), y0 = Math.max(0, Math.floor(cur.bb[1] * s - pad));
  const x1 = Math.min(cv.width, Math.ceil(cur.bb[2] * s + pad)), y1 = Math.min(cv.height, Math.ceil(cur.bb[3] * s + pad));
  ctx.save();
  ctx.setTransform(1, 0, 0, 1, 0, 0);
  ctx.beginPath(); ctx.rect(x0, y0, x1 - x0, y1 - y0); ctx.clip();
  ctx.clearRect(x0, y0, x1 - x0, y1 - y0);
  ctx.drawImage(cur.snap, 0, 0);
  skDrawStroke(ctx, st, s);
  ctx.restore();
}
function skEnd(cur){
  const s = sk;
  s.cur = null;
  cancelAnimationFrame(cur.raf); cur.raf = 0;
  skHideRing();
  try{ s.scroller.releasePointerCapture(cur.pid); }catch(err){}
  if(cur.card){
    if(cur.moved){ skRenderPageNow(cur.pi); skDirty(); }
    else skCardTap(cur.pi, cur.hit, cur.x0, cur.y0);
    return;
  }
  if(cur.img){
    if(cur.moved){ skRenderPageNow(cur.pi); skDirty(); }
    else if(cur.mode === 'none') skSelect(null, -1);
    return;
  }
  if(cur.text){
    if(cur.moved){ skRenderPageNow(cur.pi); skDirty(); }
    else skTextEdit(cur.pi, cur.hit, cur.x0, cur.y0);
    return;
  }
  if(cur.erase){
    if(cur.removedAny){ skRenderPageNow(cur.pi); skDirty(); }
    return;
  }
  const st = cur.stroke;
  if(st && st.p.length){
    skLiveDraw(cur);
    skPushUndo();
    s.doc.pages[cur.pi].s.push(st);
    skDirty();
  }
  if(cur.snap){ cur.snap.width = cur.snap.height = 0; cur.snap = null; }
}
function skCancelStroke(){
  const s = sk, cur = s && s.cur; if(!cur) return;
  s.cur = null; cancelAnimationFrame(cur.raf); skHideRing();
  if(cur.snap){
    if(!cur.erase){ const ctx = cur.cv.getContext('2d'); ctx.setTransform(1, 0, 0, 1, 0, 0); ctx.clearRect(0, 0, cur.cv.width, cur.cv.height); ctx.drawImage(cur.snap, 0, 0); }
    cur.snap.width = cur.snap.height = 0;
  }
  if(cur.erase && cur.removedAny){ skRenderPageNow(cur.pi); skDirty(); }
}
function skRenderPageNow(pi){
  const s = sk, el = s && s.pageEls[pi], cv = el && el.firstElementChild;
  if(!cv) return;
  const ctx = cv.getContext('2d');
  skPaintPage(ctx, s.doc, pi, cv.width / s.doc.pw, s.edit ? s.edit.obj : null, skSelFor(pi));
}
function skHideRing(){ if(sk && sk.ring) sk.ring.style.display = 'none'; }
function skEraseAt(cur, e){
  const s = sk, rect = cur.el.getBoundingClientRect(), k = s.doc.pw / rect.width, r = s.widths.er / 2;
  const strokes = s.doc.pages[cur.pi].s;
  const texts = s.doc.pages[cur.pi].t;
  let removed = false;
  const test = (x, y) => {
    for(let i = texts.length - 1; i >= 0; i--){
      if(skTextHit(texts[i], x, y, r)){
        if(!cur.undoDone){ skPushUndo(); cur.undoDone = true; }
        texts.splice(i, 1); removed = true;
      }
    }
    for(let i = strokes.length - 1; i >= 0; i--){
      if(skHit(strokes[i], x, y, r)){
        if(!cur.undoDone){ skPushUndo(); cur.undoDone = true; }
        strokes.splice(i, 1); removed = true;
      }
    }
  };
  let lastEv = e;
  for(const ev of skEvPoints(e)){
    const x = (ev.clientX - rect.left) * k, y = (ev.clientY - rect.top) * k;
    if(cur.lx !== null){   // a fast swipe must not jump over a stroke: test along the way
      const dx = x - cur.lx, dy = y - cur.ly, steps = Math.min(40, Math.ceil(Math.hypot(dx, dy) / Math.max(1, r / 2)));
      for(let i = 1; i < steps; i++) test(cur.lx + dx * i / steps, cur.ly + dy * i / steps);
    }
    test(x, y);
    cur.lx = x; cur.ly = y; lastEv = ev;
  }
  const d = (s.widths.er / k) ;
  const ring = s.ring;
  ring.style.width = ring.style.height = d + 'px';
  ring.style.left = lastEv.clientX + 'px'; ring.style.top = lastEv.clientY + 'px';
  ring.style.display = 'block';
  if(removed){
    cur.removedAny = true;
    if(!cur.raf) cur.raf = requestAnimationFrame(() => { cur.raf = 0; if(sk) skRenderPageNow(cur.pi); });
  }
}

// ---- fingers: scroll, pan, pinch-zoom ----
function skTouchDown(e){
  const s = sk;
  e.preventDefault();   // no synthetic mouse events after a tap: they would take the focus away from a text box that tap just opened
  try{ s.scroller.setPointerCapture(e.pointerId); }catch(err){}
  s.touches.set(e.pointerId, { x: e.clientX, y: e.clientY });
  cancelAnimationFrame(s.fling);
  s.g = null;
  s.pan = (!s.finger && s.touches.size === 1) ? { x: e.clientX, y: e.clientY, t: e.timeStamp, vx: 0, vy: 0, x0: e.clientX, y0: e.clientY, t0: e.timeStamp, moved: false } : null;
}
function skTouchMove(e){
  const s = sk, sc = s.scroller, t = s.touches.get(e.pointerId);
  const px = t.x, py = t.y;
  t.x = e.clientX; t.y = e.clientY;
  if(s.touches.size === 1 && s.pan){
    const dx = e.clientX - px, dy = e.clientY - py, dt = e.timeStamp - s.pan.t;
    sc.scrollLeft -= dx; sc.scrollTop -= dy;
    if(dt > 0){ s.pan.vx = 0.7 * s.pan.vx + 0.3 * (dx / dt); s.pan.vy = 0.7 * s.pan.vy + 0.3 * (dy / dt); }
    s.pan.t = e.timeStamp;
    if(!s.pan.moved && Math.hypot(e.clientX - s.pan.x0, e.clientY - s.pan.y0) > 8) s.pan.moved = true;
  } else if(s.touches.size === 2){
    const [a, b] = Array.from(s.touches.values());
    const d = Math.hypot(a.x - b.x, a.y - b.y), mx = (a.x + b.x) / 2, my = (a.y + b.y) / 2;
    if(s.g && s.g.d > 0){
      const r = sc.getBoundingClientRect();
      skSetZoom(s.zoom * d / s.g.d, mx - r.left, my - r.top, mx - s.g.mx, my - s.g.my);
    }
    s.g = { mx, my, d };
  }
}
function skTouchUp(e){
  const s = sk;
  s.touches.delete(e.pointerId);
  try{ s.scroller.releasePointerCapture(e.pointerId); }catch(err){}
  s.g = null;
  if(s.touches.size === 0){
    const tap = s.pan && !s.pan.moved && e.type === 'pointerup' && e.timeStamp - s.pan.t0 < 500;
    if(tap && skCardButtonTap(e.clientX, e.clientY)){ /* a place card's Open / Copy button, whatever the tool */ }
    else if(tap && s.tool === 'tx') skTextTapAt(e.clientX, e.clientY);
    else if(tap && s.tool === 'im') skImgTapAt(e.clientX, e.clientY);
    else if(tap && s.tool === 'pl') skPlaceTapAt(e.clientX, e.clientY);
    else if(s.pan && e.type === 'pointerup' && Math.hypot(s.pan.vx, s.pan.vy) > 0.15) skFling(s.pan.vx, s.pan.vy);
    s.pan = null;
  } else if(s.touches.size === 1 && !s.finger){
    const t = Array.from(s.touches.values())[0];
    s.pan = { x: t.x, y: t.y, t: e.timeStamp, vx: 0, vy: 0, x0: t.x, y0: t.y, t0: e.timeStamp, moved: true };
  }
}
function skFling(vx, vy){
  const s = sk, sc = s.scroller;
  let last = performance.now();
  const step = now => {
    if(sk !== s) return;
    const dt = Math.min(50, now - last); last = now;
    sc.scrollLeft -= vx * dt; sc.scrollTop -= vy * dt;
    const f = Math.pow(0.94, dt / 16); vx *= f; vy *= f;
    if(Math.hypot(vx, vy) > 0.03) s.fling = requestAnimationFrame(step);
  };
  s.fling = requestAnimationFrame(step);
}

// ---- typed text (keyboard) ----
// A text is { x, y, c, f, t }: top-left in page units, colour, font size (page units), the text (\n = new line).
// Texts are never edited in place (undo snapshots share them): a change stores a new object.
const SK_FONT = 'system-ui, "Noto Sans", "Noto Sans CJK SC", "Microsoft YaHei", "PingFang SC", sans-serif';
let skMeasureCtx;
function skTextSize(tx){
  const lines = tx.t.split('\n'); let w = 0;
  if(skMeasureCtx === undefined){ try{ skMeasureCtx = document.createElement('canvas').getContext('2d') || null; }catch(e){ skMeasureCtx = null; } }
  for(const ln of lines){
    let lw = ln.length * tx.f * 0.6;    // rough guess when there is no canvas to measure with
    if(skMeasureCtx){ try{ skMeasureCtx.font = tx.f + 'px ' + SK_FONT; const m = skMeasureCtx.measureText(ln); if(m && Number.isFinite(m.width)) lw = m.width; }catch(e){} }
    if(lw > w) w = lw;
  }
  return { w, h: lines.length * tx.f * 1.3 };
}
function skDrawText(ctx, tx, s){
  ctx.save();
  ctx.fillStyle = tx.c; ctx.font = (tx.f * s) + 'px ' + SK_FONT; ctx.textBaseline = 'middle'; ctx.textAlign = 'left';
  const lines = tx.t.split('\n');
  for(let i = 0; i < lines.length; i++) ctx.fillText(lines[i], tx.x * s, (tx.y + tx.f * (0.65 + 1.3 * i)) * s);
  ctx.restore();
}
function skTextHit(tx, x, y, r){
  const z = skTextSize(tx), pad = 6 + (r || 0);
  return x >= tx.x - pad && x <= tx.x + z.w + pad && y >= tx.y - pad && y <= tx.y + z.h + pad;
}
function skTextAt(pi, x, y){
  const arr = sk.doc.pages[pi].t;
  for(let i = arr.length - 1; i >= 0; i--) if(skTextHit(arr[i], x, y, 0)) return arr[i];
  return null;
}
function skTextPlace(){
  const s = sk, e = s && s.edit; if(!e) return;
  const el = s.pageEls[e.pi]; if(!el) return;
  const k = (parseFloat(el.style.width) || el.clientWidth || 1) / s.doc.pw, ta = e.ta;
  const z = skTextSize({ t: ta.value || ' ', f: e.f }), n = ta.value.split('\n').length;
  ta.style.left = (e.x * k) + 'px'; ta.style.top = (e.y * k) + 'px';
  ta.style.fontSize = (e.f * k) + 'px'; ta.style.color = e.c;
  ta.style.width = (Math.max(e.f * 2, z.w + e.f) * k) + 'px';
  ta.style.height = ((n * 1.3 * e.f + 2) * k) + 'px';
}
function skEditStyle(){   // colour / size changed while a text is open: it follows
  const e = sk && sk.edit;
  if(!e || sk.tool !== 'tx') return;
  e.c = sk.colors.tx; e.f = sk.widths.tx; skTextPlace();
}
function skTextEdit(pi, obj, x, y){
  if(obj && obj.e) return;   // a sticker: drag it, don't type into it
  const s = sk; skCommitText();
  const el = s.pageEls[pi]; if(!el) return;
  if(obj){ s.colors.tx = obj.c; s.widths.tx = obj.f; skRefreshBar(); }
  const f = obj ? obj.f : s.widths.tx;
  const ta = document.createElement('textarea');
  ta.className = 'sk-tx'; ta.wrap = 'off'; ta.spellcheck = false; ta.rows = 1; ta.value = obj ? obj.t : '';
  ta.setAttribute('aria-label', 'Type your text. Escape or Ctrl+Enter when done.');
  s.edit = { pi, obj, x: obj ? obj.x : x, y: obj ? obj.y : y - 0.65 * f, c: obj ? obj.c : s.colors.tx, f, ta };
  if(obj) skRenderPageNow(pi);   // the page draws everything except the text being edited
  el.appendChild(ta);
  skTextPlace();
  ta.addEventListener('input', skTextPlace);
  ta.addEventListener('keydown', ev => {
    ev.stopPropagation();
    if(ev.key === 'Escape' || (ev.key === 'Enter' && (ev.ctrlKey || ev.metaKey))){ ev.preventDefault(); skCommitText(); }
  });
  const born = performance.now();
  ta.addEventListener('blur', ev => {
    const rt = ev.relatedTarget;
    if(performance.now() - born < 400){ setTimeout(() => { if(sk && sk.edit && sk.edit.ta === ta) ta.focus(); }, 0); return; }   // the tap that opened it is still finishing
    if(rt && rt.closest && rt.closest('#skBar')) return;   // a colour / size control: keep the text open so it can follow
    setTimeout(() => { if(sk && sk.edit && sk.edit.ta === ta) skCommitText(); }, 0);
  });
  ta.focus();
}
function skCommitText(){
  const s = sk, e = s && s.edit; if(!e) return;
  s.edit = null;
  const val = e.ta.value.replace(/\s+$/, '');
  e.ta.remove();
  const page = s.doc.pages[e.pi], arr = page && page.t; if(!arr) return;
  let changed = false;
  if(e.obj){
    const i = arr.indexOf(e.obj);
    if(i >= 0){
      if(!val){ skPushUndo(); arr.splice(i, 1); changed = true; }
      else if(val !== e.obj.t || e.c !== e.obj.c || e.f !== e.obj.f){ skPushUndo(); arr[i] = { x: e.obj.x, y: e.obj.y, c: e.c, f: e.f, t: val.slice(0, 5000) }; changed = true; }
    }
  } else if(val){
    skPushUndo(); arr.push({ x: e.x, y: e.y, c: e.c, f: e.f, t: val.slice(0, 5000) }); changed = true;
  }
  skRenderPageNow(e.pi);
  if(changed) skDirty();
}
// ---- right-click menu for the Text tool (v1.90.0) ----
// With a mouse, right-click used to erase ink whatever the tool; with the Text tool it now opens a small menu instead:
// on a text = Edit / Copy / Cut / Delete, anywhere = Paste here. Inside an open text box the normal browser menu
// (Cut / Copy / Paste / Select all) works as well. The pen's side button still erases.
let skCtxEl = null;
function skCtxKey(e){ if(e.key === 'Escape'){ e.preventDefault(); e.stopPropagation(); skCloseCtx(); } }
function skCtxOutside(e){ if(skCtxEl && !skCtxEl.contains(e.target)) skCloseCtx(); }
function skCloseCtx(){
  if(skCtxEl){ skCtxEl.remove(); skCtxEl = null; }
  document.removeEventListener('keydown', skCtxKey, true);
  document.removeEventListener('pointerdown', skCtxOutside, true);
  window.removeEventListener('blur', skCloseCtx);
}
function skCtxOpen(cx, cy, items){
  skCloseCtx();
  const m = document.createElement('div');
  m.className = 'sk-ctx'; m.setAttribute('role', 'menu');
  for(const it of items){
    const b = document.createElement('button');
    b.type = 'button'; b.textContent = it.label; b.setAttribute('role', 'menuitem');
    if(it.title) b.title = it.title;
    b.addEventListener('click', ev => { ev.stopPropagation(); skCloseCtx(); it.fn(); });
    m.appendChild(b);
  }
  m.addEventListener('contextmenu', ev => ev.preventDefault());
  document.body.appendChild(m);
  const w = m.offsetWidth, h = m.offsetHeight;
  m.style.left = Math.max(4, Math.min(cx, window.innerWidth - w - 4)) + 'px';
  m.style.top = Math.max(4, Math.min(cy, window.innerHeight - h - 4)) + 'px';
  skCtxEl = m;
  document.addEventListener('keydown', skCtxKey, true);
  document.addEventListener('pointerdown', skCtxOutside, true);
  window.addEventListener('blur', skCloseCtx);
}
function skTextRightClick(cx, cy, pi, x, y){
  const hit = skTextAt(pi, x, y), items = [];
  if(hit){
    if(!hit.e) items.push({ label: 'Edit text', fn: () => skTextEdit(pi, hit, x, y) });
    items.push({ label: 'Copy', title: 'Copy all of this text', fn: () => { skTextCopy(hit); } });
    items.push({ label: 'Cut', title: 'Copy all of this text, then remove it from the page', fn: async () => { if(await skTextCopy(hit)) skTextRemove(pi, hit); } });
    items.push({ label: 'Delete', fn: () => skTextRemove(pi, hit) });
  }
  items.push({ label: 'Paste here', title: 'Put the copied text on the page at this spot', fn: () => skTextPasteAt(pi, x, y) });
  skCtxOpen(cx, cy, items);
}
async function skTextCopy(tx){
  try{ await writeClipboardText(tx.t); return true; }catch(e){ return false; }
}
function skTextRemove(pi, obj){
  const s = sk, page = s && s.doc.pages[pi], arr = page && page.t;
  const i = arr ? arr.indexOf(obj) : -1;
  if(i < 0) return;
  skPushUndo(); arr.splice(i, 1);
  skRenderPageNow(pi); skDirty();
}
async function skTextPasteAt(pi, x, y){
  let t = '';
  try{ t = await navigator.clipboard.readText(); }
  catch(e){ alert('Your browser did not let the page read the clipboard. Tap with the Text tool to open a text box and press Ctrl+V there instead.'); return; }
  t = String(t || '').replace(/\r\n?/g, '\n').replace(/\s+$/, '');
  const s = sk, page = s && s.doc.pages[pi];
  if(!t.trim() || !page) return;
  const f = s.widths.tx;
  skPushUndo();
  page.t.push({ x, y: y - 0.65 * f, c: s.colors.tx, f, t: t.slice(0, 5000) });
  skRenderPageNow(pi); skDirty();
}
function skTextTapAt(cx, cy){   // a finger tap with the Text tool
  const s = sk; if(!s) return;
  for(let i = 0; i < s.pageEls.length; i++){
    const r = s.pageEls[i].getBoundingClientRect();
    if(cx >= r.left && cx <= r.right && cy >= r.top && cy <= r.bottom){
      const k = s.doc.pw / r.width, x = (cx - r.left) * k, y = (cy - r.top) * k;
      skTextEdit(i, skTextAt(i, x, y), x, y);
      return;
    }
  }
}
function skTextMove(cur, e){   // dragging an existing text moves it; a tap (no drag) edits it
  const s = sk; if(!cur.hit) return;
  if(!cur.moved){
    if(Math.hypot(e.clientX - cur.cx, e.clientY - cur.cy) < 8) return;
    cur.moved = true; skPushUndo();
    const arr = s.doc.pages[cur.pi].t, i = arr.indexOf(cur.hit);
    cur.obj = Object.assign({}, cur.hit);
    if(i >= 0) arr[i] = cur.obj;
  }
  const k = s.doc.pw / cur.el.getBoundingClientRect().width;
  cur.obj.x = cur.hit.x + (e.clientX - cur.cx) * k;
  cur.obj.y = cur.hit.y + (e.clientY - cur.cy) * k;
  if(!cur.raf) cur.raf = requestAnimationFrame(() => { cur.raf = 0; if(sk) skRenderPageNow(cur.pi); });
}

// ---- pictures (camera / gallery photos on the page) ----
// doc.imgs = { id: 'data:image/jpeg;base64,...' } holds the (shrunk) photos once; a page lists where they sit:
// page.i = [ { id, x, y, w, h } ] in page units. Pictures are drawn UNDER the ink, so you can write on them.
// Like texts they are never changed in place (undo snapshots share them): a move / resize stores a new object.
const SK_IMG_MAX = 1800, SK_IMG_RE = /^data:image\/(?:jpeg|png|webp);base64,[A-Za-z0-9+\/]+={0,2}$/;
const skImgCache = new Map();   // id -> { img } once decoded, { p } while loading
function skLoadImg(id, url){
  const hit = skImgCache.get(id);
  if(hit && hit.img) return Promise.resolve(hit.img);
  if(hit && hit.p) return hit.p;
  const p = new Promise((res, rej) => {
    const im = new Image();
    im.onload = () => { skImgCache.set(id, { img: im }); res(im); };
    im.onerror = () => { skImgCache.delete(id); rej(new Error('picture could not be read')); };
    im.src = url;
  });
  skImgCache.set(id, { p });
  return p;
}
function skGetImg(doc, id){   // decoded picture, or null (and a load is started) while it is not ready
  const h = skImgCache.get(id);
  if(h && h.img) return h.img;
  if(!h && doc.imgs[id] && sk && sk.doc === doc){
    skLoadImg(id, doc.imgs[id]).then(() => { if(sk && sk.doc === doc) skRerenderVisible(); }).catch(() => {});
  }
  return null;
}
async function skPreloadPage(doc, pi){
  await Promise.all(doc.pages[pi].i.map(im => skLoadImg(im.id, doc.imgs[im.id]).catch(() => null)));
}
function skForget(doc){ if(sk && sk.doc === doc) return; for(const id of Object.keys(doc.imgs)) skImgCache.delete(id); }
function skSerialize(doc){   // only pictures a page still uses are written
  const imgs = {};
  for(const p of doc.pages) for(const im of p.i) if(doc.imgs[im.id]) imgs[im.id] = doc.imgs[im.id];
  return JSON.stringify({ v: 1, pw: doc.pw, ph: doc.ph, bg: doc.bg, imgs, pages: doc.pages });
}
function skNewImgId(){ return (Date.now().toString(36) + Math.random().toString(36).slice(2, 10)).replace(/[^a-z0-9]/g, ''); }
function skDrawImgs(ctx, doc, pi, s){
  for(const im of doc.pages[pi].i){
    const img = skGetImg(doc, im.id);
    if(img) ctx.drawImage(img, im.x * s, im.y * s, im.w * s, im.h * s);
    else { ctx.save(); ctx.fillStyle = '#e6e6e6'; ctx.fillRect(im.x * s, im.y * s, im.w * s, im.h * s); ctx.restore(); }
    if(im.cap) skDrawCap(ctx, doc, im, s);
  }
}
// The caption belongs to the picture: it sits under it (or, at the page bottom, on a band inside it), scales with its width.
function skDrawCap(ctx, doc, im, s){
  const lines = im.cap.split('\n'), f = Math.max(14, Math.min(40, im.w * 0.032)), lh = f * 1.3, h = lines.length * lh;
  ctx.save(); ctx.textBaseline = 'middle'; ctx.textAlign = 'left'; ctx.font = (f * s) + 'px ' + SK_FONT;
  if(im.y + im.h + 6 + h <= doc.ph - 2){
    ctx.fillStyle = '#555555'; lines.forEach((ln, i) => ctx.fillText(ln, im.x * s, (im.y + im.h + 6 + lh * (i + 0.5)) * s));
  } else {
    ctx.fillStyle = 'rgba(0,0,0,0.45)'; ctx.fillRect(im.x * s, (im.y + im.h - h - 8) * s, im.w * s, (h + 8) * s);
    ctx.fillStyle = '#ffffff'; lines.forEach((ln, i) => ctx.fillText(ln, (im.x + 8) * s, (im.y + im.h - h - 4 + lh * (i + 0.5)) * s));
  }
  ctx.restore();
}
function skDrawSel(ctx, im, s){   // frame + corner handle round the picture being moved / resized (never exported)
  const bs = sk ? s / (sk.k0 * sk.zoom) : 1;   // canvas pixels per css pixel
  ctx.save();
  ctx.strokeStyle = '#2f7be0'; ctx.lineWidth = 2 * bs; ctx.setLineDash([8 * bs, 5 * bs]);
  ctx.strokeRect(im.x * s, im.y * s, im.w * s, im.h * s);
  ctx.setLineDash([]); ctx.fillStyle = '#2f7be0'; ctx.strokeStyle = '#ffffff'; ctx.lineWidth = 2 * bs;
  ctx.beginPath(); ctx.arc((im.x + im.w) * s, (im.y + im.h) * s, 12 * bs, 0, Math.PI * 2); ctx.fill(); ctx.stroke();
  ctx.restore();
}
function skSelFor(pi){ const s = sk; return (s && s.tool === 'im' && s.selImg && s.selPi === pi) ? s.selImg : null; }
function skImgAt(pi, x, y){
  const arr = sk.doc.pages[pi].i;
  for(let i = arr.length - 1; i >= 0; i--){ const m = arr[i]; if(x >= m.x && x <= m.x + m.w && y >= m.y && y <= m.y + m.h) return m; }
  return null;
}
function skNearHandle(im, x, y){ return Math.hypot(x - (im.x + im.w), y - (im.y + im.h)) <= 30 / (sk.k0 * sk.zoom); }
function skSelect(obj, pi){
  const s = sk, old = s.selPi;
  s.selImg = obj || null; s.selPi = obj ? pi : -1;
  if(old >= 0 && old < s.doc.pages.length) skRenderPageNow(old);
  if(obj && pi !== old) skRenderPageNow(pi);
}
function skOnSelImg(e){   // does this touch land on the selected picture (or its handle)?
  const s = sk, el = e.target && e.target.closest ? e.target.closest('.sk-page') : null;
  if(!s.selImg || !el || Number(el.dataset.i) !== s.selPi) return false;
  const r = el.getBoundingClientRect(), k = s.doc.pw / r.width, x = (e.clientX - r.left) * k, y = (e.clientY - r.top) * k, m = s.selImg;
  return skNearHandle(m, x, y) || (x >= m.x && x <= m.x + m.w && y >= m.y && y <= m.y + m.h);
}
function skImgTapAt(cx, cy){
  const s = sk; if(!s) return;
  for(let i = 0; i < s.pageEls.length; i++){
    const r = s.pageEls[i].getBoundingClientRect();
    if(cx >= r.left && cx <= r.right && cy >= r.top && cy <= r.bottom){
      const k = s.doc.pw / r.width, hit = skImgAt(i, (cx - r.left) * k, (cy - r.top) * k);
      skSelect(hit, i); return;
    }
  }
  skSelect(null, -1);
}
function skImgMove(cur, e){   // drag a picture, or its corner handle to resize
  const s = sk; if(!cur.hit || cur.mode === 'none') return;
  if(!cur.moved){
    if(Math.hypot(e.clientX - cur.cx, e.clientY - cur.cy) < 6) return;
    cur.moved = true; skPushUndo();
    const arr = s.doc.pages[cur.pi].i, i = arr.indexOf(cur.hit);
    cur.obj = Object.assign({}, cur.hit);
    if(i >= 0) arr[i] = cur.obj;
    s.selImg = cur.obj;
  }
  const k = s.doc.pw / cur.el.getBoundingClientRect().width, dx = (e.clientX - cur.cx) * k, dy = (e.clientY - cur.cy) * k;
  if(cur.mode === 'move'){ cur.obj.x = cur.hit.x + dx; cur.obj.y = cur.hit.y + dy; }
  else { const nw = Math.min(s.doc.pw * 3, Math.max(40, cur.hit.w + dx)); cur.obj.w = nw; cur.obj.h = nw * cur.hit.h / cur.hit.w; }
  if(!cur.raf) cur.raf = requestAnimationFrame(() => { cur.raf = 0; if(sk) skRenderPageNow(cur.pi); });
}
// A photo from the camera is 4000+ px and several MB: it is shrunk to SK_IMG_MAX on its long side and stored as JPEG.
async function skShrinkImage(file){
  let meta = await skReadExif(file);   // before shrinking: the canvas drops the EXIF data
  if(!meta) meta = { time: '', lat: NaN, lon: NaN };
  if(!meta.time && file.lastModified){ const d = new Date(file.lastModified), z = n => String(n).padStart(2, '0'); meta.time = d.getFullYear() + '-' + z(d.getMonth() + 1) + '-' + z(d.getDate()) + ' ' + z(d.getHours()) + ':' + z(d.getMinutes()); }
  let src = null, W = 0, H = 0;
  if(typeof createImageBitmap === 'function'){
    try{ src = await createImageBitmap(file, { imageOrientation: 'from-image' }); W = src.width; H = src.height; }catch(e){ src = null; }
  }
  if(!src){
    src = await new Promise((res, rej) => {
      const u = URL.createObjectURL(file), im = new Image();
      im.onload = () => { URL.revokeObjectURL(u); res(im); };
      im.onerror = () => { URL.revokeObjectURL(u); rej(new Error('this file is not a picture the browser can open')); };
      im.src = u;
    });
    W = src.naturalWidth; H = src.naturalHeight;
  }
  if(!W || !H) throw new Error('empty picture');
  const sc = Math.min(1, SK_IMG_MAX / Math.max(W, H)), cv = document.createElement('canvas');
  cv.width = Math.max(1, Math.round(W * sc)); cv.height = Math.max(1, Math.round(H * sc));
  const ctx = cv.getContext('2d');
  ctx.fillStyle = '#ffffff'; ctx.fillRect(0, 0, cv.width, cv.height);   // JPEG has no transparency
  ctx.drawImage(src, 0, 0, cv.width, cv.height);
  const url = cv.toDataURL('image/jpeg', 0.82), out = { url, w: cv.width, h: cv.height, meta };
  cv.width = cv.height = 0;
  if(src && typeof src.close === 'function') src.close();
  if(!url.startsWith('data:image/jpeg')) throw new Error('could not make a JPEG');
  return out;
}
async function skInsertImage(pic){
  const s = sk; if(!s) return;
  const id = skNewImgId();
  s.doc.imgs[id] = pic.url;
  try{ await skLoadImg(id, pic.url); }catch(e){ delete s.doc.imgs[id]; throw e; }
  if(sk !== s) return;
  skCommitText();
  const pi = Math.min(s.curPage, s.doc.pages.length - 1), el = s.pageEls[pi];
  let iw = s.doc.pw * 0.7, ih = iw * pic.h / pic.w;
  if(ih > s.doc.ph * 0.8){ ih = s.doc.ph * 0.8; iw = ih * pic.w / pic.h; }
  const k = s.doc.pw / (parseFloat(el.style.width) || el.clientWidth || 1);
  const top = Math.max(0, s.scroller.getBoundingClientRect().top - el.getBoundingClientRect().top) * k;   // appears where you are looking
  const stamp = skStampText(pic.meta, s.stamp);   // the stamp is the picture's caption, so it follows every move / resize
  const obj = { id, x: (s.doc.pw - iw) / 2, y: Math.max(20, Math.min(s.doc.ph - ih - 20, top + 30)), w: iw, h: ih, ...(stamp ? { cap: stamp } : {}) };
  skPushUndo();
  s.doc.pages[pi].i.push(obj);
  if(s.tool !== 'im'){ s.tool = 'im'; skRefreshBar(); skCfgSave(); }
  skSelect(obj, pi);
  skRenderPageNow(pi);
  skDirty();
}
async function skImgFiles(el){
  const s = sk; if(!s || !el || !el.files) return;
  const files = Array.from(el.files).slice(0, 12); el.value = '';
  let n = 0;
  for(const f of files){
    if(sk !== s) return;
    if(f.type && !/^image\//.test(f.type)) continue;
    skStatus('Adding photo ' + (++n) + '\u2026');
    try{ await skInsertImage(await skShrinkImage(f)); }
    catch(err){ alert("Couldn't add " + (f.name || 'that photo') + ': ' + ((err && err.message) || 'unknown error') + '. (HEIC photos from some phones can\'t be opened by the browser; take it with the camera button instead.)'); }
  }
  skStatus('');
}
function skPickCamera(){ skCommitText(); skFlushNow(); const i = document.getElementById('skFileCam'); if(i){ i.value = ''; i.click(); } }   // saved first: the camera app can push the browser out of memory
function skPickGallery(){ skCommitText(); const i = document.getElementById('skFilePick'); if(i){ i.value = ''; i.click(); } }
function skDelImg(){
  const s = sk, m = s && s.selImg; if(!m || s.cur) return;
  const arr = s.doc.pages[s.selPi].i, i = arr.indexOf(m); if(i < 0) return;
  skPushUndo(); arr.splice(i, 1);
  const pi = s.selPi; s.selImg = null; s.selPi = -1;
  skRenderPageNow(pi); skDirty();
}
function skFitImg(){   // full page width
  const s = sk, m = s && s.selImg; if(!m || s.cur) return;
  const arr = s.doc.pages[s.selPi].i, i = arr.indexOf(m); if(i < 0) return;
  skPushUndo();
  const w = s.doc.pw - 40, nm = { id: m.id, x: 20, y: m.y, w, h: w * m.h / m.w, ...(m.cap ? { cap: m.cap } : {}) };
  arr[i] = nm; s.selImg = nm;
  skRenderPageNow(s.selPi); skDirty();
}
async function skRotateImg(){
  const s = sk, m = s && s.selImg; if(!m || s.cur) return;
  const pi = s.selPi;
  try{
    const img = await skLoadImg(m.id, s.doc.imgs[m.id]);
    if(sk !== s || s.selImg !== m) return;
    const w = img.naturalWidth || img.width, h = img.naturalHeight || img.height, cv = document.createElement('canvas');
    cv.width = h; cv.height = w;
    const ctx = cv.getContext('2d'); ctx.translate(h, 0); ctx.rotate(Math.PI / 2); ctx.drawImage(img, 0, 0);   // 90 degrees clockwise
    const url = cv.toDataURL('image/jpeg', 0.85); cv.width = cv.height = 0;
    const id = skNewImgId(); s.doc.imgs[id] = url; await skLoadImg(id, url);
    const arr = s.doc.pages[pi].i, i = arr.indexOf(m); if(i < 0 || sk !== s) return;
    skPushUndo();
    const cx = m.x + m.w / 2, cy = m.y + m.h / 2, nm = { id, x: cx - m.h / 2, y: cy - m.w / 2, w: m.h, h: m.w, ...(m.cap ? { cap: m.cap } : {}) };
    arr[i] = nm; s.selImg = nm;
    skRenderPageNow(pi); skDirty();
  }catch(err){ alert("Couldn't turn the picture: " + ((err && err.message) || 'unknown error')); }
}

// ---- trip helpers: place cards, day labels, template pages, stickers, photo stamps ----
// page.c = [ { x, y, k, n, a, m } ]  place cards (kind, name, address, note). Only text is stored; the button just builds a
//                                    Google Maps search link from it, nothing is loaded from the network.
// page.d = 'Day 3 \u00b7 11/30'      day label drawn at the top of the page
// page.p = 'plan'|'budget'|'pack'|'trip'  a printed-style template layout under the ink
// texts with e:1 are emoji stickers: they move like texts but a tap does not open the keyboard.
const SK_KINDS = { sight:['Sight','#d6453d'], food:['Food','#e07b2a'], stay:['Stay','#7a4fc2'], move:['Transport','#1f6fd6'], other:['Other','#2f9e55'] };
const SK_TPLS = { plan:'Daily plan \u00b7 \u4eca\u65e5\u884c\u7a0b', budget:'Budget \u00b7 \u9884\u7b97', pack:'Packing list \u00b7 \u884c\u674e\u6e05\u5355', trip:'Trip overview \u00b7 \u65c5\u7a0b\u603b\u89c8' };
const SK_STICKERS = ['\u2708\ufe0f','\ud83d\udeeb','\ud83d\ude86','\ud83d\ude84','\ud83d\ude8c','\ud83d\ude97','\ud83d\udea2','\ud83d\udeb2','\ud83c\udfe8','\ud83d\udecf\ufe0f','\ud83c\udf5c','\ud83c\udf63','\ud83c\udf71','\ud83c\udf7a','\u2615','\ud83c\udf70','\ud83c\udf66','\ud83c\udfd6\ufe0f','\u26f0\ufe0f','\ud83c\udfef','\u26e9\ufe0f','\ud83d\uddfc','\ud83c\udfa1','\ud83c\udfab','\ud83d\udcf7','\ud83d\udecd\ufe0f','\ud83d\udcb4','\ud83d\udcb3','\ud83d\uddfa\ufe0f','\ud83d\udccd','\ud83e\uddf3','\u2600\ufe0f','\u26c5','\ud83c\udf27\ufe0f','\u2744\ufe0f','\ud83c\udf38','\u2b50','\u2764\ufe0f','\u2705','\u2757','\u2753','\ud83d\udebb','\ud83c\udd7f\ufe0f','\ud83c\udfe5','\ud83d\udec2','\ud83d\udd11','\ud83d\udcde','\ud83c\udf81'];
const SK_CARD_W = 440;
function skNewPage(tpl){ return { s: [], t: [], i: [], c: [], d: '', p: tpl || '' }; }
function skCopyPage(p){ return { s: p.s.slice(), t: p.t.slice(), i: p.i.slice(), c: p.c.slice(), d: p.d, p: p.p }; }

function skRR(ctx, x, y, w, h, r){   // rounded rectangle path
  r = Math.min(r, w / 2, h / 2);
  ctx.beginPath(); ctx.moveTo(x + r, y); ctx.arcTo(x + w, y, x + w, y + h, r); ctx.arcTo(x + w, y + h, x, y + h, r); ctx.arcTo(x, y + h, x, y, r); ctx.arcTo(x, y, x + w, y, r); ctx.closePath();
}
function skFit(str, size, maxW, weight){   // cut text with an ellipsis so it fits maxW (page units)
  if(skMeasureCtx === undefined) skTextSize({ t: ' ', f: 10 });
  const w = t => { if(skMeasureCtx){ try{ skMeasureCtx.font = (weight ? weight + ' ' : '') + size + 'px ' + SK_FONT; const m = skMeasureCtx.measureText(t); if(m && Number.isFinite(m.width)) return m.width; }catch(e){} } return t.length * size * 0.6; };
  if(w(str) <= maxW) return str;
  let t = str;
  while(t.length > 1 && w(t + '\u2026') > maxW) t = t.slice(0, -1);
  return t + '\u2026';
}
// ---- place cards ----
function skCardBox(c){ return { w: SK_CARD_W, h: c.m ? 194 : 164 }; }
function skCardBtns(c){
  const top = c.y + (c.m ? 126 : 96);
  return { open: { x: c.x + 18, y: top, w: SK_CARD_W - 36 - 80, h: 52 }, copy: { x: c.x + SK_CARD_W - 18 - 70, y: top, w: 70, h: 52 } };
}
function skDrawCard(ctx, c, s){
  const b = skCardBox(c), X = v => v * s, kind = SK_KINDS[c.k] || SK_KINDS.other;
  ctx.save();
  ctx.fillStyle = '#ffffff'; ctx.strokeStyle = '#c9d2e3'; ctx.lineWidth = Math.max(1, s * 2);
  skRR(ctx, X(c.x), X(c.y), X(b.w), X(b.h), X(18)); ctx.fill(); ctx.stroke();
  const cx = X(c.x + 46), cy = X(c.y + 46);
  ctx.fillStyle = kind[1]; ctx.beginPath(); ctx.arc(cx, cy, X(28), 0, Math.PI * 2); ctx.fill();
  ctx.fillStyle = '#ffffff'; ctx.beginPath(); ctx.arc(cx, cy, X(10), 0, Math.PI * 2); ctx.fill();
  const tx = X(c.x + 88), maxW = b.w - 88 - 18;
  ctx.textBaseline = 'middle'; ctx.textAlign = 'left';
  ctx.fillStyle = '#1d1d1d'; ctx.font = '600 ' + X(30) + 'px ' + SK_FONT; ctx.fillText(skFit(c.n || c.a || skHostOf(c.u), 30, maxW, '600'), tx, X(c.y + 34));
  ctx.font = X(22) + 'px ' + SK_FONT;
  ctx.fillStyle = '#5a5a5a'; { const sub = c.a || (c.u ? skHostOf(c.u) : ''); if(c.n && sub) ctx.fillText(skFit(sub, 22, maxW), tx, X(c.y + 68)); }
  if(c.m){ ctx.fillStyle = '#333333'; ctx.fillText(skFit(c.m, 22, maxW), tx, X(c.y + 98)); }
  const bt = skCardBtns(c);
  ctx.fillStyle = '#185FA5'; skRR(ctx, X(bt.open.x), X(bt.open.y), X(bt.open.w), X(bt.open.h), X(12)); ctx.fill();
  ctx.fillStyle = '#ffffff'; ctx.textAlign = 'center'; ctx.font = '500 ' + X(24) + 'px ' + SK_FONT;
  ctx.fillText(skOpenLabel(c), X(bt.open.x + bt.open.w / 2), X(bt.open.y + bt.open.h / 2));
  ctx.fillStyle = '#ffffff'; ctx.strokeStyle = '#85B7EB'; ctx.lineWidth = Math.max(1, s * 1.5);
  skRR(ctx, X(bt.copy.x), X(bt.copy.y), X(bt.copy.w), X(bt.copy.h), X(12)); ctx.fill(); ctx.stroke();
  ctx.fillStyle = '#0C447C'; ctx.fillText('Copy', X(bt.copy.x + bt.copy.w / 2), X(bt.copy.y + bt.copy.h / 2));
  ctx.restore();
}
function skCardAt(pi, x, y){
  const arr = sk.doc.pages[pi].c;
  for(let i = arr.length - 1; i >= 0; i--){ const c = arr[i], b = skCardBox(c); if(x >= c.x && x <= c.x + b.w && y >= c.y && y <= c.y + b.h) return c; }
  return null;
}
function skCardBtn(c, x, y){
  const bt = skCardBtns(c);
  for(const k of ['open', 'copy']){ const r = bt[k]; if(x >= r.x - 4 && x <= r.x + r.w + 4 && y >= r.y - 4 && y <= r.y + r.h + 4) return k; }
  return null;
}
function skHostOf(u){ try{ return new URL(u).hostname.replace(/^www\./, ''); }catch(e){ return ''; } }
function skOpenLabel(c){ return (!c.u || /(^|\.)(google\.[a-z.]+|goo\.gl|g\.co)$/i.test(skHostOf(c.u))) ? 'Open in Google Maps' : 'Open link'; }
// A card with a pasted link opens exactly that link (a Google Maps share link opens the Maps app / site on that place);
// without one it opens a Maps search made from the name and address.
function skMapsUrl(c){ return c.u || ('https://www.google.com/maps/search/?api=1&query=' + encodeURIComponent(((c.n || '') + ' ' + (c.a || '')).trim())); }
function skOpenMaps(c){ try{ window.open(skMapsUrl(c), '_blank', 'noopener,noreferrer'); }catch(e){} }
async function skCopyAddr(c){
  const txt = c.a || c.u || c.n || '';
  try{ await navigator.clipboard.writeText(txt); skStatus('Address copied'); }
  catch(e){ skStatus("Couldn't copy"); }
  setTimeout(() => { if(sk) skStatus(sk.dirty ? 'Unsaved\u2026' : ''); }, 2000);
}
function skCardTap(pi, hit, x, y){
  if(hit){
    const b = skCardBtn(hit, x, y);
    if(b === 'open') skOpenMaps(hit); else if(b === 'copy') skCopyAddr(hit); else skPlaceDialog(pi, hit);
  } else skPlaceDialog(pi, null, x, y);
}
function skCardButtonTap(cx, cy){   // a finger tap on a card's button works with any tool
  const s = sk; if(!s) return false;
  for(let i = 0; i < s.pageEls.length; i++){
    const r = s.pageEls[i].getBoundingClientRect();
    if(cx >= r.left && cx <= r.right && cy >= r.top && cy <= r.bottom){
      const k = s.doc.pw / r.width, x = (cx - r.left) * k, y = (cy - r.top) * k, c = skCardAt(i, x, y), b = c && skCardBtn(c, x, y);
      if(b === 'open'){ skOpenMaps(c); return true; }
      if(b === 'copy'){ skCopyAddr(c); return true; }
      return false;
    }
  }
  return false;
}
function skPlaceTapAt(cx, cy){
  const s = sk; if(!s) return;
  for(let i = 0; i < s.pageEls.length; i++){
    const r = s.pageEls[i].getBoundingClientRect();
    if(cx >= r.left && cx <= r.right && cy >= r.top && cy <= r.bottom){
      const k = s.doc.pw / r.width, x = (cx - r.left) * k, y = (cy - r.top) * k;
      skCardTap(i, skCardAt(i, x, y), x, y); return;
    }
  }
}
function skCardMove(cur, e){
  const s = sk; if(!cur.hit) return;
  if(!cur.moved){
    if(Math.hypot(e.clientX - cur.cx, e.clientY - cur.cy) < 8) return;
    cur.moved = true; skPushUndo();
    const arr = s.doc.pages[cur.pi].c, i = arr.indexOf(cur.hit);
    cur.obj = Object.assign({}, cur.hit);
    if(i >= 0) arr[i] = cur.obj;
  }
  const k = s.doc.pw / cur.el.getBoundingClientRect().width;
  cur.obj.x = cur.hit.x + (e.clientX - cur.cx) * k;
  cur.obj.y = cur.hit.y + (e.clientY - cur.cy) * k;
  if(!cur.raf) cur.raf = requestAnimationFrame(() => { cur.raf = 0; if(sk) skRenderPageNow(cur.pi); });
}
// ---- small dialog (place details, day label) ----
function skCloseDlg(){ const d = document.getElementById('skDlg'); if(d) d.remove(); }
function skAsk(opt){
  skCloseDlg();
  const d = document.createElement('div'); d.className = 'sk-dlg'; d.id = 'skDlg';
  const box = document.createElement('div'); box.className = 'sk-dlgbox'; box.setAttribute('role', 'dialog'); box.setAttribute('aria-label', opt.title);
  const h = document.createElement('h3'); h.textContent = opt.title; box.appendChild(h);
  const els = [];
  for(const f of opt.fields){
    const lb = document.createElement('label'); lb.textContent = f.label;
    let el;
    if(f.options){ el = document.createElement('select'); for(const [v, t] of f.options){ const o = document.createElement('option'); o.value = v; o.textContent = t; el.appendChild(o); } }
    else { el = document.createElement('input'); el.type = 'text'; el.maxLength = f.max || 200; if(f.placeholder) el.placeholder = f.placeholder; }
    el.value = f.value || ''; lb.appendChild(el); box.appendChild(lb); els.push(el);
  }
  const row = document.createElement('div'); row.className = 'sk-dlgbtn';
  const btn = (t, cls, fn) => { const b = document.createElement('button'); b.type = 'button'; b.textContent = t; if(cls) b.className = cls; b.addEventListener('click', fn); row.appendChild(b); return b; };
  const ok = () => { const vals = els.map(e => e.value); skCloseDlg(); if(sk) opt.onOk(vals); };
  if(opt.onDelete) btn(opt.deleteLabel || 'Delete', '', () => { skCloseDlg(); if(sk) opt.onDelete(); });
  const sp = document.createElement('span'); sp.style.flex = '1'; row.appendChild(sp);
  btn('Cancel', '', skCloseDlg); btn('Done', 'pri', ok);
  box.appendChild(row); d.appendChild(box);
  d.addEventListener('keydown', ev => { ev.stopPropagation(); if(ev.key === 'Escape'){ ev.preventDefault(); skCloseDlg(); } else if(ev.key === 'Enter' && ev.target.tagName !== 'SELECT'){ ev.preventDefault(); ok(); } });
  d.addEventListener('pointerdown', ev => { if(ev.target === d) skCloseDlg(); });
  (document.getElementById('rcontent') || document.body).appendChild(d);
  if(els[0]){ els[0].focus(); if(els[0].select) els[0].select(); }
  return d;
}
function skPlaceDialog(pi, obj, x, y){
  const s = sk; skCommitText();
  skAsk({
    title: obj ? 'Edit place' : 'New place',
    fields: [
      { label: 'Name', value: obj ? obj.n : '', max: 120, placeholder: 'e.g. Fushimi Inari Shrine' },
      { label: 'Address (optional)', value: obj ? obj.a : '', max: 300 },
      { label: 'Google Maps link (optional): paste the share link here', value: obj ? (obj.u || '') : '', max: 500, placeholder: 'https://maps.app.goo.gl/\u2026' },
      { label: 'Note (optional)', value: obj ? obj.m : '', max: 300 },
      { label: 'Type', value: obj ? obj.k : 'sight', options: Object.keys(SK_KINDS).map(k => [k, SK_KINDS[k][0]]) }
    ],
    onOk: v => {
      // a link pasted into ANY box (e.g. "Hotel name https://maps.app.goo.gl/...") is lifted out and used as the link
      let link = '';
      const clean = [v[0], v[1], v[3], v[2]].map(t => { const m = /https:\/\/[^\s]+/i.exec(t); if(m && !link){ link = m[0].replace(/[),.;]+$/, ''); return t.replace(m[0], '').trim(); } return t.trim(); });
      const n = clean[0], a = clean[1], m = clean[2], k = SK_KINDS[v[4]] ? v[4] : 'other';
      const u = /^https:\/\/[^\s]{4,480}$/i.test(link) ? link : '';
      if(v[2].trim() && !u) alert('That link was not used: only https:// links are accepted.');
      if(!n && !a && !u) return;
      const arr = s.doc.pages[pi] && s.doc.pages[pi].c; if(!arr || sk !== s) return;
      if(obj){
        const i = arr.indexOf(obj); if(i < 0) return;
        if(n === obj.n && a === obj.a && m === obj.m && k === obj.k && u === (obj.u || '')) return;
        skPushUndo(); arr[i] = { x: obj.x, y: obj.y, k, n, a, m, ...(u ? { u } : {}) };
      } else {
        skPushUndo();
        arr.push({ x: Math.max(10, Math.min(s.doc.pw - SK_CARD_W - 10, x)), y: Math.max(10, Math.min(s.doc.ph - 210, y)), k, n, a, m, ...(u ? { u } : {}) });
      }
      skRenderPageNow(pi); skDirty();
    },
    onDelete: obj ? () => { const arr = s.doc.pages[pi].c, i = arr.indexOf(obj); if(i >= 0){ skPushUndo(); arr.splice(i, 1); skRenderPageNow(pi); skDirty(); } } : null,
    deleteLabel: 'Delete card'
  });
}
function skImgCaption(){   // edit / remove the caption (or stamp) under the selected photo
  const s = sk, m = s && s.selImg; if(!m || s.cur) return;
  const pi = s.selPi, shown = (m.cap || '').replace(/\n/g, ' \u00b7 ');
  const apply = t => {
    const arr = s.doc.pages[pi].i, i = arr.indexOf(m); if(i < 0) return;
    skPushUndo();
    const nm = { id: m.id, x: m.x, y: m.y, w: m.w, h: m.h }; if(t) nm.cap = t;
    arr[i] = nm; s.selImg = nm; skRenderPageNow(pi); skDirty();
  };
  skAsk({
    title: 'Photo caption',
    fields: [{ label: 'Shown under the photo; it moves and resizes with it', value: shown, max: 200 }],
    onOk: v => { const t = v[0].trim(); if(t !== shown) apply(t); },
    onDelete: m.cap ? () => apply('') : null,
    deleteLabel: 'Remove caption'
  });
}
// ---- day label ----
function skDayLabel(){
  const s = sk; if(!s || s.cur) return;
  skCommitText();
  const pi = s.curPage, pg = s.doc.pages[pi], dt = new Date();
  skAsk({
    title: 'Day label for page ' + (pi + 1),
    fields: [{ label: 'Shown at the top of the page', value: pg.d || ('Day ' + (pi + 1) + ' \u00b7 ' + (dt.getMonth() + 1) + '/' + dt.getDate()), max: 60 }],
    onOk: v => { const t = v[0].trim(); if(t === pg.d) return; skPushUndo(); s.doc.pages[pi].d = t; skRenderPageNow(pi); skDirty(); },
    onDelete: pg.d ? () => { skPushUndo(); s.doc.pages[pi].d = ''; skRenderPageNow(pi); skDirty(); } : null,
    deleteLabel: 'Remove label'
  });
}
function skDrawLabel(ctx, doc, pg, s){
  if(!pg.d) return;
  ctx.save();
  ctx.fillStyle = '#1f3b73'; ctx.textBaseline = 'middle'; ctx.textAlign = 'left'; ctx.font = '600 ' + (36 * s) + 'px ' + SK_FONT;
  ctx.fillText(skFit(pg.d, 36, doc.pw - 80, '600'), 40 * s, 58 * s);
  ctx.strokeStyle = '#9aa7bd'; ctx.lineWidth = Math.max(1, s * 1.5); ctx.beginPath(); ctx.moveTo(40 * s, 88 * s); ctx.lineTo((doc.pw - 40) * s, 88 * s); ctx.stroke();
  ctx.restore();
}
// ---- template pages (drawn under the ink, not editable objects) ----
function skPaintTpl(ctx, doc, tpl, s){
  const W = doc.pw, H = doc.ph, X = v => v * s;
  ctx.save();
  ctx.textBaseline = 'middle'; ctx.textAlign = 'left'; ctx.lineWidth = Math.max(1, s * 1.2); ctx.strokeStyle = '#9aa7bd';
  const hl = (x1, x2, y) => { ctx.beginPath(); ctx.moveTo(X(x1), X(y)); ctx.lineTo(X(x2), X(y)); ctx.stroke(); };
  const vl = (x, y1, y2) => { ctx.beginPath(); ctx.moveTo(X(x), X(y1)); ctx.lineTo(X(x), X(y2)); ctx.stroke(); };
  const txt = (t, x, y, size, col, wt) => { ctx.fillStyle = col; ctx.font = (wt ? wt + ' ' : '') + X(size) + 'px ' + SK_FONT; ctx.fillText(t, X(x), X(y)); };
  const bar = (x, y, w, h, t) => { ctx.fillStyle = '#e8eef9'; skRR(ctx, X(x), X(y), X(w), X(h), X(8)); ctx.fill(); txt(t, x + 14, y + h / 2, 26, '#223a66', '500'); };
  txt(SK_TPLS[tpl], 40, 140, 34, '#223a66', '600');
  if(tpl === 'plan'){
    const names = ['Morning \u00b7 \u4e0a\u5348', 'Afternoon \u00b7 \u4e0b\u5348', 'Evening \u00b7 \u665a\u4e0a'], y0 = 180, sh = (H - 50 - y0) / 3;
    names.forEach((nm, i) => { const y = y0 + i * sh; bar(40, y, W - 80, 44, nm); for(let ly = y + 44 + 56; ly < y + sh - 8; ly += 56) hl(40, W - 40, ly); });
  } else if(tpl === 'budget'){
    const x0 = 40, tw = W - 80, c1 = x0 + tw * 0.55, c2 = c1 + tw * 0.25, top = 180, bot = H - 120;
    ctx.fillStyle = '#e8eef9'; ctx.fillRect(X(x0), X(top), X(tw), X(52));
    txt('Item \u00b7 \u9879\u76ee', x0 + 14, top + 26, 26, '#223a66', '500'); txt('Amount \u00b7 \u91d1\u989d', c1 + 14, top + 26, 26, '#223a66', '500'); txt('Paid \u00b7 \u5df2\u4ed8', c2 + 14, top + 26, 26, '#223a66', '500');
    for(let y = top + 52; y <= bot; y += 60) hl(x0, x0 + tw, y);
    [x0, c1, c2, x0 + tw].forEach(x => vl(x, top, bot));
    bar(40, H - 100, W - 80, 52, 'Total \u00b7 \u5408\u8ba1');
  } else if(tpl === 'pack'){
    const colW = (W - 100) / 2;
    for(let col = 0; col < 2; col++) for(let y = 190; y < H - 40; y += 58){
      const x = 40 + col * (colW + 20);
      ctx.strokeRect(X(x), X(y - 14), X(28), X(28)); hl(x + 44, x + colW - 6, y + 14);
    }
  } else if(tpl === 'trip'){
    const items = [['Destination \u00b7 \u76ee\u7684\u5730', 1], ['Dates \u00b7 \u65e5\u671f', 1], ['Hotel \u00b7 \u4f4f\u5bbf', 2], ['Flights / transport \u00b7 \u4ea4\u901a', 2], ['Emergency contacts \u00b7 \u7d27\u6025\u8054\u7cfb', 2], ['Must do \u00b7 \u5fc5\u505a', 3]];
    const total = items.reduce((a, b) => a + b[1], 0), gap = 18, avail = H - 50 - 180 - gap * (items.length - 1);
    let y = 180;
    for(const [nm, w] of items){ const h = avail * w / total; skRR(ctx, X(40), X(y), X(W - 80), X(h), X(12)); ctx.stroke(); txt(nm, 56, y + 24, 22, '#4a5d86', '500'); y += h + gap; }
  }
  ctx.restore();
}
// ---- add a page from a template ----
function skAddTemplate(el){
  const s = sk, v = el && el.value; if(el) el.value = '';
  if(!s || s.cur || !v) return;
  skCommitText();
  if(s.doc.pages.length >= SK_MAX_PAGES){ alert('This notebook already has ' + SK_MAX_PAGES + ' pages.'); return; }
  const tpl = v === 'blank' ? '' : (SK_TPLS[v] ? v : '');
  skPushUndo();
  const at = s.curPage + 1;
  s.doc.pages.splice(at, 0, skNewPage(tpl));
  s.curPage = at;
  skBuildPages(); skDirty();
  const pe = s.pageEls[at]; if(pe) s.scroller.scrollTop = pe.offsetTop - 8;
}
// ---- stickers ----
function skCloseStickers(){ const d = document.getElementById('skStk'); if(d) d.remove(); }
function skStickers(){
  const s = sk; if(!s || s.cur) return;
  skCommitText(); skCloseDlg();
  if(document.getElementById('skStk')){ skCloseStickers(); return; }
  const d = document.createElement('div'); d.className = 'sk-stk'; d.id = 'skStk'; d.setAttribute('role', 'dialog'); d.setAttribute('aria-label', 'Stickers');
  const top = document.createElement('div'); top.className = 'sk-stkbar';
  for(const [lab, sz] of [['S', 60], ['M', 100], ['L', 160]]){
    const b = document.createElement('button'); b.type = 'button'; b.textContent = lab; b.className = 'sk-b' + (s.stSize === sz ? ' on' : ''); b.setAttribute('aria-label', 'Sticker size ' + lab);
    b.addEventListener('click', () => { s.stSize = sz; top.querySelectorAll('button.sk-b').forEach(x => x.classList.toggle('on', x === b)); });
    top.appendChild(b);
  }
  const sp = document.createElement('span'); sp.style.flex = '1'; top.appendChild(sp);
  const cl = document.createElement('button'); cl.type = 'button'; cl.className = 'sk-b'; cl.textContent = 'Close'; cl.addEventListener('click', skCloseStickers); top.appendChild(cl);
  const grid = document.createElement('div'); grid.className = 'sk-stkgrid';
  for(const ch of SK_STICKERS){
    const b = document.createElement('button'); b.type = 'button'; b.textContent = ch; b.setAttribute('aria-label', 'Sticker ' + ch);
    b.addEventListener('click', () => { skAddSticker(ch, s.stSize); skCloseStickers(); });
    grid.appendChild(b);
  }
  d.appendChild(top); d.appendChild(grid);
  (document.getElementById('rcontent') || document.body).appendChild(d);
}
function skAddSticker(ch, size){
  const s = sk; if(!s) return;
  const pi = Math.min(s.curPage, s.doc.pages.length - 1), el = s.pageEls[pi];
  const k = s.doc.pw / (parseFloat(el.style.width) || el.clientWidth || 1);
  const top = Math.max(0, s.scroller.getBoundingClientRect().top - el.getBoundingClientRect().top) * k;
  skPushUndo();
  s.doc.pages[pi].t.push({ x: (s.doc.pw - size) / 2, y: Math.max(20, Math.min(s.doc.ph - size * 1.4, top + 80)), c: '#000000', f: size, t: ch, e: 1 });
  if(s.tool !== 'tx'){ skCommitText(); s.tool = 'tx'; skRefreshBar(); skCfgSave(); }   // the Text tool drags it into place
  skRenderPageNow(pi); skDirty();
}
// ---- photo stamp: date (and place) from the photo's own EXIF data. Off unless you turn it on. ----
function skParseTiff(v, base){
  const le = v.getUint16(base) === 0x4949;
  const u16 = o => v.getUint16(base + o, le), u32 = o => v.getUint32(base + o, le);
  const readIfd = off => { const n = u16(off), out = {}; if(n > 200) return out; for(let i = 0; i < n; i++){ const e = off + 2 + i * 12; out[u16(e)] = { type: u16(e + 2), count: u32(e + 4), at: e + 8 }; } return out; };
  const where = t => { const unit = { 1: 1, 2: 1, 3: 2, 4: 4, 5: 8 }[t.type] || 1; return t.count * unit > 4 ? u32(t.at) : t.at; };
  const ascii = t => { const o = where(t); let s = ''; for(let i = 0; i < Math.min(t.count, 64); i++){ const c = v.getUint8(base + o + i); if(!c) break; s += String.fromCharCode(c); } return s; };
  const rat = (t, i) => { const o = where(t) + i * 8, d = u32(o + 4); return d ? u32(o) / d : 0; };
  const ifd0 = readIfd(u32(4)), out = { time: '', lat: NaN, lon: NaN };
  let tm = '';
  if(ifd0[0x8769]){ const ex = readIfd(u32(ifd0[0x8769].at)); if(ex[0x9003]) tm = ascii(ex[0x9003]); else if(ex[0x9004]) tm = ascii(ex[0x9004]); }
  if(!tm && ifd0[0x0132]) tm = ascii(ifd0[0x0132]);
  const m = /^(\d{4}):(\d{2}):(\d{2}) (\d{2}):(\d{2})/.exec(tm);
  if(m) out.time = m[1] + '-' + m[2] + '-' + m[3] + ' ' + m[4] + ':' + m[5];
  if(ifd0[0x8825]){
    const g = readIfd(u32(ifd0[0x8825].at));
    if(g[2] && g[4] && g[2].count >= 3 && g[4].count >= 3){
      let lat = rat(g[2], 0) + rat(g[2], 1) / 60 + rat(g[2], 2) / 3600, lon = rat(g[4], 0) + rat(g[4], 1) / 60 + rat(g[4], 2) / 3600;
      if(g[1] && ascii(g[1]) === 'S') lat = -lat;
      if(g[3] && ascii(g[3]) === 'W') lon = -lon;
      if(Math.abs(lat) <= 90 && Math.abs(lon) <= 180 && (lat || lon)){ out.lat = lat; out.lon = lon; }
    }
  }
  return out;
}
async function skReadExif(file){   // read from the ORIGINAL file: shrinking the photo drops this data
  try{
    const v = new DataView(await file.slice(0, 262144).arrayBuffer());
    if(v.getUint16(0) !== 0xFFD8) return null;
    let off = 2;
    while(off + 4 < v.byteLength){
      const marker = v.getUint16(off), len = v.getUint16(off + 2);
      if(marker === 0xFFE1 && v.getUint32(off + 4) === 0x45786966) return skParseTiff(v, off + 10);
      if((marker & 0xFF00) !== 0xFF00) break;
      off += 2 + len;
    }
  }catch(e){}
  return null;
}
function skStampText(meta, mode){
  if(!meta || mode === 'off') return '';
  const lines = [];
  if(meta.time) lines.push(meta.time);
  if(mode === 'gps' && Number.isFinite(meta.lat) && Number.isFinite(meta.lon)) lines.push(Math.abs(meta.lat).toFixed(4) + '\u00b0 ' + (meta.lat >= 0 ? 'N' : 'S') + ', ' + Math.abs(meta.lon).toFixed(4) + '\u00b0 ' + (meta.lon >= 0 ? 'E' : 'W'));
  return lines.join('\n');
}
function skCycleStamp(){
  const s = sk; if(!s) return;
  s.stamp = s.stamp === 'off' ? 'date' : s.stamp === 'date' ? 'gps' : 'off';
  skRefreshBar(); skCfgSave();
  if(s.stamp === 'gps') skStatus('Photos will get a date and GPS position under them');
  else skStatus(s.stamp === 'date' ? 'Photos will get a date under them' : 'Photo stamp off');
  setTimeout(() => { if(sk === s) skStatus(s.dirty ? 'Unsaved\u2026' : ''); }, 2500);
}

function skTouchOnObject(e){   // does a finger land on something the active tool can drag / tap (text, place card, selected picture)?
  const s = sk, el = e.target && e.target.closest ? e.target.closest('.sk-page') : null;
  if(!el) return false;
  if(s.tool === 'im') return skOnSelImg(e);
  if(s.tool !== 'tx' && s.tool !== 'pl') return false;
  const pi = Number(el.dataset.i), r = el.getBoundingClientRect(), k = s.doc.pw / r.width, x = (e.clientX - r.left) * k, y = (e.clientY - r.top) * k;
  return s.tool === 'tx' ? !!skTextAt(pi, x, y) : !!skCardAt(pi, x, y);
}

// ---- superscript / subscript for typed text: real Unicode characters (³², ₂, ⁿ ...), so they survive copy / paste and export ----
const SK_SUP_FROM = '0123456789+-=()abcdefghijklmnoprstuvwxyz', SK_SUP_TO = '\u2070\u00b9\u00b2\u00b3\u2074\u2075\u2076\u2077\u2078\u2079\u207a\u207b\u207c\u207d\u207e\u1d43\u1d47\u1d9c\u1d48\u1d49\u1da0\u1d4d\u02b0\u2071\u02b2\u1d4f\u02e1\u1d50\u207f\u1d52\u1d56\u02b3\u02e2\u1d57\u1d58\u1d5b\u02b7\u02e3\u02b8\u1dbb';
const SK_SUB_FROM = '0123456789+-=()aehijklmnoprstuvx', SK_SUB_TO = '\u2080\u2081\u2082\u2083\u2084\u2085\u2086\u2087\u2088\u2089\u208a\u208b\u208c\u208d\u208e\u2090\u2091\u2095\u1d62\u2c7c\u2096\u2097\u2098\u2099\u2092\u209a\u1d63\u209b\u209c\u1d64\u1d65\u2093';
function skMapChar(ch, mode){
  let base = ch, i = SK_SUP_TO.indexOf(ch);
  if(i >= 0) base = SK_SUP_FROM[i]; else { i = SK_SUB_TO.indexOf(ch); if(i >= 0) base = SK_SUB_FROM[i]; }
  if(mode === 'norm') return base;
  const from = mode === 'sup' ? SK_SUP_FROM : SK_SUB_FROM, to = mode === 'sup' ? SK_SUP_TO : SK_SUB_TO, j = from.indexOf(base);
  return j >= 0 ? to[j] : ch;
}
// Selected characters are converted; with nothing selected, the number (with its sign) just before the cursor is.
function skScript(mode){
  const s = sk, e = s && s.edit;
  const say = t => { skStatus(t); setTimeout(() => { if(sk === s) skStatus(s.dirty ? 'Unsaved\u2026' : ''); }, 2500); };
  if(!e){ say('Tap a text first, then select the characters to change'); return; }
  const ta = e.ta, v = ta.value; let a = ta.selectionStart, b = ta.selectionEnd;
  if(a === b){
    const m = /[+\-]?[0-9]+$/.exec(v.slice(0, a));
    if(!m){ say('Select the characters to change, or type the number first'); return; }
    a -= m[0].length;
  }
  const out = Array.from(v.slice(a, b)).map(ch => skMapChar(ch, mode)).join('');
  ta.value = v.slice(0, a) + out + v.slice(b);
  ta.selectionStart = ta.selectionEnd = a + out.length;
  ta.dispatchEvent(new Event('input', { bubbles: true }));
  ta.focus();
}

// ---- export ----
async function skExportPng(){
  const s = sk; if(!s) return;
  skCommitText();
  const pi = s.curPage, doc = s.doc, title = s.title;
  try{ await skPreloadPage(doc, pi); }catch(e){}
  const cv = skRenderToCanvas(doc, pi, 2000);
  const blob = await new Promise(r => cv.toBlob(r, 'image/png'));
  cv.width = cv.height = 0;
  if(!blob){ alert("Couldn't make the picture."); return; }
  await downloadBlob(blob, safeExportFilename(title + ' p' + (pi + 1), '.png'));
}
async function skExportPdf(){
  const s = sk; if(!s) return;
  skCommitText();
  const doc = s.doc, title = s.title;
  skStatus('Making PDF\u2026');
  try{
    const PL = await loadPdfLib();
    const pdf = await PL.PDFDocument.create();
    const wide = doc.pw > doc.ph, PW = wide ? 842 : 595, PH = wide ? 595 : 842;
    for(let i = 0; i < doc.pages.length; i++){
      await skPreloadPage(doc, i);
      const cv = skRenderToCanvas(doc, i, 1800);
      const blob = await new Promise(r => cv.toBlob(r, 'image/jpeg', 0.92));
      cv.width = cv.height = 0;
      if(!blob) throw new Error('page ' + (i + 1) + ' could not be drawn');
      const img = await pdf.embedJpg(new Uint8Array(await blob.arrayBuffer()));
      pdf.addPage([PW, PH]).drawImage(img, { x: 0, y: 0, width: PW, height: PH });
    }
    const bytes = await pdf.save();
    skStatus('');
    await downloadBlob(new Blob([bytes], { type: 'application/pdf' }), safeExportFilename(title, '.pdf'));
  }catch(err){
    skStatus('');
    alert("Couldn't make the PDF: " + ((err && err.message) || 'unknown error'));
  }
}

// ---- creating one ----
function chooseSketchTemplate(kind){
  const wide = kind === 'wide';
  pendingFile = new File([skNewDocBlob(wide)], 'Handwriting.json', { type:'application/json' });
  pendingType = 'sketch'; pendingBlankNote = false; pendingNoteTemplate = null;
  document.getElementById('fbtn').textContent = 'Choose a file\u2026';
  document.getElementById('fbtn').classList.remove('has-file');
  document.querySelectorAll('#tplGrid .tpl-btn').forEach(b => b.classList.toggle('active', b.dataset.tpl === 'sketch-' + kind));
  const ti = document.getElementById('ttitle'), title = 'Handwriting \u2013 ' + new Date().toLocaleDateString();
  if(!ti.value.trim() || ti.value === lastAutoTitle) ti.value = title;
  lastAutoTitle = title;
  document.getElementById('saveBtn').disabled = false;
  document.getElementById('coverField').style.display = 'block';
}
async function quickNewSketch(wide){
  const item = {
    id: Date.now() + '-' + Math.random().toString(36).slice(2),
    title: 'Handwriting \u2013 ' + new Date().toLocaleDateString(), category: 'Uncategorized', type: 'sketch',
    content: skNewDocBlob(!!wide), mime: 'application/json', addedAt: Date.now(), updatedAt: Date.now(), progress: null
  };
  try{ await put(item); }
  catch(err){
    alert(isQuotaError(err) ? "Your device's storage is full, so this couldn't be saved. Free up space, remove a few items from your shelf, or export a backup — then try again." : "Couldn't create a new handwriting page — please try again.");
    return;
  }
  render();
  await openReader(item.id);
}

// ============================================================================
// Event dispatcher (v1.51.4) — replaces every inline onclick/onchange/oninput/
// onkeydown attribute so the CSP can drop 'unsafe-inline' from script-src.
//
// Markup contract (index.html and every template string in this file):
//   data-on-click="fn"          call UI_ACTIONS.fn on click. Same for
//   data-on-change / data-on-input / data-on-keydown.
//   data-on-click="a b"         run several actions in order (no arguments).
//   data-arg-click="text"       one STRING argument (use this for ids; the
//                               value is plain attribute text, so escapeHtml it).
//   data-args-click='[1,"x"]'   JSON array of arguments. The tokens "$ev" and
//                               "$el" are replaced by the event / the element.
//   data-stop-click             stopPropagation() first (was event.stopPropagation()).
//   data-self-click             only when the click landed on this element
//                               itself, not a child (was `if(event.target===this)`).
//   data-click-target="id"      click another element, e.g. a hidden file input.
//   (the -change / -input / -keydown suffixes work the same way; change,
//    input and keydown handlers that need the event pass "$ev".)
//
// Only names listed in UI_ACTIONS can be called. That is deliberate: a
// data-on-click attribute that ends up in the DOM through some injection can
// trigger one of these UI functions (exactly what an inline onclick could
// already do) but nothing else — never eval, never window[name].
//
// The listener runs in the CAPTURE phase and then walks up the ancestors, so
// ordering matches inline handlers: the clicked element's action first, then
// its ancestors' (unless data-stop-* was set), before any bubble listener.
// When adding a new button: give it data-on-click and add the function to
// UI_ACTIONS below. A forgotten entry logs "[ui] unknown action" to the console.
// ============================================================================
// <<UI-DISPATCHER-BEGIN
function createIndexNoteFromGuide(){
  closeGuide();
  return quickNewNote('Index', NOTE_TEMPLATES.index.content());
}
const UI_ACTIONS = Object.freeze({
  selectNoteTab, continueDraftEdit, addNoteTab, closeNoteTab, copyNoteTab, cutNoteTab, pasteNoteTab, renameNoteTab, openNoteTabMenu, moveNoteTab, setNoteTabColor, openStartPage, closeStartPage, setStartPageMode, setStartPageItem, scrollToTop, updatePassHint, lockNow, openTabInNewWindow, openItemInNewWindow, lockNowAsk, quitSave, quitDiscard, quitCancel, setAutoLockPref, setReadPref, stepReadSize, setSettingsScope, resetReadPrefs, bulkDeleteSelected, cancelEditNote, chooseNoteTemplate, closeAdd, closeAudioLinkPicker,
  closeAuthModal, closeCommandPalette, closeEdit, closeExportModal, closeFindBar, closeGuide,
  closeHelpDock, closeImportPassModal, closeMarkdownHelp, closeMoveCategory, closeReader,
  closeSecInfo, closeTagsPage, confirmMoveCategory, copyCodeBlock, copyCodeLine, createIndexNoteFromGuide,
  pdfSaveChoice, closePdfSaveAs, extDelChoice, closeExtDel, togglePdfThumbs, togglePdfFind, closePdfFind, pdfFindStep, pdfFindCase, onPdfFindInput, onPdfFindKey, setPdfView, pdfZoomStep, onPdfZoomSelect, onPdfPageKey, onPdfPageChange, setPdfTool, setPdfColor, setPdfInkWidth, setPdfTxtSize, setPdfTxtPreset, pdfPickImage, onPdfImgFile, pdfOpenSig, pdfOpenProt, pdfProtGo, pdfProtSave, pdfProtDirty, closePdfProt, pdfSigClear, pdfSigUse, pdfSigLastUse, pdfSigForget, toggleThumbsView, toggleBooksView, pdfSigColor, closePdfSig, pdfApplySelectionHighlight, pdfEditUndo, pdfEditRedo, pdfEditSave, pdfPageAction, openPdfMenu, togglePdfSelectMode, closePdfSrc, confirmPdfSrc, onPdfSrcFile,
  cyclePdfZoom, cycleSpeed, deleteBookmark, discardDraft, doAuthChange, doExport,
  doImportDecrypt, eraseShelfFromApp, exitSelectMode, exportCurrentItem, openExportItemMenu, exportNoteTab, exportWholeNote, filterHelp, findStep,
  foldAllHeadings, insertDivider, insertTableTemplate, insertTimestamp, jumpBookmark,
  jumpOutline, miniPlayerClose, miniPlayerOpenFull, miniPlayerToggle, onCmdPalInput,
  onCmdPalKeydown, onCoverPick, onFile, onFindInput, onFindKeydown, onImportFile, onLockSubmit,
  onNoteImagePick, onReplaceKeydown, onResetRequest, onSearchInput, onSkipPasscode, openAdd,
  openAudioLinkPicker, openCommandPalette, openExportModal, openMoveCategory,
  openNoteLinkPicker, openPdfLinkPicker, openSecInfo, openTagsPage, pdfNextPage, pdfPrevPage,
  quickNewNote, redoEdit, removeCover, replaceAll, replaceCurrent, revertToSaved, saveEdit,
  saveEditNote, saveItem, selectAllToggle, setExportMode, setPref, showStorageDetail, skip,
  startEditFromFind, startEditNote, toggleBoldAtSelection, toggleBookmark, toggleBookmarkPanel,
  toggleDeepSearch, toggleFindBar, toggleFindCase, toggleHeadingAtLine,
  toggleHighlightAtSelection, toggleStyleMenu, applyTextStyle, applyCustomStyle, applyLineColor, toggleIndexPanel, toggleLoopAudio, toggleMarkdownHelp, toggleOutlinePanel,
  toggleSelectMode, toggleSettingsPanel, toggleShelfPlay, toggleShelfView, toggleAllCats, toggleSortMode,
  toggleStrikeAtSelection, undoDelete, undoEdit, undoTableChange, quickBackup,
  chooseSketchTemplate, skTool, skColor, skColorLive, skColorDone, skWidth, skUndo, skRedo, skToggleFinger, skSetBg, skAddPage, skDelPage, skZoomStep, skZoomFit, skExportPng, skExportPdf,
  skPickCamera, skPickGallery, skImgFiles, skRotateImg, skFitImg, skDelImg,
  skStickers, skDayLabel, skCycleStamp, skAddTemplate, skImgCaption, skScript, scriptAtSelection
});
(function installUiDispatcher(){
  const SELECTORS = {
    click:   '[data-on-click],[data-click-target]',
    change:  '[data-on-change]',
    input:   '[data-on-input]',
    keydown: '[data-on-keydown]'
  };
  function argsFor(el, ev, e){
    const one = el.getAttribute('data-arg-' + ev);
    if(one !== null) return [one];
    const many = el.getAttribute('data-args-' + ev);
    if(many === null) return [];
    let list;
    try{ list = JSON.parse(many); }catch(_){ return null; }
    if(!Array.isArray(list)) return null;
    return list.map(v => v === '$ev' ? e : v === '$el' ? el : v);
  }
  function run(el, ev, e){
    // returns true if propagation to ancestors should stop
    if(el.disabled) return false;
    const stop = el.hasAttribute('data-stop-' + ev);
    if(el.hasAttribute('data-self-' + ev) && e.target !== el) return false;
    if(stop) e.stopPropagation();
    if(ev === 'click' && el.hasAttribute('data-click-target')){
      const t = document.getElementById(el.getAttribute('data-click-target'));
      if(t) t.click();
    }
    const spec = el.getAttribute('data-on-' + ev);
    if(spec){
      const fnNames = spec.split(/\s+/).filter(Boolean);
      const args = fnNames.length === 1 ? argsFor(el, ev, e) : [];
      if(args === null){ console.error('[ui] bad data-args on', el); return stop; }
      for(const name of fnNames){
        if(!Object.prototype.hasOwnProperty.call(UI_ACTIONS, name)){
          console.error('[ui] unknown action:', name, el);
          continue;
        }
        try{
          const r = UI_ACTIONS[name](...args);
          if(r && typeof r.catch === 'function') r.catch(err => console.error('[ui] ' + name + ' failed:', err));
        }catch(err){ console.error('[ui] ' + name + ' failed:', err); }
      }
    }
    return stop;
  }
  function dispatch(ev, e){
    const t = e.target;
    if(!(t instanceof Element)) return;
    const sel = SELECTORS[ev];
    let el = t.closest(sel);
    while(el){
      if(run(el, ev, e)) return;
      el = el.parentElement ? el.parentElement.closest(sel) : null;
    }
  }
  for(const ev of Object.keys(SELECTORS)){
    document.addEventListener(ev, e => dispatch(ev, e), true);
  }
})();
// UI-DISPATCHER-END>>

// ============================================================================
// v1.59.0 — (1) the phone's Back button steps back ONE screen instead of closing the app;
//           (2) a floating ↑ button jumps to the top of a long page.
//
// Back button: the browser only knows about history entries, and this app never made any,
// so Back left the app. Now, whenever something is open on top of the shelf (a note, the tags
// page, a sheet/popup, a top-bar panel, the find bar, the note editor, select mode, the
// command palette, a zoomed picture) ONE sentinel history entry exists; pressing Back
// closes the top-most of those and, if more are still open, the sentinel is put back. With
// nothing open there is no sentinel, so Back from the shelf leaves the app as usual.
// Nothing here changes how any screen opens or closes: a MutationObserver watches the
// elements that show/hide those layers, so the on-screen buttons keep working exactly as before
// (closing by button just quietly removes the sentinel again).
// ============================================================================
const NAV_OVERLAYS = [ // DOM order = stacking order (a later one sits on top of an earlier one)
  ['overlay', closeAdd],
  ['editOverlay', closeEdit],
  ['exportOverlay', ()=>{ if(!exportRunning) closeExportModal(); }],   // Back never cancels a running export
  ['guideOverlay', closeGuide],
  ['secInfoOverlay', closeSecInfo],
  ['quitOverlay', quitCancel],
  ['authOverlay', closeAuthModal],
  ['busyOverlay', ()=>{}],                                              // a running job: Back does nothing
  ['importPassOverlay', ()=>{ if(!importRunning) closeImportPassModal(); }],
  ['audioLinkOverlay', closeAudioLinkPicker],
  ['mdHelpOverlay', closeMarkdownHelp],
  ['moveCatOverlay', closeMoveCategory],
  ['pdfSrcOverlay', closePdfSrc],
  ['pdfSaveAsOverlay', closePdfSaveAs],
  ['extDelOverlay', closeExtDel],
  ['pdfSigOverlay', closePdfSig],
  ['pdfProtOverlay', closePdfProt],
  ['startPageOverlay', closeStartPage]
];
const NAV = { depth: 0, silent: 0, timer: null, silentTimer: null };
function navLayers(){
  const out = []; // top-most first; each entry is the function that closes that layer
  const lock = document.getElementById('lockScreen');
  if(!lock || !lock.classList.contains('hidden')) return out; // locked: nothing to step back through
  const shown = el => !!el && getComputedStyle(el).display !== 'none';
  if(imgZoomEl) out.push(closeImageZoom);
  if(cmdPaletteOpen) out.push(closeCommandPalette);
  for(let i = NAV_OVERLAYS.length - 1; i >= 0; i--){
    if(shown(document.getElementById(NAV_OVERLAYS[i][0]))) out.push(NAV_OVERLAYS[i][1]);
  }
  if(anyTopBarPanelOpen()) out.push(closeTopBarPanels);
  if(findOpen) out.push(closeFindBar);
  if(pdfCtxEl) out.push(closePdfCtx);
  if(pdfSearch.open && pdfPdfActive()) out.push(closePdfFind);
  const rd = document.getElementById('reader'), tg = document.getElementById('tagsPage');
  if(tg && tg.classList.contains('open')) out.push(closeTagsPage);
  if(rd && rd.classList.contains('open')){
    if(editSession) out.push(cancelEditNote); // asks "Discard your unsaved changes?" only when there are some
    out.push(closeReader);
  }
  if(selectMode) out.push(exitSelectMode);
  return out;
}
function navSchedule(ms){ clearTimeout(NAV.timer); NAV.timer = setTimeout(navSync, ms); }
function navSync(){
  NAV.timer = null;
  if(NAV.silent > 0) return;                       // our own history.go() has not landed yet
  const want = navLayers().length ? 1 : 0;
  if(NAV.depth < want){
    // Chrome skips history entries added before the person has touched the page (e.g. a Start page
    // that opens a note by itself), which would make the first Back leave the app. Wait for a touch.
    if(typeof navigator !== 'undefined' && navigator.userActivation && navigator.userActivation.hasBeenActive === false){
      navSchedule(400); return;
    }
    NAV.depth = 1;
    try{ history.pushState({ smNav: 1 }, ''); }catch(e){ NAV.depth = 0; }
  }else if(NAV.depth > want){
    NAV.depth = 0;
    NAV.silent++;
    // Safety net: if the browser never reports the move, don't stay stuck waiting for it.
    clearTimeout(NAV.silentTimer);
    NAV.silentTimer = setTimeout(()=>{ NAV.silent = 0; navSchedule(0); }, 800);
    try{ history.back(); }catch(e){ NAV.silent = 0; }
  }
}
function navOnPop(){
  if(NAV.silent > 0){                              // the pop we asked for (a layer was closed by its own button)
    NAV.silent--; clearTimeout(NAV.silentTimer); navSchedule(0); return;
  }
  if(NAV.depth > 0){                               // the person pressed Back
    NAV.depth = 0;
    const layers = navLayers();
    if(layers.length){ try{ layers[0](); }catch(err){ console.error('[back] close failed:', err); } }
  }
  navSchedule(40);                                 // re-add the sentinel if something is still open
}
(function installBackButton(){
  if(typeof history === 'undefined' || !history.pushState) return;
  // A reload (e.g. the auto-lock) while something was open leaves a stale sentinel behind: step
  // back off it once so the first Back press isn't wasted on it.
  try{ if(history.state && history.state.smNav){ history.back(); return; } }catch(e){}
  window.addEventListener('popstate', navOnPop);
  if(typeof MutationObserver === 'function'){
    const mo = new MutationObserver(()=>{ navSchedule(40); toTopSchedule(); });
    const attrs = { attributes: true, attributeFilter: ['style', 'class'] };
    const ids = NAV_OVERLAYS.map(o=>o[0]).concat(['reader','tagsPage','cmdPalette','settingsPanel','bmPanel','outlinePanel','indexPanel','findBar','lockScreen','selectBar']);
    ids.forEach(id=>{ const el = document.getElementById(id); if(el) mo.observe(el, attrs); });
    const rc = document.getElementById('rcontent');
    if(rc) mo.observe(rc, { attributes: true, attributeFilter: ['style', 'class'], subtree: true }); // the editor appears inside it
    mo.observe(document.body, { childList: true });                                                   // the zoomed picture is appended to <body>
  }
})();

// ---- Esc key = one step back (v1.59.2) ----
// Same ladder as the phone Back button (navLayers): a zoomed picture, the command palette, a popup
// or sheet, a top-bar panel, the find bar, the note editor, the open note, the tags page, select mode.
// One Esc closes one layer; with nothing open it does nothing. Leaving the note editor asks
// "Discard your unsaved changes?" only when there are some (it is the same as the Cancel button).
// Left alone on purpose: Esc inside a table cell being edited (cancels that cell), while the
// [[ note suggestions are open (closes them), while a drop-down list is open, and during IME input.
function onEscapeKey(e){
  if(e.key !== 'Escape' || e.defaultPrevented || e.isComposing || e.keyCode === 229) return;
  if(e.ctrlKey || e.metaKey || e.altKey || e.shiftKey) return;
  const t = e.target;
  if(t && (t.isContentEditable || t.tagName === 'SELECT')) return;
  if(wikiAC.open && wikiAC.items.length) return;
  const layers = navLayers();
  if(!layers.length) return;
  e.preventDefault(); e.stopPropagation();
  if(noteEditActive()) noteTabFree = true; // keep the old "Esc, then Tab leaves the box" working if the discard question is answered No
  try{ layers[0](); }catch(err){ console.error('[esc] close failed:', err); }
}
document.addEventListener('keydown', onEscapeKey, true);

// ---- Floating ↑ "back to top" button ----
// Whatever scrolls on the current screen: the page itself on the shelf, #rcontent in the reader
// (plus the text box while editing), #tagsPageBody on the tags page.
function scrollersNow(){
  const g = id => document.getElementById(id);
  const tg = g('tagsPage'), rd = g('reader');
  if(tg && tg.classList.contains('open')) return [g('tagsPageBody')];
  if(rd && rd.classList.contains('open')){
    const list = [g('rcontent')];
    if(noteEditActive()) list.unshift(g('mdEditArea'));
    return list;
  }
  return [document.scrollingElement || document.documentElement];
}
const TOTOP_SHOW_AFTER = 400; // px scrolled before the arrow appears
let toTopTimer = null;
function toTopSchedule(){
  if(toTopTimer) return;
  toTopTimer = setTimeout(()=>{ toTopTimer = null; toTopUpdate(); }, 60);
}
function toTopUpdate(){
  const b = document.getElementById('toTopBtn');
  if(!b) return;
  const lock = document.getElementById('lockScreen');
  const locked = !lock || !lock.classList.contains('hidden');
  const far = !locked && scrollersNow().some(s => s && s.scrollTop > TOTOP_SHOW_AFTER);
  b.classList.toggle('show', far);
}
function scrollToTop(){
  const reduce = !!(window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches);
  scrollersNow().forEach(s=>{
    if(!s || s.scrollTop <= 0) return;
    if(!reduce && typeof s.scrollTo === 'function') s.scrollTo({ top: 0, behavior: 'smooth' });
    else s.scrollTop = 0;
  });
}
// scroll events don't bubble, but a capture listener on the document sees every scroller
document.addEventListener('scroll', toTopSchedule, { capture: true, passive: true });

extLoad();
window.addEventListener('focus', ()=>{ extSync(false); }); // back from Obsidian: refresh (no prompt)
