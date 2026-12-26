/* ================================================================
   GrowMark Admin Panel — runs only when the URL hash is #admin.
   - Admin password: set by the owner on first open; only its
     salted SHA-256 hash is kept, in this browser's localStorage.
   - GitHub token: locked with the admin password — PBKDF2
     (SHA-256, 210k rounds, random salt) → AES-256-GCM — and only
     the CIPHERTEXT is stored in the repo (assets/admin-config.json).
     Any device/browser just needs the password: the panel fetches
     the ciphertext, decrypts it in memory, and publishes. The
     plaintext token is never written to any file, and the user
     never pastes it again. A token already saved in a browser is
     migrated into the vault automatically on unlock (no prompt).
   - Publishing writes assets/content.json to the site's GitHub
     repo through the GitHub API; the live site reads that file.
   ================================================================ */
(function () {
  var root = document.getElementById('adminRoot');
  if (!root) return;

  var AUTH_KEY = 'gm_admin_auth_v1';
  var SES_KEY = 'gm_admin_unlocked';
  var SES_PW_KEY = 'gm_admin_pw_session';
  var TOKEN_KEY = 'gm_gh_token';
  var GH_KEY = 'gm_gh_settings';
  var CONTENT_URL = 'assets/content.json';
  var VAULT_URL = 'assets/admin-config.json';
  var VAULT_PATH = 'assets/admin-config.json';

  var state = {
    content: null,
    dirty: false,
    tab: 0,
    built: false,
    token: '',
    sessionPw: '',
    gh: { owner: 'mrAvi17', repo: 'growmark-media', branch: 'main', path: 'assets/content.json' }
  };
  try {
    var savedGh = JSON.parse(localStorage.getItem(GH_KEY) || 'null');
    if (savedGh && savedGh.owner) state.gh = savedGh;
  } catch (e) { /* defaults stay */ }

  /* Is session me upload hui photos ki local copy (data URL), unke
     server path ke saath map ki hui. Preview box hamesha pehle ye
     local copy dikhata hai — photo select karte hi turant preview
     aa jata hai, bina server pe file live hue (GitHub Pages ko
     nayi photo serve karne me 1–2 minute lagte hain, aur tab tak
     server path 404 deta hai — wahi broken-image icon tha). */
  var previewCache = {};

  function $(s, r) { return (r || document).querySelector(s); }
  function $$(s, r) { return Array.prototype.slice.call((r || document).querySelectorAll(s)); }
  function esc(s) { return String(s == null ? '' : s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;'); }
  function getPath(obj, path) {
    var parts = path.split('.'), cur = obj;
    for (var i = 0; i < parts.length; i++) { if (cur == null) return undefined; cur = cur[parts[i]]; }
    return cur;
  }
  function setPath(obj, path, val) {
    var parts = path.split('.'), cur = obj;
    for (var i = 0; i < parts.length - 1; i++) { if (cur[parts[i]] == null) cur[parts[i]] = /^\d+$/.test(parts[i + 1]) ? [] : {}; cur = cur[parts[i]]; }
    cur[parts[parts.length - 1]] = val;
  }
  function setStatus(msg, kind) {
    var el = $('#admStatus');
    if (el) { el.textContent = msg || ''; el.className = 'adm-status' + (kind ? ' ' + kind : ''); }
  }
  /* Big result banner at the top of the panel — every Publish click
     ends with this clearly visible: working / success (with links) /
     failure (with the reason). No silent clicks. */
  function showBanner(html, kind) {
    var b = $('#admBanner');
    if (!b) return;
    b.hidden = false;
    b.className = 'adm-banner ' + (kind || '');
    b.innerHTML = html;
  }
  function markDirty() {
    state.dirty = true;
    setStatus('Unsaved changes hain — "Publish to Site" dabane se ye live site pe chale jayenge.', '');
  }

  /* ---------------- Password (salted SHA-256, browser only) ---------------- */
  function sha256(str) {
    if (window.crypto && crypto.subtle && window.TextEncoder) {
      return crypto.subtle.digest('SHA-256', new TextEncoder().encode(str)).then(function (buf) {
        return Array.prototype.map.call(new Uint8Array(buf), function (b) { return ('0' + b.toString(16)).slice(-2); }).join('');
      });
    }
    // Fallback (non-secure context): simple FNV hash — panel still works.
    var h = 0x811c9dc5;
    for (var i = 0; i < str.length; i++) { h ^= str.charCodeAt(i); h = (h * 0x01000193) >>> 0; }
    return Promise.resolve('fnv' + h.toString(16));
  }
  function getAuth() {
    try { return JSON.parse(localStorage.getItem(AUTH_KEY) || 'null'); } catch (e) { return null; }
  }
  function saveAuth(pw) {
    var salt = Math.random().toString(36).slice(2) + Date.now().toString(36);
    return sha256(salt + '::' + pw).then(function (hash) {
      localStorage.setItem(AUTH_KEY, JSON.stringify({ salt: salt, hash: hash }));
    });
  }
  function fnvHash(str) {
    var h = 0x811c9dc5;
    for (var i = 0; i < str.length; i++) { h ^= str.charCodeAt(i); h = (h * 0x01000193) >>> 0; }
    return 'fnv' + h.toString(16);
  }
  function checkPw(pw) {
    var a = getAuth();
    if (!a) return Promise.resolve(false);
    /* Accept BOTH hash styles: the saved hash may have been created
       with crypto.subtle (HTTPS) on one device/context and the FNV
       fallback in another — checking only one made the CORRECT
       password fail on some laptops/PCs. */
    if (a.hash === fnvHash(a.salt + '::' + pw)) return Promise.resolve(true);
    return sha256(a.salt + '::' + pw).then(function (h) { return h === a.hash; });
  }

  /* ---------------- Encrypted token vault (password-locked, in the repo) ----------------
     The session password is kept only in sessionStorage (this tab,
     gone when the tab closes) so a page reload can still decrypt.
     The vault ciphertext itself is safe to be public: without the
     password it is just random bytes. */
  var vaultCfg = null;
  var vaultFetched = false;

  function b64encode(bytes) {
    var bin = '';
    for (var i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin);
  }
  function b64decode(str) {
    var bin = atob(str);
    var out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }
  function cryptoOK() { return !!(window.crypto && crypto.subtle && window.TextEncoder); }
  function deriveKey(pw, salt) {
    return crypto.subtle.importKey('raw', new TextEncoder().encode(pw), 'PBKDF2', false, ['deriveKey'])
      .then(function (base) {
        return crypto.subtle.deriveKey(
          { name: 'PBKDF2', salt: salt, iterations: 210000, hash: 'SHA-256' },
          base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
      });
  }
  function encryptToken(pw, token) {
    var salt = crypto.getRandomValues(new Uint8Array(16));
    var iv = crypto.getRandomValues(new Uint8Array(12));
    return deriveKey(pw, salt).then(function (key) {
      return crypto.subtle.encrypt({ name: 'AES-GCM', iv: iv }, key, new TextEncoder().encode(token));
    }).then(function (ct) {
      return { v: 1, kdf: 'PBKDF2-SHA256', iter: 210000, salt: b64encode(salt), iv: b64encode(iv), data: b64encode(new Uint8Array(ct)) };
    });
  }
  function decryptToken(pw, cfg) {
    return deriveKey(pw, b64decode(cfg.salt)).then(function (key) {
      return crypto.subtle.decrypt({ name: 'AES-GCM', iv: b64decode(cfg.iv) }, key, b64decode(cfg.data));
    }).then(function (buf) { return new TextDecoder().decode(buf); });
  }
  function fetchVault(force) {
    if (vaultFetched && !force) return Promise.resolve(vaultCfg);
    return fetch(VAULT_URL, { cache: 'no-store' })
      .then(function (r) { return r.ok ? r.json() : null; })
      .catch(function () { return null; })
      .then(function (cfg) {
        vaultFetched = true;
        vaultCfg = (cfg && cfg.data && cfg.salt && cfg.iv) ? cfg : null;
        return vaultCfg;
      });
  }
  function setSessionPw(pw) {
    state.sessionPw = pw || '';
    try {
      if (pw) sessionStorage.setItem(SES_PW_KEY, pw); else sessionStorage.removeItem(SES_PW_KEY);
    } catch (e) {}
  }
  function getSessionPw() {
    if (state.sessionPw) return state.sessionPw;
    try { state.sessionPw = sessionStorage.getItem(SES_PW_KEY) || ''; } catch (e) {}
    return state.sessionPw;
  }
  /* Write the encrypted token into the repo. The token itself is the
     auth for this call, so migration works before state.token is set.
     Silent by design — the user is never asked anything. */
  function saveVaultToRepo(token, pw) {
    if (!cryptoOK() || !token || !pw) return Promise.resolve(false);
    return encryptToken(pw, token).then(function (cfg) {
      vaultCfg = cfg; vaultFetched = true;
      var gh = state.gh;
      var base = 'https://api.github.com/repos/' + gh.owner + '/' + gh.repo + '/contents/' + repoPath(VAULT_PATH);
      var headers = { 'Accept': 'application/vnd.github+json', 'Authorization': 'Bearer ' + token, 'Content-Type': 'application/json' };
      return fetch(base + '?ref=' + encodeURIComponent(gh.branch), { headers: headers })
        .then(function (r) { return r.ok ? r.json() : null; })
        .catch(function () { return null; })
        .then(function (cur) {
          var payload = { message: 'Save password-locked admin token', content: b64EncodeUnicode(JSON.stringify(cfg, null, 2)), branch: gh.branch };
          if (cur && cur.sha) payload.sha = cur.sha;
          return fetch(base, { method: 'PUT', headers: headers, body: JSON.stringify(payload) });
        })
        .then(function (r) { return !!r.ok; })
        .catch(function () { return false; });
    }).catch(function () { return false; });
  }
  /* Get a working token WITHOUT ever asking the user to paste one.
     Returns a Promise for the token ('' agar sach me na mile).
     Order:
     1) Token already in memory / saved in THIS browser — use it, and
        HEAL the repo vault: agar vault kisi purane password se lock
        hai (password kisi doosre device pe badla gaya tha) to use
        current password se dobara lock kar do, taaki baaki devices
        pe bhi wahi current password chale.
     2) Warna repo vault ko current password se kholo — vault hamesha
        FRESH fetch hota hai, taaki kisi doosre device ne use abhi
        dobara lock kiya ho to purani cached copy se fail na ho.
     Publish isi function ka wait karta hai — pehle Publish turant
     check karke "token unlock nahi ho paya" pe ruk jata tha, chahe
     unlock bas chal hi raha ho. */
  var tokenPromise = null;
  function ensureToken() {
    if (state.token) return Promise.resolve(state.token);
    var localTok = '';
    try { localTok = (localStorage.getItem(TOKEN_KEY) || '').trim(); } catch (e) {}
    if (localTok) state.token = localTok;
    if (tokenPromise) return tokenPromise;
    var pw = getSessionPw();
    tokenPromise = (function () {
      if (localTok) {
        if (!pw || !cryptoOK()) return Promise.resolve(localTok);
        return fetchVault().then(function (cfg) {
          if (!cfg) return saveVaultToRepo(localTok, pw).then(function () { return localTok; });
          return decryptToken(pw, cfg).then(function (vt) {
            return vt === localTok ? localTok : saveVaultToRepo(localTok, pw).then(function () { return localTok; });
          }).catch(function () {
            /* Vault purane password se lock hai — is device ke saved
               token se use CURRENT password se dobara lock kar do.
               Yahi woh heal hai jisse phone ka naya password har
               device pe chalne lagta hai. */
            return saveVaultToRepo(localTok, pw).then(function () { return localTok; });
          });
        }).catch(function () { return localTok; });
      }
      if (!pw || !cryptoOK()) return Promise.resolve('');
      return fetchVault(true).then(function (cfg) {
        if (!cfg) return '';
        return decryptToken(pw, cfg).then(function (vt) {
          state.token = vt;
          try { localStorage.setItem(TOKEN_KEY, vt); } catch (e) {}
          var box = $('#ghToken'); if (box && !box.value) box.value = vt;
          return vt;
        }).catch(function () { return ''; });
      }).catch(function () { return ''; });
    })();
    tokenPromise.then(function () { tokenPromise = null; }, function () { tokenPromise = null; });
    return tokenPromise;
  }
  function resolveToken() {
    ensureToken().then(function (tok) {
      if (!tok && getSessionPw()) {
        setStatus('Token abhi unlock nahi hua — lagta hai token purane password se lock hai (password kisi doosre device pe badla gaya tha). Publish dabane par panel ek baar phir koshish karega. Agar phir bhi na ho, to laptop/PC pe panel khol ke current password se login karo — wahan saved token se sab khud sync ho jayega, token paste nahi karna padega.', 'bad');
      }
    });
  }

  /* ---------------- Routing ---------------- */
  function route() {
    if (window.location.hash === '#admin') {
      document.body.classList.add('admin-on');
      document.body.classList.remove('preloading');
      var pre = document.getElementById('preloader');
      if (pre && pre.parentNode) pre.parentNode.removeChild(pre);
      root.hidden = false;
      window.scrollTo(0, 0);
      initAuth();
    } else {
      document.body.classList.remove('admin-on');
      root.hidden = true;
    }
  }
  window.addEventListener('hashchange', route);

  /* ---------------- Password Show/Hide (eye) buttons ----------------
     Har password box ke andar bada "Show / Hide" button: click karne
     se password saaf dikhta hai taaki typing ki galti (capital letter,
     number) turant pakdi jaye — phone aur laptop dono pe. */
  var EYE_SVG = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg>';
  function wireEye(btn, inp) {
    if (!btn || !inp || btn.dataset.wired) return;
    btn.dataset.wired = '1';
    btn.addEventListener('click', function () {
      var show = inp.type === 'password';
      inp.type = show ? 'text' : 'password';
      btn.setAttribute('aria-pressed', show ? 'true' : 'false');
      btn.setAttribute('aria-label', show ? 'Password chhupao' : 'Password dikhao');
      var t = btn.querySelector('span');
      if (t) t.textContent = show ? 'Hide' : 'Show';
      try { inp.focus(); } catch (e) {}
    });
  }
  function attachEye(inp) {
    if (!inp || inp.dataset.eye) return null;
    inp.dataset.eye = '1';
    var parent = inp.parentNode;
    if (!parent) return null;
    var wrap = document.createElement('div');
    wrap.className = 'adm-pw-wrap';
    parent.insertBefore(wrap, inp);
    wrap.appendChild(inp);
    var btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'adm-eye';
    btn.setAttribute('aria-pressed', 'false');
    btn.setAttribute('aria-label', 'Password dikhao');
    btn.innerHTML = EYE_SVG + '<span>Show</span>';
    wrap.appendChild(btn);
    wireEye(btn, inp);
    return btn;
  }
  function wireStaticEyes() {
    $$('.adm-eye').forEach(function (btn) {
      var wrap = btn.closest ? btn.closest('.adm-pw-wrap') : null;
      var inp = wrap ? wrap.querySelector('input') : null;
      wireEye(btn, inp);
    });
  }

  /* ---------------- Auth screens ---------------- */
  var authReady = false;
  function initAuth() {
    if (sessionStorage.getItem(SES_KEY) === '1' && getAuth()) { showApp(); resolveToken(); return; }
    $('#admApp').hidden = true;
    $('#admAuth').hidden = false;
    var has = !!getAuth();
    $('#admSetup').hidden = has;
    $('#admLogin').hidden = !has;
    if (!has) {
      /* New device/browser with no local password yet: if the repo
         already holds the password-locked token, this is a LOGIN
         (the right password decrypts it), not a fresh setup. */
      fetchVault().then(function (cfg) {
        if (cfg && !getAuth()) { $('#admSetup').hidden = true; $('#admLogin').hidden = false; }
      });
    }
    if (authReady) return;
    authReady = true;

    wireStaticEyes();
    var capsHint = $('#admCapsHint');
    if (capsHint) {
      $('#admPw').addEventListener('keyup', function (e) {
        var on = false;
        try { on = !!(e.getModifierState && e.getModifierState('CapsLock')); } catch (err) {}
        capsHint.classList.toggle('on', on);
      });
    }

    $('#admSetupBtn').addEventListener('click', function () {
      var pw = $('#admNewPw').value, pw2 = $('#admNewPw2').value, err = $('#admSetupErr');
      var sBtn = $('#admSetupBtn');
      err.textContent = '';
      if (!pw || pw.length < 6) { err.textContent = 'Password kam se kam 6 characters ka rakho.'; return; }
      if (pw !== pw2) { err.textContent = 'Dono password same nahi hain — dobara check karo.'; return; }
      /* GUARD: Panel pehle se set hai (repo me password-locked token
         vault hai) to naya alag password BANANE hi mat do — yahi woh
         raste tha jisse phone pe naya local password ban gaya aur
         vault purane password pe reh gaya, phir har Publish "token
         unlock nahi ho paya" pe rukta raha. Vault hai to password
         usi se verify hoga; is device pe saved token ho to usi se
         vault naye password se dobara lock (recovery heal) hoga. */
      sBtn.disabled = true;
      fetchVault(true).then(function (cfg) {
        var lt = '';
        try { lt = (localStorage.getItem(TOKEN_KEY) || '').trim(); } catch (e) {}
        function finish(heal) {
          try { sessionStorage.removeItem('gm_admin_reset'); } catch (e) {}
          saveAuth(pw).then(function () {
            setSessionPw(pw);
            sessionStorage.setItem(SES_KEY, '1');
            sBtn.disabled = false;
            showApp();
            if (heal && lt) {
              state.token = lt;
              saveVaultToRepo(lt, pw).then(function () { resolveToken(); });
            } else {
              resolveToken();
            }
          });
        }
        if (!cfg) { finish(false); return; }
        if (!cryptoOK()) {
          sBtn.disabled = false;
          err.textContent = 'Is browser me secure connection (HTTPS) nahi mil raha, isliye saved token check nahi ho paya. Site ko https://growmarkmedia.in se kholo aur dobara try karo.';
          return;
        }
        decryptToken(pw, cfg).then(function (tok) {
          state.token = tok;
          try { localStorage.setItem(TOKEN_KEY, tok); } catch (e) {}
          finish(false);
        }).catch(function () {
          var resetting = false;
          try { resetting = sessionStorage.getItem('gm_admin_reset') === '1'; } catch (e) {}
          if (lt) { finish(true); return; }
          if (resetting) {
            finish(false);
            setTimeout(function () {
              setStatus('Naya admin password set ho gaya hai. Is device pe saved token nahi tha, isliye Publish se pehle ek baar neeche Publish tab me "Advanced \u2014 Token Badlo" khol kar token daalna hoga \u2014 phir wo naye password se lock ho jayega.', 'bad');
              if (typeof openGhAdvanced === 'function') openGhAdvanced();
            }, 600);
            return;
          }
          sBtn.disabled = false;
          $('#admSetup').hidden = true;
          $('#admLogin').hidden = false;
          $('#admLoginErr').textContent = 'Panel pehle se set hai aur ye password usse match nahi hua — isliye naya password nahi banaya gaya (warna token phir lock ho jata). Wahi purana password daalo jo pehle set tha. Agar password kisi doosre device pe badla tha, to laptop/PC pe panel kholo — login fail hone par wahan "Panel Theek Karo" wala recovery button milega, usse sab sync ho jayega, token paste nahi karna padega.';
        });
      });
    });
    [$('#admNewPw'), $('#admNewPw2')].forEach(function (inp) {
      inp.addEventListener('keydown', function (e) { if (e.key === 'Enter') $('#admSetupBtn').click(); });
    });

    /* Recovery tabhi dikhao jab is device pe saved token ho: woh
       token hi woh chaabi hai jisse bina token paste kiye password
       sync aur vault re-lock ho sakta hai (khaas karke laptop pe,
       jahan panel pehle chala tha). */
    function maybeShowRecovery() {
      var lt = '';
      try { lt = (localStorage.getItem(TOKEN_KEY) || '').trim(); } catch (e) {}
      var box = $('#admRecover');
      if (box && lt) box.hidden = false;
    }
    var recBtn = $('#admRecoverBtn');
    if (recBtn) recBtn.addEventListener('click', function () {
      var pw2 = $('#admPw').value, rerr = $('#admRecoverErr');
      if (rerr) rerr.textContent = '';
      if (!pw2 || pw2.length < 6) { if (rerr) rerr.textContent = 'Pehle upar apna naya (current) admin password daalo — kam se kam 6 characters — phir ye button dabao.'; return; }
      var lt = '';
      try { lt = (localStorage.getItem(TOKEN_KEY) || '').trim(); } catch (e) {}
      if (!lt) { if (rerr) rerr.textContent = 'Is device pe saved token nahi mila — recovery sirf us laptop/PC se hogi jahan panel pehle chala tha.'; return; }
      recBtn.disabled = true;
      saveAuth(pw2).then(function () {
        state.token = lt;
        setSessionPw(pw2);
        return saveVaultToRepo(lt, pw2);
      }).then(function (saved) {
        recBtn.disabled = false;
        sessionStorage.setItem(SES_KEY, '1');
        $('#admPw').value = '';
        var rb = $('#admRecover'); if (rb) rb.hidden = true;
        showApp();
        resolveToken();
        setStatus(saved
          ? 'Panel theek ho gaya ✓ — password sync ho gaya hai aur token naye password se lock karke save ho gaya. Ab phone pe bhi yahi password chalega aur Publish seedha hoga.'
          : 'Panel khul gaya hai — is device pe Publish chalega. Token ko naye password se lock karna abhi nahi ho paya (internet/GitHub check karo) — ek baar Publish try karo, panel dobara koshish karega.', saved ? 'ok' : '');
      });
    });

    $('#admLoginBtn').addEventListener('click', function () {
      var pw = $('#admPw').value, err = $('#admLoginErr');
      err.textContent = '';
      var rb0 = $('#admRecover'); if (rb0) rb0.hidden = true;
      var re0 = $('#admRecoverErr'); if (re0) re0.textContent = '';
      function enter() {
        setSessionPw(pw);
        sessionStorage.setItem(SES_KEY, '1');
        $('#admPw').value = '';
        showApp();
        resolveToken();
      }
      /* Pehle is browser ka saved password check karo. Woh fail ho
         to turant repo wale password-locked vault se bhi check karo:
         password kisi doosre device (phone) pe badla/set hua ho to
         laptop ka purana saved hash use reject kar deta tha — yahi
         "laptop/PC pe panel nahi khul raha" wali gadbad thi. Vault
         se khul jaye to is browser ka hash bhi usi password se
         sync ho jata hai, agli baar seedha khulega. */
      function tryVault() {
        fetchVault(true).then(function (cfg) {
          if (!cfg || !cryptoOK()) {
            if (getAuth()) {
              err.textContent = 'Galat password — dobara try karo. Dhyan do: password case-sensitive hai (capital / small letter bilkul waisa hi jaise set kiya tha), aur Caps Lock check kar lo. Password dekhne ke liye upar wala "Show" button dabao.';
            } else {
              err.textContent = 'Is browser me abhi koi password set nahi hai — neeche wala "Panel reset karo" dabakar naya password set karo.';
            }
            maybeShowRecovery();
            return;
          }
          decryptToken(pw, cfg).then(function (tok) {
            state.token = tok;
            try { localStorage.setItem(TOKEN_KEY, tok); } catch (e) {}
            saveAuth(pw).then(enter);
          }).catch(function () {
            err.textContent = 'Galat password — wahi password daalo jo tumne admin panel ke liye set kiya tha. "Show" button dabakar password dekh lo ki sahi type hua hai, aur Caps Lock bhi check kar lo.';
            maybeShowRecovery();
          });
        });
      }
      if (getAuth()) {
        checkPw(pw).then(function (ok) {
          if (ok) enter();
          else tryVault();
        });
      } else {
        tryVault();
      }
    });
    $('#admPw').addEventListener('keydown', function (e) { if (e.key === 'Enter') $('#admLoginBtn').click(); });

    var resetArmed = false;
    function armOrReset(btn, note) {
      if (!resetArmed) {
        resetArmed = true;
        if (note) note.hidden = false;
        btn.textContent = 'Pakka reset karo \u2014 ek baar aur dabao';
        return;
      }
      localStorage.removeItem(AUTH_KEY);
      sessionStorage.removeItem(SES_KEY);
      try { sessionStorage.setItem('gm_admin_reset', '1'); } catch (e) {}
      setSessionPw('');
      resetArmed = false;
      ['#admResetNote', '#admResetNote2'].forEach(function (q) { var n = $(q); if (n) n.hidden = true; });
      ['#admResetBtn', '#admResetBtn2'].forEach(function (q) { var b = $(q); if (b) b.textContent = 'Password bhool gaye? Admin password reset karo'; });
      $('#admLogin').hidden = true;
      $('#admSetup').hidden = false;
      $('#admLoginErr').textContent = '';
      var se = $('#admSetupErr');
      if (se) se.textContent = 'Password reset ho gaya \u2014 ab upar naya admin password set karo.';
      var np = $('#admNewPw'); if (np) np.focus();
    }
    var rb1 = $('#admResetBtn');
    if (rb1) rb1.addEventListener('click', function () { armOrReset(rb1, $('#admResetNote')); });
    var rb2 = $('#admResetBtn2');
    if (rb2) rb2.addEventListener('click', function () { armOrReset(rb2, $('#admResetNote2')); });

  }

  function showApp() {
    $('#admAuth').hidden = true;
    $('#admApp').hidden = false;
    if (state.built) return;
    loadContent();
  }

  /* ---------------- Load content: content.json first, else scrape the page ---------------- */
  function loadContent() {
    setStatus('Site ka current content load ho raha hai…', '');
    fetch(CONTENT_URL, { cache: 'no-store' })
      .then(function (r) { return r.ok ? r.json() : null; })
      .catch(function () { return null; })
      .then(function (data) {
        if (data && typeof data === 'object') {
          state.content = data;
          setStatus('Content load ho gaya. Koi bhi change karke "Publish to Site" dabao — changes repo me save hokar ~2 minute me live ho jayenge.', 'ok');
        } else {
          state.content = scrapeDOM();
          setStatus('content.json nahi mila — page ke current content se panel bhar diya hai. Pehli baar Publish karne se content.json ban jayega.', '');
        }
        buildUI();
      });
  }

  function rowValue(row) {
    var span = row ? row.querySelector('span') : null;
    if (!span) return '';
    var small = span.querySelector('small');
    var txt = span.textContent || '';
    if (small) txt = txt.replace(small.textContent, '');
    return txt.trim();
  }
  function btnLabel(btn) {
    if (!btn) return '';
    var t = btn.querySelector('.btn-txt');
    if (t) return t.textContent.trim();
    for (var i = 0; i < btn.childNodes.length; i++) {
      if (btn.childNodes[i].nodeType === 3 && btn.childNodes[i].textContent.trim()) return btn.childNodes[i].textContent.trim();
    }
    return btn.textContent.trim();
  }

  function scrapeDOM() {
    var c = {};
    var rootEl = document.documentElement;
    function csVar(name) {
      var v = rootEl.style.getPropertyValue(name);
      if (!v && window.getComputedStyle) v = getComputedStyle(rootEl).getPropertyValue(name);
      return (v || '').trim();
    }
    c.theme = { accent: csVar('--orange') || '#f2621c', accentDeep: csVar('--orange-deep') || '#d94e0b', accentSoft: csVar('--orange-soft') || '#fff1e8', logo: 'assets/logo-light.png' };
    var logoImg = $('header.site .logo-badge img');
    if (logoImg) c.theme.logo = logoImg.getAttribute('src') || c.theme.logo;

    var tag = $('.hero-tag');
    c.hero = {
      tag: tag ? tag.textContent.trim() : '',
      titleHtml: $('.hero h1') ? $('.hero h1').innerHTML : '',
      lede: $('.hero p.lede') ? $('.hero p.lede').textContent.trim() : '',
      btnPrimary: btnLabel($$('.hero-actions .btn')[0]),
      btnSecondary: btnLabel($$('.hero-actions .btn')[1]),
      stats: $$('.hero-stats .stat').map(function (st) {
        return { value: st.querySelector('b') ? st.querySelector('b').textContent.trim() : '', label: st.querySelector('small') ? st.querySelector('small').textContent.trim() : '' };
      })
    };
    var spans = $$('#marqueeTrack span');
    c.marquee = spans.slice(0, Math.ceil(spans.length / 2)).map(function (s) { return s.textContent.trim(); });

    c.services = {
      headingHtml: $('#services .sec-head h2') ? $('#services .sec-head h2').innerHTML : '',
      intro: $('#services .sec-head p') ? $('#services .sec-head p').textContent.trim() : '',
      groups: $$('#services .svc-group-label').map(function (g) { return g.textContent.replace(/^\d+/, '').trim(); }),
      cards: $$('#services .svc-card').map(function (card) {
        return {
          title: card.querySelector('h3') ? card.querySelector('h3').textContent.trim() : '',
          desc: card.querySelector('p') ? card.querySelector('p').textContent.trim() : '',
          points: $$('li', card).map(function (li) { return li.textContent.trim(); })
        };
      })
    };

    c.about = {
      headingHtml: $('#about .sec-head h2') ? $('#about .sec-head h2').innerHTML : '',
      paragraphs: $$('.about-copy > p').map(function (p) { return p.innerHTML; }),
      checklist: $$('.check-list li').map(function (li) { return li.textContent.trim(); }),
      panelTitle: $('.about-panel h3') ? $('.about-panel h3').textContent.trim() : '',
      panelIntro: $('.about-panel > p') ? $('.about-panel > p').textContent.trim() : '',
      steps: $$('.process .step').map(function (st) {
        return { title: st.querySelector('h4') ? st.querySelector('h4').textContent.trim() : '', desc: st.querySelector('p') ? st.querySelector('p').textContent.trim() : '' };
      })
    };

    var shows = $$('#portfolio .showcase');
    function showData(i) {
      var sh = shows[i];
      if (!sh) return { title: '', count: '', sub: '' };
      return {
        title: sh.querySelector('.show-head h3') ? sh.querySelector('.show-head h3').textContent.trim() : '',
        count: sh.querySelector('.show-head .count') ? sh.querySelector('.show-head .count').textContent.trim() : '',
        sub: sh.querySelector('.show-sub') ? sh.querySelector('.show-sub').innerHTML : ''
      };
    }
    c.portfolio = {
      headingHtml: $('#portfolio .sec-head h2') ? $('#portfolio .sec-head h2').innerHTML : '',
      intro: $('#portfolio .sec-head p') ? $('#portfolio .sec-head p').textContent.trim() : '',
      insta: showData(0), pack: showData(1), social: showData(2), ads: showData(3), logo: showData(4)
    };

    c.instaCards = $$('#railInsta > article').map(function (card) {
      var cap = card.querySelector('.post-cap p');
      var capHtml = cap ? cap.innerHTML.replace(/^\s*<b>growmark_media<\/b>\s*/, '') : '';
      var d = {
        label: card.querySelector('.post-head small') ? card.querySelector('.post-head small').textContent.trim() : '',
        title: card.querySelector('.ig-ptitle') ? card.querySelector('.ig-ptitle').textContent.trim() : '',
        image: card.querySelector('.ig-main') ? card.querySelector('.ig-main').getAttribute('src') : '',
        captionHtml: capHtml,
        link: card.querySelector('.ig-open') ? card.querySelector('.ig-open').getAttribute('href') : ''
      };
      var slides = $$('.ig-thumb', card).map(function (t) { return t.getAttribute('data-src'); }).filter(Boolean);
      if (slides.length) d.slides = slides;
      return d;
    });

    c.packCards = $$('#railPack > article').map(function (card) {
      var meta = { title: card.querySelector('.pk-meta h4') ? card.querySelector('.pk-meta h4').textContent.trim() : '', desc: card.querySelector('.pk-meta p') ? card.querySelector('.pk-meta p').textContent.trim() : '' };
      var stage = card.querySelector('.pk-stage');
      if (stage && stage.classList.contains('photo')) {
        var im = stage.querySelector('img');
        return { type: 'photo', image: im ? im.getAttribute('src') : '', title: meta.title, desc: meta.desc };
      }
      var pack = stage ? stage.querySelector('.pack') : null;
      var d = { type: 'pack', shape: pack ? (pack.className.replace('pack', '').trim() || 'pouch') : 'pouch', bg: stage ? (stage.style.background || stage.style.backgroundColor || '') : '', p1: pack ? pack.style.getPropertyValue('--p1').trim() : '', p2: pack ? pack.style.getPropertyValue('--p2').trim() : '', title: meta.title, desc: meta.desc };
      if (pack) {
        var lid = pack.style.getPropertyValue('--lid').trim(); if (lid) d.lid = lid;
        var seal = pack.querySelector('.seal'); if (seal) d.seal = seal.textContent.trim();
        ['pb', 'pn', 'ps', 'pw'].forEach(function (k) { var el = pack.querySelector('.' + k); d[k] = el ? el.textContent.trim() : ''; });
      }
      return d;
    });

    c.socialCards = $$('#railSocial > article').map(function (card) {
      var base = {
        av: card.querySelector('.post-head .av') ? card.querySelector('.post-head .av').textContent.trim() : '',
        name: card.querySelector('.post-head b') ? card.querySelector('.post-head b').textContent.trim() : '',
        label: card.querySelector('.post-head small') ? card.querySelector('.post-head small').textContent.trim() : '',
        captionHtml: card.querySelector('.post-cap p') ? card.querySelector('.post-cap p').innerHTML : ''
      };
      var media = card.querySelector('.post-media');
      if (media) {
        base.type = 'media';
        var im = media.querySelector('img'); base.image = im ? im.getAttribute('src') : '';
        var off = media.querySelector('.offer'); base.offer = off ? off.textContent.trim() : '';
        return base;
      }
      var artEl = card.querySelector('.post-art');
      base.type = 'art';
      if (artEl) {
        base.p1 = artEl.style.getPropertyValue('--p1').trim(); base.p2 = artEl.style.getPropertyValue('--p2').trim();
        base.artTitle = artEl.querySelector('b') ? artEl.querySelector('b').textContent.trim() : '';
        $$(':scope > span', artEl).forEach(function (sp) { if (!sp.classList.contains('pa-off') && !sp.classList.contains('pa-icon')) base.artSub = sp.textContent.trim(); });
        var po = artEl.querySelector('.pa-off'); base.offer = po ? po.textContent.trim() : '';
      }
      return base;
    });

    c.adsCards = $$('#railAds > article').map(function (card) {
      var a = card.querySelector('a.ad-photo'), im = card.querySelector('.ad-photo img');
      return {
        title: card.querySelector('.pk-meta h4') ? card.querySelector('.pk-meta h4').textContent.trim() : '',
        desc: card.querySelector('.pk-meta p') ? card.querySelector('.pk-meta p').textContent.trim() : '',
        image: im ? im.getAttribute('src') : '',
        link: a ? a.getAttribute('href') : ''
      };
    });

    c.logoCards = $$('#railLogo > article').map(function (card) {
      var stage = card.querySelector('.logo-stage');
      var mark = stage ? stage.querySelector('.mark') : null;
      var limg = stage ? stage.querySelector('img.logo-img') : null;
      return {
        image: limg ? (limg.getAttribute('src') || '') : '',
        nameHtml: stage && stage.querySelector('b') ? stage.querySelector('b').innerHTML : '',
        small: stage && stage.querySelector('small') ? stage.querySelector('small').textContent.trim() : '',
        bg: stage ? stage.style.getPropertyValue('--bg').trim() : '', fg: stage ? stage.style.getPropertyValue('--fg').trim() : '', ac: stage ? stage.style.getPropertyValue('--ac').trim() : '',
        shape: mark && mark.classList.contains('sq') ? 'sq' : 'round',
        title: card.querySelector('.logo-meta h4') ? card.querySelector('.logo-meta h4').textContent.trim() : '',
        desc: card.querySelector('.logo-meta p') ? card.querySelector('.logo-meta p').textContent.trim() : ''
      };
    });

    c.web = {
      headingHtml: $('.ws-head h3') ? $('.ws-head h3').innerHTML : '',
      intro: $('.ws-head p') ? $('.ws-head p').textContent.trim() : '',
      chips: $$('.ws-chips span').map(function (s) { return s.textContent.replace(/^\d+/, '').trim(); }),
      cards: $$('.ws-grid .work-card').map(function (card) {
        var d = { title: card.querySelector('h3') ? card.querySelector('h3').textContent.trim() : '', desc: card.querySelector('.meta p') ? card.querySelector('.meta p').textContent.trim() : '', tag: card.querySelector('.tag') ? card.querySelector('.tag').textContent.trim() : '' };
        var im = card.querySelector('.thumb img'); if (im) d.image = im.getAttribute('src');
        return d;
      })
    };

    c.brandsSection = {
      headingHtml: $('#brands .sec-head h2') ? $('#brands .sec-head h2').innerHTML : '',
      intro: $('#brands .sec-head p') ? $('#brands .sec-head p').textContent.trim() : ''
    };
    c.brands = $$('.brand-grid > article').map(function (tile) {
      var im = tile.querySelector('.bimg img');
      return {
        name: tile.querySelector('h3') ? tile.querySelector('h3').textContent.trim() : '',
        initials: tile.querySelector('.bmark') ? tile.querySelector('.bmark').textContent.trim() : '',
        b1: tile.style.getPropertyValue('--b1').trim(), b2: tile.style.getPropertyValue('--b2').trim(),
        image: im ? im.getAttribute('src') : '',
        detail: tile.querySelector('.bbody > p') ? tile.querySelector('.bbody > p').textContent.trim() : '',
        tag: tile.querySelector('.btag') ? tile.querySelector('.btag').textContent.trim() : ''
      };
    });

    c.why = {
      headingHtml: $('#why-us .sec-head h2') ? $('#why-us .sec-head h2').innerHTML : '',
      intro: $('#why-us .sec-head p') ? $('#why-us .sec-head p').textContent.trim() : '',
      cards: $$('.why-card').map(function (card) {
        return { title: card.querySelector('h3') ? card.querySelector('h3').textContent.trim() : '', desc: card.querySelector('p') ? card.querySelector('p').textContent.trim() : '' };
      }),
      bandText: $('.why-band p') ? $('.why-band p').textContent.trim() : '',
      bandBtn: btnLabel($('.why-band .btn'))
    };

    c.who = {
      headingHtml: $('#who-we-are .sec-head h2') ? $('#who-we-are .sec-head h2').innerHTML : '',
      paragraphs: $$('.who-copy > p').map(function (p) { return p.innerHTML; }),
      values: $$('.value-card').map(function (card) {
        return { title: card.querySelector('h3') ? card.querySelector('h3').textContent.trim() : '', desc: card.querySelector('p') ? card.querySelector('p').textContent.trim() : '' };
      }),
      rolesTitle: $('.team-strip h3') ? $('.team-strip h3').textContent.trim() : '',
      roles: $$('.roles li').map(function (li) { return li.textContent.replace(/^\d+/, '').trim(); })
    };

    var rows = $$('.contact-details > *');
    c.contact = {
      headingHtml: $('#contact .sec-head h2') ? $('#contact .sec-head h2').innerHTML : '',
      intro: $('#contact .sec-head p') ? $('#contact .sec-head p').textContent.trim() : '',
      steps: $$('.next-steps .ns').map(function (ns) {
        return { title: ns.querySelector('h3') ? ns.querySelector('h3').textContent.trim() : '', desc: ns.querySelector('p') ? ns.querySelector('p').textContent.trim() : '' };
      }),
      phoneDisplay: rowValue(rows[0]),
      phoneLink: rows[0] && rows[0].getAttribute ? (rows[0].getAttribute('href') || 'tel:+918368737562') : 'tel:+918368737562',
      whatsappDisplay: rowValue(rows[1]),
      whatsappLink: rows[1] && rows[1].getAttribute ? (rows[1].getAttribute('href') || '') : '',
      email: rowValue(rows[2]),
      instagramDisplay: rowValue(rows[3]),
      instagramUrl: rows[3] && rows[3].getAttribute ? (rows[3].getAttribute('href') || '') : '',
      address: rowValue(rows[4]),
      noteHtml: $('.contact-note') ? $('.contact-note').innerHTML : '',
      serviceOptions: $$('#csList .cs-opt').map(function (o) { return o.getAttribute('data-value'); })
    };

    c.footer = {
      about: $('footer.site .footer-grid > div:first-child > p') ? $('footer.site .footer-grid > div:first-child > p').textContent.trim() : '',
      ctaText: $('.footer-cta > p') ? $('.footer-cta > p').textContent.trim() : ''
    };
    return c;
  }

  /* ---------------- Form building blocks ---------------- */
  function el(tag, cls, html) {
    var e = document.createElement(tag);
    if (cls) e.className = cls;
    if (html != null) e.innerHTML = html;
    return e;
  }
  function fieldWrap(label, control, hint) {
    var w = el('div', 'adm-field');
    var l = el('label', null, esc(label));
    w.appendChild(l);
    w.appendChild(control);
    if (hint) { var h = el('span', 'hint', esc(hint)); w.appendChild(h); }
    return w;
  }
  function bindInput(inp, path) {
    inp.value = getPath(state.content, path) == null ? '' : getPath(state.content, path);
    inp.addEventListener('input', function () { setPath(state.content, path, inp.value); markDirty(); });
    return inp;
  }
  function fText(path, label, hint) {
    var inp = el('input'); inp.type = 'text';
    return fieldWrap(label, bindInput(inp, path), hint);
  }
  function fArea(path, label, hint, rows) {
    var inp = el('textarea'); inp.rows = rows || 3;
    return fieldWrap(label, bindInput(inp, path), hint);
  }
  function fLines(path, label, hint) {
    var inp = el('textarea'); inp.rows = 4;
    var arr = getPath(state.content, path);
    inp.value = Array.isArray(arr) ? arr.join('\n') : '';
    inp.addEventListener('input', function () {
      setPath(state.content, path, inp.value.split('\n').map(function (s) { return s.trim(); }).filter(Boolean));
      markDirty();
    });
    return fieldWrap(label, inp, hint || 'Har item ek nayi line pe likho.');
  }
  function fColor(path, label) {
    var row = el('div', 'adm-color-row');
    var pick = el('input'); pick.type = 'color';
    var txt = el('input'); txt.type = 'text';
    var v = getPath(state.content, path) || '#f2621c';
    pick.value = /^#[0-9a-f]{6}$/i.test(v) ? v : '#f2621c';
    txt.value = v;
    pick.addEventListener('input', function () { txt.value = pick.value; setPath(state.content, path, pick.value); markDirty(); });
    txt.addEventListener('input', function () {
      setPath(state.content, path, txt.value); markDirty();
      if (/^#[0-9a-f]{6}$/i.test(txt.value)) pick.value = txt.value;
    });
    row.appendChild(pick); row.appendChild(txt);
    return fieldWrap(label, row);
  }
  function fImage(path, label, hint, onUpload) {
    var box = el('div', 'adm-img-box');
    var img = el('img', 'adm-img-preview'); img.alt = '';
    var empty = el('div', 'adm-img-empty', 'No Photo');
    var side = el('div', 'adm-img-side');
    var up = el('label', 'adm-upload-big', '&#8682; Upload Image<input type="file" accept="image/*" />');
    var file = up.querySelector('input');
    var remove = el('button', 'adm-img-remove', 'Photo hatao'); remove.type = 'button';
    var pathWrap = el('div', 'adm-img-path');
    var inp = el('input'); inp.type = 'text'; inp.placeholder = 'Photo ka path / link (khud bhara jayega)';
    inp.value = getPath(state.content, path) || '';
    pathWrap.appendChild(inp);
    /* Preview ka rule: jo photo ABHI chuni gayi hai, wahi turant
       dikhegi — pehle uski local copy (data URL) se. Server wala
       path sirf tab load karo jab is session me local copy na ho,
       aur wo load fail ho to broken icon kabhi mat dikhao: photo
       chhupa karke thodi-thodi der me dobara try karo (nayi upload
       hui photo ko live hone me 1–2 minute lag sakte hain). */
    var localData = '';
    var uploading = false;
    var retryTimer = null;
    var retries = 0;
    function showPlaceholder(text) {
      img.style.display = 'none';
      empty.style.display = '';
      empty.textContent = text;
    }
    function loadPreview(src) {
      showPlaceholder('Photo load ho rahi hai…');
      img.onload = function () {
        if (retryTimer) { clearTimeout(retryTimer); retryTimer = null; }
        empty.style.display = 'none';
        img.style.display = '';
      };
      img.onerror = function () {
        if (src.indexOf('data:') === 0) {
          showPlaceholder('Photo panel me save hai ✓ — preview yahan nahi khula, Publish ke baad live site pe dikhegi.');
          return;
        }
        if (retries >= 6) {
          showPlaceholder('Photo save hai ✓ — preview abhi nahi khula. Publish ke baad live site pe dikhegi.');
          return;
        }
        retries++;
        showPlaceholder('Photo lag gayi hai ✓ — preview aa raha hai, thoda ruko…');
        if (retryTimer) clearTimeout(retryTimer);
        retryTimer = setTimeout(function () {
          img.src = src + (src.indexOf('?') >= 0 ? '&' : '?') + 'gmv=' + Date.now();
        }, Math.min(retries * 4000, 20000));
      };
      img.src = src;
    }
    function refresh() {
      if (retryTimer) { clearTimeout(retryTimer); retryTimer = null; }
      retries = 0;
      var v = inp.value || '';
      remove.style.display = v ? '' : 'none';
      var src = '';
      if (uploading && localData) src = localData;
      else if (v && previewCache[v]) src = previewCache[v];
      else if (v) src = v;
      else if (localData) src = localData;
      if (!src) {
        img.onload = null; img.onerror = null;
        img.removeAttribute('src');
        showPlaceholder('No Photo');
        return;
      }
      loadPreview(src);
    }
    inp.addEventListener('input', function () {
      setPath(state.content, path, inp.value); markDirty(); refresh();
    });
    file.addEventListener('change', function () {
      if (!file.files || !file.files[0]) return;
      var picked = file.files[0];
      uploading = true;
      /* Pehle chuni gayi file ko isi device pe padh ke TURANT
         preview dikhao — upload/Publish ka wait bilkul nahi. */
      var lr = new FileReader();
      lr.onload = function () { localData = String(lr.result || ''); refresh(); };
      lr.readAsDataURL(picked);
      handleUpload(picked, function (url, previewData) {
        uploading = false;
        if (previewData) previewCache[url] = previewData;
        if (localData) previewCache[url] = localData;
        inp.value = url;
        setPath(state.content, path, url); markDirty(); refresh();
        if (onUpload) onUpload(url);
      });
      file.value = '';
    });
    remove.addEventListener('click', function () {
      localData = ''; uploading = false;
      inp.value = '';
      setPath(state.content, path, ''); markDirty(); refresh();
    });
    side.appendChild(up); side.appendChild(remove); side.appendChild(pathWrap);
    box.appendChild(img); box.appendChild(empty); box.appendChild(side);
    refresh();
    return fieldWrap(label, box, hint || 'Photo badalne ke liye bada orange "Upload Image" button dabao — photo khud lag jayegi. Phir upar "Publish / Submit" dabana hai.');
  }
  function fSelect(path, label, options) {
    var sel = el('select');
    sel.innerHTML = options.map(function (o) { return '<option value="' + esc(o[0]) + '">' + esc(o[1]) + '</option>'; }).join('');
    sel.value = getPath(state.content, path) || options[0][0];
    sel.addEventListener('change', function () { setPath(state.content, path, sel.value); markDirty(); });
    return fieldWrap(label, sel);
  }

  /* Generic repeatable list editor: items at `path`, each rendered from `fields`.
     Fields with adv:true go inside a closed "Advanced" box so the card stays
     simple: photo + title + text up front, colours wagera peeche. */
  function listEditor(path, fields, newItem, itemName) {
    var container = el('div');
    function render() {
      container.innerHTML = '';
      var items = getPath(state.content, path) || [];
      var note = el('div', 'adm-list-note', 'Total ' + items.length + ' items hain. Har card me sabse upar PHOTO hai — "Upload Image" se badlo, neeche text badlo. Naya item jodne ke liye sabse neeche wala bada "+ Add New" button dabao. Ho jaye to upar "Publish / Submit" dabao.');
      container.appendChild(note);
      items.forEach(function (item, idx) {
        var card = el('div', 'adm-item');
        var head = el('div', 'adm-item-head');
        head.appendChild(el('span', 'n', String(idx + 1)));
        head.appendChild(el('b', null, esc(itemName ? itemName(item, idx) : ('Item ' + (idx + 1)))));
        var up = el('button', 'adm-mini', '&#8593;'); up.type = 'button'; up.title = 'Upar le jao';
        var dn = el('button', 'adm-mini', '&#8595;'); dn.type = 'button'; dn.title = 'Neeche le jao';
        var del = el('button', 'adm-mini del', 'Delete'); del.type = 'button';
        up.addEventListener('click', function () { if (idx > 0) { items.splice(idx - 1, 0, items.splice(idx, 1)[0]); setPath(state.content, path, items); markDirty(); render(); } });
        dn.addEventListener('click', function () { if (idx < items.length - 1) { items.splice(idx + 1, 0, items.splice(idx, 1)[0]); setPath(state.content, path, items); markDirty(); render(); } });
        del.addEventListener('click', function () {
          if (del.dataset.armed) { items.splice(idx, 1); setPath(state.content, path, items); markDirty(); render(); }
          else { del.dataset.armed = '1'; del.textContent = 'Pakka delete?'; setTimeout(function () { del.dataset.armed = ''; del.textContent = 'Delete'; }, 2600); }
        });
        head.appendChild(up); head.appendChild(dn); head.appendChild(del);
        card.appendChild(head);
        var advBox = null;
        fields.forEach(function (f) {
          var p = path + '.' + idx + '.' + f.k;
          var node;
          if (f.t === 'area') node = fArea(p, f.label, f.hint, f.rows);
          else if (f.t === 'color') node = fColor(p, f.label);
          else if (f.t === 'image') {
            var cb = null;
            if (f.autoSet) cb = function () {
              setPath(state.content, path + '.' + idx + '.' + f.autoSet.k, f.autoSet.v);
              var selWrap = card.querySelector('[data-field="' + f.autoSet.k + '"] select');
              if (selWrap) selWrap.value = f.autoSet.v;
              markDirty();
            };
            node = fImage(p, f.label, f.hint, cb);
          }
          else if (f.t === 'lines') node = fLines(p, f.label, f.hint);
          else if (f.t === 'select') node = fSelect(p, f.label, f.options);
          else node = fText(p, f.label, f.hint);
          if (f.half) node.classList.add('adm-half');
          node.setAttribute('data-field', f.k);
          if (f.adv) {
            if (!advBox) {
              advBox = el('details', 'adm-adv');
              advBox.appendChild(el('summary', null, 'Advanced settings (rang / design) — sirf zaroorat ho to kholo'));
              card.appendChild(advBox);
            }
            advBox.appendChild(node);
          } else {
            card.appendChild(node);
          }
        });
        container.appendChild(card);
      });
      var add = el('button', 'adm-add-big', '+ Add New — Naya Add Karo'); add.type = 'button';
      add.addEventListener('click', function () {
        var items2 = getPath(state.content, path) || [];
        items2.push(JSON.parse(JSON.stringify(newItem)));
        setPath(state.content, path, items2);
        markDirty(); render();
        var cards = container.querySelectorAll('.adm-item');
        if (cards.length) cards[cards.length - 1].scrollIntoView({ behavior: 'smooth', block: 'center' });
      });
      container.appendChild(add);
    }
    render();
    return container;
  }

  function panelHead(panel, title, sub) {
    panel.appendChild(el('h2', null, esc(title)));
    if (sub) panel.appendChild(el('p', 'adm-sub', esc(sub)));
  }

  /* ---------------- Tabs & panels ---------------- */
  var PRESETS = [
    { name: 'GrowMark Orange', accent: '#f2621c', deep: '#d94e0b', soft: '#fff1e8' },
    { name: 'Ocean Blue', accent: '#0e7fd9', deep: '#0a5fad', soft: '#e8f3fd' },
    { name: 'Emerald Green', accent: '#0e9f6e', deep: '#0b7d57', soft: '#e7f7f0' },
    { name: 'Crimson Red', accent: '#dc2626', deep: '#b91c1c', soft: '#fdecec' },
    { name: 'Royal Indigo', accent: '#4f46e5', deep: '#3f37c9', soft: '#eeeafd' },
    { name: 'Rose Pink', accent: '#db2777', deep: '#b31c5f', soft: '#fdeef6' }
  ];

  var TABS = [
    { id: 'theme', label: 'Theme & Logo', build: function (p) {
      panelHead(p, 'Theme & Logo', 'Pehle GrowMark ka LOGO badlo, phir site ka rang (theme). Ho jaye to upar "Publish / Submit" dabao.');
      p.appendChild(el('h3', null, '1) GrowMark Logo'));
      p.appendChild(fImage('theme.logo', 'Logo Photo', 'Logo badalne ke liye "Upload Image" dabao. Yehi logo poori site pe dikhta hai — upar wala menu, footer, sab jagah.'));
      p.appendChild(el('h3', null, '2) Site ka Rang (Theme)'));
      p.appendChild(el('p', 'adm-sub', 'Ek rang chuno — buttons aur headings ka rang isi se badlega. Bas ek click, aur kuch nahi karna.'));
      var presets = el('div', 'adm-presets');
      PRESETS.forEach(function (pr) {
        var b = el('button', 'adm-preset', '<i style="--pc:' + pr.accent + '"></i>' + esc(pr.name));
        b.type = 'button';
        b.addEventListener('click', function () {
          setPath(state.content, 'theme.accent', pr.accent);
          setPath(state.content, 'theme.accentDeep', pr.deep);
          setPath(state.content, 'theme.accentSoft', pr.soft);
          markDirty(); buildUI(true);
          setStatus('Theme "' + pr.name + '" laga diya — Publish karne pe live site pe dikhega.', 'ok');
        });
        presets.appendChild(b);
      });
      p.appendChild(presets);
      var adv = el('details', 'adm-adv');
      adv.appendChild(el('summary', null, 'Apna khud ka rang banana hai? (Advanced)'));
      adv.appendChild(fColor('theme.accent', 'Accent colour (main)'));
      adv.appendChild(fColor('theme.accentDeep', 'Accent colour (dark / hover)'));
      adv.appendChild(fColor('theme.accentSoft', 'Accent colour (halka background)'));
      p.appendChild(adv);
    } },
    { id: 'hero', label: 'Hero & Marquee', build: function (p) {
      panelHead(p, 'Hero Section', 'Site ke sabse upar wala hissa — badi heading, tagline, buttons aur numbers.');
      p.appendChild(fText('hero.tag', 'Chhota tag (upar wali pill)', 'Jaise: Digital Marketing × Graphic Design'));
      p.appendChild(fArea('hero.titleHtml', 'Badi heading (HTML)', 'Line todne ke liye <br /> use karo. Orange word ke liye: <span class="accent">word</span> · Outline word ke liye: <span class="outline">word</span>', 3));
      p.appendChild(fArea('hero.lede', 'Heading ke neeche wala paragraph', null, 3));
      var g = el('div', 'adm-grid2');
      g.appendChild(fText('hero.btnPrimary', 'Pehla button (orange)'));
      g.appendChild(fText('hero.btnSecondary', 'Doosra button'));
      p.appendChild(g);
      p.appendChild(el('h3', null, 'Numbers (stats)'));
      p.appendChild(listEditor('hero.stats', [
        { k: 'value', label: 'Number' }, { k: 'label', label: 'Uske neeche ki line' }
      ], { value: '0', label: '' }, function (it) { return 'Stat — ' + (it.value || ''); }));
      p.appendChild(el('hr', 'adm-divider'));
      p.appendChild(el('h3', null, 'Marquee (chalti hui patti)'));
      p.appendChild(fLines('marquee', 'Marquee items', 'Orange patti me chalne wale shabd — har item ek line pe.'));
    } },
    { id: 'services', label: 'Services', build: function (p) {
      panelHead(p, 'Services Section', 'Heading, intro aur saare 8 service cards — title, description aur bullet points.');
      p.appendChild(fArea('services.headingHtml', 'Section heading (HTML)', 'Orange word: <span class="accent">word</span>', 2));
      p.appendChild(fArea('services.intro', 'Intro paragraph', null, 3));
      var g = el('div', 'adm-grid2');
      g.appendChild(fText('services.groups.0', 'Group 1 ka naam'));
      g.appendChild(fText('services.groups.1', 'Group 2 ka naam'));
      p.appendChild(g);
      p.appendChild(el('h3', null, 'Service cards (pehle 4 = Group 1, baaki 4 = Group 2)'));
      p.appendChild(listEditor('services.cards', [
        { k: 'title', label: 'Service ka naam' },
        { k: 'desc', t: 'area', label: 'Description', rows: 2 },
        { k: 'points', t: 'lines', label: 'Bullet points', hint: 'Har point ek line pe.' }
      ], { title: 'New Service', desc: '', points: [] }, function (it) { return it.title || 'Service'; }));
    } },
    { id: 'about', label: 'About', build: function (p) {
      panelHead(p, 'About Section', '"About GrowMark" wala hissa — paragraphs, tick-list aur "How we work" ke 4 steps.');
      p.appendChild(fArea('about.headingHtml', 'Section heading (HTML)', 'Orange word: <span class="accent">word</span>', 2));
      p.appendChild(fLines('about.paragraphs', 'Paragraphs (HTML allowed)', 'Har paragraph ek line pe likho — beech me Enter dabane se naya paragraph nahi, nayi line banegi, isliye har paragraph ko ek hi lambi line me rakho. Bold ke liye <strong>word</strong>.'));
      p.appendChild(fLines('about.checklist', 'Tick wali list', 'Har item ek line pe.'));
      p.appendChild(fText('about.panelTitle', '"How we work" box ka title'));
      p.appendChild(fArea('about.panelIntro', 'Box ka intro', null, 2));
      p.appendChild(el('h3', null, 'Process steps'));
      p.appendChild(listEditor('about.steps', [
        { k: 'title', label: 'Step ka naam' }, { k: 'desc', t: 'area', label: 'Description', rows: 2 }
      ], { title: 'New Step', desc: '' }, function (it) { return it.title || 'Step'; }));
    } },
    { id: 'portfolio', label: 'Portfolio Headings', build: function (p) {
      panelHead(p, 'Portfolio — Sirf Headings & Text', 'Ye tab sirf portfolio ki heading aur har row ke title/count ke liye hai. PHOTO badalne ke liye alag tabs hain — Instagram Posts, Packaging, Social Posts, Meta Ads, Logo Design — unme har card me bada "Upload Image" button hai.');
      p.appendChild(fArea('portfolio.headingHtml', 'Section heading (HTML)', 'Orange word: <span class="accent">word</span>', 2));
      p.appendChild(fArea('portfolio.intro', 'Section intro', null, 3));
      [['insta', 'Instagram row'], ['pack', 'Packaging row'], ['social', 'Social Media row'], ['ads', 'Meta Ads row'], ['logo', 'Logo row']].forEach(function (pair) {
        p.appendChild(el('h3', null, pair[1]));
        var g = el('div', 'adm-grid2');
        g.appendChild(fText('portfolio.' + pair[0] + '.title', 'Row ka title'));
        g.appendChild(fText('portfolio.' + pair[0] + '.count', 'Count badge (jaise "18 posts")'));
        p.appendChild(g);
        p.appendChild(fArea('portfolio.' + pair[0] + '.sub', 'Row ke upar wala text (HTML allowed)', null, 3));
      });
    } },
    { id: 'insta', label: 'Instagram Posts (Photo)', build: function (p) {
      panelHead(p, 'Instagram Posts — Photo & Text Badlo', 'Saare 18 posts yahan hain. Har post ki PHOTO "Upload Image" se badlo, title/caption neeche badlo. Naya post jodne ke liye sabse neeche "+ Add New" dabao. Ho jaye to upar "Publish / Submit" dabao.');
      p.appendChild(listEditor('instaCards', [
        { k: 'image', t: 'image', label: 'Photo' },
        { k: 'title', label: 'Post title' },
        { k: 'label', label: 'Chhota label (jaise "Packaging · Client Work")' },
        { k: 'captionHtml', t: 'area', label: 'Caption (growmark_media ke baad wala hissa)', rows: 2 },
        { k: 'link', label: 'Instagram post link' },
        { k: 'slides', t: 'lines', label: 'Carousel slides (image paths)', hint: 'Sirf carousel posts ke liye — har slide ka path ek line pe. Pehli slide hi cover photo hoti hai.', adv: true }
      ], { label: '', title: 'New Post', image: '', captionHtml: '', link: 'https://www.instagram.com/growmark_media/' }, function (it) { return it.title || 'Post'; }));
    } },
    { id: 'pack', label: 'Packaging (Photo)', build: function (p) {
      panelHead(p, 'Packaging Design — Photo & Text Badlo', 'Har packaging card me sabse upar PHOTO hai — "Upload Image" dabate hi photo card ban jayega. Title aur text neeche badlo. Naya packaging jodne ke liye sabse neeche "+ Add New" dabao. Rang wala design pack banana ho to Advanced kholo.');
      p.appendChild(listEditor('packCards', [
        { k: 'image', t: 'image', label: 'Packaging Photo', autoSet: { k: 'type', v: 'photo' } },
        { k: 'title', label: 'Card title' },
        { k: 'desc', t: 'area', label: 'Card ke neeche wala text', rows: 2 },
        { k: 'type', t: 'select', label: 'Card type', options: [['photo', 'Photo card'], ['pack', 'Design Pack (rang wala)']], adv: true },
        { k: 'shape', t: 'select', label: 'Pack shape (Design Pack ke liye)', options: [['pouch', 'Pouch'], ['jar', 'Jar'], ['box', 'Box'], ['carton', 'Carton (milk wala)']], adv: true },
        { k: 'bg', t: 'color', label: 'Card background rang', adv: true },
        { k: 'p1', t: 'color', label: 'Pack rang 1 (upar)', adv: true },
        { k: 'p2', t: 'color', label: 'Pack rang 2 (neeche)', adv: true },
        { k: 'lid', t: 'color', label: 'Jar ka dhakkan rang (sirf jar ke liye)', adv: true },
        { k: 'seal', label: 'Seal ka text (gol wala, khaali = koi seal nahi)', adv: true },
        { k: 'pb', label: 'Pack pe brand naam (chhota, upar)', adv: true },
        { k: 'pn', label: 'Pack pe product naam (bada)', adv: true },
        { k: 'ps', label: 'Pack pe chhoti line', adv: true },
        { k: 'pw', label: 'Pack pe weight badge (jaise 500 g)', adv: true }
      ], { type: 'photo', title: 'New Packaging', desc: '', image: '' }, function (it) { return it.title || 'Pack'; }));
    } },
    { id: 'social', label: 'Social Posts (Photo)', build: function (p) {
      panelHead(p, 'Social Media Posts — Photo & Text Badlo', 'Saare 18 posts yahan hain. Har post ki PHOTO "Upload Image" se badlo — photo lagte hi post photo-post ban jayega. Naam, caption neeche badlo. Naya post jodne ke liye sabse neeche "+ Add New" dabao.');
      p.appendChild(listEditor('socialCards', [
        { k: 'image', t: 'image', label: 'Post Photo', autoSet: { k: 'type', v: 'media' } },
        { k: 'name', label: 'Brand naam' },
        { k: 'label', label: 'Chhota label (jaise "Travel Agency")' },
        { k: 'offer', label: 'Photo pe offer badge (jaise "NEW LAUNCH")' },
        { k: 'captionHtml', t: 'area', label: 'Caption (pehle <b>username</b> likho)', rows: 2 },
        { k: 'type', t: 'select', label: 'Card type', options: [['media', 'Photo post'], ['art', 'Design post (rang wala)']], adv: true },
        { k: 'av', label: 'Avatar initials (2 akshar, jaise AS)', adv: true },
        { k: 'p1', t: 'color', label: 'Design rang 1 (Design post)', adv: true },
        { k: 'p2', t: 'color', label: 'Design rang 2 (Design post)', adv: true },
        { k: 'artTitle', label: 'Design post ka bada title', adv: true },
        { k: 'artSub', label: 'Design post ki chhoti line', adv: true }
      ], { type: 'media', av: 'GM', name: 'New Brand', label: '', image: '', offer: '', captionHtml: '' }, function (it) { return it.name || 'Post'; }));
    } },
    { id: 'ads', label: 'Meta Ads (Photo)', build: function (p) {
      panelHead(p, 'Meta Ads Dashboard — Photo & Text Badlo', 'Har card ki dashboard PHOTO "Upload Image" se badlo — asli dashboard screenshot yahi lagega. Title aur numbers neeche wale text me badlo. Naya card jodne ke liye sabse neeche "+ Add New" dabao.');
      p.appendChild(listEditor('adsCards', [
        { k: 'image', t: 'image', label: 'Dashboard Photo' },
        { k: 'title', label: 'Card title' },
        { k: 'desc', t: 'area', label: 'Numbers / description', rows: 2 },
        { k: 'link', label: 'Card click pe khulne wala link' }
      ], { title: 'New Campaign', desc: '', image: '', link: 'https://www.instagram.com/p/DfWr74mH9OH/' }, function (it) { return it.title || 'Ad card'; }));
    } },
    { id: 'logo', label: 'Logo Design (Photo)', build: function (p) {
      panelHead(p, 'Logo Design — Photo & Text Badlo', 'Har logo card me sabse upar PHOTO hai — logo ki photo ho to "Upload Image" se lagao, card me wahi dikhegi. Photo nahi hai to khaali chhodo, naam wala design chalega. Naya logo jodne ke liye sabse neeche "+ Add New" dabao.');
      p.appendChild(listEditor('logoCards', [
        { k: 'image', t: 'image', label: 'Logo Photo' },
        { k: 'title', label: 'Card title (neeche)' },
        { k: 'desc', t: 'area', label: 'Card description', rows: 2 },
        { k: 'nameHtml', label: 'Logo naam (<em>word</em> = rang wala hissa)' },
        { k: 'small', label: 'Naam ke neeche chhoti line' },
        { k: 'bg', t: 'color', label: 'Card background rang', adv: true },
        { k: 'fg', t: 'color', label: 'Naam ka rang', adv: true },
        { k: 'ac', t: 'color', label: 'Icon / dusre rang ka hissa', adv: true },
        { k: 'shape', t: 'select', label: 'Icon shape', options: [['round', 'Gol (circle)'], ['sq', 'Chokor (square)']], adv: true }
      ], { image: '', nameHtml: 'New<em>Brand</em>', small: '', bg: '#ffffff', fg: '#131315', ac: '#f2621c', shape: 'round', title: 'New Logo', desc: '' }, function (it) { return it.title || 'Logo'; }));
    } },
    { id: 'web', label: 'Website / UI-UX (Photo)', build: function (p) {
      panelHead(p, 'Website Design & UI/UX — Photo & Text Badlo', 'Har website card ki PHOTO "Upload Image" se badlo, title/text neeche badlo. Naya card jodne ke liye sabse neeche "+ Add New" dabao.');
      p.appendChild(fArea('web.headingHtml', 'Box heading (HTML)', 'Orange word: <span class="accent">word</span>', 2));
      p.appendChild(fArea('web.intro', 'Box intro', null, 3));
      p.appendChild(fLines('web.chips', 'Chips (chhoti gol label list)', 'Har chip ek line pe — number apne aap lag jayega.'));
      p.appendChild(el('h3', null, 'Website cards'));
      p.appendChild(listEditor('web.cards', [
        { k: 'image', t: 'image', label: 'Website Photo' },
        { k: 'title', label: 'Card title' },
        { k: 'desc', t: 'area', label: 'Description', rows: 2 },
        { k: 'tag', label: 'Tag (jaise E-commerce)' }
      ], { title: 'New Website', desc: '', tag: 'Website', image: '' }, function (it) { return it.title || 'Website'; }));
    } },
    { id: 'brands', label: 'Brands (Photo)', build: function (p) {
      panelHead(p, 'Brands We\'ve Worked With — Photo & Text Badlo', 'Har brand ki PHOTO "Upload Image" se badlo, naam/detail neeche badlo. Naya brand jodne ke liye sabse neeche "+ Add New" dabao.');
      p.appendChild(fArea('brandsSection.headingHtml', 'Section heading (HTML)', 'Orange word: <span class="accent">word</span>', 2));
      p.appendChild(fArea('brandsSection.intro', 'Section intro', null, 2));
      p.appendChild(listEditor('brands', [
        { k: 'image', t: 'image', label: 'Brand Photo' },
        { k: 'name', label: 'Brand naam' },
        { k: 'detail', t: 'area', label: 'Detail line', rows: 2 },
        { k: 'tag', label: 'Service tag (jaise Packaging Design)' },
        { k: 'initials', label: 'Initials (gol mark me, jaise AS)', adv: true },
        { k: 'b1', t: 'color', label: 'Mark rang 1', adv: true },
        { k: 'b2', t: 'color', label: 'Mark rang 2', adv: true }
      ], { name: 'New Brand', initials: 'NB', image: '', detail: '', tag: 'Graphic Design', b1: '#f2621c', b2: '#b91c1c' }, function (it) { return it.name || 'Brand'; }));
    } },
    { id: 'why', label: 'Why & Who', build: function (p) {
      panelHead(p, 'Why Choose Us + Who We Are', 'Dono sections ke headings, cards aur text.');
      p.appendChild(el('h3', null, 'Why Choose Us'));
      p.appendChild(fArea('why.headingHtml', 'Heading (HTML)', 'Orange word: <span class="accent">word</span>', 2));
      p.appendChild(fArea('why.intro', 'Intro', null, 2));
      p.appendChild(listEditor('why.cards', [
        { k: 'title', label: 'Card title' }, { k: 'desc', t: 'area', label: 'Description', rows: 2 }
      ], { title: 'New Reason', desc: '' }, function (it) { return it.title || 'Reason'; }));
      p.appendChild(fArea('why.bandText', 'Orange band ka text', null, 2));
      p.appendChild(fText('why.bandBtn', 'Orange band ke button ka text'));
      p.appendChild(el('hr', 'adm-divider'));
      p.appendChild(el('h3', null, 'Who We Are'));
      p.appendChild(fArea('who.headingHtml', 'Heading (HTML)', 'Orange word: <span class="accent">word</span>', 2));
      p.appendChild(fLines('who.paragraphs', 'Paragraphs (HTML allowed)', 'Har paragraph ek hi lambi line me rakho. Bold: <strong>word</strong>'));
      p.appendChild(listEditor('who.values', [
        { k: 'title', label: 'Value title' }, { k: 'desc', t: 'area', label: 'Description', rows: 2 }
      ], { title: 'New Value', desc: '' }, function (it) { return it.title || 'Value'; }));
      p.appendChild(fText('who.rolesTitle', '"Skills" strip ka title'));
      p.appendChild(fLines('who.roles', 'Skills list', 'Har skill ek line pe — number apne aap lagega.'));
    } },
    { id: 'contact', label: 'Contact & Footer', build: function (p) {
      panelHead(p, 'Contact & Footer', 'Phone, WhatsApp, email, Instagram, address — ye values contact section, footer aur floating buttons, teeno jagah apne aap update ho jati hain.');
      p.appendChild(fArea('contact.headingHtml', 'Contact heading (HTML)', 'Orange word: <span class="accent">word</span>', 2));
      p.appendChild(fArea('contact.intro', 'Contact intro', null, 2));
      p.appendChild(el('h3', null, '3 steps'));
      p.appendChild(listEditor('contact.steps', [
        { k: 'title', label: 'Step title' }, { k: 'desc', t: 'area', label: 'Description', rows: 2 }
      ], { title: 'New Step', desc: '' }, function (it) { return it.title || 'Step'; }));
      var g = el('div', 'adm-grid2');
      g.appendChild(fText('contact.phoneDisplay', 'Phone (dikhne wala)'));
      g.appendChild(fText('contact.phoneLink', 'Phone link (tel:+91…)'));
      g.appendChild(fText('contact.whatsappDisplay', 'WhatsApp (dikhne wala)'));
      g.appendChild(fText('contact.whatsappLink', 'WhatsApp link (https://wa.me/…)'));
      g.appendChild(fText('contact.email', 'Email'));
      g.appendChild(fText('contact.address', 'Address'));
      g.appendChild(fText('contact.instagramDisplay', 'Instagram handle'));
      g.appendChild(fText('contact.instagramUrl', 'Instagram profile link'));
      p.appendChild(g);
      p.appendChild(fArea('contact.noteHtml', 'Form ke neeche wala note (HTML allowed)', null, 3));
      p.appendChild(fLines('contact.serviceOptions', 'Form ke "What do you need?" options', 'Har option ek line pe. Ye list enquiry form ke dropdown me dikhti hai.'));
      p.appendChild(el('hr', 'adm-divider'));
      p.appendChild(el('h3', null, 'Footer'));
      p.appendChild(fArea('footer.about', 'Footer ka about text', null, 2));
      p.appendChild(fArea('footer.ctaText', 'Footer "Contact Us" ke neeche wala text', null, 2));
    } },
    { id: 'publish', label: 'Publish — Live Karo', build: buildPublish }
  ];

  function switchTab(i) {
    state.tab = i;
    $$('#admTabs .adm-tab').forEach(function (t, k) { t.classList.toggle('active', k === i); });
    $$('#admPanels .adm-panel').forEach(function (pn, k) { pn.hidden = k !== i; });
  }

  function buildUI(keepTab) {
    state.built = true;
    var tabsEl = $('#admTabs'), panelsEl = $('#admPanels');
    tabsEl.innerHTML = ''; panelsEl.innerHTML = '';
    TABS.forEach(function (tab, i) {
      var b = el('button', 'adm-tab' + (i === state.tab ? ' active' : ''), esc(tab.label));
      b.type = 'button'; b.setAttribute('role', 'tab');
      b.addEventListener('click', function () { switchTab(i); });
      tabsEl.appendChild(b);
      var panel = el('div', 'adm-panel');
      panel.hidden = i !== state.tab;
      try { tab.build(panel); } catch (e) { panel.appendChild(el('p', 'adm-err', 'Is section ka editor khul nahi paya: ' + e.message)); }
      panelsEl.appendChild(panel);
    });
    if (!keepTab) switchTab(state.tab);
  }

  /* ---------------- GitHub publishing ---------------- */
  function ghSettingsFromUI() {
    var o = $('#ghOwner'), r = $('#ghRepo'), b = $('#ghBranch'), pth = $('#ghPath');
    if (o) state.gh = { owner: o.value.trim(), repo: r.value.trim(), branch: b.value.trim() || 'main', path: pth.value.trim() || 'assets/content.json' };
    try { localStorage.setItem(GH_KEY, JSON.stringify(state.gh)); } catch (e) {}
    return state.gh;
  }
  function ghToken() {
    if (state.token) return state.token;
    var t = $('#ghToken');
    var v = t ? t.value.trim() : '';
    if (!v) {
      /* The token box lives in a tab panel that gets rebuilt (theme
         change, JSON import, …) — never let an empty box hide a token
         that IS saved in this browser. Fall back to localStorage and
         refill the box so the admin can see it is there. */
      try { v = (localStorage.getItem(TOKEN_KEY) || '').trim(); } catch (e) { v = ''; }
      if (v && t) t.value = v;
    }
    if (v) state.token = v;
    return v;
  }
  function ghApi(path, opts) {
    opts = opts || {};
    opts.headers = {
      'Accept': 'application/vnd.github+json',
      'Authorization': 'Bearer ' + ghToken(),
      'Content-Type': 'application/json'
    };
    return fetch('https://api.github.com' + path, opts).then(function (res) {
      return res.text().then(function (txt) {
        var data = null;
        try { data = JSON.parse(txt); } catch (e) {}
        if (!res.ok) {
          var err = new Error((data && data.message) ? data.message : ('GitHub error ' + res.status));
          err.status = res.status;
          throw err;
        }
        return data;
      });
    }, function () {
      throw new Error('GitHub se connect hi nahi ho paya — internet connection check karke dobara try karo.');
    });
  }
  /* Turn GitHub's raw error into a plain instruction the admin can act on. */
  function ghExplain(e) {
    var m = (e && e.message) || 'Unknown error';
    if (e && e.status === 401) return 'GitHub token expire ho gaya hai ya band (revoke) kar diya gaya hai (GitHub bola: "' + m + '"). Ghabrao mat — neeche "Advanced — Token Badlo" wala hissa khud khul gaya hai: wahan naya token ek baar paste karo, wo tumhare password se lock hokar save ho jayega aur phir kabhi paste nahi karna padega. Phir Publish dobara dabao.';
    if (e && e.status === 403) return 'Token ko is repo pe likhne ki permission nahi mili (GitHub bola: "' + m + '"). Naye token me repo "growmark-media" aur permission "Contents: Read and write" hona chahiye — neeche khule "Advanced — Token Badlo" me naya token paste karo, phir Publish dobara dabao.';
    if (e && e.status === 404) return 'Repo ya file nahi mili (GitHub bola: "' + m + '"). Publish tab ke "Advanced — Token Badlo" hisse me owner "mrAvi17" aur repo "growmark-media" sahi likha hai, ye check karo.';
    if (e && e.status === 422) return 'GitHub ne file accept nahi ki (GitHub bola: "' + m + '"). Ek baar page reload karke dobara Publish try karo.';
    return m;
  }
  function b64EncodeUnicode(str) {
    var bytes = new TextEncoder().encode(str);
    var bin = '';
    var CHUNK = 0x8000;
    for (var i = 0; i < bytes.length; i += CHUNK) {
      bin += String.fromCharCode.apply(null, bytes.subarray(i, i + CHUNK));
    }
    return btoa(bin);
  }
  function repoPath(p) {
    return p.split('/').map(encodeURIComponent).join('/');
  }

  function handleUpload(file, done) {
    var gh = ghSettingsFromUI();
    var token = ghToken();
    if (token && gh.owner && gh.repo) {
      setStatus('Image GitHub pe upload ho rahi hai…', '');
      var reader = new FileReader();
      reader.onload = function () {
        var dataUrl = String(reader.result || '');
        var b64 = dataUrl.split(',')[1] || '';
        var safeName = Date.now() + '-' + file.name.toLowerCase().replace(/[^a-z0-9._-]+/g, '-').replace(/^-+|-+$/g, '');
        var path = 'assets/uploads/' + safeName;
        ghApi('/repos/' + gh.owner + '/' + gh.repo + '/contents/' + repoPath(path), {
          method: 'PUT',
          body: JSON.stringify({ message: 'Upload image via Admin Panel: ' + safeName, content: b64, branch: gh.branch })
        }).then(function () {
          setStatus('Photo GitHub pe upload ho gayi ✓ — ab bas upar wala "Publish / Submit" button dabao, photo live site pe aa jayegi.', 'ok');
          done(path, dataUrl);
        }).catch(function (e) {
          setStatus('Photo panel me lag gayi hai ✓ — abhi GitHub pe direct upload nahi ho payi (' + ghExplain(e) + ') Koi baat nahi: "Publish / Submit" dabane par photo apne aap GitHub pe upload hokar live ho jayegi.', 'bad');
          done(dataUrl);
        });
      };
      reader.readAsDataURL(file);
    } else {
      var r2 = new FileReader();
      r2.onload = function () {
        var du = String(r2.result || '');
        setStatus('Photo panel me lag gayi hai ✓ — "Publish / Submit" dabane par ye GitHub pe chali jayegi. Token password se apne aap unlock ho jata hai, kuch paste nahi karna padega.', '');
        done(du);
      };
      r2.readAsDataURL(file);
    }
  }

  /* Collect every photo still stored as an inline data-URL (its direct
     GitHub upload failed, or no token was present when it was added).
     Publish uploads these to the repo first, so one Publish click
     takes EVERYTHING live — photo add → Publish → done. */
  function findDataUrls(node, out) {
    if (!node || typeof node !== 'object') return;
    Object.keys(node).forEach(function (k) {
      var v = node[k];
      if (typeof v === 'string' && v.indexOf('data:image/') === 0 && v.indexOf(';base64,') > 0) out.push({ obj: node, key: k, value: v });
      else if (v && typeof v === 'object') findDataUrls(v, out);
    });
  }

  /* Open the normally-hidden token box — used ONLY when the saved
     token is missing or GitHub rejected it (expired/revoked). */
  function openGhAdvanced() {
    var d = $('#ghAdv');
    if (!d) return;
    d.open = true;
    var tb = $('#ghToken');
    if (tb) { tb.scrollIntoView({ behavior: 'smooth', block: 'center' }); try { tb.focus({ preventScroll: true }); } catch (e) {} }
  }

  var publishing = false;
  /* Publish pehle token unlock ka WAIT karta hai (ensureToken) —
     pehle woh turant check karke fail ho jata tha, chahe unlock bas
     ho hi raha ho, aur user ko Advanced me token paste karne bhej
     deta tha. Ab: unlock try karo → mile to seedha publish; na mile
     to saaf wajah + laptop-recovery ka rasta, token-paste ka koi
     jhanjhat nahi. */
  function publish() {
    if (publishing) return;
    switchTab(TABS.length - 1);
    if (!state.content) {
      showBanner('<b>Ek minute ruko…</b> Panel ka content abhi load ho raha hai. 2–3 second ruk kar dobara Publish dabao.', 'bad');
      return;
    }
    publishing = true;
    setStatus('Token unlock ho raha hai — ek moment, phir Publish chalega…', '');
    showBanner('<b>Ek moment…</b> Pehle token tumhare password se unlock ho raha hai, phir Publish chalega. Page band mat karo.', 'work');
    ensureToken().then(function () {
      publishing = false;
      doPublish();
    });
  }
  function doPublish() {
    if (publishing) return;
    var gh = ghSettingsFromUI();
    var token = ghToken();
    var log = $('#pubLog');
    var lines = [];
    function plog(m, kind) {
      lines.push(m);
      if (log) log.textContent = lines.join('\n');
      setStatus(m, kind || '');
    }
    switchTab(TABS.length - 1);
    if (!state.content) {
      showBanner('<b>Ek minute ruko…</b> Panel ka content abhi load ho raha hai. 2–3 second ruk kar dobara Publish dabao.', 'bad');
      return;
    }
    if (!token) {
      /* Token sach me unlock nahi hua — matlab vault kisi purane
         password se lock hai aur is device pe saved token bhi nahi
         hai. Token PASTE karne ko NAHI kahenge (user ko wahi sabse
         zyada pareshan karta tha). Saaf recovery: jis device pe
         saved token hai (laptop) wahan ek baar sync karo. */
      var noTok = 'Publish ruk gaya — is device pe token unlock nahi ho paya, kyunki token purane password se lock hai (lagta hai password kisi doosre device pe badla gaya tha). Token paste NAHI karna hai. Theek karne ka tareeka: (1) Laptop/PC pe growmarkmedia.in/admin kholo, (2) apna current (naya) password daalo — agar login na ho to wahan dikhne wala "Panel Theek Karo" recovery button dabao, panel saved token se sab sync kar dega aur token naye password se dobara lock ho jayega, (3) phir is phone pe wapas aakar Publish dobara dabao. Tumhare changes panel me safe hain, kuch nahi khoyega.';
      plog('❌ ' + noTok, 'bad');
      showBanner('<b>⚠ Publish nahi ho paya — token purane password se lock hai.</b><br />Token paste <b>nahi</b> karna hai. Laptop/PC pe panel khol ke current password se ek baar login karo (login na ho to wahan wala <b>"Panel Theek Karo"</b> recovery button dabao) — token naye password se lock ho jayega. Phir yahan wapas aakar <b>Publish</b> dobara dabao. Changes panel me safe hain.', 'bad');
      return;
    }
    if (!gh.owner || !gh.repo) {
      plog('❌ GitHub owner aur repo ka naam bharna zaroori hai (neeche "Advanced — Token Badlo" me).', 'bad');
      showBanner('<b>⚠ Publish nahi ho paya.</b><br />Neeche "Advanced — Token Badlo" me GitHub username aur repo ka naam bharo, phir Publish dobara dabao.', 'bad');
      openGhAdvanced();
      return;
    }
    publishing = true;
    var btns = [$('#admPublishTop'), $('#admPublishMain')];
    btns.forEach(function (b) { if (b) { b.disabled = true; b.dataset.label = b.textContent; b.textContent = 'Publishing… ruko'; } });
    showBanner('<b>Publishing ho raha hai…</b> GitHub se jud rahe hain — page band mat karo, ho jate hi yahi green confirmation dikhega.', 'work');
    var apiBase = '/repos/' + gh.owner + '/' + gh.repo + '/contents/' + repoPath(gh.path);
    var found = [];
    findDataUrls(state.content, found);
    plog('Step 1: GitHub se jud gaye (' + gh.owner + '/' + gh.repo + ').' + (found.length ? ' ' + found.length + ' nayi photo mili — pehle wo upload hongi.' : ''));
    var chain = Promise.resolve();
    found.forEach(function (f, i) {
      chain = chain.then(function () {
        var mime = f.value.slice(5, f.value.indexOf(';'));
        var ext = (mime.split('/')[1] || 'jpg').replace('jpeg', 'jpg').replace('svg+xml', 'svg').replace(/[^a-z0-9]/g, '') || 'jpg';
        var b64 = f.value.split(',')[1] || '';
        var path = 'assets/uploads/' + Date.now() + '-' + (i + 1) + '.' + ext;
        plog('Step 2: Photo ' + (i + 1) + ' / ' + found.length + ' GitHub pe upload ho rahi hai…');
        return ghApi('/repos/' + gh.owner + '/' + gh.repo + '/contents/' + repoPath(path), {
          method: 'PUT',
          body: JSON.stringify({ message: 'Upload image via Admin Panel', content: b64, branch: gh.branch })
        }).then(function () {
          previewCache[path] = f.value;
          f.obj[f.key] = path;
          $$('#admPanels input[type="text"]').forEach(function (inp) { if (inp.value === f.value) inp.value = path; });
          plog('Photo ' + (i + 1) + ' upload ho gayi ✓ (' + path + ')');
        });
      });
    });
    chain.then(function () {
      plog('Step 3: Site ka content GitHub pe save ho raha hai…');
      return ghApi(apiBase + '?ref=' + encodeURIComponent(gh.branch), { method: 'GET' })
        .then(function (cur) { return cur && cur.sha; })
        .catch(function (e) { if (e.status === 404 || /not found/i.test(e.message)) return null; throw e; });
    }).then(function (sha) {
      var payload = {
        message: 'Update site content via Admin Panel',
        content: b64EncodeUnicode(JSON.stringify(state.content, null, 2)),
        branch: gh.branch
      };
      if (sha) payload.sha = sha;
      return ghApi(apiBase, { method: 'PUT', body: JSON.stringify(payload) });
    }).then(function (res) {
      state.dirty = false;
      var msg = 'Publish ho gaya! Changes GitHub repo (' + gh.owner + '/' + gh.repo + ') me save ho gaye hain — live site pe ~1–2 minute me dikhenge.';
      plog('✅ ' + msg, 'ok');
      var fileUrl = res && res.content && res.content.html_url ? res.content.html_url : '';
      showBanner('<b>✅ LIVE HO GAYA!</b> Tumhare saare changes GitHub pe save ho gaye hain — site <b>1–2 minute</b> me update ho jayegi.<br /><a href="https://growmarkmedia.in/" target="_blank" rel="noopener">Live site dekho — growmarkmedia.in</a>' + (fileUrl ? '<br /><a href="' + esc(fileUrl) + '" target="_blank" rel="noopener">GitHub pe save hui file dekho</a>' : ''), 'ok');
    }).catch(function (e) {
      var why = ghExplain(e);
      plog('❌ Publish fail ho gaya: ' + why, 'bad');
      showBanner('<b>❌ Publish nahi ho paya.</b><br />' + esc(why) + '<br />Tumhare changes panel me safe hain — theek karke dobara Publish dabao, kuch khoyega nahi.', 'bad');
      if (e && (e.status === 401 || e.status === 403)) openGhAdvanced();
    }).then(function () {
      publishing = false;
      btns.forEach(function (b) { if (b) { b.disabled = false; if (b.dataset.label) b.textContent = b.dataset.label; } });
    });
  }

  /* ---------------- Publish & Settings tab ---------------- */
  function buildPublish(p) {
    panelHead(p, 'Publish — Changes Live Karo', 'Saare changes ho jayein to neeche wala bada "Publish to Site" button dabao — 1–2 minute me live site pe dikhenge. Connection apne aap password se chalta hai; password change bhi yahi neeche hai.');
    var log = el('div', 'adm-log', 'Publish ka status yahan dikhega.'); log.id = 'pubLog';
    var pubBtn = el('button', 'adm-btn', 'Publish to Site (GitHub)'); pubBtn.type = 'button'; pubBtn.id = 'admPublishMain';
    pubBtn.addEventListener('click', publish);
    var dlBtn = el('button', 'adm-btn ghost', 'Download content.json'); dlBtn.type = 'button';
    dlBtn.addEventListener('click', function () {
      var blob = new Blob([JSON.stringify(state.content, null, 2)], { type: 'application/json' });
      var a = document.createElement('a');
      a.href = URL.createObjectURL(blob); a.download = 'content.json';
      document.body.appendChild(a); a.click(); a.remove();
      setStatus('content.json download ho gaya. Ise repo ke assets folder me daalne se bhi changes live ho jayenge.', 'ok');
    });
    var cpBtn = el('button', 'adm-btn ghost', 'Copy JSON'); cpBtn.type = 'button';
    cpBtn.addEventListener('click', function () {
      var txt = JSON.stringify(state.content, null, 2);
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(txt).then(function () { setStatus('JSON copy ho gaya.', 'ok'); }, function () { setStatus('Copy block ho gaya — Download wala button use karo.', 'bad'); });
      }
    });
    var actions = el('div', 'adm-actions');
    actions.appendChild(pubBtn); actions.appendChild(dlBtn); actions.appendChild(cpBtn);
    p.appendChild(actions);
    p.appendChild(log);

    p.appendChild(el('hr', 'adm-divider'));
    p.appendChild(el('h3', null, 'Import JSON (purana backup wapas lao)'));
    p.appendChild(el('p', 'adm-sub', 'Pehle kabhi download ki hui content.json file chuno — panel usi se bhar jayega. Phir Publish karna hoga.'));
    var imp = el('label', 'adm-upload', '&#8682; content.json file chuno<input type="file" accept="application/json,.json" />');
    imp.querySelector('input').addEventListener('change', function () {
      var f = this.files && this.files[0];
      if (!f) return;
      var r = new FileReader();
      r.onload = function () {
        try {
          var parsed = JSON.parse(String(r.result));
          if (!parsed || typeof parsed !== 'object') throw new Error('bad');
          state.content = parsed;
          markDirty(); buildUI(true);
          setStatus('JSON import ho gaya — check karke Publish kar do.', 'ok');
        } catch (e) { setStatus('Ye file sahi content.json nahi lagti.', 'bad'); }
      };
      r.readAsText(f);
      this.value = '';
    });
    p.appendChild(imp);

    p.appendChild(el('hr', 'adm-divider'));
    p.appendChild(el('h3', null, 'Connection — sab apne aap chalta hai'));
    p.appendChild(el('p', 'adm-sub', 'Tumhe yahan kuch karna hi nahi hai. GitHub token tumhare admin password se lock hokar save hai — phone ho ya laptop, bas password daalo, panel khud token unlock kar lega aur Publish chal jayega. Token paste karne wala step roz ke kaam me hai hi nahi.'));
    var ghAdv = el('details', 'adm-adv'); ghAdv.id = 'ghAdv';
    ghAdv.appendChild(el('summary', null, 'Advanced — Token Badlo (sirf us din kholo jab token expire ho jaye)'));
    ghAdv.appendChild(el('p', 'adm-sub', 'Ye hissa sirf tab chahiye jab GitHub token expire ya revoke ho jaye — us din Publish pe laal message ayega aur ye hissa khud khul jayega. Naya token aise banao (2 minute): GitHub → Settings → Developer settings → Personal access tokens → Fine-grained tokens → Generate new token → Repository access me sirf growmark-media repo chuno → Permissions me "Contents: Read and write" do → token copy karke neeche ek baar paste kar do. Paste karte hi wo tumhare password se lock hokar save ho jayega — phir har device pe sirf password chalega, token dobara kabhi nahi daalna padega. Token ka plaintext site ke code me kabhi nahi likha jata — repo me sirf password-locked (encrypted) copy rehti hai.'));
    function ghField(id, label, val, hint) {
      var inp = el('input'); inp.type = 'text'; inp.id = id; inp.value = val || '';
      inp.addEventListener('input', ghSettingsFromUI);
      return fieldWrap(label, inp, hint);
    }
    var g2 = el('div', 'adm-grid2');
    g2.appendChild(ghField('ghOwner', 'GitHub username (owner)', state.gh.owner));
    g2.appendChild(ghField('ghRepo', 'Repo ka naam', state.gh.repo));
    g2.appendChild(ghField('ghBranch', 'Branch', state.gh.branch));
    g2.appendChild(ghField('ghPath', 'content.json ka path (repo ke andar)', state.gh.path));
    ghAdv.appendChild(g2);
    var tok = el('input'); tok.type = 'password'; tok.id = 'ghToken'; tok.autocomplete = 'off';
    tok.placeholder = 'github_pat_… ya ghp_…';
    tok.value = state.token || localStorage.getItem(TOKEN_KEY) || '';
    ghAdv.appendChild(fieldWrap('GitHub token (sirf expire hone par)', tok, 'Naya token yahan ek baar paste karo — wo is browser me save hoga AUR tumhare password se lock hokar repo me bhi save ho jayega, taaki har device pe sirf password se kaam chale.'));
    /* Token ALWAYS persists once entered. (The old ON/OFF switch could
       silently wipe the saved token, after which every photo upload
       and every Publish failed with a token error.) Forgetting the
       token is now one explicit button instead. */
    tok.addEventListener('input', function () {
      var v = tok.value.trim();
      try { if (v) { localStorage.setItem(TOKEN_KEY, v); state.token = v; } } catch (e) {}
    });
    /* A freshly pasted token is immediately re-locked with the admin
       password into the repo vault — one paste, every device done. */
    tok.addEventListener('change', function () {
      var v = tok.value.trim();
      var pw = getSessionPw();
      if (v && pw) {
        saveVaultToRepo(v, pw).then(function (ok) {
          if (ok) setStatus('Naya token password se lock hokar save ho gaya ✓ — ab phone ho ya laptop, sirf password chalega, token kabhi paste nahi karna padega.', 'ok');
        });
      }
    });
    var forgetBtn = el('button', 'adm-btn ghost small', 'Token is browser se hatao'); forgetBtn.type = 'button';
    forgetBtn.addEventListener('click', function () {
      try { localStorage.removeItem(TOKEN_KEY); } catch (e) {}
      state.token = '';
      tok.value = '';
      setStatus('Token is browser se hata diya gaya. Password-locked copy repo me hai — agle login pe password se wapas unlock ho jayega.', 'ok');
    });
    var fActs = el('div', 'adm-actions'); fActs.appendChild(forgetBtn);
    ghAdv.appendChild(fActs);
    var testBtn = el('button', 'adm-btn ghost small', 'Connection Test Karo'); testBtn.type = 'button';
    testBtn.addEventListener('click', function () {
      var gh = ghSettingsFromUI();
      if (!ghToken()) { setStatus('Pehle token daalo.', 'bad'); return; }
      setStatus('GitHub se jud rahe hain…', '');
      ghApi('/repos/' + gh.owner + '/' + gh.repo, { method: 'GET' })
        .then(function (repo) { setStatus('Connection sahi hai — repo mila: ' + repo.full_name + ' (default branch: ' + repo.default_branch + '). Ab Publish kar sakte ho.', 'ok'); })
        .catch(function (e) { setStatus('Connection fail: ' + ghExplain(e), 'bad'); showBanner('<b>❌ Connection fail.</b><br />' + esc(ghExplain(e)), 'bad'); });
    });
    var tActs = el('div', 'adm-actions'); tActs.appendChild(testBtn);
    ghAdv.appendChild(tActs);
    p.appendChild(ghAdv);

    p.appendChild(el('hr', 'adm-divider'));
    p.appendChild(el('h3', null, 'Preview — changes pehle yahin dekho'));
    p.appendChild(el('p', 'adm-sub', 'Bina publish kiye changes site pe laga kar dekho (sirf is visit ke liye — publish nahi hoga, page reload karte hi purana content wapas). Panel me lautne ke liye footer ka "Admin Panel" link dabao ya address me #admin kholo.'));
    var pvBtn = el('button', 'adm-btn ghost small', 'Preview Changes on Site'); pvBtn.type = 'button';
    pvBtn.addEventListener('click', function () {
      if (window.__gmApplyContent) {
        window.__gmApplyContent(JSON.parse(JSON.stringify(state.content)));
        window.location.hash = '#home';
        window.scrollTo(0, 0);
      }
    });
    p.appendChild(pvBtn);

    p.appendChild(el('hr', 'adm-divider'));
    p.appendChild(el('h3', null, 'Admin Password Badlo'));
    var oldPw = el('input'); oldPw.type = 'password'; oldPw.id = 'pwOld'; oldPw.autocomplete = 'current-password';
    var newPw = el('input'); newPw.type = 'password'; newPw.id = 'pwNew'; newPw.autocomplete = 'new-password';
    var newPw2 = el('input'); newPw2.type = 'password'; newPw2.id = 'pwNew2'; newPw2.autocomplete = 'new-password';
    p.appendChild(fieldWrap('Purana password', oldPw));
    var g3 = el('div', 'adm-grid2');
    g3.appendChild(fieldWrap('Naya password', newPw));
    g3.appendChild(fieldWrap('Naya password (dobara)', newPw2));
    p.appendChild(g3);
    attachEye(oldPw); attachEye(newPw); attachEye(newPw2);
    var pwBtn = el('button', 'adm-btn ghost small', 'Password Badlo'); pwBtn.type = 'button';
    var pwMsg = el('p', 'adm-ok', '');
    pwBtn.addEventListener('click', function () {
      pwMsg.textContent = ''; pwMsg.className = 'adm-ok';
      if (!newPw.value || newPw.value.length < 6) { pwMsg.textContent = 'Naya password kam se kam 6 characters ka rakho.'; pwMsg.className = 'adm-err'; return; }
      if (newPw.value !== newPw2.value) { pwMsg.textContent = 'Naye password match nahi ho rahe.'; pwMsg.className = 'adm-err'; return; }
      var op = oldPw.value, np = newPw.value;
      pwBtn.disabled = true;
      /* Purana password DO jagah se verify karo — is browser ka local
         hash, ya repo vault ko usi password se khol ke. Kisi ek device
         ka local hash purana (stale) reh gaya ho to bhi sahi purana
         password reject nahi hoga. */
      checkPw(op).then(function (localOk) {
        if (localOk) return true;
        return fetchVault(true).then(function (cfg) {
          if (!cfg || !cryptoOK()) return false;
          return decryptToken(op, cfg).then(function (tok) {
            if (tok && !state.token) { state.token = tok; try { localStorage.setItem(TOKEN_KEY, tok); } catch (e) {} }
            return true;
          }).catch(function () { return false; });
        });
      }).then(function (ok) {
        if (!ok) {
          pwBtn.disabled = false;
          pwMsg.textContent = 'Purana password galat hai — wahi daalo jo abhi panel kholne me use hua tha.';
          pwMsg.className = 'adm-err';
          return;
        }
        /* Token har haal me ikattha karo: memory → is browser ka
           saved token → vault ko PURANE password se khol ke. Pehle
           token haath me na ho to vault dobara lock chup-chaap SKIP
           ho jata tha aur baaki devices purane password pe atak jate
           the — ab woh skip nahi hoga, aur re-lock fail ho to saaf
           bataya jayega, jhootha "ho gaya" nahi. */
        var tokNow = state.token || '';
        if (!tokNow) { try { tokNow = (localStorage.getItem(TOKEN_KEY) || '').trim(); } catch (e) {} }
        var tokP = tokNow ? Promise.resolve(tokNow) : fetchVault(true).then(function (cfg) {
          if (!cfg || !cryptoOK()) return '';
          return decryptToken(op, cfg).catch(function () { return ''; });
        });
        return tokP.then(function (tok2) {
          tokNow = tok2 || tokNow;
          return saveAuth(np).then(function () {
            setSessionPw(np);
            if (tokNow) {
              state.token = tokNow;
              try { localStorage.setItem(TOKEN_KEY, tokNow); } catch (e) {}
              return saveVaultToRepo(tokNow, np).then(function (saved) { return { tok: tokNow, saved: saved }; });
            }
            return { tok: '', saved: false };
          });
        }).then(function (res) {
          pwBtn.disabled = false;
          oldPw.value = ''; newPw.value = ''; newPw2.value = '';
          if (res.tok && res.saved) {
            pwMsg.textContent = 'Password badal gaya — aur token bhi naye password se lock karke save ho gaya hai. Ab har device (phone/laptop) pe naye password se panel khulega aur Publish chalega, token kabhi nahi daalna padega.';
            pwMsg.className = 'adm-ok';
          } else if (res.tok) {
            pwMsg.textContent = 'Password is device pe badal gaya, lekin token ko naye password se lock karke save karna abhi nahi ho paya (internet/GitHub ki dikkat ho sakti hai). Ek baar Publish try karo — panel token ko khud naye password se lock kar dega. Tab tak doosre device pe purana password hi chalega.';
            pwMsg.className = 'adm-err';
          } else {
            pwMsg.textContent = 'Password badal gaya — agli baar naye password se login hoga. Is device pe token saved nahi tha, isliye vault dobara lock nahi ho paya — jis device (laptop) pe panel pehle chala tha, wahan naye password se login karke ek baar Publish karne se sab sync ho jayega.';
            pwMsg.className = 'adm-ok';
          }
        });
      });
    });
    var pwActs = el('div', 'adm-actions'); pwActs.appendChild(pwBtn);
    p.appendChild(pwActs);
    p.appendChild(pwMsg);
  }

  /* ---------------- Top-bar buttons ----------------
     Attached ONCE here, at script start — never inside initAuth().
     initAuth() returns early when the session is already unlocked
     (which survives every page reload), so listeners registered
     there silently never existed after a reload: the Publish and
     Log out buttons looked clickable but did nothing at all. */
  var pubTopBtn = $('#admPublishTop');
  if (pubTopBtn) pubTopBtn.addEventListener('click', function () {
    switchTab(TABS.length - 1);
    window.scrollTo(0, 0);
    publish();
  });
  var logoutBtn = $('#admLogout');
  if (logoutBtn) logoutBtn.addEventListener('click', function () {
    sessionStorage.removeItem(SES_KEY);
    setSessionPw('');
    state.token = '';
    state.built = false;
    $('#admApp').hidden = true;
    $('#admAuth').hidden = false;
    $('#admLogin').hidden = false;
    $('#admSetup').hidden = true;
    window.scrollTo(0, 0);
    initAuth();
  });

  /* ---------------- Go ---------------- */
  route();
})();
