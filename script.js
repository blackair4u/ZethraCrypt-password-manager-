const Utils = {
  uid() { return 'id-' + Date.now().toString(36) + '-' + Math.random().toString(36).slice(2, 9); },
  escape(s = '') {
    return String(s).replace(/[&<>"']/g, c => ({
      '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
    }[c]));
  },
  initials(name = '') {
    return name.split(/\s+/).filter(Boolean).slice(0, 2).map(w => w[0]).join('').toUpperCase() || 'U';
  },
  timeAgo(ts) {
    const s = Math.floor((Date.now() - ts) / 1000);
    if (s < 60) return 'just now';
    if (s < 3600) return Math.floor(s / 60) + 'm ago';
    if (s < 86400) return Math.floor(s / 3600) + 'h ago';
    if (s < 604800) return Math.floor(s / 86400) + 'd ago';
    return new Date(ts).toLocaleDateString();
  },
  formatTime(ts) {
    return new Date(ts).toLocaleString();
  },
  categoryColor(cat) {
    const map = {
      'Social': '#7c5cff', 'Email': '#5b8cff', 'Finance': '#22c55e',
      'Work': '#f59e0b', 'Shopping': '#ec4899', 'Entertainment': '#06b6d4',
      'Development': '#a855f7', 'Other': '#6b7388'
    };
    return map[cat] || '#6b7388';
  }
};

/* =========================================================
   ENCRYPTION — AES-GCM via Web Crypto API
   Master key derived from user's password using PBKDF2.
============================================================ */
const Encryption = {
  ALGO: 'AES-GCM',
  ITER: 250000,

  async deriveKey(password, salt) {
    const enc = new TextEncoder();
    const baseKey = await crypto.subtle.importKey(
      'raw', enc.encode(password), 'PBKDF2', false, ['deriveKey']
    );
    return crypto.subtle.deriveKey(
      { name: 'PBKDF2', salt: salt, iterations: this.ITER, hash: 'SHA-256' },
      baseKey,
      { name: this.ALGO, length: 256 },
      false,
      ['encrypt', 'decrypt']
    );
  },

  async encrypt(plaintext, password) {
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const key = await this.deriveKey(password, salt);
    const enc = new TextEncoder();
    const cipher = await crypto.subtle.encrypt(
      { name: this.ALGO, iv }, key, enc.encode(plaintext)
    );
    // Bundle: [salt(16) | iv(12) | ciphertext]
    const bundle = new Uint8Array(salt.length + iv.length + cipher.byteLength);
    bundle.set(salt, 0);
    bundle.set(iv, salt.length);
    bundle.set(new Uint8Array(cipher), salt.length + iv.length);
    return btoa(String.fromCharCode(...bundle));
  },

  async decrypt(b64, password) {
    try {
      const bundle = Uint8Array.from(atob(b64), c => c.charCodeAt(0));
      const salt = bundle.slice(0, 16);
      const iv = bundle.slice(16, 28);
      const cipher = bundle.slice(28);
      const key = await this.deriveKey(password, salt);
      const plain = await crypto.subtle.decrypt({ name: this.ALGO, iv }, key, cipher);
      return new TextDecoder().decode(plain);
    } catch (e) {
      return null;
    }
  }
};

/* =========================================================
   AUTH — signup / login / session
============================================================ */
const Auth = {
  USERS_KEY: 'zethracrypt_users',
  SESSION_KEY: 'zethracrypt_session',

  getUsers() {
    try { return JSON.parse(localStorage.getItem(this.USERS_KEY) || '{}'); }
    catch { return {}; }
  },
  setUsers(u) { localStorage.setItem(this.USERS_KEY, JSON.stringify(u)); },

  showLogin() {
    document.getElementById('loginForm').classList.remove('hidden');
    document.getElementById('signupForm').classList.add('hidden');
  },
  showSignup() {
    document.getElementById('loginForm').classList.add('hidden');
    document.getElementById('signupForm').classList.remove('hidden');
  },

  togglePwd(id, btn) {
    const inp = document.getElementById(id);
    inp.type = inp.type === 'password' ? 'text' : 'password';
    btn.innerHTML = inp.type === 'password'
      ? '<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg>'
      : '<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19m-6.72-1.07a3 3 0 1 1-4.24-4.24"/><line x1="1" y1="1" x2="23" y2="23"/></svg>';
  },

  updateSignupStrength() {
    const v = document.getElementById('signupPassword').value;
    const fill = document.querySelector('#signupStrength .fill');
    let score = 0;
    if (v.length >= 8) score++;
    if (v.length >= 12) score++;
    if (/[A-Z]/.test(v) && /[a-z]/.test(v)) score++;
    if (/\d/.test(v)) score++;
    if (/[^A-Za-z0-9]/.test(v)) score++;
    const pct = (score / 5) * 100;
    fill.style.width = pct + '%';
    fill.style.background = pct < 40 ? 'var(--danger)' : pct < 70 ? 'var(--warning)' : 'var(--success)';
    const lbl = document.getElementById('signupStrengthLabel');
    lbl.textContent = v.length === 0 ? 'Strength' : pct < 40 ? 'Weak' : pct < 70 ? 'Good' : 'Strong';
  },

  async handleSignup(e) {
    e.preventDefault();
    if (!window.crypto || !window.crypto.subtle) {
      UI.toast('Web Crypto requires HTTPS or localhost. Please run this app from a local server.', 'error');
      return false;
    }
    const name = document.getElementById('signupName').value.trim();
    const email = document.getElementById('signupEmail').value.trim().toLowerCase();
    const password = document.getElementById('signupPassword').value;

    if (password.length < 8) {
      UI.toast('Password must be at least 8 characters', 'error');
      return false;
    }

    const users = this.getUsers();
    if (users[email]) {
      UI.toast('An account with this email already exists', 'error');
      return false;
    }

    // Hash master password (in real app this would be the encryption password)
    let hashed;
    try {
      hashed = await Encryption.encrypt('zethracrypt-salt-' + email, password);
    } catch (error) {
      UI.toast('Could not create the encrypted vault. Try running on localhost.', 'error');
      return false;
    }
    users[email] = {
      name,
      email,
      passwordHash: hashed,
      createdAt: Date.now()
    };
    this.setUsers(users);

    // Auto-login
    this.login(email, password);
    return false;
  },

  async handleLogin(e) {
    e.preventDefault();
    const email = document.getElementById('loginEmail').value.trim().toLowerCase();
    const password = document.getElementById('loginPassword').value;

    const users = this.getUsers();
    const user = users[email];
    if (!user) {
      UI.toast('No account found with this email', 'error');
      return false;
    }

    // Verify by attempting decryption
    const test = await Encryption.decrypt(user.passwordHash, password);
    if (test !== 'zethracrypt-salt-' + email) {
      UI.toast('Incorrect password', 'error');
      return false;
    }

    this.login(email, password);
    return false;
  },

  login(email, password) {
    const session = {
      email,
      masterPassword: password,
      loginAt: Date.now(),
      expiresAt: Date.now() + 24 * 60 * 60 * 1000
    };
    sessionStorage.setItem(this.SESSION_KEY, JSON.stringify(session));
    Activity.log('login', 'Signed in to your vault');
    UI.showApp();
  },

  logout() {
    sessionStorage.removeItem(this.SESSION_KEY);
    UI.showAuth();
  },

  getSession() {
    try {
      const s = JSON.parse(sessionStorage.getItem(this.SESSION_KEY) || 'null');
      if (!s) return null;
      if (s.expiresAt && Date.now() > s.expiresAt) {
        sessionStorage.removeItem(this.SESSION_KEY);
        return null;
      }
      return s;
    } catch { return null; }
  }
};

/* bind signup strength */
document.getElementById('signupPassword').addEventListener('input', Auth.updateSignupStrength);

/* =========================================================
   VAULT — CRUD over encrypted entries
============================================================ */
const Vault = {
  ENTRIES_KEY_PREFIX: 'zethracrypt_entries_',
  editingId: null,

  entriesKey(email) { return this.ENTRIES_KEY_PREFIX + email; },

  getAll(email) {
    try { return JSON.parse(localStorage.getItem(this.entriesKey(email)) || '[]'); }
    catch { return []; }
  },
  setAll(email, list) { localStorage.setItem(this.entriesKey(email), JSON.stringify(list)); },

  async add(data, email, masterPassword) {
    const encrypted = await Encryption.encrypt(JSON.stringify(data), masterPassword);
    const list = this.getAll(email);
    const entry = {
      id: Utils.uid(),
      siteName: data.siteName,
      siteUrl: data.siteUrl || '',
      username: data.username,
      encryptedPassword: encrypted,
      category: data.category,
      notes: data.notes || '',
      createdAt: Date.now(),
      updatedAt: Date.now()
    };
    list.unshift(entry);
    this.setAll(email, list);
    return entry;
  },

  async update(id, data, email, masterPassword) {
    const list = this.getAll(email);
    const idx = list.findIndex(e => e.id === id);
    if (idx === -1) return null;
    const encrypted = await Encryption.encrypt(JSON.stringify(data), masterPassword);
    list[idx] = {
      ...list[idx],
      siteName: data.siteName,
      siteUrl: data.siteUrl || '',
      username: data.username,
      encryptedPassword: encrypted,
      category: data.category,
      notes: data.notes || '',
      updatedAt: Date.now()
    };
    this.setAll(email, list);
    return list[idx];
  },

  remove(id, email) {
    const list = this.getAll(email).filter(e => e.id !== id);
    this.setAll(email, list);
  },

  async decryptEntry(entry, masterPassword) {
    return Encryption.decrypt(entry.encryptedPassword, masterPassword);
  },

  openCreateModal() {
    this.editingId = null;
    document.getElementById('entryModalTitle').textContent = 'Add new entry';
    document.getElementById('entrySite').value = '';
    document.getElementById('entryUrl').value = '';
    document.getElementById('entryUsername').value = '';
    document.getElementById('entryPassword').value = '';
    document.getElementById('entryCategory').value = 'Other';
    document.getElementById('entryNotes').value = '';
    document.getElementById('entryModal').classList.add('active');
  },

  async openEditModal(id) {
    const session = Auth.getSession();
    const entry = this.getAll(session.email).find(e => e.id === id);
    if (!entry) return;
    this.editingId = id;
    document.getElementById('entryModalTitle').textContent = 'Edit entry';
    document.getElementById('entrySite').value = entry.siteName;
    document.getElementById('entryUrl').value = entry.siteUrl || '';
    document.getElementById('entryUsername').value = entry.username;
    const decrypted = await Encryption.decrypt(entry.encryptedPassword, session.masterPassword);
    document.getElementById('entryPassword').value = decrypted || '';
    document.getElementById('entryCategory').value = entry.category;
    document.getElementById('entryNotes').value = entry.notes || '';
    document.getElementById('entryModal').classList.add('active');
  },

  closeModal() {
    document.getElementById('entryModal').classList.remove('active');
  },

  toggleEntryPwd() {
    const inp = document.getElementById('entryPassword');
    inp.type = inp.type === 'password' ? 'text' : 'password';
  },

  async saveEntry() {
    const session = Auth.getSession();
    const siteName = document.getElementById('entrySite').value.trim();
    const siteUrl = document.getElementById('entryUrl').value.trim();
    const username = document.getElementById('entryUsername').value.trim();
    const password = document.getElementById('entryPassword').value;
    const category = document.getElementById('entryCategory').value;
    const notes = document.getElementById('entryNotes').value;

    if (!siteName || !username || !password) {
      UI.toast('Site, username, and password are required', 'error');
      return;
    }

    const data = { siteName, siteUrl, username, password, category, notes };

    if (this.editingId) {
      await this.update(this.editingId, data, session.email, session.masterPassword);
      Activity.log('edit', `Edited entry: ${siteName}`);
      UI.toast('Entry updated', 'success');
    } else {
      await this.add(data, session.email, session.masterPassword);
      Activity.log('create', `Added new entry: ${siteName}`);
      UI.toast('Entry saved securely', 'success');
    }
    this.closeModal();
    this.render();
    Dashboard.refresh();
  },

  async revealPassword(entry, masterPassword) {
    const plain = await Encryption.decrypt(entry.encryptedPassword, masterPassword);
    return plain;
  },

  async copyPassword(entry, masterPassword) {
    const plain = await this.revealPassword(entry, masterPassword);
    try {
      await navigator.clipboard.writeText(plain);
      UI.toast('Password copied to clipboard', 'success');
      Activity.log('copy', `Copied password for ${entry.siteName}`);
    } catch {
      UI.toast('Could not access clipboard', 'error');
    }
  },

  async revealInPlace(entryEl, entry, masterPassword) {
    const session = Auth.getSession();
    const plain = await Encryption.decrypt(entry.encryptedPassword, session.masterPassword);
    const txt = entryEl.querySelector('.password-text');
    if (txt.dataset.revealed === '1') {
      txt.textContent = '•'.repeat(Math.min(plain.length, 14));
      txt.dataset.revealed = '0';
      entryEl.querySelector('.reveal-btn').innerHTML = '<svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg>';
    } else {
      txt.textContent = plain;
      txt.dataset.revealed = '1';
      entryEl.querySelector('.reveal-btn').innerHTML = '<svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19m-6.72-1.07a3 3 0 1 1-4.24-4.24"/><line x1="1" y1="1" x2="23" y2="23"/></svg>';
    }
  },

  handleSearch(v) {
    document.getElementById('vaultSearch').value = v;
    this.render();
  },

  render() {
    const session = Auth.getSession();
    if (!session) return;
    const grid = document.getElementById('vaultGrid');
    const search = (document.getElementById('vaultSearch').value || '').toLowerCase();
    const cat = document.getElementById('vaultCategory').value;
    const sort = document.getElementById('vaultSort').value;
    let list = this.getAll(session.email);

    if (search) {
      list = list.filter(e =>
        (e.siteName || '').toLowerCase().includes(search) ||
        (e.username || '').toLowerCase().includes(search) ||
        (e.notes || '').toLowerCase().includes(search)
      );
    }
    if (cat) list = list.filter(e => e.category === cat);

    if (sort === 'name') list.sort((a, b) => a.siteName.localeCompare(b.siteName));
    else if (sort === 'category') list.sort((a, b) => a.category.localeCompare(b.category));
    else list.sort((a, b) => (b.updatedAt || b.createdAt) - (a.updatedAt || a.createdAt));

    if (list.length === 0) {
      grid.innerHTML = `
        <div class="empty-state" style="grid-column: 1/-1;">
          <div class="ico">
            <svg viewBox="0 0 24 24" width="28" height="28" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>
          </div>
          <h3>No entries found</h3>
          <p>Add your first password to get started.</p>
          <button class="btn btn-primary mt-3" onclick="Vault.openCreateModal()">Add entry</button>
        </div>`;
      return;
    }

    grid.innerHTML = list.map(e => `
      <div class="vault-card" data-id="${e.id}">
        <div class="vault-card-head">
          <div class="vault-favicon" style="background: ${Utils.categoryColor(e.category)}22; color: ${Utils.categoryColor(e.category)};">${Utils.escape(e.siteName[0] || '?')}</div>
          <div class="info">
            <div class="site">${Utils.escape(e.siteName)}</div>
            <div class="cat">${Utils.escape(e.category || 'Other')}</div>
          </div>
        </div>
        <div class="username">${Utils.escape(e.username)}</div>
        <div class="password-row">
          <span class="password-text">••••••••</span>
          <button class="btn btn-ghost btn-icon reveal-btn" onclick="Vault.revealInPlace(this.closest('.vault-card'), this.closest('.vault-card').dataset, Auth.getSession().masterPassword)" title="Reveal">
            <svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg>
          </button>
          <button class="btn btn-ghost btn-icon" onclick="Vault.copyPassword(this.closest('.vault-card').dataset, Auth.getSession().masterPassword)" title="Copy">
            <svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>
          </button>
        </div>
        ${e.notes ? `<div class="notes">${Utils.escape(e.notes)}</div>` : ''}
        <div class="actions mt-3">
          <button class="btn btn-secondary btn-sm" onclick="Vault.openEditModal('${e.id}')">Edit</button>
          <button class="btn btn-danger btn-sm" onclick="Vault.deleteEntry('${e.id}', '${Utils.escape(e.siteName)}')">Delete</button>
        </div>
      </div>
    `).join('');

    // attach data-id
    grid.querySelectorAll('.vault-card').forEach(el => {
      const id = el.getAttribute('data-id');
      const entry = this.getAll(session.email).find(x => x.id === id);
      if (entry) el.dataset.entry = JSON.stringify(entry).slice(0, 200);
    });
  },

  deleteEntry(id, name) {
    Confirm.show('Delete entry?', `Are you sure you want to delete "${name}"? This cannot be undone.`, async () => {
      const session = Auth.getSession();
      this.remove(id, session.email);
      Activity.log('delete', `Deleted entry: ${name}`);
      UI.toast('Entry deleted', 'success');
      this.render();
      Dashboard.refresh();
    });
  },

  exportVault() {
    const session = Auth.getSession();
    const data = this.getAll(session.email);
    const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `zethracrypt-export-${new Date().toISOString().slice(0, 10)}.json`;
    a.click();
    URL.revokeObjectURL(url);
    Activity.log('export', 'Exported encrypted vault');
    UI.toast('Vault exported', 'success');
  },

  importVaultClick() {
    document.getElementById('importFile').click();
  },

  async importVault(event) {
    const file = event.target.files[0];
    if (!file) return;
    try {
      const text = await file.text();
      const data = JSON.parse(text);
      if (!Array.isArray(data)) throw new Error('Invalid format');
      const session = Auth.getSession();
      const existing = this.getAll(session.email);
      const merged = [...data, ...existing];
      this.setAll(session.email, merged);
      UI.toast(`Imported ${data.length} entries`, 'success');
      Activity.log('import', `Imported ${data.length} entries`);
      this.render();
      Dashboard.refresh();
    } catch (e) {
      UI.toast('Invalid vault file', 'error');
    }
    event.target.value = '';
  }
};

/* =========================================================
   GENERATOR
============================================================ */
const Generator = {
  config: { length: 16, upper: true, lower: true, numbers: true, symbols: true, ambiguous: false },
  last: '',

  CHARSETS: {
    upper: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
    lower: 'abcdefghijklmnopqrstuvwxyz',
    numbers: '0123456789',
    symbols: '!@#$%^&*()-_=+[]{};:,.<>?/~`|'
  },
  AMBIGUOUS: 'Il1O0o',

  updateLength() {
    const v = document.getElementById('genLength').value;
    document.getElementById('lenVal').textContent = v;
    this.config.length = parseInt(v, 10);
  },

  toggle(key) {
    this.config[key] = !this.config[key];
    document.querySelector(`.toggle-opt[onclick*="${key}"]`).classList.toggle('active', this.config[key]);
    if (key !== 'ambiguous' && !this.config[key]) {
      // ensure at least one set
      const any = ['upper','lower','numbers','symbols'].some(k => this.config[k]);
      if (!any) this.config[key] = true;
    }
    this.generate();
  },

  generate() {
    let pool = '';
    const required = [];
    if (this.config.upper) { pool += this.CHARSETS.upper; required.push(this.CHARSETS.upper); }
    if (this.config.lower) { pool += this.CHARSETS.lower; required.push(this.CHARSETS.lower); }
    if (this.config.numbers) { pool += this.CHARSETS.numbers; required.push(this.CHARSETS.numbers); }
    if (this.config.symbols) { pool += this.CHARSETS.symbols; required.push(this.CHARSETS.symbols); }
    if (this.config.ambiguous) pool = pool.split('').filter(c => !this.AMBIGUOUS.includes(c)).join('');

    if (!pool) { UI.toast('Select at least one character set', 'warn'); return; }

    const cryptoObj = window.crypto || window.msCrypto;
    const buf = new Uint32Array(this.config.length);
    cryptoObj.getRandomValues(buf);

    let pwd = '';
    for (let i = 0; i < this.config.length; i++) {
      pwd += pool[buf[i] % pool.length];
    }
    // ensure at least one of each required set
    required.forEach((set, idx) => {
      if (idx < this.config.length) {
        const arr = new Uint32Array(1);
        cryptoObj.getRandomValues(arr);
        pwd[idx] = set[arr[0] % set.length];
      }
    });
    // shuffle
    pwd = pwd.split('').sort(() => cryptoObj.getRandomValues(new Uint32Array(1))[0] / 0xffffffff - 0.5).join('');

    this.last = pwd;
    document.getElementById('genOutput').textContent = pwd;
    this.updateStrength(pwd);
  },

  calcStrength(pwd) {
    let score = 0;
    const len = pwd.length;
    if (len >= 8) score++;
    if (len >= 12) score++;
    if (len >= 16) score++;
    if (len >= 24) score++;
    if (/[A-Z]/.test(pwd) && /[a-z]/.test(pwd)) score++;
    if (/\d/.test(pwd)) score++;
    if (/[^A-Za-z0-9]/.test(pwd)) score++;
    return Math.min(100, Math.round((score / 7) * 100));
  },

  updateStrength(pwd) {
    const pct = this.calcStrength(pwd);
    const fill = document.getElementById('genStrengthFill');
    fill.style.width = pct + '%';
    fill.style.background = pct < 40 ? 'var(--danger)' : pct < 70 ? 'var(--warning)' : 'var(--success)';
    const lbl = document.getElementById('genStrengthLabel');
    lbl.textContent = `Strength: ${pct < 40 ? 'Weak' : pct < 70 ? 'Good' : 'Strong'} (${pct}%)`;
  },

  async copy() {
    if (!this.last) { this.generate(); }
    try {
      await navigator.clipboard.writeText(this.last);
      UI.toast('Password copied to clipboard', 'success');
    } catch {
      UI.toast('Could not access clipboard', 'error');
    }
  },

  fillPassword() {
    const inp = document.getElementById('entryPassword');
    inp.value = this.last || this.generate();
    inp.type = 'text';
  }
};

/* =========================================================
   DASHBOARD
============================================================ */
const Dashboard = {
  refresh() {
    const session = Auth.getSession();
    if (!session) return;
    const list = Vault.getAll(session.email);
    const total = list.length;
    document.getElementById('statTotal').textContent = total;
    document.getElementById('vaultBadge').textContent = total;

    // weak passwords
    let weak = 0;
    list.forEach(e => {
      const len = (Encryption.decrypt(e.encryptedPassword, session.masterPassword) || '').length;
      if (len < 10) weak++;
    });
    document.getElementById('statWeak').textContent = weak;
    document.getElementById('statWeakDelta').textContent = weak === 0 ? '● All passwords are strong' : '● Update weak passwords';

    // last activity
    const last = list[0]?.updatedAt || list[0]?.createdAt;
    document.getElementById('statLast').textContent = last ? Utils.timeAgo(last) : '—';
    document.getElementById('statLastDelta').textContent = last ? Utils.formatTime(last) : '—';

    // greeting
    const hour = new Date().getHours();
    const greet = hour < 12 ? 'Good morning' : hour < 18 ? 'Good afternoon' : 'Good evening';
    document.getElementById('dashGreeting').textContent = `${greet}, ${Utils.escape((Users.current()?.name) || 'there')}`;

    // security score
    const score = this.calcScore(list, weak);
    document.getElementById('scoreNum').textContent = score;
    const arc = document.getElementById('scoreArc');
    const circ = 377;
    arc.setAttribute('stroke-dashoffset', circ - (score / 100) * circ);
    document.getElementById('statScore').textContent = score + '/100';

    // security list
    const uniqueCats = new Set(list.map(e => e.category)).size;
    const usedRecently = list.filter(e => {
      const t = e.updatedAt || e.createdAt;
      return Date.now() - t < 30 * 86400000;
    }).length;

    document.getElementById('secList').innerHTML = `
      <div class="sec-item good"><span class="dot"></span><span class="txt">Encryption</span><span class="val">AES-256-GCM</span></div>
      <div class="sec-item ${total > 0 ? 'good' : 'warn'}"><span class="dot"></span><span class="txt">Vault entries</span><span class="val">${total}</span></div>
      <div class="sec-item ${weak === 0 ? 'good' : weak < 3 ? 'warn' : 'bad'}"><span class="dot"></span><span class="txt">Weak passwords</span><span class="val">${weak}</span></div>
      <div class="sec-item good"><span class="dot"></span><span class="txt">Categories used</span><span class="val">${uniqueCats}</span></div>
      <div class="sec-item ${usedRecently > 0 ? 'good' : 'warn'}"><span class="dot"></span><span class="txt">Active in 30 days</span><span class="val">${usedRecently}</span></div>
    `;

    // recent
    const recent = list.slice(0, 5);
    const recentHtml = recent.length === 0
      ? `<div class="empty-state"><div class="ico">+</div><h3>No entries yet</h3><p>Add your first password to get started.</p></div>`
      : recent.map(e => `
        <div class="activity-item">
          <div class="a-ico" style="background: ${Utils.categoryColor(e.category)}22; color: ${Utils.categoryColor(e.category)};">
            ${Utils.escape(e.siteName[0] || '?')}
          </div>
          <div class="a-txt">
            <div style="font-weight:500;">${Utils.escape(e.siteName)}</div>
            <div class="a-time">${Utils.escape(e.username)} · ${Utils.timeAgo(e.updatedAt || e.createdAt)}</div>
          </div>
          <button class="btn btn-ghost btn-icon" onclick="Vault.openEditModal('${e.id}')">
            <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M11 4H4a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2v-7"/><path d="M18.5 2.5a2.121 2.121 0 0 1 3 3L12 15l-4 1 1-4 9.5-9.5z"/></svg>
          </button>
        </div>
      `).join('');
    document.getElementById('recentList').innerHTML = recentHtml;
  },

  calcScore(list, weak) {
    let score = 50;
    if (list.length >= 5) score += 10;
    if (list.length >= 10) score += 10;
    if (weak === 0 && list.length > 0) score += 15;
    if (weak > 0) score -= weak * 5;
    // bonus for variety
    const cats = new Set(list.map(e => e.category)).size;
    if (cats >= 3) score += 5;
    return Math.max(0, Math.min(100, score));
  }
};

/* =========================================================
   ACTIVITY LOG
============================================================ */
const Activity = {
  KEY: 'vaultly_activity',
  log(action, desc) {
    const list = JSON.parse(localStorage.getItem(this.KEY) || '[]');
    list.unshift({ action, desc, at: Date.now(), email: Auth.getSession()?.email });
    if (list.length > 100) list.length = 100;
    localStorage.setItem(this.KEY, JSON.stringify(list));
  },
  getAll() { return JSON.parse(localStorage.getItem(this.KEY) || '[]'); },
  render() {
    const list = this.getAll().slice(0, 50);
    const icons = {
      login: 'M15 3h4a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2h-4M10 17l5-5-5-5M15 12H3',
      create: 'M12 5v14M5 12h14',
      edit: 'M11 4H4a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2v-7M18.5 2.5a2.121 2.121 0 0 1 3 3L12 15l-4 1 1-4 9.5-9.5z',
      delete: 'M3 6h18M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2',
      copy: 'M9 9h10v10H9zM5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1'
    };
    const action = {
      login: { color: 'var(--primary)', label: 'Login' },
      create: { color: 'var(--success)', label: 'Create' },
      edit: { color: 'var(--warning)', label: 'Edit' },
      delete: { color: 'var(--danger)', label: 'Delete' },
      copy: { color: 'var(--primary-2)', label: 'Copy' },
      export: { color: 'var(--primary-2)', label: 'Export' },
      import: { color: 'var(--success)', label: 'Import' }
    };
    const html = list.length === 0
      ? `<div class="empty-state"><div class="ico">⚡</div><h3>No activity yet</h3><p>Your actions will appear here.</p></div>`
      : list.map(a => `
        <div class="activity-item">
          <div class="a-ico" style="background: ${action[a.action]?.color}22; color: ${action[a.action]?.color};">
            <svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="${icons[a.action] || icons.login}"/></svg>
          </div>
          <div class="a-txt">
            <div><strong>${action[a.action]?.label || a.action}</strong> — ${Utils.escape(a.desc)}</div>
            <div class="a-time">${Utils.formatTime(a.at)}</div>
          </div>
        </div>
      `).join('');
    document.getElementById('activityList').innerHTML = html;
  },
  clear() {
    localStorage.removeItem(this.KEY);
    this.render();
    UI.toast('Activity log cleared', 'success');
  }
};

/* =========================================================
   SESSION — auto-logout / idle timeout
============================================================ */
const Session = {
  timeoutMin: 5,
  warningAt: null, // timestamp when warning started
  countdownTimer: null,

  init() {
    const session = Auth.getSession();
    if (!session) return;
    const cfg = JSON.parse(localStorage.getItem('vaultly_timeout') || '5');
    this.timeoutMin = parseInt(cfg, 10);
    if (this.timeoutMin > 0) {
      document.addEventListener('mousemove', this.reset.bind(this));
      document.addEventListener('keydown', this.reset.bind(this));
      document.addEventListener('click', this.reset.bind(this));
      this.reset();
    }
  },

  reset() {
    if (this.timeoutMin <= 0) return;
    if (this.countdownTimer) clearInterval(this.countdownTimer);
    if (this.warningAt) clearTimeout(this.warningAt);
    const ms = this.timeoutMin * 60 * 1000;
    this.warningAt = setTimeout(() => this.showWarning(), ms - 60000);
  },

  showWarning() {
    const modal = document.getElementById('sessionModal');
    modal.classList.add('active');
    let n = 60;
    document.getElementById('countdownNum').textContent = n;
    this.countdownTimer = setInterval(() => {
      n--;
      document.getElementById('countdownNum').textContent = n;
      if (n <= 0) {
        clearInterval(this.countdownTimer);
        this.signOut();
      }
    }, 1000);
  },

  extend() {
    if (this.countdownTimer) clearInterval(this.countdownTimer);
    if (this.warningAt) clearTimeout(this.warningAt);
    document.getElementById('sessionModal').classList.remove('active');
    this.reset();
    UI.toast('Session extended', 'success');
  },

  signOut() {
    if (this.countdownTimer) clearInterval(this.countdownTimer);
    if (this.warningAt) clearTimeout(this.warningAt);
    document.getElementById('sessionModal').classList.remove('active');
    Auth.logout();
    UI.toast('Signed out due to inactivity', 'warn');
  }
};

/* =========================================================
   SETTINGS
============================================================ */
const Settings = {
  show(name) {
    document.querySelectorAll('.settings-panel').forEach(p => p.classList.remove('active'));
    document.getElementById('settings-' + name).classList.add('active');
    document.querySelectorAll('.settings-nav .nav-item').forEach(n => {
      n.classList.toggle('active', n.dataset.settings === name);
    });
  },

  saveProfile() {
    const session = Auth.getSession();
    const name = document.getElementById('profileName').value.trim();
    if (!name) { UI.toast('Name cannot be empty', 'error'); return; }
    const users = Auth.getUsers();
    if (users[session.email]) {
      users[session.email].name = name;
      Auth.setUsers(users);
    }
    Users.current(null);
    UI.toast('Profile updated', 'success');
    Dashboard.refresh();
  },

  saveTimeout() {
    const v = document.getElementById('timeoutSel').value;
    localStorage.setItem('vaultly_timeout', v);
    Session.timeoutMin = parseInt(v, 10);
    Session.init();
    UI.toast('Timeout updated', 'success');
  },

  changePassword() {
    const session = Auth.getSession();
    const cur = document.getElementById('currentPwd').value;
    const next = document.getElementById('newPwd').value;
    const conf = document.getElementById('confirmPwd').value;
    if (cur !== session.masterPassword) { UI.toast('Current password is incorrect', 'error'); return; }
    if (next.length < 8) { UI.toast('New password must be at least 8 characters', 'error'); return; }
    if (next !== conf) { UI.toast('Passwords do not match', 'error'); return; }

    // Re-encrypt all entries with new password
    (async () => {
      const list = Vault.getAll(session.email);
      const users = Auth.getUsers();
      users[session.email].passwordHash = await Encryption.encrypt('vaultly-salt-' + session.email, next);
      Auth.setUsers(users);

      const newSession = { ...session, masterPassword: next };
      sessionStorage.setItem(Auth.SESSION_KEY, JSON.stringify(newSession));

      // Re-encrypt each entry
      for (const e of list) {
        const plain = await Encryption.decrypt(e.encryptedPassword, cur);
        e.encryptedPassword = await Encryption.encrypt(plain, next);
      }
      Vault.setAll(session.email, list);

      document.getElementById('currentPwd').value = '';
      document.getElementById('newPwd').value = '';
      document.getElementById('confirmPwd').value = '';
      UI.toast('Password updated — vault re-encrypted', 'success');
    })();
  },

  logout() {
    Confirm.show('Sign out everywhere?', 'You will need to log in again to access your vault.', () => {
      Auth.logout();
    });
  }
};

/* =========================================================
   USERS helper
============================================================ */
const Users = {
  current(email = null) {
    if (email) return Auth.getUsers()[email];
    const s = Auth.getSession();
    if (!s) return null;
    return Auth.getUsers()[s.email];
  },
  hydrate() {
    const s = Auth.getSession();
    if (!s) return;
    const u = this.current(s.email);
    if (!u) return;
    document.getElementById('userName').textContent = u.name || u.email;
    document.getElementById('userEmail').textContent = u.email;
    document.getElementById('userAvatar').textContent = Utils.initials(u.name || u.email);
    document.getElementById('profileName').value = u.name || '';
    document.getElementById('profileEmail').value = u.email;
    const cfg = JSON.parse(localStorage.getItem('vaultly_timeout') || '5');
    document.getElementById('timeoutSel').value = cfg;
  }
};

/* =========================================================
   UI — toasts, theme, sidebar, router
============================================================ */
const UI = {
  toast(msg, type = 'info') {
    const c = document.getElementById('toastContainer');
    const t = document.createElement('div');
    t.className = 'toast ' + type;
    const icons = {
      success: '<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"/></svg>',
      error: '<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><line x1="15" y1="9" x2="9" y2="15"/><line x1="9" y1="9" x2="15" y2="15"/></svg>',
      warn: '<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"><path d="M10.29 3.86 1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>',
      info: '<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><line x1="12" y1="16" x2="12" y2="12"/><line x1="12" y1="8" x2="12.01" y2="8"/></svg>'
    };
    t.innerHTML = `<span class="t-ico">${icons[type] || icons.info}</span><span class="t-txt">${Utils.escape(msg)}</span><button class="t-close" onclick="this.parentElement.remove()">×</button>`;
    c.appendChild(t);
    setTimeout(() => {
      t.style.animation = 'slideOutRight .25s ease forwards';
      setTimeout(() => t.remove(), 250);
    }, 3500);
  },

  setTheme(t) {
    document.documentElement.setAttribute('data-theme', t);
    localStorage.setItem('vaultly_theme', t);
    document.querySelectorAll('.theme-toggle button').forEach(b => {
      b.classList.toggle('active', b.dataset.theme === t);
    });
    const icon = document.getElementById('themeIcon');
    if (t === 'dark') {
      icon.innerHTML = '<path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/>';
    } else {
      icon.innerHTML = '<circle cx="12" cy="12" r="5"/><line x1="12" y1="1" x2="12" y2="3"/><line x1="12" y1="21" x2="12" y2="23"/><line x1="4.22" y1="4.22" x2="5.64" y2="5.64"/><line x1="18.36" y1="18.36" x2="19.78" y2="19.78"/><line x1="1" y1="12" x2="3" y2="12"/><line x1="21" y1="12" x2="23" y2="12"/><line x1="4.22" y1="19.78" x2="5.64" y2="18.36"/><line x1="18.36" y1="5.64" x2="19.78" y2="4.22"/>';
    }
  },

  toggleTheme() {
    const cur = document.documentElement.getAttribute('data-theme') || 'dark';
    this.setTheme(cur === 'dark' ? 'light' : 'dark');
  },

  toggleSidebar() {
    document.getElementById('sidebar').classList.toggle('open');
    document.querySelector('.sidebar-overlay').classList.toggle('active');
  },

  closeSidebar() {
    document.getElementById('sidebar').classList.remove('open');
    document.querySelector('.sidebar-overlay').classList.remove('active');
  },

  showApp() {
    document.getElementById('authPage').style.display = 'none';
    document.getElementById('appShell').classList.add('active');
    Router.go('dashboard');
    Users.hydrate();
    Vault.render();
    Dashboard.refresh();
    Activity.render();
    Session.init();
  },

  showAuth() {
    document.getElementById('authPage').style.display = 'grid';
    document.getElementById('appShell').classList.remove('active');
  }
};

/* =========================================================
   ROUTER
============================================================ */
const Router = {
  go(route) {
    document.querySelectorAll('.page').forEach(p => p.classList.remove('active'));
    document.getElementById('page-' + route).classList.add('active');
    document.querySelectorAll('.nav-item').forEach(n => {
      n.classList.toggle('active', n.dataset.route === route);
    });
    UI.closeSidebar();
    if (route === 'dashboard') Dashboard.refresh();
    if (route === 'vault') Vault.render();
    if (route === 'activity') Activity.render();
    if (route === 'generator') Generator.generate();
    window.scrollTo({ top: 0, behavior: 'smooth' });
  }
};

/* =========================================================
   CONFIRM MODAL
============================================================ */
const Confirm = {
  callback: null,
  show(title, text, cb) {
    document.getElementById('confirmTitle').textContent = title;
    document.getElementById('confirmText').textContent = text;
    this.callback = cb;
    document.getElementById('confirmOkBtn').onclick = () => {
      if (this.callback) this.callback();
      this.close();
    };
    document.getElementById('confirmModal').classList.add('active');
  },
  close() {
    document.getElementById('confirmModal').classList.remove('active');
    this.callback = null;
  }
};

/* =========================================================
   BOOTSTRAP
============================================================ */
(function init() {
  // Theme
  const savedTheme = localStorage.getItem('vaultly_theme') || 'dark';
  UI.setTheme(savedTheme);

  // Route guard
  const session = Auth.getSession();
  if (session) {
    UI.showApp();
  } else {
    UI.showAuth();
  }
})();
