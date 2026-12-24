// Cipher Dating client.
// Dating profiles, likes, and matches are stored on the Cipher server.
// Chats open in Cipher with end-to-end encryption.
(() => {
  'use strict';

  const TOKEN_KEY = 'cipher.dating.token';
  const GENDER_LABELS = { woman: 'Woman', man: 'Man', nonbinary: 'Non-binary', other: 'Other' };
  const LOOKING_LABELS = { women: 'Women', men: 'Men', everyone: 'Everyone' };

  const root = document.getElementById('dating-root');
  const state = {
    token: sessionStorage.getItem(TOKEN_KEY) || '',
    profile: null,
    candidates: [],
    matches: [],
    requests: [],
    isAdmin: false,
    reviewEnabled: false,
    adminProfiles: [],
    lastMatch: null,
    flash: '',
    busy: false,
    photo: '',
    photoChanged: false,
    seenRequestIds: new Set(),
    seenMatchIds: new Set(),
    reportedIds: new Set(),
    pollTimer: null,
  };

  const POLL_MS = 12000;

  function h(tag, className, ...children) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    for (const child of children) {
      if (child === null || child === undefined) continue;
      if (Array.isArray(child)) {
        for (const item of child) node.append(item);
      } else if (child instanceof Node) {
        node.append(child);
      } else {
        node.textContent += String(child);
      }
    }
    return node;
  }

  function icon(name, extraClass = '') {
    const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
    svg.setAttribute('class', extraClass ? `icon ${extraClass}` : 'icon');
    svg.setAttribute('aria-hidden', 'true');
    const use = document.createElementNS('http://www.w3.org/2000/svg', 'use');
    use.setAttribute('href', `#${name}`);
    svg.append(use);
    return svg;
  }

  function chatLink(username) {
    const link = h('a', 'btn btn-primary btn-xs dating-chat-link');
    link.href = `/?add=${encodeURIComponent(`@${username}`)}`;
    link.append(icon('i-send'), h('span', null, 'Chat in Cipher'));
    return link;
  }

  async function api(path, options = {}) {
    const headers = {};
    if (options.body !== undefined) headers['Content-Type'] = 'application/json';
    if (state.token) headers.Authorization = `Bearer ${state.token}`;
    const response = await fetch(path, {
      method: options.method || 'GET',
      headers,
      body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
    });
    let data = null;
    try {
      data = await response.json();
    } catch {
      data = null;
    }
    if (!response.ok) {
      const error = new Error(data?.error || 'Something went wrong. Try again.');
      error.status = response.status;
      error.code = data?.code || '';
      throw error;
    }
    return data || {};
  }

  function clearRoot() {
    while (root.firstChild) root.firstChild.remove();
  }

  function showFlash(message, kind = 'error') {
    const node = h('div', `dating-flash ${kind}`, message);
    node.setAttribute('role', kind === 'error' ? 'alert' : 'status');
    return node;
  }

  // ---------- Login ----------

  function renderLogin(message = '') {
    clearRoot();
    const card = h('article', 'dating-card dating-login-card');
    const back = h('a', 'dating-back');
    back.href = '/';
    back.append(icon('i-arrow-left'), h('span', null, 'Back to Cipher'));
    const badge = h('span', 'dating-badge');
    badge.append(icon('i-heart'), h('span', null, 'Cipher Dating'));
    card.append(back, badge, h('h1', null, 'Meet people. Chat in private.'));

    const emailField = h('div', 'dating-field');
    const emailLabel = h('label', null, 'Cipher account email');
    emailLabel.htmlFor = 'dating-email';
    const emailInput = h('input');
    emailInput.id = 'dating-email';
    emailInput.type = 'email';
    emailInput.autocomplete = 'email';
    emailInput.placeholder = 'you@example.com';
    emailInput.maxLength = 254;
    emailField.append(emailLabel, emailInput);

    const passField = h('div', 'dating-field');
    const passLabel = h('label', null, 'Password');
    passLabel.htmlFor = 'dating-password';
    const passInput = h('input');
    passInput.id = 'dating-password';
    passInput.type = 'password';
    passInput.autocomplete = 'current-password';
    passInput.placeholder = 'Your Cipher password';
    passInput.maxLength = 128;
    passField.append(passLabel, passInput);

    const errorBox = showFlash(message || 'Sign in with the same email and password as your Cipher account.');
    if (!message) {
      errorBox.className = 'dating-flash info';
      errorBox.setAttribute('role', 'status');
    }

    const submit = h('button', 'btn btn-primary dating-wide-btn');
    submit.type = 'submit';
    submit.append(icon('i-lock'), h('span', null, 'Sign in to Cipher Dating'));

    const form = h('form', 'dating-form');
    form.append(emailField, passField, errorBox, submit);
    form.addEventListener('submit', async (event) => {
      event.preventDefault();
      if (state.busy) return;
      const email = emailInput.value.trim();
      const password = passInput.value;
      if (!email || !password) {
        errorBox.className = 'dating-flash error';
        errorBox.textContent = 'Enter your email and password.';
        return;
      }
      state.busy = true;
      submit.disabled = true;
      submit.querySelector('span').textContent = 'Signing in…';
      try {
        const data = await api('/api/login', { method: 'POST', body: { email, password } });
        state.token = data.token;
        sessionStorage.setItem(TOKEN_KEY, state.token);
        state.busy = false;
        await loadApp();
      } catch (error) {
        state.busy = false;
        submit.disabled = false;
        submit.querySelector('span').textContent = 'Sign in to Cipher Dating';
        errorBox.className = 'dating-flash error';
        errorBox.textContent = error.message || 'Sign in failed.';
      }
    });

    const note = h(
      'p',
      'dating-note',
      'Your dating profile is stored on the Cipher server and is visible to other Cipher Dating users. It is not end-to-end encrypted. Messages you send in Cipher are end-to-end encrypted.',
    );
    const signup = h('p', 'dating-switch');
    signup.append(h('span', null, 'New to Cipher? '));
    const signupLink = h('a', null, 'Create a Cipher account');
    signupLink.href = '/';
    signup.append(signupLink);

    card.append(h('p', 'dating-lead', 'Like people you want to meet. When two people like each other, you match and can open a private, encrypted chat in Cipher.'), form, note, signup);
    root.append(card);
  }

  async function signOutLocal() {
    stopDatingPolling();
    try {
      if (state.token) await api('/api/logout', { method: 'POST' });
    } catch {
      /* session may already be gone */
    }
    state.token = '';
    state.seenRequestIds = new Set();
    state.seenMatchIds = new Set();
    state.reportedIds = new Set();
    sessionStorage.removeItem(TOKEN_KEY);
    state.profile = null;
    state.candidates = [];
    state.matches = [];
    state.requests = [];
    state.adminProfiles = [];
    state.isAdmin = false;
    state.lastMatch = null;
  }

  // ---------- App data ----------

  async function loadApp() {
    clearRoot();
    root.append(h('p', 'dating-loading', 'Loading Cipher Dating…'));
    try {
      const profileData = await api('/api/dating/profile');
      state.profile = profileData.profile || null;
      state.isAdmin = profileData.isAdmin === true;
      state.reviewEnabled = profileData.reviewEnabled === true;
      if (!state.profile) {
        stopDatingPolling();
        renderProfileForm();
        return;
      }
      const data = await api('/api/dating/candidates');
      state.candidates = Array.isArray(data.profiles) ? data.profiles : [];
      state.matches = Array.isArray(data.matches) ? data.matches : [];
      state.requests = Array.isArray(data.requests) ? data.requests : [];
      // Items already shown at load or Refresh do not send a notification.
      state.seenRequestIds = new Set(state.requests.map((person) => person.id));
      state.seenMatchIds = new Set(state.matches.map((match) => match.id));
      if (state.isAdmin) {
        try {
          const adminData = await api('/api/dating/admin/profiles');
          state.adminProfiles = Array.isArray(adminData.profiles) ? adminData.profiles : [];
        } catch {
          state.adminProfiles = [];
        }
      } else {
        state.adminProfiles = [];
      }
      renderBrowse();
      startDatingPolling();
    } catch (error) {
      if (error.status === 401) {
        state.token = '';
        sessionStorage.removeItem(TOKEN_KEY);
        renderLogin('Your session ended. Sign in again.');
        return;
      }
      renderLogin(error.message || 'Could not load Cipher Dating.');
    }
  }

  // ---------- Profile form ----------

  function renderProfileForm() {
    clearRoot();
    const editing = Boolean(state.profile);
    state.photo = state.profile?.photo || '';
    state.photoChanged = false;

    const card = h('article', 'dating-card');
    const back = h('a', 'dating-back');
    back.href = '/';
    back.append(icon('i-arrow-left'), h('span', null, 'Back to Cipher'));
    const badge = h('span', 'dating-badge');
    badge.append(icon('i-heart'), h('span', null, 'Cipher Dating'));
    card.append(back, badge, h('h1', null, editing ? 'Edit your dating profile' : 'Create your dating profile'));

    const form = h('form', 'dating-form');

    const nameField = h('div', 'dating-field');
    const nameLabel = h('label', null, 'Display name');
    nameLabel.htmlFor = 'dating-name';
    const nameInput = h('input');
    nameInput.id = 'dating-name';
    nameInput.type = 'text';
    nameInput.maxLength = 40;
    nameInput.placeholder = 'e.g. Alex';
    nameInput.value = state.profile?.name || '';
    nameField.append(nameLabel, nameInput);

    const row = h('div', 'dating-row');
    const ageField = h('div', 'dating-field');
    const ageLabel = h('label', null, 'Age (18+)');
    ageLabel.htmlFor = 'dating-age';
    const ageInput = h('input');
    ageInput.id = 'dating-age';
    ageInput.type = 'number';
    ageInput.min = '18';
    ageInput.max = '99';
    ageInput.placeholder = '25';
    ageInput.value = state.profile?.age ? String(state.profile.age) : '';
    ageField.append(ageLabel, ageInput);

    const genderField = h('div', 'dating-field');
    const genderLabel = h('label', null, 'I am');
    genderLabel.htmlFor = 'dating-gender';
    const genderSelect = h('select');
    genderSelect.id = 'dating-gender';
    for (const [value, label] of Object.entries(GENDER_LABELS)) {
      const option = h('option', null, label);
      option.value = value;
      genderSelect.append(option);
    }
    genderSelect.value = state.profile?.gender || 'woman';
    genderField.append(genderLabel, genderSelect);
    row.append(ageField, genderField);

    const lookingField = h('div', 'dating-field');
    const lookingLabel = h('label', null, 'I want to meet');
    lookingLabel.htmlFor = 'dating-looking';
    const lookingSelect = h('select');
    lookingSelect.id = 'dating-looking';
    for (const [value, label] of Object.entries(LOOKING_LABELS)) {
      const option = h('option', null, label);
      option.value = value;
      lookingSelect.append(option);
    }
    lookingSelect.value = state.profile?.lookingFor || 'everyone';
    lookingField.append(lookingLabel, lookingSelect);

    const bioField = h('div', 'dating-field');
    const bioLabel = h('label', null, 'About you');
    bioLabel.htmlFor = 'dating-bio';
    const bioInput = h('textarea');
    bioInput.id = 'dating-bio';
    bioInput.rows = 4;
    bioInput.maxLength = 300;
    bioInput.placeholder = 'A few words about you, your interests, or what you look for.';
    bioInput.value = state.profile?.bio || '';
    const bioCount = h('p', 'dating-hint', `${bioInput.value.length}/300`);
    bioInput.addEventListener('input', () => {
      bioCount.textContent = `${bioInput.value.length}/300`;
    });
    bioField.append(bioLabel, bioInput, bioCount);

    const locationField = h('div', 'dating-field');
    const locationLabel = h('label', null, 'Location (optional)');
    locationLabel.htmlFor = 'dating-location';
    const locationInput = h('input');
    locationInput.id = 'dating-location';
    locationInput.type = 'text';
    locationInput.maxLength = 60;
    locationInput.placeholder = 'e.g. Berlin, Germany';
    locationInput.value = state.profile?.location || '';
    locationField.append(
      locationLabel,
      locationInput,
      h('p', 'dating-hint', 'A city or country only. Do not enter your street address. Other dating users can see this.'),
    );

    const photoField = h('div', 'dating-field');
    const photoLabel = h('label', null, 'Photo (optional)');
    const photoRow = h('div', 'dating-photo-row');
    const photoPreview = h('div', 'dating-avatar dating-avatar-edit');
    const paintPreview = () => {
      while (photoPreview.firstChild) photoPreview.firstChild.remove();
      if (state.photo) {
        const img = h('img');
        img.src = state.photo;
        img.alt = 'Your dating profile photo';
        photoPreview.append(img);
      } else {
        photoPreview.append(icon('i-user'));
      }
    };
    paintPreview();
    const photoInput = h('input');
    photoInput.type = 'file';
    photoInput.accept = 'image/png,image/jpeg,image/webp';
    photoInput.id = 'dating-photo';
    photoInput.className = 'dating-file-input';
    const photoPick = h('label', 'btn btn-secondary btn-xs');
    photoPick.htmlFor = 'dating-photo';
    photoPick.append(icon('i-camera'), h('span', null, state.photo ? 'Change photo' : 'Choose photo'));
    const photoRemove = h('button', 'btn btn-secondary btn-xs');
    photoRemove.type = 'button';
    photoRemove.append(icon('i-trash'), h('span', null, 'Remove photo'));
    photoRemove.addEventListener('click', () => {
      state.photo = '';
      state.photoChanged = true;
      paintPreview();
    });
    photoRectify(photoInput, photoPreview, paintPreview);
    photoRow.append(photoPreview, h('div', 'dating-photo-actions', photoPick, photoRemove, photoInput));
    const photoHint = h('p', 'dating-hint', 'Your photo is shrunk on this device before upload. It is stored on the Cipher server.');
    photoField.append(photoLabel, photoRow, photoHint);

    const errorBox = h('div', 'dating-flash error hidden');
    errorBox.setAttribute('role', 'alert');

    const actions = h('div', 'dating-form-actions');
    if (editing) {
      const cancelBtn = h('button', 'btn btn-secondary');
      cancelBtn.type = 'button';
      cancelBtn.textContent = 'Cancel';
      cancelBtn.addEventListener('click', () => {
        void loadApp();
      });
      actions.append(cancelBtn);
    }
    const saveBtn = h('button', 'btn btn-primary');
    saveBtn.type = 'submit';
    saveBtn.append(icon('i-heart'), h('span', null, editing ? 'Save profile' : 'Start dating'));
    actions.append(saveBtn);

    form.addEventListener('submit', async (event) => {
      event.preventDefault();
      if (state.busy) return;
      const showErr = (message) => {
        errorBox.className = 'dating-flash error';
        errorBox.textContent = message;
      };
      const name = nameInput.value.trim();
      const age = Number(ageInput.value);
      const bio = bioInput.value.trim();
      if (!name) {
        showErr('Enter your name or nickname.');
        nameInput.focus();
        return;
      }
      if (!Number.isInteger(age) || age < 18 || age > 99) {
        showErr('Enter your age from 18 to 99. You must be 18 or older.');
        ageInput.focus();
        return;
      }
      state.busy = true;
      saveBtn.disabled = true;
      saveBtn.querySelector('span').textContent = 'Saving…';
      try {
        const data = await api('/api/dating/profile', {
          method: 'POST',
          body: {
            name,
            age,
            gender: genderSelect.value,
            lookingFor: lookingSelect.value,
            bio,
            location: locationInput.value.trim(),
            photo: state.photo,
          },
        });
        state.busy = false;
        state.profile = data.profile;
        state.flash = editing ? 'Profile saved.' : '';
        await loadApp();
      } catch (error) {
        state.busy = false;
        saveBtn.disabled = false;
        saveBtn.querySelector('span').textContent = editing ? 'Save profile' : 'Start dating';
        if (error.status === 401) {
          state.token = '';
          sessionStorage.removeItem(TOKEN_KEY);
          renderLogin('Your session ended. Sign in again.');
          return;
        }
        showErr(error.message || 'Your profile could not be saved.');
      }
    });

    form.append(nameField, row, lookingField, bioField, locationField, photoField, errorBox, actions);

    if (editing) {
      const removeBtn = h('button', 'btn btn-secondary btn-xs dating-remove-profile');
      removeBtn.type = 'button';
      removeBtn.append(icon('i-trash'), h('span', null, 'Remove my dating profile and matches'));
      removeBtn.addEventListener('click', async () => {
        if (state.busy) return;
        state.busy = true;
        try {
          await api('/api/dating/profile', { method: 'DELETE' });
          state.profile = null;
          state.lastMatch = null;
          state.busy = false;
          renderProfileForm();
        } catch (error) {
          state.busy = false;
          errorBox.className = 'dating-flash error';
          errorBox.textContent = error.message || 'Could not remove the profile.';
        }
      });
      card.append(h('p', 'dating-note', 'Your dating profile is stored on the Cipher server and is visible to other Cipher Dating users. You must be 18 or older.'), form, removeBtn);
    } else {
      card.append(h('p', 'dating-note', 'Your dating profile is stored on the Cipher server and is visible to other Cipher Dating users. You must be 18 or older.'), form);
    }
    root.append(card);
  }

  function photoRectify(input, preview, paint) {
    input.addEventListener('change', async () => {
      const file = input.files && input.files[0];
      input.value = '';
      if (!file) return;
      try {
        const data = await shrinkPhoto(file);
        state.photo = data;
        state.photoChanged = true;
        paint();
      } catch (error) {
        window.alert(error.message || 'This photo could not be used.');
      }
    });
  }

  async function shrinkPhoto(file) {
    if (!/^image\/(png|jpeg|webp)$/i.test(file.type || '')) throw new Error('Choose a PNG, JPEG, or WebP photo.');
    if (file.size > 15 * 1024 * 1024) throw new Error('Choose a photo smaller than 15 MB.');
    let bitmap = null;
    try {
      bitmap = await createImageBitmap(file);
    } catch {
      throw new Error('This photo could not be read.');
    }
    const scale = Math.min(1, 640 / Math.max(bitmap.width, bitmap.height));
    const canvas = document.createElement('canvas');
    canvas.width = Math.max(1, Math.round(bitmap.width * scale));
    canvas.height = Math.max(1, Math.round(bitmap.height * scale));
    const ctx = canvas.getContext('2d');
    if (!ctx) {
      if (typeof bitmap.close === 'function') bitmap.close();
      throw new Error('This browser cannot resize the photo.');
    }
    ctx.drawImage(bitmap, 0, 0, canvas.width, canvas.height);
    if (typeof bitmap.close === 'function') bitmap.close();
    for (const quality of [0.82, 0.7, 0.58, 0.45, 0.35]) {
      const data = canvas.toDataURL('image/jpeg', quality);
      if (data.length <= 380000) return data;
    }
    throw new Error('This photo is too large. Choose a smaller one.');
  }

  // ---------- Browse, like, matches ----------

  function avatarNode(profile, className) {
    const box = h('div', className);
    if (profile.photo) {
      const img = h('img');
      img.src = profile.photo;
      img.alt = `${profile.name}'s photo`;
      box.append(img);
    } else {
      box.append(h('span', 'dating-initial', (profile.name || '?').slice(0, 1).toUpperCase()));
    }
    return box;
  }

  async function swipe(targetId, liked) {
    if (state.busy) return;
    state.busy = true;
    state.flash = '';
    try {
      const data = await api('/api/dating/swipe', { method: 'POST', body: { targetId, liked } });
      state.candidates = state.candidates.filter((profile) => profile.id !== targetId);
      if (data.matched && data.match) {
        state.lastMatch = data.match;
        state.matches = [data.match, ...state.matches.filter((match) => match.id !== data.match.id)];
      }
      state.busy = false;
      renderBrowse();
    } catch (error) {
      state.busy = false;
      if (error.status === 401) {
        state.token = '';
        sessionStorage.removeItem(TOKEN_KEY);
        renderLogin('Your session ended. Sign in again.');
        return;
      }
      state.flash = error.message || 'Your choice could not be saved.';
      renderBrowse();
    }
  }

  async function unmatch(targetId) {
    if (state.busy) return;
    state.busy = true;
    try {
      await api('/api/dating/unmatch', { method: 'POST', body: { targetId } });
      state.matches = state.matches.filter((match) => match.id !== targetId);
      state.seenMatchIds.delete(targetId);
      state.flash = 'Match removed.';
      state.busy = false;
      renderBrowse();
    } catch (error) {
      state.busy = false;
      if (error.status === 401) {
        state.token = '';
        sessionStorage.removeItem(TOKEN_KEY);
        renderLogin('Your session ended. Sign in again.');
        return;
      }
      state.flash = error.message || 'Could not remove the match.';
      renderBrowse();
    }
  }

  function statusBanner() {
    const status = state.profile?.status || 'approved';
    if (status === 'pending') {
      return showFlash('Your profile is waiting for admin review. Other people cannot see it yet.', 'info');
    }
    if (status === 'rejected') {
      return showFlash('An admin did not approve your profile. Edit it and save again for a new review.', 'error');
    }
    return null;
  }

  function requestsSection() {
    if (!state.requests.length) return null;
    const section = h('section', 'dating-section');
    section.append(h('h2', null, `Chat requests (${state.requests.length})`));
    const list = h('div', 'dating-matches');
    for (const person of state.requests) {
      const row = h('div', 'dating-match-row');
      row.append(avatarNode(person, 'dating-avatar dating-avatar-small'));
      const info = h('div', 'dating-match-info');
      info.append(h('strong', null, `${person.name}, ${person.age}`));
      info.append(h('span', 'dating-username', person.location ? `@${person.username} · ${person.location}` : `@${person.username}`));
      if (person.bio) info.append(h('span', 'dating-hint', person.bio));
      const accept = h('button', 'btn btn-primary btn-xs');
      accept.type = 'button';
      accept.textContent = 'Accept';
      accept.disabled = state.busy;
      accept.addEventListener('click', () => {
        void respondRequest(person.id, true);
      });
      const decline = h('button', 'btn btn-secondary btn-xs');
      decline.type = 'button';
      decline.textContent = 'Decline';
      decline.disabled = state.busy;
      decline.addEventListener('click', () => {
        void respondRequest(person.id, false);
      });
      const report = reportButton(person.id, person.name);
      row.append(info, accept, decline, report);
      list.append(row);
    }
    section.append(list, h('p', 'dating-hint', 'Accept makes a match so you can chat in Cipher. Decline removes the request.'));
    return section;
  }

  function adminSection() {
    if (!state.isAdmin) return null;
    const section = h('section', 'dating-section dating-admin');
    const pending = state.adminProfiles.filter((person) => person.status === 'pending').length;
    const reported = state.adminProfiles.filter((person) => Array.isArray(person.reports) && person.reports.length > 0).length;
    section.append(h('h2', null, `Admin review (${pending} waiting${reported ? `, ${reported} reported` : ''})`));
    if (!state.adminProfiles.length) {
      section.append(h('p', 'dating-hint', 'No dating profiles yet.'));
      return section;
    }
    const list = h('div', 'dating-matches');
    for (const person of state.adminProfiles) {
      const row = h('div', 'dating-match-row');
      row.append(avatarNode(person, 'dating-avatar dating-avatar-small'));
      const info = h('div', 'dating-match-info');
      info.append(h('strong', null, `${person.name}, ${person.age} · @${person.username}`));
      const meta = h('span', 'dating-hint');
      const parts = [];
      if (person.location) parts.push(person.location);
      parts.push(`Status: ${person.status || 'approved'}`);
      meta.textContent = parts.join(' · ');
      info.append(meta);
      if (person.bio) info.append(h('span', 'dating-hint', person.bio));
      const reports = Array.isArray(person.reports) ? person.reports : [];
      for (const report of reports) {
        const line = h('span', 'dating-report-line');
        line.textContent = `Reported by @${report.fromUsername}: ${report.reason || 'No reason given.'}`;
        info.append(line);
      }
      const approve = h('button', 'btn btn-primary btn-xs');
      approve.type = 'button';
      approve.textContent = 'Approve';
      approve.disabled = state.busy || (person.status === 'approved' && reports.length === 0);
      approve.addEventListener('click', () => {
        void reviewProfile(person.id, 'approve');
      });
      const reject = h('button', 'btn btn-secondary btn-xs');
      reject.type = 'button';
      reject.textContent = 'Reject';
      reject.disabled = state.busy || person.status === 'rejected';
      reject.addEventListener('click', () => {
        void reviewProfile(person.id, 'reject');
      });
      row.append(info, approve, reject);
      list.append(row);
    }
    section.append(list);
    return section;
  }

  // ---------- Open-page alerts for new requests and matches ----------

  function stopDatingPolling() {
    if (state.pollTimer) {
      clearInterval(state.pollTimer);
      state.pollTimer = null;
    }
  }

  function startDatingPolling() {
    stopDatingPolling();
    state.pollTimer = setInterval(() => {
      void pollDating();
    }, POLL_MS);
  }

  function notifyDating(title, body, tag) {
    if (typeof Notification === 'undefined' || Notification.permission !== 'granted') return;
    try {
      const note = new Notification(title, {
        body,
        icon: '/icons/icon-192.png',
        badge: '/icons/icon-192.png',
        tag,
      });
      note.onclick = () => {
        window.focus();
        note.close();
      };
    } catch {
      /* Some browsers block notifications here. */
    }
  }

  async function alertPermission() {
    if (typeof Notification === 'undefined' || !globalThis.isSecureContext) {
      state.flash = 'This browser cannot show notifications here.';
      renderBrowse();
      return;
    }
    let permission = Notification.permission;
    if (permission === 'default') {
      try {
        permission = await Notification.requestPermission();
      } catch {
        permission = Notification.permission;
      }
    }
    state.flash =
      permission === 'granted'
        ? 'Notifications are on for new chat requests and matches while this page is open.'
        : 'Notifications are blocked. Allow them for this site in the browser settings.';
    renderBrowse();
  }

  async function pollDating() {
    if (!state.token || state.busy || !state.profile || state.pollTimer === null) return;
    if (document.hidden) return;
    try {
      const data = await api('/api/dating/candidates');
      if (state.pollTimer === null || state.busy || !state.token) return;
      const requests = Array.isArray(data.requests) ? data.requests : [];
      const matches = Array.isArray(data.matches) ? data.matches : [];
      // Forget items that are gone (for example after an unmatch), so a later
      // new request or new match from that person can notify again.
      const requestIdsOnServer = new Set(requests.map((person) => person.id));
      for (const id of [...state.seenRequestIds]) {
        if (!requestIdsOnServer.has(id)) state.seenRequestIds.delete(id);
      }
      const matchIdsOnServer = new Set(matches.map((match) => match.id));
      for (const id of [...state.seenMatchIds]) {
        if (!matchIdsOnServer.has(id)) state.seenMatchIds.delete(id);
      }
      const newRequests = requests.filter((person) => !state.seenRequestIds.has(person.id));
      const newMatches = matches.filter((match) => !state.seenMatchIds.has(match.id));
      for (const person of requests) state.seenRequestIds.add(person.id);
      for (const match of matches) state.seenMatchIds.add(match.id);
      for (const person of newRequests) {
        notifyDating('New chat request', `${person.name}, ${person.age} wants to chat on Cipher Dating.`, `dating-request-${person.id}`);
      }
      for (const match of newMatches) {
        notifyDating("It's a match!", `You matched with ${match.name}. Open Cipher to chat.`, `dating-match-${match.id}`);
        state.lastMatch = match;
      }
      const requestsChanged =
        requests.length !== state.requests.length || requests.some((person, index) => person.id !== state.requests[index]?.id);
      const matchesChanged =
        matches.length !== state.matches.length || matches.some((match, index) => match.id !== state.matches[index]?.id);
      if (requestsChanged || matchesChanged) {
        state.requests = requests;
        state.matches = matches;
        state.candidates = state.candidates.filter((profile) => !requests.some((person) => person.id === profile.id));
        renderBrowse();
      }
    } catch (error) {
      if (error.status === 401) {
        stopDatingPolling();
        state.token = '';
        sessionStorage.removeItem(TOKEN_KEY);
        renderLogin('Your session ended. Sign in again.');
      }
      /* Network hiccups are ignored; the next poll tries again. */
    }
  }

  document.addEventListener('visibilitychange', () => {
    if (!document.hidden) void pollDating();
  });

  function reportButton(targetId, targetName) {
    const reported = state.reportedIds.has(targetId);
    const btn = h('button', 'btn btn-secondary btn-xs dating-report-btn');
    btn.type = 'button';
    btn.append(icon('i-alert'), h('span', null, reported ? 'Reported' : 'Report'));
    btn.disabled = state.busy || reported;
    btn.setAttribute('aria-label', `Report ${targetName} to the dating admin`);
    btn.addEventListener('click', () => {
      void reportProfile(targetId, targetName);
    });
    return btn;
  }

  async function reportProfile(targetId, targetName) {
    if (state.busy || state.reportedIds.has(targetId)) return;
    if (!window.confirm(`Report ${targetName} to the dating admin?`)) return;
    state.busy = true;
    state.flash = '';
    try {
      await api('/api/dating/report', { method: 'POST', body: { targetId, reason: '' } });
      state.reportedIds.add(targetId);
      state.flash = `Reported ${targetName} to the dating admin. Thank you.`;
      state.busy = false;
      renderBrowse();
    } catch (error) {
      state.busy = false;
      if (error.status === 401) {
        state.token = '';
        sessionStorage.removeItem(TOKEN_KEY);
        renderLogin('Your session ended. Sign in again.');
        return;
      }
      state.flash = error.message || 'Could not send the report.';
      renderBrowse();
    }
  }

  async function requestChat(targetId, targetName) {
    if (state.busy) return;
    state.busy = true;
    state.flash = '';
    try {
      const data = await api('/api/dating/request', { method: 'POST', body: { targetId } });
      state.candidates = state.candidates.filter((profile) => profile.id !== targetId);
      if (data.matched && data.match) {
        state.seenMatchIds.add(data.match.id);
        state.lastMatch = data.match;
        state.matches = [data.match, ...state.matches.filter((match) => match.id !== data.match.id)];
      } else {
        state.flash = `Chat request sent to ${targetName}.`;
      }
      state.busy = false;
      renderBrowse();
    } catch (error) {
      state.busy = false;
      if (error.status === 401) {
        state.token = '';
        sessionStorage.removeItem(TOKEN_KEY);
        renderLogin('Your session ended. Sign in again.');
        return;
      }
      state.flash = error.message || 'Could not send the chat request.';
      renderBrowse();
    }
  }

  async function respondRequest(fromId, accept) {
    if (state.busy) return;
    state.busy = true;
    state.flash = '';
    try {
      const data = await api('/api/dating/request/respond', { method: 'POST', body: { fromId, accept } });
      state.requests = state.requests.filter((person) => person.id !== fromId);
      if (accept && data.matched && data.match) {
        state.seenMatchIds.add(data.match.id);
        state.lastMatch = data.match;
        state.matches = [data.match, ...state.matches.filter((match) => match.id !== data.match.id)];
      } else if (!accept) {
        state.flash = 'Request declined.';
      }
      state.busy = false;
      renderBrowse();
    } catch (error) {
      state.busy = false;
      state.flash = error.message || 'Could not answer the request.';
      renderBrowse();
    }
  }

  async function reviewProfile(userId, action) {
    if (state.busy) return;
    state.busy = true;
    state.flash = '';
    try {
      await api('/api/dating/admin/review', { method: 'POST', body: { userId, action } });
      state.flash = action === 'approve' ? 'Profile approved.' : 'Profile rejected.';
      state.busy = false;
      await loadApp();
    } catch (error) {
      state.busy = false;
      if (error.status === 401) {
        state.token = '';
        sessionStorage.removeItem(TOKEN_KEY);
        renderLogin('Your session ended. Sign in again.');
        return;
      }
      state.flash = error.message || 'Could not review the profile.';
      renderBrowse();
    }
  }

  function renderBrowse() {
    clearRoot();
    const shell = h('div', 'dating-browse');

    const top = h('header', 'dating-top');
    const brand = h('div', 'dating-brand');
    brand.append(icon('i-heart'), h('span', null, 'Cipher Dating'));
    const who = h('span', 'dating-who', `@${state.profile.username || 'you'}`);
    const refreshBtn = h('button', 'btn btn-secondary btn-xs');
    refreshBtn.type = 'button';
    refreshBtn.append(icon('i-refresh'), h('span', null, 'Refresh'));
    refreshBtn.addEventListener('click', () => {
      void loadApp();
    });
    const editBtn = h('button', 'btn btn-secondary btn-xs');
    editBtn.type = 'button';
    editBtn.append(icon('i-edit'), h('span', null, 'Edit profile'));
    editBtn.addEventListener('click', () => renderProfileForm());
    const outBtn = h('button', 'btn btn-secondary btn-xs');
    outBtn.type = 'button';
    outBtn.textContent = 'Sign out';
    outBtn.addEventListener('click', async () => {
      await signOutLocal();
      renderLogin();
    });
    const alertsSupported = typeof Notification !== 'undefined' && globalThis.isSecureContext;
    const alertBtn = h('button', 'btn btn-secondary btn-xs');
    alertBtn.type = 'button';
    alertBtn.append(icon('i-bell'), h('span', null, 'Enable alerts'));
    alertBtn.classList.toggle('hidden', !alertsSupported || Notification.permission !== 'default');
    alertBtn.addEventListener('click', () => {
      void alertPermission();
    });
    top.append(brand, h('div', 'dating-top-right', who, alertBtn, refreshBtn, editBtn, outBtn));
    shell.append(top);

    if (state.flash) {
      const flash = showFlash(state.flash, /saved|removed|sent|approved|declined|reported/i.test(state.flash) ? 'info' : 'error');
      shell.append(flash);
    }

    const statusNode = statusBanner();
    if (statusNode) shell.append(statusNode);
    const adminNode = adminSection();
    if (adminNode) shell.append(adminNode);
    const requestNode = requestsSection();
    if (requestNode) shell.append(requestNode);

    if (state.lastMatch) {
      const banner = h('div', 'dating-match-banner');
      const text = h('div', 'dating-match-text');
      text.append(h('strong', null, `It's a match with ${state.lastMatch.name}!`), h('span', null, 'Open a private, encrypted chat in Cipher to say hello.'));
      const close = h('button', 'dating-banner-close');
      close.type = 'button';
      close.setAttribute('aria-label', 'Dismiss match message');
      close.append(icon('i-x'));
      close.addEventListener('click', () => {
        state.lastMatch = null;
        renderBrowse();
      });
      banner.append(text, chatLink(state.lastMatch.username), close);
      shell.append(banner);
    }

    const discover = h('section', 'dating-section');
    discover.append(h('h2', null, 'Discover'));
    if (state.candidates.length) {
      const person = state.candidates[0];
      const card = h('article', 'dating-person');
      card.append(avatarNode(person, 'dating-avatar dating-avatar-photo'));
      const info = h('div', 'dating-person-info');
      info.append(h('h3', null, `${person.name}, ${person.age}`));
      info.append(h('p', 'dating-username', `@${person.username}`));
      if (person.location) info.append(h('p', 'dating-location', person.location));
      info.append(h('p', 'dating-bio', person.bio || 'No bio yet.'));
      info.append(
        h('p', 'dating-meta', `${GENDER_LABELS[person.gender] || 'Person'} · Looking for ${(LOOKING_LABELS[person.lookingFor] || 'everyone').toLowerCase()}`),
      );
      card.append(info);
      const actions = h('div', 'dating-actions-row');
      const passBtn = h('button', 'btn btn-secondary dating-action pass');
      passBtn.type = 'button';
      passBtn.append(icon('i-x'), h('span', null, 'Pass'));
      passBtn.disabled = state.busy;
      passBtn.addEventListener('click', () => {
        void swipe(person.id, false);
      });
      const likeBtn = h('button', 'btn btn-primary dating-action like');
      likeBtn.type = 'button';
      likeBtn.append(icon('i-heart'), h('span', null, 'Like'));
      likeBtn.disabled = state.busy;
      likeBtn.addEventListener('click', () => {
        void swipe(person.id, true);
      });
      actions.append(passBtn, likeBtn);
      const requestBtn = h('button', 'btn btn-secondary dating-request-btn');
      requestBtn.type = 'button';
      requestBtn.append(icon('i-send'), h('span', null, 'Send chat request'));
      requestBtn.disabled = state.busy || (state.profile?.status || 'approved') !== 'approved';
      requestBtn.addEventListener('click', () => {
        void requestChat(person.id, person.name);
      });
      card.append(
        actions,
        h('p', 'dating-hint', 'A chat request tells this person you want to talk. If they accept, you match and can chat in Cipher.'),
        requestBtn,
        reportButton(person.id, person.name),
      );
      discover.append(card);
      if (state.candidates.length > 1) {
        discover.append(h('p', 'dating-hint', `${state.candidates.length - 1} more ${state.candidates.length - 1 === 1 ? 'profile' : 'profiles'} after this one.`));
      }
    } else {
      const empty = h('div', 'dating-empty');
      empty.append(h('strong', null, 'No more profiles right now.'));
      empty.append(h('p', 'dating-hint', 'New people show up here when they create a Cipher Dating profile. Select Refresh to check again.'));
      discover.append(empty);
    }
    shell.append(discover);

    const matches = h('section', 'dating-section');
    matches.append(h('h2', null, 'Matches'));
    if (state.matches.length) {
      const list = h('div', 'dating-matches');
      for (const match of state.matches) {
        const row = h('div', 'dating-match-row');
        row.append(avatarNode(match, 'dating-avatar dating-avatar-small'));
        const text = h('div', 'dating-match-info');
        text.append(h('strong', null, match.name), h('span', 'dating-username', `@${match.username}`));
        const remove = h('button', 'btn btn-secondary btn-xs');
        remove.type = 'button';
        remove.textContent = 'Unmatch';
        remove.addEventListener('click', () => {
          void unmatch(match.id);
        });
        row.append(text, chatLink(match.username), remove);
        list.append(row);
      }
      matches.append(list);
    } else {
      matches.append(h('p', 'dating-hint', 'No matches yet. When you and another person both select Like, you match here.'));
    }
    shell.append(matches);

    const foot = h('footer', 'dating-foot');
    foot.append(
      h('p', 'dating-hint', 'Dating profiles, likes, and matches are stored on the Cipher server, not end-to-end encrypted. Chats open in Cipher and are end-to-end encrypted. Only people you add as contacts can message you in Cipher.'),
      h('p', 'dating-hint', 'Screen shield is partial: this page hides when the tab is hidden or the window loses focus, but a website cannot block screenshots or screen recording. Use the Cipher Windows or Android app for a real block.'),
    );
    const back = h('a', 'dating-back');
    back.href = '/';
    back.append(icon('i-arrow-left'), h('span', null, 'Back to Cipher'));
    foot.append(back);
    shell.append(foot);

    root.append(shell);
  }

  // Start
  if (state.token) void loadApp();
  else renderLogin();
})();
