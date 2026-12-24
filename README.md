# Cipher — private messenger

Cipher is a private messenger that you run yourself. It has a Node.js relay
server and a browser app. Private keys stay in the browser. The relay only sees
ciphertext.

## Run it

You need Node.js 22.5.0 or newer.

```bash
cd cipherchat
npm install
npm start
```

Open `http://127.0.0.1:3210`.

| Variable | Default | Use |
| --- | --- | --- |
| `PORT` | `3210` | Server port |
| `HOST` | `127.0.0.1` | Listen address |
| `DATA_DIR` | `./data` | Account database and pepper file when `DATABASE_URL` is not set |
| `DATABASE_URL` | empty | Postgres connection string; store accounts and waiting messages in Postgres (sessions stay in memory) |
| `HTTPS_KEY` | empty | TLS private key file (PEM) |
| `HTTPS_CERT` | empty | TLS certificate file (PEM) |
| `TRUST_PROXY` | `1` to enable | Read client IP from `X-Forwarded-For` behind a reverse proxy |
| `ADMIN_USERNAMES` | empty | Comma list of Cipher usernames (for example `Boss_Admin`) that can review dating profiles. When set, new and edited dating profiles wait for admin approval. When empty, profiles show at once. |

Plain HTTP is only for `127.0.0.1`. Before you let other people connect, use
HTTPS. Set `HTTPS_KEY` and `HTTPS_CERT`, or put the server behind a TLS reverse
proxy. Use a real certificate. The server sends HSTS and a strict CSP when TLS is
on.

## Host Cipher online for free (Render + Neon)

`render.yaml` in this folder is a Render Blueprint for a free web service with
a public HTTPS address. Render's free service has no disk, so Cipher saves its
durable data in a free Postgres database from Neon:

- accounts and profile data
- the email lookup secret
- waiting messages, as encrypted data only, until the receiver confirms
  delivery or one hour passes

When `DATABASE_URL` is set, the server loads this data from Postgres on start
and writes each change to Postgres. A delivery confirmation deletes the
waiting message from Postgres at once. A restart keeps accounts and waiting
messages. Sign-in sessions are never saved: they stay in server memory only,
so after a restart or a wake from sleep, each user unlocks with their password
again. The database is idle when nobody uses Cipher, so Neon's free compute
limit is mostly unused.

Cipher does not store chats or call data on the server. Accounts hold only a
keyed email hash, a salted password hash, public keys, and profile data. Old
session and delivery tables from earlier versions are dropped at start. For a
remote database, Cipher requires TLS (`sslmode=require`) when the connection
string does not set it.

1. Create a Neon account at <https://console.neon.tech/signup> (no credit card
   needed) and create a project. In the project, open **Connect** and copy the
   connection string. It looks like
   `postgresql://user:password@host/dbname?sslmode=require`.
2. Create a Render account at <https://dashboard.render.com/register>.
3. Push this `cipherchat` folder to a GitHub repository:

   ```bash
   git init
   git add .
   git commit -m "Initial Cipher server"
   git branch -M main
   git remote add origin https://github.com/olupanamaent-prog/cipherchat.git
   git push -u origin main
   ```

   `.gitignore` keeps local data, builds, and keys out of the repository.
4. In the Render Dashboard, select **+ New → Blueprint**, connect GitHub, and
   select the repository. Keep the Blueprint path `render.yaml`. Paste the Neon
   connection string into the `DATABASE_URL` field, then select **Apply**.
5. Wait for the service to show **Live**. Copy its URL, such as
   `https://cipherchat-xxxx.onrender.com`. Open `/api/health` on that URL and
   check that it returns `{"ok":true}`.
6. Enter the URL in the Android app, in **Settings → Network & privacy →
   Change server** in the Windows app, or open it in iPhone Safari and select
   **Share → Add to Home Screen**.

Free Render services sleep after 15 minutes without traffic, including
WebSocket messages. The next request or reconnect wakes the service in about
a minute. Accounts and waiting messages stay in Neon while the service sleeps;
sessions do not, so the app asks for the password again after a wake. Neon's
free plan has 1 GB storage, 100 compute hours, and 5 GB network transfer each
month; if it reaches those limits, the database stops until the next month.

Without `DATABASE_URL`, Cipher keeps using the local SQLite file in
`DATA_DIR`, as it does for the desktop app and local runs.

## Install apps

Cipher has three install options:

- **Windows:** `dist/desktop/Cipher-Setup-1.0.0.exe` installs the app, and
  `dist/desktop/Cipher-Portable-1.0.0.exe` runs without an install. The app
  includes the Cipher server. By default it starts that server on
  `127.0.0.1` with a free port and keeps data in `%APPDATA%/Cipher/data`. To
  use a shared HTTPS server, open **Settings → Network & privacy → Change
  server**, set the server URL in `%APPDATA%/Cipher/server-url.txt`, or set the
  `CIPHER_SERVER_URL` environment variable. A remote server must use HTTPS,
  except for `localhost` and `127.0.0.1`.
- **Android:** `dist/Cipher-1.0.0-android.apk` is a WebView wrapper around the
  Cipher browser app. On first run it asks for the server URL. Enter the URL
  of your Cipher server, such as `https://cipher.example.com`. The app asks for
  microphone and camera permission when a call needs them. You can change the
  server later in **Settings → Network & privacy → Change server**.
- **iPhone and iPad:** Cipher has a web app manifest, icons, and a service
  worker. Open your HTTPS Cipher server in Safari, select **Share → Add to Home
  Screen**, and it opens like an app. An IPA file cannot be built or signed on
  Windows; that needs macOS, Xcode, and an Apple signing identity.

Build the desktop app on Windows:

```bash
cd desktop
npm install
npm run build
```

The output is in `dist/desktop`. The installer and portable EXE are not code
signed. Windows SmartScreen may show a warning until you select **More info →
Run anyway**. These builds are for sideloading and testing, not app stores.

Build the Android APK (needs an Android SDK and a JDK):

```bash
ANDROID_HOME="C:/path/to/android-sdk" node mobile/android/build.mjs
```

The APK is signed with a debug key and is for sideloading and testing, not the
Play Store. To connect the app to other people, host the Cipher server on
HTTPS and enter its URL in the app.

### Screenshot and screen recording block

- **Windows app:** The Cipher window sets content protection
  (`setContentProtection(true)`, which uses `WDA_EXCLUDEFROMCAPTURE` on
  Windows 10 version 2004 and later). Screenshots and screen recordings show a
  black area where the Cipher window is. On older Windows versions, capture is
  not blocked. Rebuild the desktop app to get this change.
- **Android app:** The app sets `FLAG_SECURE` on its window. Android blocks
  screenshots and screen recording of the app, and it hides the app preview in
  the recent apps list. A rooted device or a camera pointed at the screen is
  not blocked. Rebuild the APK to get this change.
- **Web browser (partial shield only):** The web app hides the whole page
  behind a **Partial screen shield** message when the tab is hidden or the
  window loses focus. It also hides the page in print preview. This is a
  limited shield. A website cannot block screenshots or screen recording. It
  does not stop Print Screen, OBS, browser tools, or a camera. Use the Windows
  or Android app for a real block. A phone or computer camera cannot be blocked
  by any app.

## Use it

1. Create an account with a username and any email address. Disposable and
   temporary inboxes work. Cipher does not send a verification email.
2. Choose a password with at least 4 characters, including letters and numbers.
   Save it: there is no password reset and no key backup. Short passwords are
   easy to guess, so use a long one when you can. Your username is public and
   cannot be changed later.
3. Add a contact by email or by @username. Compare the 60-digit safety number
   in person, then mark the contact as verified.
4. Send text, photos, short videos, voice notes, and checked files. Start an
   audio call or a group audio call with up to 32 people. Turn on **View once**
   before sending a photo or voice note to make it open one time. Use the menu
   on any message to reply, react, edit, delete, star, or pin it.
5. Add a profile picture and status text in **Settings → Profile**, and choose
   who can see your status. Open a contact and select **Check status** to see
   their online state and status text if they share it with you.
6. The app locks after 30 seconds without activity. Unlock with your password.
7. Three wrong passwords erase the local vault, keys, chats, and the server
   account. The "Lock now" button does the same lock at once. You can also erase
   everything from Settings.

### Files, voice notes, videos, and view once

By default, Cipher checks each file and allows only common safe types. The
limit is 4 MB. Photos, short videos, voice notes (up to 5 minutes), audio, PDFs,
Office documents, and text files work within that limit.

**Settings → Files & media → Accept any files** lets you send and receive
blocked file types, such as programs, scripts, archives, HTML, and macro
documents, up to 4 MB. Cipher shows a warning instead of a safety check. Empty
files, oversized files, and the EICAR test virus are still refused. Both the
sender and the receiver need this option on. Turn it on only for people you
trust.

**View once** works for photos and voice notes. Select the eye button before
you send. The receiver can open the item one time. A view-once photo closes
after 10 seconds. A view-once voice note plays once. After that, Cipher removes
the local copy. The sender's copy also loses its data after delivery. View once
is a browser control, not a guarantee: a receiver can still take a screenshot,
photograph the screen, or record the audio with another device.

### Message tools and search

Select the three-dot button on any message to open **Message actions**:

- **Reply** adds a quoted preview above your message. The quote is inside the
  same end-to-end encrypted envelope.
- **React** adds an emoji (👍 ❤️ 😂 😮 😢 🙏). Select the same reaction again to
  remove it. Reactions travel as small encrypted control messages.
- **Edit** changes a text message within 15 minutes of sending. The message is
  marked "edited". The edit is sent as an encrypted control message.
- **Delete for everyone** removes the message on both sides within 1 hour of
  sending. After that, you can still delete it on this device. A receiver keeps
  the message if it is older than 1 hour when the delete arrives.
- **Star** and **Pin** are local markers on this device. Pinned messages show
  in a bar at the top of the chat. Use the **Starred** filter to find chats with
  starred messages.
- **Copy text** copies a text message to the clipboard.

Formatting: `**bold**`, `*italic*`, and `~~strikethrough~~` in text messages.

Search: type in **Search chats** to match a contact, message text, caption, or
file name. Dates work too, such as `2026-12-24`, `24/12/2026`, or `today`. The
filter chips show **All**, **Unread**, **Starred**, and **Mentions** (chats with
messages that contain `@your_username`).

Audio and voice notes have a speed button that switches between 1x, 1.5x, and
2x. The camera button opens the phone camera to scan a document as a photo.

**Contact info → Chat storage** lists the files in that chat and lets you
remove one file or all media on this device. Text messages stay. **Export chat**
saves the chat as a plain-text file. Turn off **Settings → Advanced chat
privacy → Allow chat exports** to disable exports. Cipher never sends chats to
AI services and never auto-downloads media.

The app uses a translucent glass style: frosted panels over a soft color mesh
(`public/glass.css`).

### Profile, friends, and status

**Settings → Profile** lets you add a profile picture, write a status up to 80
characters, and choose who can see your status:

- **Everyone on Cipher** — any signed-in account can see your online state and
  status text.
- **Only contacts I choose** — only the contacts you select can see them.
- **Nobody** — your status is hidden from other accounts.

Other people can still see your username and profile picture. The server
checks your status choice when it sends presence updates and profile answers.
Open a contact and select **Check status** to fetch the latest online state and
status text.

A new browser cannot sign in to an old account, because the private key exists
only on the browser that made the account. Make a new account on each device.

## Use a proxy

Cipher has an optional proxy setting in **Settings → Network & privacy**. Enter
a proxy address such as `https://proxy.example.com` and select **Save proxy**.
Cipher checks the proxy, saves it on this device, and reconnects through it.
Select **Use direct** to stop using the proxy.

The app sends sign-in, contact lookup, messages, and call setup through the
proxy. The proxy hides your IP address from the Cipher server for that traffic.

### Proxy rules

**Settings → Network & privacy → Proxy rules** has these options:

- **Allowed proxies (whitelist):** one host per line, such as
  `proxy.example.com` or `*.trusted.example`. When this list has entries, Cipher
  refuses every proxy that is not on it.
- **Banned proxies:** one host per line. Cipher always refuses a banned proxy,
  even when it matches the whitelist.
- **Banned locations:** select one or more countries. Cipher refuses a proxy
  whose reported location is on the list. You can also block proxies that do
  not report a location.

Rules match the proxy host only, so ports are ignored. A wildcard such as
`*.example.com` matches subdomains only, not `example.com`. Rules are kept in
this browser and are checked when you save a proxy and when the app starts. If
the saved proxy breaks a new rule, Cipher removes it and uses a direct
connection. Erasing your account also erases the proxy rules.

Cipher includes a small forwarding proxy. Start the Cipher server, then start
the proxy with the server URL:

```bash
TARGET_URL=http://127.0.0.1:3210 npm run proxy
```

It listens on `http://127.0.0.1:8787` by default. For other users, set
`PROXY_HOST=0.0.0.0` and give it TLS with `PROXY_HTTPS_KEY` and
`PROXY_HTTPS_CERT` (or put it behind a TLS reverse proxy). Then enter
`https://your-proxy.example.com` in **Settings → Network & privacy**.

| Variable | Default | Use |
| --- | --- | --- |
| `PROXY_PORT` | `8787` | Proxy port |
| `PROXY_HOST` | `127.0.0.1` | Proxy listen address |
| `TARGET_URL` | `http://127.0.0.1:3210` | Cipher server to forward to |
| `ALLOW_ORIGIN` | `*` | CORS origin allowed to call the proxy |
| `PROXY_HTTPS_KEY` | empty | Proxy TLS key file (PEM) |
| `PROXY_HTTPS_CERT` | empty | Proxy TLS certificate file (PEM) |
| `PROXY_LOCATION` | empty | Country code or name the proxy reports, e.g. `DE` or `Germany` |

The proxy forwards only `/api/*` and `/ws`. It does not serve pages, does not
read message contents, and strips client IP headers so the Cipher server sees
the proxy address. It can see your IP address, connection data, session token,
and login request, so use only a proxy you trust.

When `PROXY_LOCATION` is set, the proxy adds an `X-Cipher-Proxy-Location`
response header. The app reads this header during its health check, so banned
location rules can block the proxy. The proxy reports its own location. It can
report a false value, and a different proxy can omit the header.

Proxy limits:

- The Cipher page itself still loads from the Cipher server. For full IP hiding
  from that server, also use Tor Browser or a browser or system-wide proxy.
- Audio calls connect directly between peers. They do not go through the HTTP
  proxy.
- The account-erase request goes directly to the Cipher server. It needs the
  same-origin HttpOnly wipe cookie, so the server sees your IP at that moment.
- An HTTP proxy address is allowed only for `localhost` or `127.0.0.1`.

## What Cipher does

- **Local to the user:** ECDH P-256 + ECDSA P-256 identity keys, a fresh ECDH
  key per message, HKDF-SHA-256, AES-256-GCM, and a sender signature over each
  envelope. The server stores only the public keys.
- **Encrypted vault:** The browser keeps chats, contacts, and keys in IndexedDB
  in an AES-GCM vault. A random vault key is wrapped with PBKDF2-SHA-256 (600,000
  iterations) from your password. The password also goes to the relay over TLS
  for login and is stored there only as a salted scrypt hash (N=131072).
- **Usernames:** Each account chooses a unique username at signup. Contacts
  can find an account by email or by username. The username is public, stored
  on the server, and shown to contacts as the sender name.
- **Small server footprint:** SQLite holds one account row: an email HMAC,
  username, scrypt password hash, public keys, wipe-token hash, profile picture,
  status text, status privacy choice, and the selected contact IDs for status.
  Messages, files, sessions, presence, and call signaling live in server memory
  only. There are no logs of message contents, no analytics, no ads, and no
  third-party assets (unless you enable a proxy).
- **One-hour history:** The browser removes messages, files, and call records
  after 60 minutes. The relay deletes queued messages and files on the same
  timer. Sender resends ciphertext if delivery is not acknowledged.
- **Calls:** WebRTC audio, encrypted with DTLS-SRTP. One-to-one calls use one
  connection. Group calls (up to 32 people) use an encrypted connection between
  each pair of participants. Each screen should be limited to a few people at
  a time on phones; a full 32-person mesh call needs strong devices and a fast
  network, and can get slow or choppy. The relay only passes setup signaling. In
  **Settings → Network & privacy → Call relay (STUN / TURN)** you can add
  `stun:`, `stuns:`, `turn:` or `turns:` addresses and a TURN username and
  password. TURN forwards call audio when a direct connection is blocked. The
  TURN password is saved only in that browser and sent only to that relay.
  Without a relay, no STUN or TURN server is used.
- **Call recording consent:** nobody can record inside Cipher without consent.
  A record button asks every other person in the call. Each person gets an
  Allow / Deny prompt with a warning. If anyone denies, recording does not
  start. While recording is on, all people in the call see a red warning
  banner. A new person who joins a group call stops the recording. The
  recording is mixed on the recorder's device and saved there. Cipher cannot
  detect recording done outside the app, with another device or app.
- **File and link checks:** Before sending or showing a file, the browser
  checks the extension, magic bytes, and known dangerous markers. It blocks
  executables, scripts, archives, macro documents, active PDFs, and HTML files.
  Files are capped at 4 MB. The optional **Accept any files** setting lets both
  people send and receive blocked types with a warning; empty files, oversized
  files, and the EICAR test signature are still refused. Cipher checks links
  locally and disables non-HTTPS, shortened, IP-address, punycode, and lookalike
  links. It never fetches a link.
- **Server hardening:** Origin checks on WebSocket connections, auth-first
  WebSocket protocol, rate limits on registration, login, lookup, wipe, and
  WebSocket traffic, strict payload and body size limits, strict CSP, no inline
  scripts or styles, HttpOnly SameSite=Strict wipe cookie scoped to the wipe
  path, `X-Content-Type-Options`, `X-Frame-Options`, and a tight
  Permissions-Policy.

## Honest limits

Cipher is built with care, but no app is "100% secure" or "unhackable". These
limits are real:

- **Groups and admin-only groups:** A group has a name, a member list, and
  admins. The server stores this list so every member can fetch it. Messages
  are still sent as one end-to-end encrypted copy per member. In an admin-only
  group, the app on each member's device ignores messages that are not from an
  admin, and the composer is locked for other members. This is enforced by
  client code that a modified app could bypass, so treat it as a moderation
  tool, not a hard security boundary. Group edits, delete-for-everyone,
  reactions, and read receipts are not supported. Group calls are started from
  the group call button.
- **Call links:** A link looks like `/?call=<id>`. Any signed-in Cipher user
  can open it and join that call while the host's call is active. The link
  does not work after the call ends, and people without a Cipher account must
  register first. Anyone with the link can join, so share it only with people
  you trust.
- **Add people mid-call:** A joined member can invite more accepted contacts.
  Each invited person must be online and free. Up to 32 people can be in one
  call.
- **Screen sharing:** The call overlay has a screen button (1-to-1 and group
  calls). The browser asks which screen or tab to share. Shared video uses the
  same encrypted peer connections as call audio. Screen sharing relies on the
  browser's `getDisplayMedia`; some mobile browsers do not support it.
- **24-hour photo or video status:** In Settings you can post a small photo
  or short video with a caption. It shows in your status for 24 hours to people
  allowed by your status privacy. **This media is stored on the server, not
  end-to-end encrypted**, so the server can read it. No AI or status ring UI is
  provided.
- **AI tools (optional, off by default):** The sparkle button in a chat opens
  writing help (improve, shorten, friendlier tone) and reply suggestions.
  Cipher has no AI service of its own. You must add your own OpenAI-compatible
  address, model, and API key in Settings.   The key is kept only in this browser.
  The text you pick is sent to that provider, so do not use it for secrets.
  The AI window has a quick button for a local Ollama model
  (`qwen3.5:9b-uncensored` at `http://localhost:11434/v1`, any key). It works
  only when Ollama runs on the same computer and allows the Cipher origin
  (`OLLAMA_ORIGINS`).
  Photo touch-up filters (enhance, black and white, warm) run on your device
  with no AI service.
- **New message notifications (opt-in):** Settings → New message notifications
  asks the browser for permission. When notifications are off, a small prompt in
  the chat list asks you to turn them on. When on, a new message shows a browser
  notification if you are not looking at that chat. A click opens the chat.
  Cipher has no push server, so notifications work only while Cipher is open
  in a tab or installed app and the vault is unlocked. The message text appears
  in the notification. Delivered messages are decrypted in this browser only.
- **Cipher Dating:** The login page has a Cipher Dating link that opens
  `/dating.html`. Sign in with your Cipher email and password in that tab. You
  can create a dating profile (name, age 18+, gender, who you want to meet, a
  short bio, an optional location such as a city or country, and an optional
  photo), see other dating profiles, select Like or Pass, or select **Send chat
  request**. Discover shows only profiles where both people's "want to meet"
  choices fit the other person's gender. "Everyone" fits any gender. A chat request asks the other person to talk. They see it in their
  Chat requests list and can Accept or Decline. Accept makes a match. When two
  people both select Like, they also match. A match gets a **Chat in Cipher**
  link. The link opens Cipher and prepares an add-contact request for that
  username, so the chat itself stays end-to-end encrypted.
  To turn on profile review, set `ADMIN_USERNAMES` to the Cipher usernames of
  your admins. Then new and edited profiles are pending until an admin selects
  Approve or Reject in the Admin review list on the dating page. When
  `ADMIN_USERNAMES` is empty, no review is done and profiles show at once.
  While the dating page is open and visible, it checks for new items every
  12 seconds. If browser notifications are allowed (select **Enable alerts** on
  the dating page when shown), a new chat request or a new match shows a browser
  notification. Notifications need the dating page open in a tab. They do not
  arrive when the page is closed.
  Every dating profile card and chat request has a **Report** button. A report
  adds the profile to the Admin review list with the reporter's username. An
  admin Approve or Reject clears the reports on that profile. Reports are stored
  on the server in plain text.
  Dating profiles, locations, photos, likes, chat requests, and matches are
  stored on the server in plain text; they are not end-to-end encrypted. The
  server does not check age or identity.
  In a web browser, the page shows a **Partial screen shield** when the tab is
  hidden or the window loses focus, and the page is hidden in print preview.
  This is a limited shield and cannot block screenshots or screen recording.
  A website cannot block them; the browser and the operating system control
  that. The Cipher Windows and Android apps block screenshots and screen
  recording at the system level.
  Remove your dating profile and matches from the edit screen. Erasing your
  Cipher account also removes them.
- **Not included yet:** one-way channels, communities, broadcast lists, event
  invites, live location sharing,
  disappearing-message timers other than 1 hour, two-step verification,
  passkeys, recovery email, multi-device linking, multiple accounts, phone
  number change, AI tools, files over 4 MB, and voice transcription. Some of
  these need a larger server or extra services. Cipher does not pretend to
  have them.

- **No email ownership check.** Any email format is accepted, including
  disposable addresses. Someone can register an address that is not theirs.
  That is why contacts have safety numbers to compare.
- **The relay sees metadata.** It sees IP addresses, account keys, who sends to
  whom, message sizes, and timing. It does not see plaintext, but it can infer
  that two accounts talk. Plain HTTP exposes the login password to the network,
  so use HTTPS outside localhost.
- **Local lock is a browser lock.** Auto-lock clears decrypted data from the
  page and hides the vault. A copied encrypted vault can be attacked offline by
  guessing the password. Cipher accepts passwords from 4 to 128 characters with
  at least one letter and one number, so a 4-character password is weak and can
  be guessed. Use a long password. Malware, a compromised browser, or someone
  with access to an unlocked device can defeat any web app.
- **Password handling.** The relay receives your password during register and
  login. It stores only a scrypt hash and never logs the password.
- **Locked vault and expiry.** If the app is locked when an hour passes, the
  encrypted vault on disk can still hold expired text until the next unlock. It
  is removed before any text is shown. The relay removes its own copy on time.
- **Three-strike wipe is client-enforced.** It also calls the server wipe
  endpoint with an HttpOnly cookie. Someone who edits the browser code or
  clears site data can bypass the local counter. The server wipe cookie is
  still required to delete the account.
- **Files and links are heuristics, not antivirus.** The scanner catches common
  dangerous types, test files, and active content. It cannot detect a new or
  disguised threat inside an allowed document or image. It also does not scan
  on a separate engine. **Accept any files** turns off the type check on the
  sending and receiving sides. A dangerous file can then pass with only a
  warning. Open files with normal caution.
- **View once and recording are not guarantees.** The browser removes a view
  once item after one view, but the receiver can still capture the screen, take
  a photo of it, or record the audio with another device. The receiver's device
  is not under your control. Recording consent works only inside the Cipher
  app. Cipher cannot see or stop a voice recorder, a second phone, or screen
  recording software on the other device.
- **Cipher cannot detect or block malware or spy apps.** A web page can only
  see its own page. It cannot list other apps, scan the device, or remove
  spyware. Cipher blocks itself when the page is not on HTTPS, and the safety
  guide lists steps to check a phone or computer. If you think a device has
  spyware, stop using Cipher on it until it is clean.
- **Your profile is stored on the server.** Your username, profile picture,
  status text, status privacy choice, and selected contact IDs are saved in the
  account database until you erase the account. Any signed-in account can see
  your username and profile picture. The server enforces who can see your
  online state and status text, but it sees those values too.
- **Calls may need a relay.** Without STUN/TURN, calls work on the same network
  and on many home networks, but some strict NAT or firewall setups will fail.
  A TURN relay set in Settings helps in those cases. Group calls need a working
  connection between each pair of participants, so more people means more
  chances of a failed connection. WebRTC also shows each peer's IP address to
  the other participants, and a TURN relay sees your IP address and when you
  call. It does not see decrypted call audio.
- **Screenshots and outside recording cannot be stopped.** Anyone in a chat or
  call can copy text, take a screenshot, or record the screen or audio with
  another device. No app can prevent that.
- **No multi-device sync and no backup.** The account lives on one browser. If
  you lose the device or forget the password, the account cannot be recovered.
- **Usernames are public.** Anyone can look up a username or email with an
  account and a small rate limit. Usernames cannot be changed after signup.
- **The proxy is trusted infrastructure.** A proxy operator can see your IP
  address, connection metadata, session token, and login request. Use only a
  proxy you trust, and use HTTPS. The proxy does not see message or file
  plaintext, and calls do not pass through it. Page loads still come from the
  Cipher server, so use Tor Browser or a browser-level proxy for full IP hiding.
- **Proxy rules are local preferences, not a security control.** Rules are
  checked in this browser, so edited browser code or another browser can ignore
  them. Proxy locations are self-reported by the proxy and are not verified.
  A proxy can omit or fake its location. Use DNS or network controls on your
  device for rules that must be enforced.
- **Self-hosting is your job.** Keep the server patched, use TLS, protect the
  `data/` folder, and do not expose the plain HTTP port.

## Tests and files

```bash
npm test
```

The tests cover crypto round trips and tampering, safety numbers, password
strength, file and link scanners (including the accept-any option), server
registration with usernames, login, username and email lookup, profiles and
status privacy, relay, direct and group call signaling, call recording consent
signaling, wipe cookie, rate limits, WebSocket behavior, proxy rule matching
(whitelist, ban list, and banned locations), and the privacy proxy (CORS,
location header, API forwarding, and WebSocket forwarding).

- `server/index.js` — HTTP + WebSocket relay, SQLite accounts, TLS support
- `proxy/server.js` — optional privacy proxy for `/api/*` and `/ws`
- `public/proxy-rules.js` — proxy host rules and location matching
- `public/crypto.js` — shared browser/Node crypto helpers
- `public/security.js` — file and link checks, password rules and strength
- `public/app.js` — client app, vault, usernames, proxy setting, calls, lock/wipe
- `public/index.html`, `public/styles.css` — screens and styles
- `tests/` — Node test suites
