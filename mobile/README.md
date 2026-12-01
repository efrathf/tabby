# Tabby mobile (Android + iOS)

Capacitor app that signs in to the sync backend, unlocks the vault with the
master passphrase, lists your hosts with their saved passwords and keys, edits
them, and opens SSH terminals.

## How SSH works

```
Phone app ──(SSH, from the phone's own IP)──► your server :22
Phone app ──(login + encrypted vault)───────► sync backend (never sees SSH)
```

The SSH engine is Go (`golang.org/x/crypto/ssh`) in `native/sshcore`, compiled
with gomobile into `sshcore.aar` (Android) and `Sshcore.xcframework` (iOS), so
both phones run the same tested code. Thin bridges expose it to the UI:
`android/.../SshPlugin.java` and `ios/App/App/SshPlugin.swift`.

- Auth: private key (with passphrase prompt), password, keyboard-interactive.
- Host keys: trust-on-first-use with SHA256 fingerprint; a changed key shows a
  red warning and is refused unless you explicitly trust the new one.
- Terminal: xterm.js (like desktop Tabby), tabs, extra keys (Esc, Tab, sticky
  Ctrl/Alt, arrows, Home/End, PgUp/PgDn, symbols), copy / paste (multi-line
  paste asks first), "Select text" with native selection handles, pinch or
  A−/A+ to zoom, clickable links, reconnect.
- A password typed at the prompt can be saved to the vault (only after it worked).
- Lock / logout / 5 minutes in the background closes every session.

## Security on the phone

- **Login token**: Android Keystore / iOS Keychain (`SecureStorePlugin`), never
  in WebView storage. Older installs are migrated on first start.
- **Fingerprint / Face ID unlock** (optional, offered after the first passphrase
  unlock, switch in Account): stores the derived vault key — never the
  passphrase — under a hardware key that is only released after a strong
  biometric, and that is destroyed when fingerprints/faces change. If the
  master passphrase changes on another device, it is turned off automatically.
- Android backups are disabled (`allowBackup=false`).
- Lock / logout / 5 minutes in the background closes sessions and wipes the
  decrypted data from memory; logout also removes the token and the stored key.

## Vault

The vault format is shared with `tabby-cloud` on desktop. An edit downloads the
latest vault, applies the change, re-encrypts it and uploads it with
`base_version`; if another device saved in between (409), it starts over, so no
one else's changes are lost. `test/compat.test.ts` checks both directions.

## Commands

```bash
npm install
npm test                  # desktop <-> mobile vault compatibility
npm run test:native       # Go SSH engine tests (race detector)
npm run native:android    # build android/app/libs/sshcore.aar (Go + Android NDK)
npm run apk               # debug APK -> android/app/build/outputs/apk/debug/
npm run native:ios        # on a Mac: build ios/App/Sshcore.xcframework
npx cap sync ios && npx cap open ios   # on a Mac with Xcode
```

### Release builds

Android: create `android/keystore.properties` (git-ignored, keep a backup of
the keystore — losing it means you can't update the app on Play):

```properties
storeFile=tabby-release.jks
storePassword=…
keyAlias=tabby
keyPassword=…
```

then `npm run apk:release` (→ `android/app/build/outputs/apk/release/app-release.apk`)
or `npm run aab` for Google Play (→ `android/app/build/outputs/bundle/release/app-release.aab`).

iOS: `npm run native:ios && npm run ios`, then in Xcode pick your Team under
Signing & Capabilities, select "Any iOS Device (arm64)", Product → Archive →
Distribute App.

The Android build needs a full JDK 17 (with `jlink`) in `JAVA_HOME` and
`ANDROID_HOME` pointing at the Android SDK (with an NDK installed).

### Browser development

`npm run dev` runs the UI in a desktop browser. SSH there goes through
`native/devbridge` (same Go engine, loopback only, token required):

```bash
cd native/devbridge && go run .   # prints the localStorage line to paste in the console
```

Never deploy devbridge; the mobile apps do not use it.

## Server address

On the login screen, open **Server settings**:

- Android emulator → backend on this PC: `http://10.0.2.2:8090`
- Phone on the same Wi-Fi: `http://<PC LAN IP>:8090`
- Production: `https://…` (plain `http://` is only accepted for local network
  addresses; remove `server.cleartext` in `capacitor.config.ts` for release builds)
