# pinentry-darwin

A native macOS passphrase dialog for `gpg-agent`. It replaces `pinentry-mac` and reads its Keychain entries. Requires macOS 26 on Apple Silicon.

## Install

With Homebrew:

```sh
brew tap whitworth-org/tap
brew trust whitworth-org/tap
brew install pinentry-darwin
```

Or download the `.pkg` from the [latest release](../../releases/latest):

```sh
sudo installer -pkg pinentry-darwin-*.pkg -target /
```

## Set up

Point `gpg-agent` at pinentry-darwin and restart it:

```sh
pinentry-darwin --configure-gpg-agent
gpgconf --kill gpg-agent
```

If you used the `.pkg`, run `/Applications/pinentry-darwin.app/Contents/MacOS/pinentry-darwin` instead of `pinentry-darwin`.

This sets `pinentry-program` in `gpg-agent.conf`, under `$GNUPGHOME` or `~/.gnupg`, and leaves other options alone. `gpg`, `pass` and signed Git commits then prompt through pinentry-darwin.

The dialog needs a window session, so it cannot prompt over plain SSH.

## Saved passphrases

**Save in Keychain** is ticked by default. Reading back a passphrase saved this way requires Touch ID or your login password.

Each one is encrypted with AES-256-GCM under its own ML-KEM-1024 key in the Secure Enclave, so only the Mac that saved it can read it.

Run `pinentry-darwin --preferences` to turn saving off, or to set the authentication and expiry for each key.

## SSH keys

The **SSH** tab in Settings manages Secure Enclave keys through Apple's `sc_auth` and `ssh-add`. To use them, add this to your shell profile:

```sh
export SSH_SK_PROVIDER=/usr/lib/ssh-keychain.dylib
```

`ssh` then asks for Touch ID on each connection.

## Compatibility

- Works with `gpg-agent` 2.4 and later.
- `pinentry-mac` Keychain entries are read in place, with no migration. They keep their original Keychain protection, without the Touch ID check or Secure Enclave encryption.
- The `org.gpgtools.common` defaults `UseKeychain`, `DisableKeychain` and `ShowPassphrase` apply until you change the matching setting.
- `SETGENPIN`, terminal prompts and languages other than English are not supported.

## Security

- Passphrases are never logged. The app keeps them in locked memory and zeroes them after use, but the SwiftUI text field holds its own copy of what you type, which the app cannot zero.
- Secure Keyboard Entry is always on while the passphrase dialog is open.
- Hardened Runtime blocks debuggers from attaching.
- App Sandbox is off because it breaks the pipes `gpg-agent` uses.
- There are no third-party dependencies.

Releases are signed and notarized. To check an installed `.pkg`:

```sh
spctl -a -vv -t exec /Applications/pinentry-darwin.app
```

Expect `source=Notarized Developer ID` and team `KHJA84J3YW`.

## Build

Requires Swift 6.2 and the macOS 26 SDK.

```sh
make build           # build/pinentry-darwin.app
make test
make check-touch-id  # test saving with a signed app
```

`make release SIGNER_NAME="<name>"` signs, notarizes and packages. It needs Developer ID certificates and a `notarytool` keychain profile. `make help` lists every target.

## License

[MIT](LICENSE). Window styling is adapted from [Ghostty](https://github.com/ghostty-org/ghostty) (MIT). The Assuan code is original, written from the GnuPG pinentry spec rather than GPL sources.
