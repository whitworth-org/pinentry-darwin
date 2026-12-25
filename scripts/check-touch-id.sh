#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright 2026 Ryan Whitworth.
#
# check-touch-id.sh: save, read back and delete a made-up passphrase with a
# signed app, using a real fingerprint. Run it before publishing a release:
# CI has no fingerprint, and an unsigned build cannot use the keychain.
#
# Usage: scripts/check-touch-id.sh path/to/pinentry-darwin.app
#
# Only the entry for the made-up key below is touched. It is deleted on exit.

set -euo pipefail

readonly KEY="C0DEC0DEC0DEC0DEC0DEC0DEC0DEC0DEC0DEC0DE"

fail() {
  echo "touch-id: FAIL: $1" >&2
  exit 1
}

# Send the given commands to a new process, as gpg-agent does, and print the replies.
assuan() {
  printf '%s\n' "$@" BYE | "$BIN"
}

# get_pin TIMEOUT DESCRIPTION
get_pin() {
  assuan "OPTION allow-external-password-cache" "SETKEYINFO n/$KEY" \
    "SETTIMEOUT $1" "SETDESC $2" "SETPROMPT Made-up passphrase:" GETPIN
}

passphrase_in() {
  sed -n 's/^D //p' <<<"$1"
}

from_keychain() {
  grep -q '^S PASSWORD_FROM_CACHE' <<<"$1"
}

delete_entry() {
  assuan "CLEARPASSPHRASE n/$KEY" >/dev/null
}

read_back() {
  local reply
  reply="$(get_pin 5 "Reading back the made-up test passphrase ($1 of 2)")" ||
    fail "the app stopped during read $1"
  from_keychain "$reply" ||
    fail "read $1 did not use the keychain. Was Save in Keychain ticked and Touch ID approved?"
  [ "$(passphrase_in "$reply")" = "$saved" ] || fail "read $1 returned a different passphrase"
}

[ $# -eq 1 ] || {
  echo "usage: $0 path/to/pinentry-darwin.app" >&2
  exit 2
}
readonly APP="$1"
readonly BIN="$APP/Contents/MacOS/pinentry-darwin"
[ -x "$BIN" ] || fail "no app at $APP"
entitlements="$(codesign -d --entitlements - --xml "$APP" 2>/dev/null || true)"
[[ "$entitlements" == *keychain-access-groups* ]] ||
  fail "$APP is not signed for the keychain. Use 'make sign', or release 1.4.0 or later."

delete_entry || fail "the app does not start"
trap 'delete_entry || true' EXIT

echo "touch-id: 1/4 save: type a made-up passphrase, tick Save in Keychain, press OK"
reply="$(get_pin 180 "TEST: type a made-up passphrase, tick Save in Keychain, press OK.")" ||
  fail "the app stopped during the save"
if from_keychain "$reply"; then fail "an earlier test entry could not be deleted"; fi
saved="$(passphrase_in "$reply")"
[ -n "$saved" ] || fail "no passphrase was entered"

echo "touch-id: 2/4 read it back twice: approve Touch ID each time"
read_back 1
read_back 2

echo "touch-id: 3/4 delete: a window opens and closes by itself"
delete_entry || fail "the app stopped during the delete"
reply="$(get_pin 3 "Checking that the test entry is gone. This window closes by itself.")" ||
  fail "the app stopped after the delete"
if from_keychain "$reply"; then fail "the entry was still there after it was deleted"; fi

# Asked last: if the delete failed and the user cancelled the Touch ID request that
# followed, the replies look the same as for a deleted entry. Only the user can tell.
echo "touch-id: 4/4 answer the question in the dialog"
reply="$(assuan "SETTIMEOUT 180" "SETOK Yes" "SETCANCEL No" \
  "SETDESC Did macOS ask for Touch ID exactly twice, once for each read?" \
  CONFIRM)" || fail "the app stopped during the question"
if grep -q '^ERR' <<<"$reply"; then
  fail "Touch ID was not requested exactly twice. A third request means the delete failed."
fi

echo "touch-id: PASS ($APP)"
