# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Ryan Whitworth.
#
# Homebrew formula for pinentry-darwin.
#
# After each release, copy this file to Formula/pinentry-darwin.rb in
# github.com/whitworth-org/homebrew-tap. Users install it by its full name,
# because Homebrew refuses short names from taps they have not trusted:
#
#   brew install whitworth-org/tap/pinentry-darwin
#
# Two install modes:
#   * Bottle (default once releases are published): downloads the notarized
#     .tar.gz from GitHub releases. Fastest, requires a release artifact.
#   * From source (`brew install --build-from-source pinentry-darwin`):
#     clones, runs `make build`. Useful for development; codesigning is
#     ad-hoc unless DEVELOPER_ID_APPLICATION is set.

class PinentryDarwin < Formula
  desc "Modern Swift 6 / SwiftUI replacement for pinentry-mac"
  homepage "https://github.com/whitworth-org/pinentry-darwin"
  license "MIT"
  version "1.4.0"

  # The URL/sha256 pair is updated per release; the sha256 is the hash of
  # the notarized tarball published in the release's sha256sums.txt.
  on_macos do
    on_arm do
      url "https://github.com/whitworth-org/pinentry-darwin/releases/download/v#{version}/pinentry-darwin-#{version}-arm64.tar.gz"
      sha256 "c7223b14cf3a4a9bff287fbdc09e03142cf0a759061a2d8c0c8b30100cfb8204"
    end
    on_intel do
      odie "pinentry-darwin currently ships arm64-only. Build from source on Intel: brew install --build-from-source pinentry-darwin"
    end
  end

  head do
    url "https://github.com/whitworth-org/pinentry-darwin.git", branch: "main"
  end

  depends_on macos: :tahoe
  depends_on xcode: ["26.0", :build]

  def install
    if build.head?
      system "make", "build"
      prefix.install "build/pinentry-darwin.app"
    else
      # The .app is the tarball's only top-level folder, so Homebrew has already
      # changed into it.
      (prefix/"pinentry-darwin.app").install "Contents"
    end

    # Symlink the binary onto PATH for gpg-agent.conf.
    bin.install_symlink prefix/"pinentry-darwin.app/Contents/MacOS/pinentry-darwin"

    # And a friendlier name for the preferences mode.
    (bin/"pinentry-darwin-prefs").write <<~SH
      #!/bin/sh
      exec "#{prefix}/pinentry-darwin.app/Contents/MacOS/pinentry-darwin" --preferences "$@"
    SH
    chmod 0755, bin/"pinentry-darwin-prefs"
  end

  def caveats
    <<~EOS
      To use pinentry-darwin with gpg-agent, add the following line to
      ~/.gnupg/gpg-agent.conf:

        pinentry-program #{HOMEBREW_PREFIX}/bin/pinentry-darwin

      Then reload the agent:

        gpgconf --kill gpg-agent

      For settings, run:

        pinentry-darwin-prefs
    EOS
  end

  test do
    # Wire smoke: feed a tiny Assuan transcript and assert we get a greeting
    # and the expected D/OK frames back.
    output = pipe_output(
      "#{bin}/pinentry-darwin",
      "GETINFO version\nGETINFO flavor\nBYE\n"
    )
    assert_match(/^OK Pleased to meet you/, output)
    assert_match(/^D #{version}/,            output)
    assert_match(/^D darwin/,                output)
  end
end
