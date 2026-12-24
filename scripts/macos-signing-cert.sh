#!/usr/bin/env bash
# Make the OPTIONAL self-signed macOS code-signing identity for release builds
# (docs/releasing.md, "Keeping macOS permissions across updates"). Run it ONCE.
#
# Why: release builds have no paid Apple certificate. Sealed ad hoc, each build's code
# identity is its own hash, so macOS forgets Harmony's screen-recording (and microphone)
# permission at every update. Signed with the SAME certificate every time, the identity
# is "this bundle id + this certificate", and the permission survives updates.
#
# What it is NOT: a Developer ID (Gatekeeper still asks on first launch) and not an update
# key (the updater trusts nothing about it). If it leaks, someone could build an app that
# macOS treats as Harmony for these permissions; it still has to get onto the Mac first.
# If it is lost, make a new one: the next update then asks for the permissions once more.
#
# Output (in a new private folder): harmony-signing.p12.base64 and the password. Paste them
# as the repository's Actions secrets MACOS_SIGNING_P12 and MACOS_SIGNING_P12_PASSWORD, then
# delete the folder (or keep the .p12 in a password manager).
set -euo pipefail

out="$(mktemp -d "${TMPDIR:-/tmp}/harmony-signing.XXXXXX")"
chmod 700 "$out"
cd "$out"

password="$(openssl rand -hex 24)"

cat > cert.conf <<'EOF'
[ req ]
distinguished_name = req_name
prompt = no
[ req_name ]
CN = Harmony self-signed release
[ extensions ]
basicConstraints = critical,CA:false
keyUsage = critical,digitalSignature
extendedKeyUsage = critical,codeSigning
EOF

openssl genrsa -out key.pem 3072 2>/dev/null
# 20 years: the certificate's hash is what macOS remembers, so it must not need replacing.
openssl req -x509 -new -config cert.conf -extensions extensions -key key.pem \
  -sha256 -days 7300 -out cert.pem

# macOS's `security import` cannot read OpenSSL 3's default PKCS#12 encryption.
legacy=()
if openssl version | grep -q '^OpenSSL 3'; then
  legacy=(-legacy)
fi
openssl pkcs12 ${legacy[@]+"${legacy[@]}"} -export -inkey key.pem -in cert.pem \
  -name "Harmony self-signed release" -out harmony-signing.p12 -passout "pass:${password}"
base64 < harmony-signing.p12 | tr -d '\n' > harmony-signing.p12.base64
printf '%s' "$password" > password.txt
rm -f key.pem cert.conf

cat <<EOF

Done. In GitHub: the repository → Settings → Secrets and variables → Actions →
New repository secret, twice:

  MACOS_SIGNING_P12           = the contents of ${out}/harmony-signing.p12.base64
  MACOS_SIGNING_P12_PASSWORD  = the contents of ${out}/password.txt

(macOS: pbcopy < ${out}/harmony-signing.p12.base64 copies the first one.)
Then delete ${out}, or keep harmony-signing.p12 + the password in a password manager.
EOF
