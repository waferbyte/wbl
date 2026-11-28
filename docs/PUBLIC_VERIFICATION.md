# Public verification before downloaded code executes

Obtain GnuPG independently from authenticated Ubuntu packages. Establish the complete genuine primary fingerprint via waferbyte.com plus an independently controlled organizational channel. The independent channel is still an owner operational requirement; no production fingerprint exists in this staging bundle. Package/signature/replacement key from one compromised source are insufficient.

Review/type the following qualified reference sequence from independently trusted instructions. Set PRIMARY_FINGERPRINT, PUBLIC_KEY, HELPER, HELPER_SIGNATURE and a fresh owned CHECK_HOME from actual public signing material. HELPER is sdk-manager-next.py first; no Python runs here. Do not blindly execute an unverified downloaded shell script as a trust substitute.

```sh
#!/bin/sh
# Reference commands to type from trusted instructions; never bootstrap trust by
# running an unverified downloaded shell script. No SDK/downloaded Python runs here.
set -eu
: "${PRIMARY_FINGERPRINT:?Set the independently authenticated full uppercase primary fingerprint}"
: "${PUBLIC_KEY:?Select public certificate file}"
: "${HELPER:?Select standalone SDK manager}"
: "${HELPER_SIGNATURE:?Select its detached signature}"
: "${CHECK_HOME:?Select an empty owned verification directory}"
test -d "$CHECK_HOME"
test -z "$(ls -A "$CHECK_HOME")"
gpg --no-options --homedir "$CHECK_HOME" --batch --no-autostart --with-colons --fingerprint --show-keys "$PUBLIC_KEY" > "$CHECK_HOME/key-list"
awk -F: -v pin="$PRIMARY_FINGERPRINT" '
 $1=="sec"||$1=="ssb" {bad=1}
 $1=="pub" {pubs++}
 $1=="fpr"&&!primary {primary=1;if($10!=pin)bad=1}
 END {exit(bad||pubs!=1||!primary||length(pin)!=40||pin!~/^[0-9A-F]+$/)}
' "$CHECK_HOME/key-list"
gpg --no-options --homedir "$CHECK_HOME" --batch --no-autostart --import "$PUBLIC_KEY"
gpg --no-options --homedir "$CHECK_HOME" --batch --no-autostart --no-auto-key-retrieve --auto-key-locate clear --status-fd 1 --verify "$HELPER_SIGNATURE" "$HELPER" > "$CHECK_HOME/signature-status"
awk -v pin="$PRIMARY_FINGERPRINT" '
 $1=="[GNUPG:]"&&$2=="VALIDSIG" {valid++;if($12!=pin||$3==pin||$7!=4||$9!=22||$10!=8||$11!="00")bad=1}
 $1=="[GNUPG:]"&&$2~/^(BADSIG|ERRSIG|NO_PUBKEY|EXPKEYSIG|EXPSIG|REVKEYSIG|KEYREVOKED|KEYEXPIRED|SIGEXPIRED|FAILURE|ERROR|NODATA|UNEXPECTED)$/ {bad=1}
 END {exit(bad||valid!=1)}
' "$CHECK_HOME/signature-status"
printf '%s\n' 'Standalone SDK manager signature authenticated. No downloaded program was executed.'

```

Repeat the same pinned-key data-signature check for TRUSTED-POLICY.json and its detached signature using a different empty public verification home. Then run the authenticated standalone helper's verify-release against RELEASE.json, its signature, the public certificate, authenticated policy, exact expected release ID and downloaded artifacts. The helper enforces Ed25519/SHA-256, exact primary/subkey policy, canonical metadata, sequence, validity and all artifact identities before installation. No --test-only is used in production.

Offline checks use the trusted certificate/policy snapshot and clock; they cannot discover an unknown later revocation or a newer release. A historical valid signature is not a freshness/security guarantee. Keep the retained sequence floor monotonic and obtain authenticated trust updates. Only after AUTHENTICATED_RELEASE install using the authenticated archive digest; keep verified inputs immutable against local concurrent modification.
