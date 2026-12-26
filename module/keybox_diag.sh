#!/system/bin/sh
# AlwaysStrong — keybox diagnostics for the WebUI / log bundle.
#
# Emits a small line protocol on stdout:
#   FILE <name> <bytes>          keybox.xml / keybox_strongbox.xml presence + size
#   KEY <name> <algorithm>       a <Key> entry in that keybox (ecdsa / rsa / ...)
#   CERT <name> <algorithm> <base64>  one DER certificate from that key (PEM framing
#                                and whitespace removed). The private key is NEVER
#                                read or printed: the parser only extracts the
#                                <Certificate> elements so the WebUI can decode the
#                                RKP provisioningInfo extension (OID ...2.1.30)
#                                even when the engine log line has scrolled out of
#                                the logcat buffer.
#   DEV <prop> <value>           ro.product.manufacturer/brand/product/device
#   LOG <line>                   recent TEESimulator keybox/policy log lines
#
# Usage: sh keybox_diag.sh [--no-certs]

CFG="${CONFIG_DIR:-/data/adb/tricky_store}"
MODE="${1:-}"

emit_file() {
    _f="$1"; _n="$2"
    _sz=$(wc -c < "$_f" 2>/dev/null | tr -d ' ')
    echo "FILE $_n ${_sz:-0}"
    [ -n "$_sz" ] && [ "$_sz" -gt 0 ] || return 0
    [ "$MODE" = "--no-certs" ] && return 0
    # Split every XML tag onto its own line, then collect the base64 body of each
    # <Certificate ...>...</Certificate> block. Handles pretty-printed and compact
    # keybox.xml layouts without ever touching <PrivateKey>.
    tr '<>' '\n\n' < "$_f" 2>/dev/null | awk -v n="$_n" '
        BEGIN { alg = "?" }
        /^Key[ \t]/ {
            alg = "?"
            if ($0 ~ /^Key[ \t]+algorithm="/) {
                alg = $0
                sub(/^Key[ \t]+algorithm="/, "", alg)
                sub(/".*$/, "", alg)
            }
            print "KEY " n " " alg
            next
        }
        /^Certificate([ \t]|$)/ { in_c = 1; b = ""; next }
        /^\/Certificate$/ {
            if (in_c) {
                if (b != "") print "CERT " n " " alg " " b
                in_c = 0; b = ""
            }
            next
        }
        in_c {
            line = $0
            gsub(/[ \t\r\n]/, "", line)
            if (line == "" || line ~ /^-----BEGIN/ || line ~ /^-----END/) next
            b = b line
        }
    '
}

emit_file "$CFG/keybox.xml" "keybox.xml"
emit_file "$CFG/keybox_strongbox.xml" "keybox_strongbox.xml"

for _k in manufacturer brand product device; do
    echo "DEV $_k $(getprop "ro.product.$_k" 2>/dev/null)"
done

# Full tag-filtered logcat (not the last 6000 lines of every tag): the engine logs
# the keybox provisioningInfo only once per process/keybox load, so the global
# -t 6000 window used to lose it on a busy device. Keep a hard timeout so a stuck
# logd can never leave the WebUI spinner running.
TO=""
if timeout -k 1 5 true >/dev/null 2>&1; then TO="timeout -k 1 8"
elif timeout 5 true >/dev/null 2>&1; then TO="timeout 8"
fi
_lc=/system/bin/logcat
[ -x "$_lc" ] || _lc=logcat
if [ -n "$TO" ]; then
    $TO "$_lc" -d -s TEESimulator:V 2>/dev/null
else
    "$_lc" -d -s TEESimulator:V 2>/dev/null
fi |
    grep -E 'TEESimulator: (Keybox .* RKP provisioningInfo:|Keybox .* was provisioned for|Keybox .* reports [0-9]+ certificates|Keybox .* RKP provisioningInfo records|StrongBox key uses shared keybox|StrongBox policy:|RkpOnly:|Key store file not found|Fatal error parsing key store file|Failed to parse a <Key>|Key algorithm mismatch|Duplicate key found)' |
    tail -n 80 |
    while IFS= read -r _l; do printf 'LOG %s\n' "$_l"; done
exit 0
