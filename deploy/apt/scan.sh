#!/bin/bash
# Scan bytes, not just printable strings. Never echo a match or an input name.
set -euo pipefail
export LC_ALL=C

fail() { echo "scan: $1" >&2; exit 1; }
(( $# )) || fail 'expected files to scan'

# Require values for assignments: embedded environment variable names and
# systemd LoadCredential / *_FILE references are not credentials.
field='(password|passwd|passphrase|secret|credential|token|(access|refresh|auth)[_-]?token|client[_-]?secret|(api|private|signing|secret|access)[_-]?key|access[_-]?key[_-]?id)'
assignment="(^|[^[:alnum:]])${field}[[:blank:]]*(=|[\"'][[:blank:]]*:)[[:blank:]]*[\"']?[[:alnum:]_+./!-]"
# Only adjacent JSON scope/key identifiers denote a reference. Keep the
# delimiter after the pair available to match a following assignment.
identifier='"[[:alpha:]_][[:alnum:]_-]*"'
value="[[:blank:]]*:[[:blank:]]*$identifier"
reference="(?-i:\"secret_scope\"${value}[[:blank:]]*,[[:blank:]]*\"secret_key\"${value})(?=[[:blank:]]*[,}]|\\x00|$)"

# TLS libraries contain bare PEM labels. Reject armor lines and markers
# inside quoted text without treating NUL-separated labels as key material.
label='([a-z0-9-]+ )*PRIVATE KEY( BLOCK)?-----'
armor="^[[:blank:]]*-----BEGIN ${label}[[:space:]]*$"
footer="^[[:blank:]]*-----END $label"
quoted="[\"'][[:print:]]*-----(BEGIN|END) ${label}[[:print:]]*[\"']"

scan() {
    local file=$1 status=0
    shift
    grep -aiq "$@" -- "$file" 2>/dev/null || status=$?
    case $status in
        1) ;; # The only successful scan is a complete read with no matches.
        0) fail 'possible credential in input' ;;
        *) fail 'could not scan input' ;;
    esac
}

for file; do
    [[ -f $file && ! -L $file ]] || fail 'regular files required'
    # Even after --, grep treats a bare dash as standard input.
    [[ $file == /* ]] || file=./$file
    # Concrete markers count everywhere, including inside either identifier.
    scan "$file" -E -e "$armor" -e "$footer" -e "$quoted" -e '-----BEGIN PGP PRIVATE KEY BLOCK-----' \
        -e '(hf_|gh[pousr]_)[a-z0-9]{16,}|github_pat_[a-z0-9_]{20,}' \
        -e 'gl(pat|dt|rt|cbt|ptt|imt|agent|oas|soat|ffct)-[a-z0-9_-]{16,}'
    # AWS IDs are uppercase. Lowercase locale strings also start with “asia”.
    scan "$file" -P -e '(?-i:(AKIA|ASIA)[A-Z0-9]{16})|Bearer[[:blank:]]+[a-z0-9+/_~.-]{20,}'
    # Resume the assignment search immediately after each scoped reference,
    # never skipping the rest of its line or binary record.
    scan "$file" -P -e "$reference(*SKIP)(*F)|$assignment"
done
