#!/bin/bash
# Run from the repository root. The only Hub is a temporary local Git repository.
set -euo pipefail
export LC_ALL=C
scripts=$PWD/deploy/apt
work=$(mktemp -d /tmp/home-publish.XXXXXXXX)
export GNUPGHOME=$work/gnupg HF_HOME=$work/hf HF_HUB_OFFLINE=1
trap 'gpgconf --kill gpg-agent >/dev/null 2>&1 || :; rm -rf -- "$work"' EXIT
unset HF_TOKEN HF_TOKEN_PATH HUGGING_FACE_HUB_TOKEN GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_COMMON_DIR
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1
export GIT_AUTHOR_NAME=Publisher GIT_COMMITTER_NAME=Publisher
export GIT_AUTHOR_EMAIL=test@example.invalid GIT_COMMITTER_EMAIL=test@example.invalid
export MOCK=$work PATH=$work/cli:$PATH
mkdir -m 700 "$GNUPGHOME" "$work/cli" "$work/bin"

fail() { echo "test-publish: $*" >&2; exit 1; }

cat >"$work/cli/hf" <<'HF'
#!/bin/bash
set -euo pipefail
action=$1; shift
echo "$action" >>"$MOCK/log"
space=mfuntowicz/ppa-ubuntu-homed
remote=$MOCK/space
[[ -d $remote/.git ]]
sha=$(git -C "$remote" rev-parse HEAD)
if [[ $action == spaces ]]; then
    [[ $* == "info $space --format json" ]]
    git -C "$remote" ls-files | jq -Rn --arg sha "$sha" --arg id "${MOCK_ID:-$space}" \
        --argjson private "${MOCK_PRIVATE:-false}" \
        '{id:$id,private:$private,sha:$sha,siblings:[inputs|{rfilename:.}]}'
    exit
fi
[[ $1 == "$space" ]]; shift
files=() revision= type= dest= message=
while (( $# )); do
    case $1 in
        --repo-type) type=$2; shift 2 ;;
        --revision) revision=$2; shift 2 ;;
        --local-dir) dest=$2; shift 2 ;;
        --commit-message) message=$2; shift 2 ;;
        -*) exit 2 ;;
        *) files+=("$1"); shift ;;
    esac
done
[[ $type == space ]]
case $action in
    download)
        [[ $revision == "$sha" && -n $dest ]]
        mkdir -p "$dest/.cache/huggingface/download"
        touch "$dest/.cache/huggingface/download/must-not-publish"
        for path in "${files[@]}"; do
            if ! grep -Fxq upload "$MOCK/log"; then
                case $path in
                    home-archive-keyring.gpg|dists/"$MOCK_CHANNEL"/InRelease|dists/"$MOCK_CHANNEL"/main/binary-arm64/Packages) ;;
                    *) exit 2 ;;
                esac
            fi
            mkdir -p "$dest/$(dirname "$path")"
            git -C "$remote" show "$sha:$path" >"$dest/$path"
            if [[ $path == "${MOCK_CORRUPT:-}" ]]; then echo tampered >>"$dest/$path"; fi
        done
        if [[ ${MOCK_RACE:-} == yes ]]; then git -C "$remote" commit -q --allow-empty -m concurrent; fi
        ;;
    upload)
        [[ $revision == main && -n $message && -d ${files[0]} && ${files[1]-.} == . && ${#files[@]} -le 2 ]]
        (cd "${files[0]}"; find . ! -type d -printf '%P %y\n' | sort) >"$MOCK/sent"
        cp -a -- "${files[0]}/." "$remote/"
        git -C "$remote" add .
        git -C "$remote" commit -q -m "$message"
        ;;
    *) exit 2 ;;
esac
HF
chmod 0755 "$work/cli/hf"

key() {
    gpg --batch --pinentry-mode loopback --passphrase '' --quick-generate-key \
        "Signing Test <$1@example.invalid>" ed25519 sign 0
    gpg --batch --with-colons --list-secret-keys "$1@example.invalid" | awk -F: '$1 == "fpr" {print $10}'
}
APT_SIGNING_FINGERPRINT=$(key original)
other=$(key replacement)
export APT_SIGNING_FINGERPRINT RELEASE_TAG=v1.2.3
gpg --batch --export "$APT_SIGNING_FINGERPRINT" >"$work/public.gpg"

history=$work/history
remote=$work/space
git init -q -b main "$history"
git -C "$history" commit -q --allow-empty -m initial
git -C "$history" tag "$RELEASE_TAG"
cat >"$work/start.s" <<'ASM'
.global _start
_start:
    mov x0, #0
    mov x8, #93
    svc #0
ASM
"${ZIG:-zig}" cc -target aarch64-linux-musl -nostdlib -static -s "$work/start.s" -o "$work/bin/homed"
for name in home-http omni-infer dnsd; do cp "$work/bin/homed" "$work/bin/$name"; done

packages() {
    local product
    mkdir "$work/$1"
    for product in homed dnsd; do
        bash "$scripts/package.sh" "$product" "$1" "$work/bin" "$work/$1"
    done
}

publish() (
    : >"$work/log"
    cd "$history"
    MOCK_CHANNEL=$1 bash "$scripts/publish.sh" "$@"
)

reject() {
    if publish "$@" >"$work/rejection" 2>&1; then fail "unexpected success: $*"; fi
    if grep -Fxq upload "$work/log"; then fail 'attempted upload on rejection'; fi
}

check_upload() {
    local dist=dists/$1 pool=pool/$1
    [[ $(grep -Fxc upload "$work/log") == 1 ]] || fail 'expected a single upload'
    printf '%s f\n' home-archive-keyring.gpg "$dist"/{Release,Release.gpg,InRelease} \
        "$dist"/main/binary-arm64/Packages{,.gz} "$pool"/{homed,dnsd}_"$2"_arm64.deb | sort | diff -u - "$work/sent"
    cmp "$work/public.gpg" "$remote/home-archive-keyring.gpg"
    gpgv --keyring "$work/public.gpg" "$remote/$dist/InRelease"
}

beta=$(cd "$history" && bash "$scripts/version.sh" beta)
release=$(cd "$history" && bash "$scripts/version.sh" release "$RELEASE_TAG")
packages "$beta"
packages "$release"
publish beta "$work/$beta" "$work/local"
[[ ! -s $work/log ]] || fail 'offline signing contacted the Hub'
gpgv --keyring "$work/public.gpg" "$work/local/dists/beta/InRelease"
reject beta "$work/$beta"  # missing Space

git init -q -b main "$remote"
echo 'Keep this file' >"$remote/README.md"
git -C "$remote" add README.md
git -C "$remote" commit -q -m initial
MOCK_PRIVATE=true reject beta "$work/$beta"
MOCK_ID=another/space reject beta "$work/$beta"
APT_SIGNING_FINGERPRINT='' reject beta "$work/$beta"
touch "$work/$beta/.unexpected"
reject beta "$work/$beta"
rm "$work/$beta/.unexpected"
publish beta "$work/$beta"
check_upload beta "$beta"
sha256sum "$remote/README.md" "$remote/dists/beta/InRelease" >"$work/keep"

# A second valid secret key must not silently replace the shared trust anchor.
APT_SIGNING_FINGERPRINT=$other reject release "$work/$release"
publish release "$work/$release"
check_upload release "$release"
sha256sum --quiet --check "$work/keep"
sha256sum "$remote/dists/release/InRelease" >"$work/keep"

git -C "$history" commit -q --allow-empty -m next
reject release "$work/$release"  # the tag is no longer at HEAD
next=$(cd "$history" && bash "$scripts/version.sh" beta)
packages "$next"
reject beta "$work/$beta"  # stale input
MOCK_CORRUPT=dists/beta/main/binary-arm64/Packages reject beta "$work/$next"
MOCK_RACE=yes reject beta "$work/$next"
# This file is only downloaded during read-back. The upload must land, but not report success.
if MOCK_CORRUPT=pool/beta/dnsd_${next}_arm64.deb publish beta "$work/$next" >"$work/rejection" 2>&1; then
    fail 'accepted corrupt published bytes'
fi
check_upload beta "$next"
sha256sum --quiet --check "$work/keep"
for version in "$beta" "$next"; do
    for product in homed dnsd; do
        name=${product}_${version}_arm64.deb
        grep -Fxq "Filename: pool/beta/$name" "$remote/dists/beta/main/binary-arm64/Packages"
        cmp "$work/$version/$name" "$remote/pool/beta/$name"
    done
done
echo 'Isolated signed Space publication, continuity and rejection checks passed.'
