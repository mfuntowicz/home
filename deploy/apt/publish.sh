#!/bin/bash
set -euo pipefail
export LC_ALL=C

fail() { echo "publish: $*" >&2; exit 1; }
regular() { [[ -f $1 && -s $1 && ! -L $1 ]]; }

(( $# == 2 || $# == 3 )) || fail 'usage: publish.sh beta|release INPUT_DEB_DIR [LOCAL_REPO_DIR]'
dir=$(dirname -- "${BASH_SOURCE[0]}")
channel=$1 input=$2
: "${APT_SIGNING_FINGERPRINT:?Set the archive signing key fingerprint}"
case $channel in
    beta) version=$(bash "$dir/version.sh" beta) ;;
    release) version=$(bash "$dir/version.sh" release "${RELEASE_TAG:?Set the exact release tag at HEAD}") ;;
    *) fail 'expected beta or release' ;;
esac

key=home-archive-keyring.gpg
dist=dists/$channel
index=$dist/main/binary-arm64/Packages
files=("$key" "$dist/InRelease" "$dist/Release" "$dist/Release.gpg" "$index" "$index.gz")
[[ -d $input && ! -L $input ]] || fail 'expected a package directory'
shopt -s dotglob nullglob
entries=("$input"/*)
(( ${#entries[@]} == 2 )) || fail 'expected only the two packages for this build'
for product in homed dnsd; do
    deb=${product}_${version}_arm64.deb
    regular "$input/$deb" || fail "missing or invalid $deb"
    files+=("pool/$channel/$deb")
done

if (( $# == 3 )); then
    [[ -n $3 ]] || fail 'empty local repository path'
    exec bash "$dir/repository.sh" "$channel" "$input" "$3"
fi

space=mfuntowicz/ppa-ubuntu-homed
export HF_ENDPOINT=https://huggingface.co
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
repo=$work/repo
stage=$work/upload
mkdir "$repo"

space_head() {
    hf spaces info "$space" --format json >"$work/info" 2>/dev/null || fail "cannot inspect existing Space $space"
    jq -er --arg id "$space" '
        select(.id == $id and .private == false)
        | select(.siblings | type == "array" and all(.[]; .rfilename | type == "string"))
        | .sha | select(type == "string" and test("^[0-9a-f]{40}$"))
    ' "$work/info" || fail 'expected the public Space, a commit SHA and file listing'
}

download() {
    local revision=$1 dest=$2 path
    shift 2
    jq -e --args '($ARGS.positional - [.siblings[].rfilename]) == []' "$@" <"$work/info" >/dev/null ||
        fail 'incomplete remote archive'
    hf download "$space" "$@" --repo-type space --revision "$revision" --local-dir "$dest" >/dev/null 2>&1 ||
        fail 'archive download failed'
    for path in "$@"; do
        regular "$dest/$path" || fail "invalid download: $path"
    done
}

base=$(space_head)
# A partially missing archive must never be treated as a first publication.
prior=$(jq -r --arg key "$key" --arg dist "$dist/" --arg pool "pool/$channel/" '
    [.siblings[].rfilename] |
    if any(.[]; startswith($dist) or startswith($pool)) then "channel"
    elif any(.[]; . == $key or startswith("dists/") or startswith("pool/")) then "archive"
    else "empty" end
' "$work/info")
if [[ $prior != empty ]]; then
    previous=("$key")
    if [[ $prior == channel ]]; then previous+=("$dist/InRelease" "$index"); fi
    download "$base" "$work/previous" "${previous[@]}"
    gpg --batch --export "$APT_SIGNING_FINGERPRINT" | cmp -s - "$work/previous/$key" ||
        fail 'existing archive key differs from the pinned signing key'
    if [[ $prior == channel ]]; then
        install -Dm0644 "$work/previous/$dist/InRelease" "$repo/$dist/InRelease"
        install -Dm0644 "$work/previous/$index" "$repo/$index"
    fi
fi

bash "$dir/repository.sh" "$channel" "$input" "$repo"
# Neither the download cache nor historical packages belong in the upload.
mkdir -p "$stage/${index%/*}" "$stage/pool/$channel"
for path in "${files[@]}"; do
    regular "$repo/$path" || fail "invalid repository output: $path"
    mv -- "$repo/$path" "$stage/$path"
done

# CI queues writers. The CLI has no parent-commit option; check again immediately before upload.
[[ $(space_head) == "$base" ]] || fail 'Space changed during signing; aborting publication'
hf upload "$space" "$stage" . --repo-type space --revision main \
    --commit-message "Publish $channel $version (arm64)" >/dev/null 2>&1 || fail 'Space upload failed'

published=$(space_head)
download "$published" "$work/readback" "${files[@]}"
for path in "${files[@]}"; do
    cmp -s "$stage/$path" "$work/readback/$path" || fail "published bytes differ: $path"
done
echo "Published $channel $version to $space at $published"
