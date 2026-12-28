#!/bin/bash
# Build one suite. The publisher may have fetched only its InRelease and Packages.
set -euo pipefail
export LC_ALL=C
umask 022
shopt -s nullglob dotglob inherit_errexit

fail() { echo "repository: $*" >&2; exit 1; }
[[ $# == 3 && -n $3 ]] || fail 'usage: bash repository.sh beta|release INPUT_DEB_DIR REPO_DIR'
dir=$(dirname -- "${BASH_SOURCE[0]}")
channel=$1
pattern='(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)'
case $channel in
    release) ;;
    beta) pattern+='\+beta\.[1-9][0-9]*\.g[0-9a-f]{7,40}' ;;
    *) fail 'unknown channel' ;;
esac

[[ -d ${GNUPGHOME:-} ]] || fail 'set GNUPGHOME to the signing key directory'
fingerprint=${APT_SIGNING_FINGERPRINT:-}
[[ $fingerprint =~ ^([[:xdigit:]]{40}|[[:xdigit:]]{64})$ ]] || fail 'set the full APT_SIGNING_FINGERPRINT'
fingerprint=${fingerprint^^}
gpg=(gpg --no-options --batch --no-tty --pinentry-mode error)
"${gpg[@]}" --with-colons --list-secret-keys "$fingerprint" |
    awk -F: -v key="$fingerprint" '$1 == "fpr" && !seen++ {ok = ($10 == key)} END {exit !ok}' ||
    fail 'signing key not found by primary fingerprint'

[[ -d $2 && ! -L $2 ]] || fail 'expected a package directory'
input=$(realpath -- "$2")
debs=("$input"/*.deb)
(( ${#debs[@]} == 2 )) || fail 'expected exactly two packages'
for deb in "${debs[@]}"; do
    [[ -f $deb && ! -L $deb ]] || fail 'expected a regular package file'
done
version=$(dpkg-deb -f "${debs[0]}" Version 2>/dev/null) || fail 'cannot read package version'
[[ $version =~ ^$pattern$ ]] || fail 'version does not match the channel'

[[ ! -L $3 ]] || fail 'repository cannot be a symlink'
mkdir -p -- "$3"
repo=$(realpath -- "$3")
exec 9<"$repo"
flock 9
stage=$(mktemp -d -- "$repo/.repository.XXXXXXXX")
trap 'rm -rf -- "$stage"' EXIT
pool=pool/$channel
live=$repo/dists/$channel
dist=$stage/dists/$channel
index=main/binary-arm64/Packages
packages=$dist/$index
keyring=home-archive-keyring.gpg
for path in "$repo/pool" "$repo/$pool" "$repo/dists" "$live" "$live/main" "$live/main/binary-arm64"; do
    [[ ! -L $path ]] || fail 'symlink in repository path'
done
mkdir -p "$stage/$pool" "$dist/main/binary-arm64"
"${gpg[@]}" --export "$fingerprint" > "$stage/$keyring"
[[ -s $stage/$keyring ]] || fail 'empty public keyring'
verify=(gpgv --keyring "$stage/$keyring")
immutable=("$keyring")
for deb in "${debs[@]}"; do
    product=$(dpkg-deb -f "$deb" Package 2>/dev/null) || fail 'cannot read package name'
    [[ $product == homed || $product == dnsd ]] || fail 'unexpected package'
    file=$pool/${product}_${version}_arm64.deb
    [[ ! -e $stage/$file ]] || fail 'duplicate package'
    install -m 0644 -- "$deb" "$stage/$file"
    bash "$dir/verify-deb.sh" "$stage/$file" "$product" "$version"
    immutable+=("$file")
done
for file in "${immutable[@]}"; do
    if [[ -e $repo/$file || -L $repo/$file ]]; then
        [[ -f $repo/$file && ! -L $repo/$file ]] && cmp -s -- "$repo/$file" "$stage/$file" ||
            fail 'refusing to replace the public key or published package bytes'
    fi
done
(cd "$stage" && dpkg-scanpackages --multiversion --hash sha256 "$pool") > "$packages"

checksum() {
    local hash size
    hash=$(sha256sum < "$1")
    size=$(stat -c %s -- "$1")
    printf ' %s %s %s\n' "${hash%% *}" "$size" "$2"
}

# Never reconstruct history from an unsigned pool, or trust a downloaded key.
metadata=("$index" "$index.gz" Release Release.gpg InRelease)
previous=("$repo/$pool"/*.deb)
for file in "${metadata[@]}"; do
    if [[ -e $live/$file || -L $live/$file ]]; then
        [[ -f $live/$file && ! -L $live/$file ]] || fail 'invalid repository metadata file'
        previous+=("$file")
    fi
done
if (( ${#previous[@]} )); then
    [[ -s $live/InRelease && -s $live/$index ]] || fail 'missing signed repository history'
    "${verify[@]}" --output "$stage/prior.Release" "$live/InRelease"
    prior=$stage/prior.Packages
    cp -- "$live/$index" "$prior"
    expected=$(checksum "$prior" "$index")
    awk -v channel="$channel" -v expected="$expected" '
        BEGIN { split(expected, want) }
        /^Suite:/ { if ($0 != "Suite: " channel) exit 1; suites++ }
        /^Codename:/ { if ($0 != "Codename: " channel) exit 1; names++ }
        /^[^[:space:]]/ { sha = ($0 == "SHA256:") }
        sha && $3 == want[3] { if (NF != 3 || $1 != want[1] || $2 != want[2]) exit 1; hashes++ }
        END { if (suites != 1 || names != 1 || hashes != 1) exit 1 }
    ' "$stage/prior.Release" || fail 'previous index does not match signed suite, size or SHA256'

    latest=$(sed -n 's/^Version: //p' "$prior" | sort -V | tail -n 1)
    [[ $latest =~ ^$pattern$ ]] || fail 'invalid previous version'
    if [[ $version == "$latest" ]]; then
        # An identical retry is safe even when the previous pool is remote-only.
        awk -v v="$version" -v RS='' -v ORS='\n\n' '
            index("\n" $0 "\n", "\nVersion: " v "\n") { print }
        ' "$prior" | cmp -s - "$packages" || fail 'published version has different package bytes'
        mv -T -- "$prior" "$packages"
    else
        # Git hashes are not a sequence number; require the beta count to advance.
        dpkg --compare-versions "${version%.g*}" gt "${latest%.g*}" || fail 'stale version'
        cat "$prior" >> "$packages"
    fi
fi

bash "$dir/scan.sh" "$packages"
gzip -n -c "$packages" > "$packages.gz"
{
    printf 'Origin: Home\nLabel: Home\nSuite: %s\nCodename: %s\n' "$channel" "$channel"
    date -u +'Date: %a, %d %b %Y %H:%M:%S %z'
    printf 'Architectures: arm64\nComponents: main\nSHA256:\n'
    checksum "$packages" "$index"
    checksum "$packages.gz" "$index.gz"
} > "$dist/Release"
bash "$dir/scan.sh" "$dist/Release"
sign=("${gpg[@]}" --local-user "$fingerprint" --digest-algo SHA256)
"${sign[@]}" --armor --detach-sign --output "$dist/Release.gpg" "$dist/Release"
"${sign[@]}" --clearsign --output "$dist/InRelease" "$dist/Release"
"${verify[@]}" "$dist/Release.gpg" "$dist/Release"
"${verify[@]}" --output "$stage/verified" "$dist/InRelease"
cmp -s -- "$dist/Release" "$stage/verified" || fail 'clear-signed Release mismatch'

# Keep pool paths immutable and expose the new InRelease last.
mkdir -p "$repo/$pool" "$live/main/binary-arm64"
for file in "${immutable[@]}"; do
    if [[ ! -e $repo/$file ]]; then ln -T -- "$stage/$file" "$repo/$file"; fi
done
for file in "${metadata[@]}"; do
    mv -T -- "$dist/$file" "$live/$file"
done
