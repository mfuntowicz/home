#!/bin/bash
# Run from the repository root. Only file: sources and a simulated dpkg database.
set -euo pipefail
export LC_ALL=C
scripts=$PWD/deploy/apt
work=$(mktemp -d /tmp/home-apt.XXXXXXXX)
export GNUPGHOME=$work/gnupg
trap 'gpgconf --kill gpg-agent >/dev/null 2>&1 || :; rm -rf -- "$work"' EXIT

fail() {
    echo "test-repository: $*" >&2
    exit 1
}

reject() {
    if "$@" >"$work/rejection" 2>&1; then
        fail "unexpected success: $*"
    fi
}

# Identical commit times make this exercise Debian version ordering, not a clock tick.
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_COMMON_DIR
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1
history=$work/history
git init -q -b main "$history"
git -C "$history" config user.name 'Repository Test'
git -C "$history" config user.email 'repository@example.invalid'
commit() {
    GIT_AUTHOR_DATE=2026-01-01T00:00:00Z GIT_COMMITTER_DATE=2026-01-01T00:00:00Z \
        git -C "$history" commit -q --allow-empty -m "$1"
}
version() (
    cd "$history"
    bash "$scripts/version.sh" "$@"
)

commit initial
git -C "$history" tag v1.2.3
old_release=$(version release v1.2.3)
reject version release
git -C "$history" tag v1.2.4-rc1
reject version release v1.2.4-rc1
commit intermediate
reject version release v1.2.3
reject version release v1.2.4
old_beta=$(version beta)
commit next
beta=$(version beta)
dpkg --compare-versions "$beta" gt "$old_beta" || fail "beta did not advance: $old_beta -> $beta"
git -C "$history" tag -a v1.2.4 -m 'Second release'
release=$(version release v1.2.4)
dpkg --compare-versions "$release" gt "$old_release" || fail "release did not advance"

bin=$work/bin
repo=$work/repo
mkdir -p "$bin" "$repo" "$work/unsigned"
cat >"$work/start.s" <<'ASM'
.global _start
_start:
    mov x0, #0
    mov x8, #93
    svc #0
ASM
"${ZIG:-zig}" cc -target aarch64-linux-musl -nostdlib -static -s "$work/start.s" -o "$bin/homed"
for name in home-http omni-infer dnsd; do cp "$bin/homed" "$bin/$name"; done

mkdir -m 700 "$GNUPGHOME"
gpg --batch --pinentry-mode loopback --passphrase '' --quick-generate-key \
    'Repository Test <repository@example.invalid>' ed25519 sign 0
APT_SIGNING_FINGERPRINT=$(gpg --batch --with-colons --list-secret-keys | awk -F: '$1 == "fpr" {print $10}')
export APT_SIGNING_FINGERPRINT
gpg --batch --export "$APT_SIGNING_FINGERPRINT" >"$work/public.gpg"

publish() {
    local channel=$1 version=$2 product
    local input=$work/$channel-$version
    mkdir "$input"
    for product in homed dnsd; do
        bash "$scripts/package.sh" "$product" "$version" "$bin" "$input"
    done
    bash "$scripts/repository.sh" "$channel" "$input" "$repo"
    cmp "$work/public.gpg" "$repo/home-archive-keyring.gpg"
    gpgv --keyring "$work/public.gpg" "$repo/dists/$channel/InRelease"
}

# APT_CONFIG is read before apt.conf.d: never load host sources, hooks or caches.
client() {
    local channel=$1 dir=$2
    mkdir -p "$dir"/{etc/{apt.conf.d,sources.list.d,preferences.d,trusted.gpg.d},state/lists/partial,cache/archives/partial,log}
    : >"$dir/status"
    export APT_CONFIG=$dir/apt.conf
    cat >"$APT_CONFIG" <<EOF
Dir::Etc "$dir/etc";
Dir::State "$dir/state";
Dir::State::status "$dir/status";
Dir::Cache "$dir/cache";
Dir::Log "$dir/log";
APT::Architecture "arm64";
APT::Architectures { "arm64"; };
APT::Sandbox::User "$(id -un)";
Acquire::Languages "none";
APT::Update::Error-Mode "any";
EOF
    echo "deb [arch=arm64 signed-by=$repo/home-archive-keyring.gpg] file:$repo $channel main" >"$dir/etc/sources.list"
}

installed() {
    printf 'Package: %s\nStatus: install ok installed\nArchitecture: arm64\nVersion: %s\nDescription: Installed fixture\n\n' "$1" "$2"
}

old_status() {
    local input=$1 version=$2 deb dep
    installed homed "$version"
    installed dnsd "$version"
    # Model the Ubuntu dependencies already satisfied by the previous installation.
    for deb in "$input"/*.deb; do
        dpkg-deb -f "$deb" Pre-Depends
        dpkg-deb -f "$deb" Depends
    done | tr ',' '\n' | sed -nE 's/^[[:space:]]*([a-z0-9][a-z0-9+.-]*).*/\1/p' | sort -u |
        while read -r dep; do
            case $dep in homed|dnsd) continue ;; esac
            installed "$dep" 999:1
        done
}

check_channel() (
    local channel=$1 version=$2 old=${3:-} product candidate field value plan
    local dir=$work/client-$channel-$version
    client "$channel" "$dir"
    cd "$dir"
    if [[ -n $old ]]; then old_status "$work/$channel-$old" "$old" >status; fi
    apt-get -qq update
    apt-get -qq download "homed:arm64=$version" "dnsd:arm64=$version"
    for product in homed dnsd; do
        candidate=$(apt-cache policy "$product:arm64" | awk '$1 == "Candidate:" {print $2}')
        [[ $candidate == "$version" ]] || fail "$channel $product: expected $version, got $candidate"
        cmp "$work/$channel-$version/${product}_${version}_arm64.deb" "${product}_"*.deb
    done
    while read -r field value; do
        case $field in
            Version:) [[ $value == "$version" || $value == "$old" ]] || fail "foreign version $value in $channel" ;;
            Filename:)
                [[ $value == pool/"$channel"/* ]] || fail "wrong pool: $value"
                sha256sum "$repo/$value" >>"$work/published.sha256"
                ;;
        esac
    done <"$repo/dists/$channel/main/binary-arm64/Packages"
    if [[ -n $old ]]; then
        plan=$(apt-get --simulate upgrade)
        for product in homed dnsd; do
            awk -v p="$product" -v from="[$old]" -v to="($version" '
                $1 == "Inst" && ($2 == p || $2 == p ":arm64") && $3 == from && $4 == to {found = 1}
                END {exit !found}
            ' <<<"$plan" || fail "missing $channel $product upgrade $old -> $version: $plan"
        done
    fi
)

publish release "$old_release"
publish beta "$old_beta"
reject env -u APT_SIGNING_FINGERPRINT bash "$scripts/repository.sh" beta "$work/beta-$old_beta" "$work/unsigned"
check_channel beta "$old_beta"
check_channel release "$old_release"

publish release "$release"
publish beta "$beta"
# Clients with cached, signed indexes must still be able to fetch the original bytes.
sha256sum --quiet --check "$work/published.sha256"
check_channel release "$release" "$old_release"
check_channel beta "$beta" "$old_beta"

# Keep the signed content well-formed but alter it. No previously cached index can mask rejection.
sed -i '/^SHA256:/i X-Tampered: yes' "$repo/dists/beta/InRelease"
client beta "$work/tampered"
reject apt-get -qq update
grep -Eiq 'BADSIG|signature|not signed' "$work/rejection" || fail "unexpected APT error: $(<"$work/rejection")"
echo 'Signed APT repository, channel isolation and simulated arm64 upgrades passed.'
