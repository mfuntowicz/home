#!/bin/bash
set -euo pipefail
export LC_ALL=C SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-0}
umask 022

fail() { echo "package: $*" >&2; exit 1; }

# The verifier compares control bytes using the trusted copy of this script.
if [[ $# == 3 && $1 == --control ]]; then
    shift
elif [[ $# != 4 ]]; then
    fail 'usage: package.sh PRODUCT VERSION BIN_DIR OUT_DIR'
fi
product=$1
version=$2
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+(\+beta\.[0-9]+\.g[0-9a-f]{7,40})?$ ]] || fail 'invalid version'

depends='systemd (>= 247), init-system-helpers, libc6, ca-certificates'
case $product in
    homed)
        programs=(homed home-http omni-infer)
        units=(homed.service homed-assistant.service homed-janitor.socket home-http-{local,transport,connect}.service)
        description='Home controller, HTTP services and local inference worker'
        ;;
    dnsd)
        programs=(dnsd)
        units=(dnsd.service)
        depends+=', bash, util-linux'
        description='Home DNS filtering forwarder'
        ;;
    *) fail 'expected homed or dnsd' ;;
esac

control() {
    cat <<EOF
Package: $product
Version: $version
Architecture: arm64
Maintainer: Home packages <mfuntowicz@users.noreply.github.com>
Section: admin
Priority: optional
Depends: $depends
Description: $description
EOF
}
if [[ $# == 2 ]]; then
    control
    exit 0
fi

bin=$3
out=$4
scriptdir=$(CDPATH='' cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
deploy=${APT_SOURCE_ROOT:-$scriptdir/../..}/deploy
[[ -d $bin && ! -L ${bin%/} ]] || fail 'expected a binary directory, not a symlink'
[[ $SOURCE_DATE_EPOCH =~ ^[0-9]+$ ]] || fail 'invalid SOURCE_DATE_EPOCH'

# Keep the entire build private and on the destination filesystem for rename.
mkdir -p -- "$out"
work=$(mktemp -d -- "$out/.package.XXXXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
root=$work/root
mkdir -p -- "$root"/{DEBIAN,opt/home/bin,usr/lib/systemd/system,usr/lib/sysusers.d}

regular() {
    [[ -f $1 && ! -L $1 ]] || fail "expected regular file: ${1##*/}"
}
copy() {
    regular "$2"
    install -m "$1" -- "$2" "$3"
}

control > "$root/DEBIAN/control"
for hook in postinst prerm postrm; do
    copy 0755 "$deploy/apt/$hook" "$root/DEBIAN/"
done
for program in "${programs[@]}"; do
    [[ -x $bin/$program ]] || fail "not executable: $program"
    copy 0755 "$bin/$program" "$root/opt/home/bin/"
done
if [[ $product == dnsd ]]; then
    copy 0755 "$deploy/systemd/detect-little-cores.sh" "$root/opt/home/bin/"
fi
for unit in "${units[@]}"; do
    copy 0644 "$deploy/systemd/$unit" "$root/usr/lib/systemd/system/"
done
users=$deploy/systemd/home-users.conf
regular "$users"
awk -v p="$product" 'NF && $1 !~ /^#/ && (($2 == "dnsd") == (p == "dnsd"))' "$users" \
    > "$root/usr/lib/sysusers.d/$product.conf"

file=${product}_${version}_arm64.deb
dpkg-deb --root-owner-group -Zxz --threads-max=1 --build "$root" "$work/$file" >/dev/null
# Check ELF headers and credentials on the very bytes that will be shipped.
bash "$scriptdir/verify-deb.sh" "$work/$file" "$product" "$version"
mv -T -- "$work/$file" "$out/$file"
