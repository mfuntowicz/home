#!/bin/bash
# Both packaging and signing use this gate. Never install or execute an input.
set -euo pipefail
export LC_ALL=C
unset TAR_OPTIONS CDPATH
umask 077

[[ $# == 3 ]] || { echo 'usage: verify-deb.sh DEB_PATH PRODUCT VERSION' >&2; exit 2; }
deb=$1 product=$2 version=$3
[[ $deb == /* ]] || deb=$PWD/$deb
[[ -f $deb && ! -L $deb ]] || { echo 'verify-deb: regular archive required' >&2; exit 1; }
scripts=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
deploy=${APT_SOURCE_ROOT:-$scripts/../..}/deploy
work=$(mktemp -d)
# Archive tools can quote attacker-controlled names, headers and contents even in
# warnings. Keep diagnostics private, reject warnings, report only the stage.
stage=metadata
cleanup() {
    if (( $? != 0 )); then echo "verify-deb: rejected package ($stage)" >&3; fi
    rm -rf -- "$work"
}
exec 3>&2 2>"$work/diagnostics"
trap cleanup EXIT

helpers=()
case $product in
    homed) programs=(homed home-http omni-infer)
           units=(homed.service homed-assistant.service homed-janitor.socket home-http-{local,transport,connect}.service) ;;
    dnsd)  programs=(dnsd) helpers=(detect-little-cores.sh) units=(dnsd.service) ;;
    *) exit 1 ;;
esac
maintainers=(postinst prerm postrm)
bash "$scripts/package.sh" --control "$product" "$version" >"$work/expected-control"

stage='Debian archive'
# Exclude thin archives before ar can follow any external member references.
head -c 8 -- "$deb" | cmp -s - <(printf '!<arch>\n')
ar t "$deb" | cmp -s - <(printf '%s\n' debian-binary control.tar.xz data.tar.xz)
ar p "$deb" debian-binary | cmp -s - <(printf '2.0\n')
[[ ! -s $work/diagnostics ]]

{
    printf 'drwxr-xr-x "./"\n-rw-r--r-- "./control"\n'
    printf -- '-rwxr-xr-x "./%s"\n' "${maintainers[@]}"
} | sort >"$work/control.list"
{
    printf 'drwxr-xr-x "./%s"\n' '' opt/ opt/home/ opt/home/bin/ usr/ usr/lib/ usr/lib/systemd/ usr/lib/systemd/system/ usr/lib/sysusers.d/
    printf -- '-rwxr-xr-x "./opt/home/bin/%s"\n' "${programs[@]}" "${helpers[@]}"
    printf -- '-rw-r--r-- "./usr/lib/systemd/system/%s"\n' "${units[@]}"
    printf -- '-rw-r--r-- "./usr/lib/sysusers.d/%s.conf"\n' "$product"
} | sort >"$work/data.list"

unpack() {
    local part=$1 flag=$2 limit_kib=$3
    stage="$part archive"
    # List and extract the same bounded, private stream. Keep absolute names in
    # the listing only; C quoting prevents whitespace/newlines hiding a path.
    (ulimit -f "$limit_kib"; dpkg-deb "$flag" "$deb") >"$work/part.tar"
    tar --list --verbose --numeric-owner --absolute-names --quoting-style=c --ignore-zeros -f - <"$work/part.tar" |
        awk 'NF != 6 || $2 != "0/0" || $3 !~ /^[0-9]+$/ {exit 1} {print $1, $6}' |
        sort | cmp -s - "$work/$part.list"
    [[ ! -s $work/diagnostics ]]
    mkdir -- "$work/$part"
    tar --extract --no-same-owner --no-same-permissions --ignore-zeros -C "$work/$part" -f - <"$work/part.tar"
    [[ ! -s $work/diagnostics ]]
    rm -- "$work/part.tar"
}

unpack control --ctrl-tarfile 1024
stage='control fields and maintainer scripts'
cmp -s -- "$work/expected-control" "$work/control/control"
for file in "${maintainers[@]}"; do
    cmp -s -- "$deploy/apt/$file" "$work/control/$file"
done

unpack data --fsys-tarfile 1048576
stage='system files'
bin=$work/data/opt/home/bin
lib=$work/data/usr/lib
for unit in "${units[@]}"; do
    cmp -s -- "$deploy/systemd/$unit" "$lib/systemd/system/$unit"
done
for helper in "${helpers[@]}"; do
    cmp -s -- "$deploy/systemd/$helper" "$bin/$helper"
done
awk -v p="$product" 'NF && $1 !~ /^#/ && (($2 == "dnsd") == (p == "dnsd"))' "$deploy/systemd/home-users.conf" |
    cmp -s - "$lib/sysusers.d/$product.conf"

stage='arm64 executable'
for program in "${programs[@]}"; do
    readelf --wide --file-header --program-headers "$bin/$program" | awk '
        NR == 1 && /^ELF Header:$/ {elf = 1}
        $1 == "Class:" && $2 == "ELF64" {bits = 1}
        $1 == "Data:" && /little endian$/ {le = 1}
        $1 == "Machine:" && $2 == "AArch64" {arm = 1}
        $1 == "Type:" && ($2 == "EXEC" || $2 == "DYN") {exec_type = 1}
        /^  Entry point address:/ && $4 ~ /^0x0*[1-9a-f]/ {entry = 1}
        $1 == "LOAD" && $5 ~ /^0x0*[1-9a-f]/ && $(NF-1) ~ /E/ {code = 1}
        END {exit !(elf && bits && le && arm && exec_type && entry && code)}'
    [[ ! -s $work/diagnostics ]]
done

stage='credential scan'
bash "$scripts/scan.sh" "$deb" "$work/control"/* "$bin"/* "$lib/systemd/system"/* "$lib/sysusers.d"/*
