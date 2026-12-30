#!/bin/bash
# Run from the repository root. Inspect archives; never install a package.
set -euo pipefail
export LC_ALL=C
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
export TMPDIR="$tmp" ZIG_LOCAL_CACHE_DIR="$tmp/zig-local" ZIG_GLOBAL_CACHE_DIR="$tmp/zig-global"
bin=$tmp/bin
out=$tmp/out
version=1.2.3
mkdir "$bin" "$out" "$tmp/doubles"

fail() { echo "test-packages: $*" >&2; exit 1; }

# Embed examples in binary data, with adjacent fields on the same line.
scan_case() {
    local expected=$1 label=$2 status=0
    printf '\377\0%s\0' "$3" > "$tmp/scan-input"
    bash deploy/apt/scan.sh "$tmp/scan-input" > "$tmp/scan-log" 2>&1 || status=$?
    (( status == expected )) || fail "unexpected credential scan result: $label"
    if (( expected )); then
        [[ $(<"$tmp/scan-log") == 'scan: possible credential in input' ]] || fail "unredacted or failed scan: $label"
    fi
}

scope='"secret_scope":"warehouse"'
reference="$scope,\"secret_key\":\"read_token\""
printf -v example_token 'ghp_%036d' 0
printf -v example_armor -- '-----BEGIN %s-----' 'RSA PRIVATE KEY'
scan_case 0 'help reference' "    $reference,\"settings\":{\"enabled\":true}}]"
scan_case 0 'spaced reference' '{"secret_scope" : "lab-2", "secret_key" : "api_key"}'
scan_case 0 'binary TLS label' "$example_armor"
scan_case 0 'lowercase locale data is not an AWS ID' 'asiaeastasiaregionaldata'
printf -v example_id 'ASIA%016d' 0
scan_case 1 'AWS session key ID' "$example_id"
scan_case 1 'AWS key ID inside scoped fields' "{$scope,\"secret_key\":\"$example_id\"}"
scan_case 1 'unscoped key' '{"secret_key":"read_token"}'
scan_case 1 'environment assignment' 'SERVICE_SECRET_KEY=synthetic'
scan_case 1 'non-identifier value' "{$scope,\"secret_key\":\"synthetic+data=\"}"
scan_case 1 'key before reference' "{\"secret_key\":\"synthetic\",$reference}"
scan_case 1 'password after reference' "{$reference,\"password\":\"synthetic\"}"
scan_case 1 'assignment adjacent to reference' "$reference,token=synthetic"
scan_case 1 'standalone token' "$example_token"
scan_case 1 'token as scope' "{\"secret_scope\":\"$example_token\",\"secret_key\":\"read_token\"}"
scan_case 1 'token as key' "{$scope,\"secret_key\":\"$example_token\"}"
scan_case 1 'embedded private key' "{$reference,\"notes\":\"prefix $example_armor suffix\"}"

# Two real, static Linux executables with no libc or target sysroot.
cat > "$tmp/exit.S" <<'ASM'
.text
.global _start
_start:
#ifdef __aarch64__
    mov w0, #0
    mov w8, #93
    svc #0
#else
    xor %edi, %edi
    mov $60, %eax
    syscall
#endif
ASM
for cpu in aarch64 x86_64; do
    "${ZIG:-zig}" cc -target "$cpu-linux-musl" -nostdlib -static -s "$tmp/exit.S" -o "$tmp/$cpu"
done
for name in homed home-http omni-infer dnsd; do
    cp "$tmp/aarch64" "$bin/$name"
    printf '\0%s\0' "$name" >> "$bin/$name" # distinguish swapped binaries
    chmod 0700 "$bin/$name"
done
touch "$bin"/{homed.env,dnsd.json,homed.db,device.key}

# The only commands in postinst's PATH are these doubles. Simulate sd_booted()
# against a private run directory, including an offline image with a stale marker.
cat > "$tmp/doubles/systemctl" <<'DOUBLE'
#!/bin/bash
set -eu
tool=${0##*/}
unexpected() { echo "unexpected $tool $*" >> "$TRACE"; exit 1; }
if [[ $tool == systemd-sysusers ]]; then
    [[ -z $DPKG_ROOT || " $* " == *" --root=$DPKG_ROOT "* || " $* " == *" --root $DPKG_ROOT "* ]] || unexpected "$@"
    exit 0
fi
[[ -z $DPKG_ROOT ]] || unexpected "$@"
args=()
for arg; do
    case $arg in -q|--quiet|--system) ;; *) args+=("$arg");; esac
done
set -- "${args[@]}"
case "$tool:${1:-}" in
    systemd-notify:--booted) [[ -d $SANDBOX/run/systemd/system ]];;
    systemctl:daemon-reload) echo reload >> "$TRACE";;
    runuser:-u)
        [[ $* == '-u dnsd -- /opt/home/bin/dnsd validate-config --config /etc/dnsd/dnsd.json' ]] || unexpected "$@"
        echo validate >> "$TRACE"
        exit "$VALIDATION_STATUS";;
    systemctl:is-active) [[ $# == 2 && " $ACTIVE " == *" $2 "* ]] || exit 3;;
    deb-systemd-invoke:stop)
        shift
        for unit; do echo "stop $unit" >> "$TRACE"; done;;
    deb-systemd-invoke:restart)
        shift
        for unit; do echo "restart $unit" >> "$TRACE"; done
        exit "$RESTART_STATUS";;
    *) unexpected "$@";;
esac
DOUBLE
chmod 0755 "$tmp/doubles/systemctl"
for tool in systemd-sysusers systemd-notify deb-systemd-invoke deb-systemd-helper invoke-rc.d service runuser; do
    ln -s systemctl "$tmp/doubles/$tool"
done

check_postinst() {
    local product=$1 scenario=$2 root=$tmp/$1/data trace=$tmp/actions
    local dpkg_root='' old=1.2.2 restart_status=0 validation_status=0 status=0 unit
    shift 2 # remaining arguments are the active units
    case $scenario in
        fresh) old='';;
        offline) dpkg_root=$root;;
        failed) restart_status=42;;
        invalid) validation_status=1;;
    esac
    : > "$trace"
    env -i PATH="$tmp/doubles" DPKG_ROOT="$dpkg_root" DPKG_MAINTSCRIPT_PACKAGE="$product" \
        SANDBOX="$root" TRACE="$trace" ACTIVE="$*" RESTART_STATUS="$restart_status" \
        VALIDATION_STATUS="$validation_status" \
        DBUS_SYSTEM_BUS_ADDRESS="unix:path=$tmp/no-bus" \
        "$tmp/$product/control/postinst" configure "$old" || status=$?
    if [[ $scenario == invalid ]]; then
        (( status != 0 )) || fail "upgrade accepted an incompatible active DNS configuration"
        [[ $(<"$trace") == $'reload\nvalidate' ]] || fail "upgrade stopped DNS before validating the new binary"
        return
    fi
    if [[ $scenario == failed ]]; then
        (( status != 0 )) || fail "$product ignored a failed restart"
    else
        (( status == 0 )) || fail "$product $scenario postinst exited $status"
    fi
    case $scenario in
        offline) [[ ! -s $trace ]] || fail "$product touched services under DPKG_ROOT";;
        fresh) [[ ! -s $trace || $(<"$trace") == reload ]] || fail "$product changed services on first install";;
        *)
            [[ $(head -n1 "$trace") == reload ]] || fail "$product $scenario did not reload before restarting"
            local first_restart=2
            if [[ $product == dnsd && $# -ne 0 ]]; then
                [[ $(sed -n '2p' "$trace") == validate ]] || fail "DNS restart missing config preflight"
                first_restart=3
            fi
            for unit; do
                # The assistant follows homed; the opt-in socket stays under operator control.
                [[ $unit != homed-assistant.service && $unit != homed-janitor.socket ]] || continue
                echo "restart $unit"
            done | sort > "$tmp/expected"
            tail -n +"$first_restart" "$trace" | sort | diff -u "$tmp/expected" - || fail "$product $scenario restarted the wrong services";;
    esac
}

check_prerm() {
    local product=$1 root=$tmp/$1/data trace=$tmp/actions action dpkg_root unit
    shift
    for action in upgrade remove; do
        for dpkg_root in "$root" ''; do
            : > "$trace"
            env -i PATH="$tmp/doubles" DPKG_ROOT="$dpkg_root" DPKG_MAINTSCRIPT_PACKAGE="$product" \
                SANDBOX="$root" TRACE="$trace" DBUS_SYSTEM_BUS_ADDRESS="unix:path=$tmp/no-bus" \
                "$tmp/$product/control/prerm" "$action"
            if [[ $action == remove && -z $dpkg_root ]]; then
                for unit; do echo "stop $unit"; done | sort > "$tmp/expected"
                sort "$trace" | diff -u "$tmp/expected" - || fail "$product removal stopped the wrong services"
            else
                [[ ! -s $trace ]] || fail "$product prerm touched services during upgrade or offline removal"
            fi
        done
    done
}

# Use archive metadata, not the uid of the unprivileged user doing extraction.
manifest() {
    tar --numeric-owner --quoting-style=escape -tvf - | awk 'NF != 6 {exit 1} {print $1, $2, $6}' | sort
}

check_package() {
    local product=$1 deb=$out/${1}_${version}_arm64.deb root=$tmp/$1/data name
    local -a programs units
    if [[ $product == homed ]]; then
        programs=(homed home-http omni-infer)
        units=(homed.service homed-assistant.service homed-janitor.socket home-http-{local,transport,connect}.service)
    else
        programs=(dnsd detect-little-cores.sh)
        units=(dnsd.service)
    fi
    bash deploy/apt/package.sh "$product" "$version" "$bin" "$out"
    [[ $(dpkg-deb -f "$deb" Package) == "$product" ]] || fail "$product package name"
    [[ $(dpkg-deb -f "$deb" Version) == "$version" ]] || fail "$product version"
    [[ $(dpkg-deb -f "$deb" Architecture) == arm64 ]] || fail "$product architecture"
    for name in Maintainer Description; do
        [[ -n $(dpkg-deb -f "$deb" "$name") ]] || fail "$product missing $name"
    done
    {
        printf 'drwxr-xr-x 0/0 ./%s\n' '' opt/ opt/home/ opt/home/bin/ usr/ usr/lib/ usr/lib/systemd/ usr/lib/systemd/system/ usr/lib/sysusers.d/
        printf -- '-rwxr-xr-x 0/0 ./opt/home/bin/%s\n' "${programs[@]}"
        printf -- '-rw-r--r-- 0/0 ./usr/lib/systemd/system/%s\n' "${units[@]}"
        printf -- '-rw-r--r-- 0/0 ./usr/lib/sysusers.d/%s.conf\n' "$product"
    } | sort > "$tmp/expected"
    dpkg-deb --fsys-tarfile "$deb" | manifest | diff -u "$tmp/expected" - || fail "$product payload, permissions or ownership"
    dpkg-deb --ctrl-tarfile "$deb" | manifest > "$tmp/control"
    grep -Fxq -- '-rwxr-xr-x 0/0 ./postinst' "$tmp/control" || fail "$product postinst permissions or ownership"
    grep -Fxq -- '-rw-r--r-- 0/0 ./control' "$tmp/control" || fail "$product control permissions or ownership"

    mkdir "$tmp/$product"
    dpkg-deb -x "$deb" "$root"
    dpkg-deb -e "$deb" "$tmp/$product/control"
    for name in "${programs[@]}"; do
        if [[ $name == detect-little-cores.sh ]]; then
            cmp "deploy/systemd/$name" "$root/opt/home/bin/$name"
        else
            cmp "$bin/$name" "$root/opt/home/bin/$name"
        fi
    done
    for name in "${units[@]}"; do
        cmp "deploy/systemd/$name" "$root/usr/lib/systemd/system/$name"
    done
    awk -v p="$product" 'NF && $1 !~ /^#/ && (($2 == "dnsd") == (p == "dnsd"))' deploy/systemd/home-users.conf | sort > "$tmp/expected"
    awk 'NF && $1 !~ /^#/' "$root/usr/lib/sysusers.d/$product.conf" | sort | diff -u "$tmp/expected" - || fail "$product sysusers isolation"

    mkdir -p "$root/run/systemd/system"
    check_postinst "$product" fresh "${units[@]}"
    check_postinst "$product" offline "${units[@]}"
    check_postinst "$product" upgrade "${units[@]}"
    check_postinst "$product" inactive
    check_postinst "$product" failed "$product.service"
    check_prerm "$product" "${units[@]}"
    if [[ $product == homed ]]; then
        grep -q '^u homed-assistant ' "$root/usr/lib/sysusers.d/homed.conf" || fail "missing assistant identity"
        check_postinst homed isolated homed-assistant.service
        check_postinst homed isolated homed-janitor.socket
        check_postinst homed mixed homed.service home-http-local.service
    else
        check_postinst dnsd invalid dnsd.service
    fi
}

reject_input() {
    local product=$1 name=$2 kind=$3 rejected=$tmp/rejected-$3
    mkdir "$rejected"
    mv "$bin/$name" "$tmp/original"
    case $kind in
        symlink) ln -s "$tmp/original" "$bin/$name";;
        architecture) cp "$tmp/x86_64" "$bin/$name";;
        credential)
            cp "$tmp/original" "$bin/$name"
            printf '\n-----BEGIN %s-----\n' 'PRIVATE KEY' >> "$bin/$name";;
    esac
    if bash deploy/apt/package.sh "$product" "$version" "$bin" "$rejected" > "$tmp/log" 2>&1; then
        fail "$product accepted $kind in $name"
    fi
    if grep -aqF 'BEGIN PRIVATE KEY' "$tmp/log"; then fail "$product disclosed the credential marker"; fi
    if compgen -G "$rejected/*.deb" > /dev/null; then fail "$product left an unsafe package"; fi
    rm "$bin/$name"
    mv "$tmp/original" "$bin/$name"
}

check_package homed
check_package dnsd
reject_input homed omni-infer symlink
reject_input homed home-http architecture
reject_input dnsd dnsd credential
