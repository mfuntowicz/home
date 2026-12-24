#!/bin/bash
# Pin a systemd unit's cgroup to the lowest-capacity CPU cluster.
# Designed for heterogeneous boards such as Ventuno (A78C + A55).
set -euo pipefail

unit="${1:-dnsd.service}"
if [[ ! "$unit" =~ ^[A-Za-z0-9_.@-]+\.service$ ]]; then
    echo "detect-little-cores: invalid systemd unit '$unit'" >&2
    exit 2
fi

cpu_sysfs="${DNSD_CPU_SYSFS:-/sys/devices/system/cpu}"
systemctl_bin="${DNSD_SYSTEMCTL:-systemctl}"
shopt -s nullglob
capacity_files=("$cpu_sysfs"/cpu[0-9]*/cpu_capacity)
if (( ${#capacity_files[@]} == 0 )); then
    echo "detect-little-cores: no CPU capacity files under $cpu_sysfs" >&2
    exit 1
fi

min_capacity=""
for file in "${capacity_files[@]}"; do
    value="$(<"$file")"
    value="${value//[[:space:]]/}"
    if [[ ! "$value" =~ ^[0-9]+$ ]]; then
        echo "detect-little-cores: invalid capacity in $file" >&2
        exit 1
    fi
    if [[ -z "$min_capacity" || "$value" -lt "$min_capacity" ]]; then
        min_capacity="$value"
    fi
done

little_cpus=""
for file in "${capacity_files[@]}"; do
    value="$(<"$file")"
    value="${value//[[:space:]]/}"
    if [[ "$value" == "$min_capacity" ]]; then
        cpu_path="${file%/cpu_capacity}"
        cpu="${cpu_path##*/}"
        cpu="${cpu#cpu}"
        if [[ ! "$cpu" =~ ^[0-9]+$ ]]; then
            echo "detect-little-cores: invalid CPU path $file" >&2
            exit 1
        fi
        little_cpus="${little_cpus:+${little_cpus},}${cpu}"
    fi
done

if [[ -z "$little_cpus" ]]; then
    echo "detect-little-cores: no CPU found at minimum capacity $min_capacity" >&2
    exit 1
fi

echo "detect-little-cores: pinning $unit to CPUs $little_cpus (capacity $min_capacity)" >&2
exec "$systemctl_bin" set-property --runtime "$unit" "AllowedCPUs=$little_cpus"
