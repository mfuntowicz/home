#!/bin/bash
# Resolve versions in the caller's repository, not the script's checkout.
set -euo pipefail
export LC_ALL=C GIT_NO_REPLACE_OBJECTS=1

fail() { echo "version: $*" >&2; exit 1; }
case "$#:${1:-}" in
    1:beta|2:release) ;;
    *) fail 'usage: bash version.sh beta | release vX.Y.Z' ;;
esac

head=$(git rev-parse --verify 'HEAD^{commit}')
[[ $(git rev-parse --is-shallow-repository) == false ]] || fail 'fetch full history and tags before building'
stable='^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$'
if [[ $1 == release ]]; then
    [[ $2 =~ $stable ]] || fail 'release requires a stable vX.Y.Z tag'
    tagged=$(git rev-parse --verify --quiet "refs/tags/$2^{commit}") || fail 'release tag not found'
    [[ $tagged == "$head" ]] || fail 'release tag does not point to HEAD'
    echo "${2#v}"
    exit 0
fi

# Highest reachable stable version, even when a lower maintenance release
# was tagged more recently. Count mainline commits independently of tags.
base=0.0.0
tags=$(git tag --list --merged "$head" --sort=-version:refname 'v[0-9]*')
while IFS= read -r tag; do
    if [[ $tag =~ $stable ]]; then
        base=${tag#v}
        break
    fi
done <<< "$tags"
count=$(git rev-list --first-parent --count "$head")
echo "$base+beta.$count.g${head:0:12}"
