#!/usr/bin/env bash
set -euo pipefail
project_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
if [[ ! -f "$project_root/.build/native-target/release/libbeaconcrypt.a" ]]; then
    printf '%s\n' 'Native library missing; run ./scripts/build-native.sh first.' >&2
    exit 1
fi
cd "$project_root"
# Every binary links this archive: accept only the pinned release's bytes for
# this host, found through the same manifest lookup that downloads them.
"$project_root/scripts/build-native.sh" --verify
export CGO_ENABLED=1
export CGO_LDFLAGS="-L$project_root/.build/native-target/release ${CGO_LDFLAGS:-}"
exec go "$@"
