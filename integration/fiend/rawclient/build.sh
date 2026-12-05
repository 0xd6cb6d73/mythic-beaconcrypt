#!/bin/bash
# Build the raw Beaconcrypt client twice, against the Beaconcrypt version the provider pins:
# native (cgo, the provider's pinned release archive) and wasm (wazero, the release bundle staged
# by Poseidon's stage-wasm.py from POSEIDON_DIR, default ~/poseidon).
set -euo pipefail
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
provider=$(cd -- "$here/../../../Payload_Type/mythic_beaconcrypt" && pwd)
poseidon=${POSEIDON_DIR:-$HOME/poseidon}
version=$(cd "$provider" && go list -m -f '{{.Version}}' github.com/0xd6cb6d73/beaconcrypt/go)

"$provider/scripts/build-native.sh"
native="$provider/.build/native-target/release"
python3 -I "$poseidon/Payload_Type/poseidon/scripts/stage-wasm.py" --version "$version" --cache-dir "$here/.cache"
module=$(ls -d "$here/.cache/$version"/*/"beaconcrypt-go-$version")
[[ -f "$module/internal/wasm/beaconcrypt.wasm" && -f "$native/libbeaconcrypt.a" ]] || {
    echo "staging left no WASM module or native archive" >&2
    exit 1
}

cd "$here"
cat > go.mod <<EOF
module fiend/rawclient

go 1.25.0

require github.com/0xd6cb6d73/beaconcrypt/go $version

replace github.com/0xd6cb6d73/beaconcrypt/go => ./${module#"$here"/}
EOF
GOFLAGS=-mod=mod GOPROXY=off go mod tidy
mkdir -p bin
CGO_ENABLED=1 CGO_LDFLAGS="-L$native" go build -trimpath -o bin/rawclient-native .
CGO_ENABLED=0 go build -trimpath -tags beaconcrypt_wazero -o bin/rawclient-wasm .
for b in native wasm; do echo '{"op":"hello"}' | "bin/rawclient-$b"; done
