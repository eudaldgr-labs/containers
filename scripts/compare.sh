#!/bin/bash
set -euo pipefail
name=$1
arch=$2
repository=$3
case "$arch" in
  x86_64) platform=amd64 ;;
  aarch64) platform=arm64 ;;
  *) exit 1 ;;
esac
directory="out/comparison/$name-$arch"
mkdir -p "$directory"
digest=$("$DOCKER" buildx imagetools inspect "$repository:latest" --raw |
  "$PYTHON" -c 'import json, sys
digest, = [m["digest"] for m in json.load(sys.stdin)["manifests"]
           if m["platform"]["os"] == "linux" and m["platform"]["architecture"] == sys.argv[1]]
print(digest)' "$platform")
reference="$repository@$digest"
"$DOCKER" pull --platform "linux/$platform" "$reference"
archive="$directory/baseline.tar"
trap 'rm -f "$archive"' EXIT
"$DOCKER" save -o "$archive" "$reference"
"$DOCKER" run --rm --entrypoint grype -v "$PWD:/work" -w /work \
  -e GRYPE_DB_CACHE_DIR=/work/.cache/grype -e GRYPE_DB_AUTO_UPDATE=false \
  "$APKO_IMAGE" "docker-archive:$archive" -o "json=$directory/grype.json"
trivy image --skip-db-update --input "$archive" --format sarif --output "$directory/trivy.sarif" --exit-code 0
"$PYTHON" -m scripts.remediation.compare "$name" "$arch" "$directory" "$reference"
