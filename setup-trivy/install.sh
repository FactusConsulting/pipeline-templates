#!/usr/bin/env bash
set -euo pipefail
# aquasec/trivy:0.77.0 linux/amd64. Verify the copied binary as well as the manifest.
digest=sha256:2549d88efbca87517ad102cbd43e741624b5ecd04cb86fa17798774f5a80844c
binary=ced1c210b96d6c27142c6d08b2abcd5a818cc3248c9d98deb23e8f93ed39ac37
registry=docker.io
if [[ -n $PROXY ]]; then
  [[ $PROXY =~ ^[a-z0-9.-]+(:[0-9]+)?$ ]] || exit 1
  registry=$PROXY
  export TRIVY_DB_REPOSITORY="$registry/aquasec/trivy-db:2"
  export TRIVY_JAVA_DB_REPOSITORY="$registry/aquasec/trivy-java-db:1"
  printf 'TRIVY_DB_REPOSITORY=%s\nTRIVY_JAVA_DB_REPOSITORY=%s\n' \
    "$TRIVY_DB_REPOSITORY" "$TRIVY_JAVA_DB_REPOSITORY" >> "$GITHUB_ENV"
fi
root=$(mktemp -d "$RUNNER_TEMP/trivy.XXXXXXXX")
mkdir "$root/bin"
container=$(docker create --platform linux/amd64 "$registry/aquasec/trivy@$digest")
trap 'docker rm -v "$container" >/dev/null' EXIT
docker cp "$container:/usr/local/bin/trivy" "$root/bin/trivy"
echo "$binary  $root/bin/trivy" | sha256sum --check
chmod 755 "$root/bin/trivy"
echo "$root/bin" >> "$GITHUB_PATH"
# A random cache path changes actions/cache's version and prevents cross-run hits.
export TRIVY_CACHE_DIR="$RUNNER_TEMP/trivy-data"
mkdir "$TRIVY_CACHE_DIR"
echo "TRIVY_CACHE_DIR=$TRIVY_CACHE_DIR" >> "$GITHUB_ENV"
printf 'cache=%s\nhour=%s\n' "$TRIVY_CACHE_DIR" "$(date -u +%Y%m%d%H)" >> "$GITHUB_OUTPUT"
install -D -m 0644 .trivy-vex-repositories.yaml "$HOME/.trivy/vex/repository.yaml"
"$root/bin/trivy" image --download-db-only --no-progress --timeout 10m
