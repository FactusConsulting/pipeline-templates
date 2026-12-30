#!/usr/bin/env bash
set -euo pipefail
# Do not route VEX index requests through the GitHub API. Some upstream
# organizations restrict token access by IP; anonymous API quotas are shared.
for repo in default=aquasecurity/vexhub dhi-vex=docker-hardened-images/advisories; do
  index="$TRIVY_CACHE_DIR/vex/repositories/${repo%%=*}/vex-repository.json"
  if [[ ! -s $index ]]; then
    curl -fsSL --retry 5 --retry-all-errors --max-time 60 --create-dirs \
      "https://raw.githubusercontent.com/${repo#*=}/main/vex-repository.json" \
      -o "$index"
  fi
done
trivy vex repo download --timeout 12m
python3 "$(dirname "${BASH_SOURCE[0]}")/freshness.py" "$TRIVY_CACHE_DIR"
