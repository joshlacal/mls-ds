#!/usr/bin/env bash
# Clone every sibling repository this tree builds against at its current `main`,
# next to this checkout, and report how far the pinned commits have fallen behind.
#
# The pinned commits live in one place: the `env` block of
# .github/workflows/mls-deploy.yml. That workflow is the merge gate and keeps
# using them. This script is for .github/workflows/sibling-heads.yml, which
# builds the same tree against what the siblings look like today.
#
# The comparison table goes to $GITHUB_STEP_SUMMARY (standard output outside
# GitHub Actions).
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
workflow=$root/.github/workflows/mls-deploy.yml
summary=${GITHUB_STEP_SUMMARY:-/dev/stdout}

{
  echo "### Sibling pins compared with main"
  echo
  echo "| Repository | Pinned in mls-deploy.yml | main today | Commits behind main |"
  echo "|---|---|---|---|"
} >>"$summary"

while read -r variable repo; do
  pinned=$(sed -nE "s/^  ${variable}: \"([0-9a-f]{40})\"$/\1/p" "$workflow")
  test -n "$pinned" || {
    echo "no pin for $repo ($variable) in $workflow" >&2
    exit 1
  }
  target=$root/../$repo
  if [ -n "${GITHUB_ACTIONS:-}" ]; then
    rm -rf "$target"
  fi
  git clone --quiet --filter=blob:none "https://github.com/joshlacal/${repo}.git" "$target"
  head=$(git -C "$target" rev-parse refs/remotes/origin/main)
  git -C "$target" checkout --quiet --detach "$head"
  behind=$(git -C "$target" rev-list --count "${pinned}..${head}")
  echo "| ${repo} | \`${pinned:0:12}\` | \`${head:0:12}\` | ${behind} |" >>"$summary"
done <<'PINS'
PETREL_REV Petrel
PETREL_CATBIRD_REV PetrelCatbird
CATBIRD_ATPROTO_REV catbird-atproto
CATBIRD_MLS_REV catbird-mls
LABYRINTH_REV labyrinth
PINS
