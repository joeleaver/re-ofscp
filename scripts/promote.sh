#!/usr/bin/env bash
# Promote a tested `develop` commit to `main` (CLAUDE.md, "CI").
#
#   scripts/promote.sh [<sha>]     default: the tip of origin/develop
#
# Checks, before pushing:
# - the commit is on `develop`;
# - its latest `landing` status is `success`, posted by GitHub Actions (the
#   landing gate of .github/workflows/ci.yml);
# - `main` fast-forwards to it.
# Then pushes it with `git push origin <sha>:refs/heads/main`, never forced.
# GitHub enforces the same on its side: `main` requires `landing` and refuses
# anything but a fast-forward, admins included. This script only refuses
# early, with a clearer reason, and keeps PR heads (which never reached
# `develop`) out of `main`.
#
# Promotion is not a deploy: deploying stays with the master session.
set -euo pipefail

repo=joeleaver/re-ofscp
remote=origin

git fetch --quiet "$remote" develop main
sha=$(git rev-parse --verify "${1:-$remote/develop}^{commit}")

if ! git merge-base --is-ancestor "$sha" "$remote/develop"; then
  echo "refused: $sha is not on develop" >&2
  exit 1
fi

# Statuses come newest first; the first `landing` one is the current one.
read -r state creator < <(
  gh api "repos/$repo/commits/$sha/statuses?per_page=100" \
    --jq '[.[] | select(.context == "landing")][0] | "\(.state // "none") \(.creator.login // "none")"'
) || { state=none; creator=none; }
if [ "$state" != success ] || [ "$creator" != "github-actions[bot]" ]; then
  echo "refused: $sha has landing=$state (from $creator); promote only a commit whose landing run passed" >&2
  exit 1
fi

if ! git merge-base --is-ancestor "$remote/main" "$sha"; then
  echo "refused: main ($(git rev-parse --short "$remote/main")) does not fast-forward to $sha" >&2
  exit 1
fi

if [ "$(git rev-parse "$remote/main")" = "$sha" ]; then
  echo "main is already at $sha"
  exit 0
fi

git push "$remote" "$sha:refs/heads/main"
echo "promoted: main is now $sha"
