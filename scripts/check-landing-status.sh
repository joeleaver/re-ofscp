#!/usr/bin/env bash
# Fails if anything but the landing run could produce the `landing` check.
#
# `main` requires a `landing` commit status from the GitHub Actions app, and
# only the landing gate in .github/workflows/ci.yml may post it, on a push to
# `develop` (CLAUDE.md, "CI"). GitHub counts a check run of the same name,
# from the same app, as that required check, so no job in any workflow may be
# named `landing` (a job without `name:` is named by its id). And no other
# workflow may post a status of that name.
#
# This guards against accidents, not intent: a pull request runs its own
# copy of the workflows, this script included, so a PR that sets out to post
# `landing` can. Review of workflow changes is what stops that (CLAUDE.md,
# "Protections").
#
# Needs yq (mikefarah, v4): preinstalled on GitHub's Ubuntu runners.
set -euo pipefail

cd "$(dirname "$0")/.."
status=0

for wf in .github/workflows/*.yml .github/workflows/*.yaml; do
  [ -e "$wf" ] || continue
  # Every job's check-run name: its `name`, or its id when it has none.
  while IFS= read -r name; do
    # A name with an expression (a matrix name) is checked as written; none
    # of ours has one, and one that could expand to `landing` is refused.
    if [ "$(printf '%s' "$name" | tr '[:upper:]' '[:lower:]')" = "landing" ] \
      || [[ "$name" == *'${{'* ]]; then
      echo "::error file=$wf::job named '$name': only the landing run may produce the 'landing' check" >&2
      status=1
    fi
  done < <(yq -r '.jobs | to_entries | .[] | (.value.name // .key)' "$wf")

  # Only ci.yml posts the `landing` status.
  if [ "$wf" != ".github/workflows/ci.yml" ] && grep -qiE "context[[:space:]]*[=:][[:space:]]*['\"]?landing\b|['\"]landing['\"]" "$wf"; then
    echo "::error file=$wf::posts a 'landing' status: only the landing gate in ci.yml may" >&2
    status=1
  fi
done

exit "$status"
