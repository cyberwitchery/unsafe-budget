#!/usr/bin/env bash
# accept a pull request's unsafe-budget violation, from a clone of the repo the
# pull request is in. unsafe counts depend on the platform, so the lock cannot
# be regenerated locally; on a violation the action uploads the runner's lock as
# the `unsafe-budget-lock` artifact. this prints the per-unit change, asks, then
# commits that lock to the pull request's branch and pushes.
#
#   accept-unsafe.sh <pr>
#
# UNSAFE_BUDGET_LOCK_ARTIFACT names the artifact if the action's
# `lock-artifact` input changed it. UNSAFE_BUDGET names the unsafe-budget binary
# that compares the locks (default: the one on PATH); it must be at least as new
# as the release that wrote them.
set -euo pipefail

name="${UNSAFE_BUDGET_LOCK_ARTIFACT:-unsafe-budget-lock}"
bin="${UNSAFE_BUDGET:-unsafe-budget}"

die() {
  echo "accept-unsafe: $*" >&2
  exit 1
}

pr="${1:-}"
[ -n "$pr" ] || die "usage: accept-unsafe.sh <pr>"
command -v "$bin" >/dev/null ||
  die "$bin not found: install unsafe-budget (cargo install unsafe-budget) or set UNSAFE_BUDGET to its path"
root="$(git rev-parse --show-toplevel)" || die "run this from a clone of the pull request's repo"
cd "$root"

read -r branch sha cross < <(gh pr view "$pr" \
  --json headRefName,headRefOid,isCrossRepository \
  --jq '"\(.headRefName) \(.headRefOid) \(.isCrossRepository)"')
[ "$cross" = false ] || die "#$pr comes from a fork, its branch cannot be pushed"

run="$(gh api "repos/{owner}/{repo}/actions/artifacts?name=$name&per_page=100" \
  --jq "[.artifacts[] | select(.workflow_run.head_sha == \"$sha\" and (.expired | not))][0].workflow_run.id // empty")"
[ -n "$run" ] || die "no $name artifact for #$pr at ${sha:0:7} (did the check fail?)"

work="$(mktemp -d)"
trap 'git -C "$root" worktree remove --force "$work/tree" 2>/dev/null || true; rm -rf "$work"' EXIT

# off the terminal: gh queries it, and the reply would land in the prompt below.
gh run download "$run" --name "$name" --dir "$work/lock" </dev/null >/dev/null 2>&1 ||
  die "could not download $name from run $run"

lock="$(cat "$work/lock/path")"
case "$lock" in
  unsafe-budget.lock | */unsafe-budget.lock) ;;
  *) die "the artifact names $lock, not an unsafe-budget.lock" ;;
esac
case "/$lock/" in
  */../*) die "the artifact names $lock, outside the repo" ;;
esac

git fetch --quiet origin "$branch"
[ "$(git rev-parse FETCH_HEAD)" = "$sha" ] || die "$branch moved since #$pr's head ${sha:0:7}, rerun ci first"
git worktree add --quiet --detach "$work/tree" "$sha"

old="$work/tree/$lock"
new="$work/lock/unsafe-budget.lock"
[ -f "$old" ] || die "#$pr has no $lock"
status=0
report="$("$bin" lock-diff "$old" "$new")" || status=$?
case "$status" in
  0) die "the artifact matches $lock, nothing to accept" ;;
  3) ;;
  4)
    echo "$report" >&2
    die "the artifact's analyzer or scope differs from $lock, update it by hand"
    ;;
  *) die "$bin could not compare the locks: it needs \`lock-diff\` and must be at least as new as the release that wrote the artifact's lock; install a newer unsafe-budget or set UNSAFE_BUDGET to one" ;;
esac
units="$("$bin" lock-diff --name-only "$old" "$new")" || [ $? = 3 ] || die "$bin could not list the changed units"

echo "#$pr ($branch), $lock:"
echo "  ${report//$'\n'/$'\n'  }"
read -r -p "accept? [y/N] " answer </dev/tty
[ "$answer" = y ] || die "not accepted"

cp "$new" "$old"
names="$(echo "$units" | paste -sd, - | sed 's/,/, /g')"
git -C "$work/tree" commit --quiet -m "chore: accept $names unsafe in unsafe-budget lock" -- "$lock"
git -C "$work/tree" push --quiet origin "HEAD:$branch"
echo "pushed $(git -C "$work/tree" rev-parse --short HEAD) to $branch"
