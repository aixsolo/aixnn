#!/usr/bin/env bash
# Install as the website owner on gcloud-tk. Cron uses server local time (UTC+8).
set -euo pipefail
cd "$(dirname "$0")"
ssh -o BatchMode=yes gcloud-tk 'set -eu
mkdir -p "$HOME/.local/lib/aixnn"
cd "$HOME/.local/lib/aixnn"
cat > sync_github_release.py.new
mv sync_github_release.py.new sync_github_release.py
' < sync_github_release.py
ssh -o BatchMode=yes gcloud-tk bash -s <<'REMOTE'
set -euo pipefail
cd "$HOME/.local/lib/aixnn"
systemctl is-active --quiet cron
root=/home/aixrank/docker/nginx-ui/wwwroot/aixnn
timeout 30m python3 sync_github_release.py "$root"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
if ! LC_ALL=C crontab -l > "$tmp/current" 2>"$tmp/error"; then
  grep -q '^no crontab for ' "$tmp/error" || { cat "$tmp/error" >&2; exit 1; }
fi
awk '!/ # aixnn-github-sync$/' "$tmp/current" > "$tmp/new"
echo "17 4 * * * cd $PWD && /usr/bin/timeout 30m /usr/bin/python3 sync_github_release.py $root > last-sync.log 2>&1 # aixnn-github-sync" >> "$tmp/new"
crontab "$tmp/new"
crontab -l | grep ' # aixnn-github-sync$'
REMOTE
