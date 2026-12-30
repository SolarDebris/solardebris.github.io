#!/bin/bash
set -euo pipefail

cd /app
git pull
certbot --nginx -n -d www.solardebris.xyz renew

generated_dir=$(mktemp -d /app/.html_files.XXXXXX)
backup_dir=/app/.html_files.backup

cleanup() {
  if [[ -d "$generated_dir" ]]; then
    rm -rf "$generated_dir"
  fi
}
trap cleanup EXIT

./blog_generator/mdToHtml ./blog_entries/ "$generated_dir/"

markdown_count=0
for markdown_file in ./blog_entries/*.md; do
  slug=$(basename "$markdown_file" .md)
  if [[ ! -s "$generated_dir/$slug.html" ]]; then
    echo "Missing generated HTML for $markdown_file" >&2
    exit 1
  fi
  markdown_count=$((markdown_count + 1))
done

html_count=$(find "$generated_dir" -maxdepth 1 -type f -name '*.html' | wc -l)
if [[ "$html_count" -ne "$markdown_count" ]]; then
  echo "Expected $markdown_count generated articles, found $html_count" >&2
  exit 1
fi

rm -rf "$backup_dir"
mv ./html_files "$backup_dir"
mv "$generated_dir" ./html_files

# Install whatever the pulled lockfile asks for before building; a stale
# node_modules makes the build fail and the old site stays up.
if ! (cd ./frontend && npm ci && npm run build); then
  rm -rf ./html_files
  mv "$backup_dir" ./html_files
  echo "Frontend build failed; restored the previous generated articles" >&2
  exit 1
fi

rm -rf "$backup_dir"
