#!/bin/sh
# Applies pending D1 migrations before the Worker is uploaded. Run by
# build.command in wrangler.jsonc, so it works with Workers Builds' fixed
# `npx wrangler deploy` and `npx wrangler preview` commands.
#
# Wrangler sets WRANGLER_COMMAND=deploy for both of those, so the wrangler
# process's own arguments tell them apart: a Preview must migrate the preview
# database (wrangler.preview-migrations.jsonc), never production.
set -e

[ "$WRANGLER_COMMAND" = deploy ] || exit 0 # wrangler dev, types, ...
[ -z "$SKIP_D1_MIGRATIONS" ] || exit 0

args_of() {
  if [ -r "/proc/$1/cmdline" ]; then
    tr '\0' ' ' <"/proc/$1/cmdline"
  else
    ps -o args= -p "$1"
  fi
}

parent_of() {
  if [ -r "/proc/$1/stat" ]; then
    sed 's/.*) //' "/proc/$1/stat" | cut -d' ' -f2
  else
    ps -o ppid= -p "$1" | tr -d ' '
  fi
}

command=
pid=$PPID
while [ "${pid:-0}" -gt 1 ]; do
  # e.g. "node .../wrangler-dist/cli.js deploy --dry-run"
  case "$(args_of "$pid") " in
  *"wrangler-dist/cli.js preview "* | *"/wrangler preview "* | *":wrangler preview "*)
    command=preview && break
    ;;
  *"wrangler-dist/cli.js deploy "* | *"/wrangler deploy "* | *":wrangler deploy "*)
    command=deploy && break
    ;;
  esac
  pid=$(parent_of "$pid")
done

case "$command" in
preview)
  echo "Preview: migrating the preview database"
  exec npx wrangler d1 migrations apply DB --remote \
    --config wrangler.preview-migrations.jsonc
  ;;
deploy)
  echo "Production: migrating the production database"
  exec npx wrangler d1 migrations apply DB --remote
  ;;
*)
  echo "Could not tell a deploy from a preview, so no database was migrated." >&2
  echo "Set SKIP_D1_MIGRATIONS=1 to deploy without migrating." >&2
  exit 1
  ;;
esac
