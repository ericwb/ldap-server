#!/usr/bin/env bash
# Starts a throwaway server from the given binary and talks to it with the
# bundled client. Used by CI and the release workflow.
set -euo pipefail

bin=${1:?usage: smoke-test.sh <path to ldap-server binary>}
port=${SMOKE_PORT:-13389}
dir=$(mktemp -d)
pid=
cleanup() {
  if [ -n "$pid" ]; then
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
  fi
  rm -rf "$dir"
}
trap cleanup EXIT

cat > "$dir/ldap-server.toml" <<TOML
suffixes = ["dc=example,dc=com"]
data_dir = "data"

[listen]
ldap = "127.0.0.1:$port"

[access]
admins = ["cn=admin,dc=example,dc=com"]
anonymous_read = true
TOML

"$bin" --version
echo 'smoke-test-password' | "$bin" hash-password | grep -q '^{ARGON2}'
echo 'smoke-test-password' | "$bin" init -c "$dir/ldap-server.toml"

"$bin" serve -c "$dir/ldap-server.toml" &
pid=$!
for _ in $(seq 1 50); do
  if "$bin" whoami -H "ldap://127.0.0.1:$port" >/dev/null 2>&1; then break; fi
  sleep 0.2
done

[ "$("$bin" whoami -H "ldap://127.0.0.1:$port")" = anonymous ]
"$bin" search -H "ldap://127.0.0.1:$port" -b dc=example,dc=com '(cn=admin)' cn | grep -q '^cn: admin$'
# Password hashes must never reach a non-admin.
if "$bin" search -H "ldap://127.0.0.1:$port" -b dc=example,dc=com | grep -qi userPassword; then
  echo "userPassword leaked to an anonymous search" >&2
  exit 1
fi
echo "smoke test passed"
