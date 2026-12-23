#!/bin/sh
# Inspects this server's packages and writes a CSV for import into PatchCompass to standard output.
# Read-only. Does not need root.
#
#   ./collect.sh [asset-name] > assets.csv
#   ssh web-01 sh -s < scripts/collect.sh > web-01.csv
#
# The environment variables ENVIRONMENT, OWNER and INTERNET_FACING set those columns.
# Only when PATCHCOMPASS_URL and PATCHCOMPASS_TOKEN_FILE are set, the CSV is sent to PatchCompass instead of standard output.
set -eu
asset=${1:-$(uname -n)}
. /etc/os-release
major=${VERSION_ID%%.*}
case "$ID" in
  ubuntu) os="ubuntu:$VERSION_ID" ;;
  debian) os="debian:$major" ;;
  rhel|almalinux|rocky) os="$ID:$major" ;;
  *) echo "Unsupported OS: $ID" >&2; exit 1 ;;
esac

list() { # name<TAB>version (of the source package, as in fix data)<TAB>maintainer
  if command -v dpkg-query >/dev/null 2>&1; then
    dpkg-query -W -f='${db:Status-Abbrev}\t${Package}\t${source:Version}\t${Maintainer}\n' | sed -n 's/^[a-z]i *	//p'
  else
    rpm -qa --qf '%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\t%{VENDOR}\n' | sed 's/	0:/	/'
  fi
}

# Checks one java on the PATH that is not from a package (such as an unpacked JDK). name<TAB>version<TAB>product
java_on_path() {
  bin=$(command -v java 2>/dev/null) || return 0
  bin=$(readlink -f "$bin" 2>/dev/null || printf '%s' "$bin")
  if command -v dpkg-query >/dev/null 2>&1; then dpkg -S "$bin" >/dev/null 2>&1 && return 0
  else rpm -qf "$bin" >/dev/null 2>&1 && return 0; fi  # a packaged java appears in the list above
  out=$("$bin" -version 2>&1) || return 0
  version=$(printf '%s\n' "$out" | sed -n '1s/^[a-z]* version "\([0-9][0-9A-Za-z._+-]*\)".*/\1/p')
  case "$out" in
    *"Java(TM) SE"*) product=oracle-java ;;
    *OpenJDK*) product=openjdk ;;
    *) return 0 ;;
  esac
  [ -n "$version" ] && printf 'java-path\t%s\t%s\n' "$version" "$product"
  return 0
}

packages=$({ list; java_on_path; } | sort)
[ -n "$packages" ] || { echo "Could not list the installed packages" >&2; exit 1; }
csv=$(echo "asset,environment,owner,internet_facing,product,version,install_type,os"
printf '%s\n' "$packages" | awk -F '\t' -v asset="$asset" -v os="$os" \
  -v env="${ENVIRONMENT:-}" -v owner="${OWNER:-}" -v facing="${INTERNET_FACING:-}" '
  function slug(p) {
    if (p ~ /^nginx(-core|-common|-light|-full|-extras)?$/) return "nginx"
    if (p ~ /^(apache2|apache2-bin|httpd|httpd-core)$/) return "apache-httpd"
    if (p ~ /^tomcat[0-9]*(-common)?$/) return "tomcat"
    if (p ~ /^postgresql([0-9]*-server|-[0-9]+)$/) return "postgresql"
    if (p ~ /^mysql[0-9.]*-server(-core)?(-[0-9.]+)?$/) return "mysql"
    if (p ~ /^mariadb[0-9.]*-server(-core)?(-[0-9.]+)?$/) return "mariadb"
    if (p ~ /^(redis|redis-server)$/) return "redis"
    if (p ~ /^(openssl|openssl-libs|libssl[0-9.]+(t64)?)$/) return "openssl"
    if (p ~ /^openssh(-server|-client|-clients)?$/) return "openssh"
    if (p ~ /^php-/ && os ~ /^(ubuntu|debian)/) return "" # metapackages without a real version
    if (p ~ /^php[0-9.]*-(common|cli|fpm)$/) return "php"
    if (p ~ /^nodejs[0-9]*$/) return "nodejs"
    if (p == "haproxy") return "haproxy"
    if (p == "rabbitmq-server") return "rabbitmq"
    if (p ~ /^openjdk-[0-9]+-(jre|jdk)(-headless)?$/) return "openjdk"
    if (p ~ /^java-([0-9]+|1\.[0-9]\.0)-openjdk(-headless|-devel)?$/) return "openjdk"
    return ""
  }
  # Packages from upstream repositories carry upstream versions, so treat them as official builds
  function official(s, v, by) {
    return $1 == "java-path" || (s == "postgresql" && tolower(v) ~ /pgdg/) || (s == "nginx" && tolower(by) ~ /nginx[ -]packaging/) \
        || (s == "nodejs" && v ~ /nodesource/)
  }
  { s = ($1 == "java-path" ? $3 : slug($1)); v = $2; type = "distro"
    if (official(s, v, $3)) { type = "upstream"; sub(/^[0-9]+:/, "", v); if ($1 == "java-path") sub(/[+].*/, "", v); else sub(/[-~+].*/, "", v) }
    if (s == "" || seen[s, v]++) next
    # If the same product has several versions, register them under separate asset names
    name = (count[s]++ ? asset "/" $1 : asset)
    if (name != asset) print "Several versions of the same product; registered this one as " name > "/dev/stderr"
    printf "%s,%s,%s,%s,%s,%s,%s,%s\n", name, env, owner, facing, s, v, type, os }')

if [ -z "${PATCHCOMPASS_URL:-}" ]; then
  printf '%s\n' "$csv"
  exit 0
fi
case "$asset" in *[!A-Za-z0-9._-]*) echo "Asset names for sending may contain only letters, digits, ., _ and -: $asset" >&2; exit 1 ;; esac
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
printf '%s\n' "$csv" > "$tmp/body"
# Pass the token to curl on standard input, not as an argument, so other users cannot see it
status=$(printf 'header = "Authorization: Bearer %s"\n' "$(cat "${PATCHCOMPASS_TOKEN_FILE:?set PATCHCOMPASS_TOKEN_FILE to the token file}")" |
  curl --config - --silent --show-error --max-time 60 --retry 3 --output "$tmp/response" --write-out '%{http_code}' \
    --header "Content-Type: text/csv" --data-binary "@$tmp/body" "${PATCHCOMPASS_URL%/}/ingest?asset=$asset")
cat "$tmp/response"; echo
[ "$status" = 200 ] || { echo "Failed to send the report (HTTP $status)" >&2; exit 1; }
