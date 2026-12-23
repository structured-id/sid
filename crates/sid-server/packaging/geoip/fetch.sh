#!/bin/sh
# Fetches the DB-IP Lite country database an image carries to the path given
# as the first argument. A month's edition is published during its first day,
# so the previous month's is taken until then. Fails when neither can be
# fetched: an image without the database would refuse to start.
set -eu

target="$1"
month_start="$(date -u +%Y-%m-01)"
for edition in "$(date -u +%Y-%m)" "$(date -u -d "$month_start -1 day" +%Y-%m)"; do
    if curl --fail --silent --show-error --location --retry 3 --max-time 120 \
        --output "$target.gz" \
        "https://download.db-ip.com/free/dbip-country-lite-$edition.mmdb.gz"; then
        gunzip "$target.gz"
        echo "DB-IP country database, edition $edition"
        exit 0
    fi
done
echo "no edition of the DB-IP country database could be fetched" >&2
exit 1
