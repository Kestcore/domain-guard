#!/bin/sh
# Refresh the bundled Public Suffix List (MPL-2.0). Review the diff before committing.
set -eu
cd "$(dirname "$0")/../domainguard/data"
curl -sfL https://publicsuffix.org/list/public_suffix_list.dat -o public_suffix_list.dat.new
grep -q "BEGIN ICANN DOMAINS" public_suffix_list.dat.new
mv public_suffix_list.dat.new public_suffix_list.dat
shasum -a 256 public_suffix_list.dat
