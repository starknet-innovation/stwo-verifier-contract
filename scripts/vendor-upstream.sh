#!/bin/sh
# Re-create vendor/stwo-cairo from upstream stwo-cairo at the pinned revision, then apply
# vendor/patches/*.patch. Run it after changing UPSTREAM_REV or a patch; commit the result.
# Usage: ./scripts/vendor-upstream.sh
set -eu
cd "$(dirname "$0")/.."

UPSTREAM_URL=https://github.com/starkware-libs/stwo-cairo
UPSTREAM_REV=2b1fb4ded5496fb2db4e8261cd5ee5ef6b710839
# The crates of stwo_cairo_verifier that the contract uses.
CRATES="bounded_int verifier_utils verifier_core constraint_framework cairo_air"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
git clone --quiet --filter=blob:none --no-checkout "$UPSTREAM_URL" "$work/stwo-cairo"
git -C "$work/stwo-cairo" checkout --quiet "$UPSTREAM_REV"

rm -rf vendor/stwo-cairo
mkdir -p vendor/stwo-cairo/crates
for crate in $CRATES; do
    cp -R "$work/stwo-cairo/stwo_cairo_verifier/crates/$crate" vendor/stwo-cairo/crates/
done
# The crates inherit workspace settings (lint config, dependency versions): keep upstream's
# workspace manifest, listing only the vendored crates as members.
awk -v crates="$CRATES" '
    /^members = \[/ {
        print "members = ["
        n = split(crates, list, " ")
        for (i = 1; i <= n; i++) printf "    \"crates/%s\",\n", list[i]
        print "]"
        skip = 1
        next
    }
    skip && /^\]/ { skip = 0; next }
    !skip { print }
' "$work/stwo-cairo/stwo_cairo_verifier/Scarb.toml" > vendor/stwo-cairo/Scarb.toml

for patch in vendor/patches/*.patch; do
    patch --quiet -d vendor/stwo-cairo/crates -p1 < "$patch"
done

cat > vendor/stwo-cairo/README.md <<EOF
# Vendored stwo-cairo verifier crates

Copied from $UPSTREAM_URL at \`$UPSTREAM_REV\`
(\`stwo_cairo_verifier/crates\`: $CRATES), with the patches in \`vendor/patches\`.
Licensed Apache-2.0 by StarkWare. Do not edit by hand: change a patch and run
\`scripts/vendor-upstream.sh\`.
EOF
echo "vendored $CRATES at $UPSTREAM_REV"
