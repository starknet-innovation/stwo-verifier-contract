#!/bin/sh
# Regenerate the AIR artifacts from the pinned upstreams: the packed AIR programs
# (air/cairo_air.packed.json from stwo-cairo, air/circuit_air.packed.json from the proving
# monorepo), the data classes holding them (src/air_data.cairo), the layout modules
# (src/cairo_air/layout.cairo, src/circuit_air/layout.cairo) and the test fixture
# (tests/fixtures/cairo_air.program.txt, which holds both AIRs' programs).
# Run after changing an upstream pin (scripts/vendor-upstream.sh, tools/*export/Cargo.toml) or an
# exporter.
# Usage: ./scripts/gen-air.sh
set -eu
cd "$(dirname "$0")/.."

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

(cd tools/airexport && cargo run --release --quiet) > "$work/export.json"
(cd tools/circuitexport && cargo run --release --quiet) > "$work/circuit_export.json"
mkdir -p air
python3 -I tools/air_pack.py "$work/export.json" \
    vendor/stwo-cairo/crates/cairo_air/src/claims.cairo air/cairo_air.packed.json
python3 -I tools/air_pack.py "$work/circuit_export.json" - air/circuit_air.packed.json
python3 -I tools/gen_cairo_layout.py vendor/stwo-cairo/crates/cairo_air/src \
    air/cairo_air.packed.json src/cairo_air/layout.cairo
python3 -I tools/gen_circuit_layout.py air/cairo_air.packed.json air/circuit_air.packed.json \
    src/circuit_air/layout.cairo
python3 -I tools/gen_air_data.py air/cairo_air.packed.json air/circuit_air.packed.json \
    src/air_data.cairo
python3 -I tools/make_fixtures.py air air/cairo_air.packed.json air/circuit_air.packed.json \
    tests/fixtures/cairo_air.program.txt
scarb fmt
