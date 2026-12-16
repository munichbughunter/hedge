#!/bin/sh
# Regenerates every preview in docs/themes/ from the real renderer.
#
#   docs/themes/generate.sh
#
# - hedge watch: the cell buffer the TUI draws for a fixed, invented fixture
# - hedge status: the lines status_report() prints for a fixed status document
# - hedge doctor: a real run of the binary in a throwaway HOME
#
# Nothing is drawn by hand. The doctor run talks to the configured upstream
# once (api.anthropic.com), so that one row reflects the machine it ran on.
set -eu
cd "$(dirname "$0")/../.."
out=docs/themes

cargo build --quiet
cargo run --quiet --example theme_previews -- render "$out"

home=/tmp/hedge-preview
rm -rf "$home"
mkdir -p "$home"
hedge=target/debug/hedge
HOME="$home" "$hedge" init >/dev/null
# One upstream keeps the picture independent of which other APIs are reachable.
awk 'BEGIN{skip=0} /^\[\[upstreams\]\]/{block=$0; getline; if ($0 ~ /openai/) {skip=2; next} print block} skip>0{skip--; next} {print}' \
    "$home/.hedge/hedge.toml" > "$home/hedge.toml.new"
mv "$home/hedge.toml.new" "$home/.hedge/hedge.toml"

for theme in doering-night signature; do
    HOME="$home" LC_ALL=en_US.UTF-8 TERM=xterm-256color NO_COLOR= "$hedge" --theme "$theme" --color truecolor doctor \
        | sed -E 's/key id [0-9a-f]{16}/key id 5c1f0a9e3b7d2468/' \
        | cargo run --quiet --example theme_previews -- ansi "$out/$theme/doctor.svg" || true
    echo "wrote $out/$theme/doctor.svg"
done
cargo run --quiet --example theme_previews -- compare "$out" doctor
rm -rf "$home"
