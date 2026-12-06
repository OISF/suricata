#!/bin/sh
# Run from a configured and built Suricata source tree.
set -eu

out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
${CC:-cc} -shared -fPIC -DHAVE_CONFIG_H -Isrc -Irust/gen '-D__SCFILENAME__="flow-finish"' \
    qa/ci/flow-finish.c -o "$out/flow-finish.so"

# This connection is still established at EOF. Final reassembly retires it on
# the packet worker, rather than on the recycler.
src/suricata -S /dev/null --set "plugins.0=$out/flow-finish.so" --runmode=single \
    -l "$out" -c suricata.yaml -k none -r qa/docker/pcaps/tls.pcap 'tcp port 49368' \
    >"$out/run.log" 2>&1 || { cat "$out/run.log"; exit 1; }
if ! awk '/flow finish: original worker =/ { total++ }
          /flow finish: original worker = yes/ { ok++ }
          END { exit !(total == 1 && ok == 1) }' "$out/run.log"; then
    cat "$out/run.log" >&2
    echo "Expected one finish callback on the original flow worker" >&2
    exit 1
fi
