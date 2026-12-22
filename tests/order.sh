#!/usr/bin/env bash
# Runs the quick parts and one slower one, and checks two promises of the script: what disappears first is saved first,
# and every file can be checked against its hash afterwards, also from a copy of the folder.
#   sudo bash tests/order.sh
set -uo pipefail
[[ $EUID -eq 0 ]] || { echo "The script itself needs root, so the test does too: sudo bash tests/order.sh"; exit 1; }
here=$(cd "$(dirname "$0")/.." && pwd); work=$(mktemp -d); trap 'rm -rf "$work"' EXIT; bad=0
out=$(bash "$here/shadowpulse.sh" --persistence --volatile --network --output "$work"); case_dir=$(find "$work" -maxdepth 1 -name 'case-*')

order=$(grep -nxE 'Network|Processes and memory|Persistence' <<< "$out" | cut -d: -f2 | paste -sd,)
[[ $order == "Network,Processes and memory,Persistence" ]] || { echo "Wrong order: $order"; bad=1; }
first=$(grep -v '^#' "$case_dir/chain-of-custody.sha256" | sed -n 2p)
[[ $first == *netstat-all.txt || $first == *netstat-established.txt || $first == *outbound-connections.txt || $first == *dns-config.txt ]] || { echo "The first evidence is not from the network: $first"; bad=1; }

cp -r "$case_dir" "$work/copy"; (cd "$work/copy" && sha256sum --quiet -c chain-of-custody.sha256) || { echo "A hash does not match"; bad=1; }
echo changed >> "$work/copy/evidence/system-info.txt"; (cd "$work/copy" && sha256sum --quiet -c chain-of-custody.sha256 > /dev/null 2>&1) && { echo "A changed file was not noticed"; bad=1; }
(( bad == 0 )) && echo "Order and hashes are right"; exit $bad
