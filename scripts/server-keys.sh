#!/usr/bin/env bash
# Fresh keys for a server, printed as shell `export` lines, so `eval` sets them in this shell or a file
# keeps them:
#   eval "$(scripts/server-keys.sh)"                 SIMON_SERVER_KEY, and SIMON_DATA_KEY for the application
#   eval "$(scripts/server-keys.sh --next)"          SIMON_NEXT_SERVER_KEY, announced before a rotation
# A server key is `ed25519:<base64url 32-byte seed>`, the form server/src/config.ts reads: a server signs with
# ed25519 (spec section 2.3). A comment line
# gives its public key token, the one the server document lists. Keep the output secret and never commit it.
set -euo pipefail
command -v node >/dev/null || { echo "server-keys.sh: node is not on the PATH" >&2; exit 1; }
[ "$(node -p 'process.versions.node.split(".")[0]')" -ge 26 ] ||
  { echo "server-keys.sh: Node 26 or later is needed; $(command -v node) is $(node --version)" >&2; exit 1; }
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
NAME=SIMON_SERVER_KEY
while [ $# -gt 0 ]; do
  case "$1" in
    --next) NAME=SIMON_NEXT_SERVER_KEY ;;
    *) echo "usage: $0 [--next]" >&2; exit 2 ;;
  esac
  shift
done
NAME="$NAME" PROTOCOL="$ROOT/protocol/src/index.ts" node --input-type=module -e '
const { keyToken, privateKeyFromSeed } = await import(process.env.PROTOCOL);
const { randomBytes } = await import("node:crypto");
const { NAME: name } = process.env;
const alg = "ed25519";
const seed = randomBytes(32);
console.log(`# public key: ${keyToken(privateKeyFromSeed(alg, seed))}`);
console.log(`export ${name}=\x27${alg}:${seed.toString("base64url")}\x27`);
if (name === "SIMON_SERVER_KEY") console.log(`export SIMON_DATA_KEY=\x27${randomBytes(32).toString("base64")}\x27`);
'
