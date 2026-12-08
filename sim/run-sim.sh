#!/bin/bash
# Full-chain simulation (PQ): Reader real code <-> fake NFC channel <-> phone real HCE service + protocol code.
# Usage: PHONE_REPO=/path/to/user-device-repo ./run-sim.sh [iterations]
# Needs JDK 17 and Maven. Optional environment: READER_REPO (default: this repository), JAVA_HOME, MVN.
set -e
HERE="$(cd "$(dirname "$0")" && pwd)"
READER_REPO="${READER_REPO:-$(cd "$HERE/.." && pwd)}"
PHONE_REPO="${PHONE_REPO:?set PHONE_REPO to a checkout of the User-Device repository}"
MVN="${MVN:-mvn}"
if [ -n "$JAVA_HOME" ]; then PATH="$JAVA_HOME/bin:$PATH"; fi
OUT="$HERE/build"; rm -rf "$OUT"; mkdir -p "$OUT"
( cd "$READER_REPO" && "$MVN" -q compile && "$MVN" -q dependency:build-classpath -Dmdep.outputFile="$OUT/cp.txt" >/dev/null )
CP="$READER_REPO/target/classes:$(cat "$OUT/cp.txt")"
UD="$PHONE_REPO/app/src/main/java/com/example/ailiro_ud"
SRC=()
while IFS= read -r f; do SRC+=("$f"); done < <(find "$HERE/android-standins" "$HERE/harness" -name '*.java')
for f in "$UD"/*.java; do
  case "$(basename "$f")" in AuthActivity.java|MainActivity.java|FirstFragment.java|SecondFragment.java|PublicKeyActivity.java|AliroApp.java) ;; *) SRC+=("$f");; esac
done
javac -nowarn -encoding UTF-8 -d "$OUT/classes" -cp "$CP" "${SRC[@]}" 2>&1 | grep -v '^注\|^Note' || true
[ -f "$OUT/classes/org/example/ChainSimulation.class" ] || { echo "compilation failed"; exit 2; }
echo "reader: $(git -C "$READER_REPO" rev-parse --short HEAD)$(git -C "$READER_REPO" diff --quiet || echo '+local changes')   phone: $(git -C "$PHONE_REPO" rev-parse --short HEAD)$(git -C "$PHONE_REPO" diff --quiet || echo '+local changes')"
cd "$READER_REPO"
java -Dfile.encoding=UTF-8 -Daliro.registry="$OUT/registered_credentials.txt" -cp "$OUT/classes:$CP" org.example.ChainSimulation \
  "$READER_REPO/src/main/resources/cert_pq" "$PHONE_REPO/app/src/main/assets" "${1:-5}"
