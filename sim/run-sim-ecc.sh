#!/bin/bash
# Full-chain simulation (ECC baseline): Reader real code in CLASSIC mode <-> fake NFC channel <-> ECC phone build.
# PHONE_ECC_SRC must point to the ecc-baseline directory of the User-Device repository.
# Usage: PHONE_ECC_SRC=/path/to/user-device-repo/ecc-baseline ./run-sim-ecc.sh [iterations]
set -e
HERE="$(cd "$(dirname "$0")" && pwd)"
READER_REPO="${READER_REPO:-$(cd "$HERE/.." && pwd)}"
PHONE_ECC_SRC="${PHONE_ECC_SRC:?set PHONE_ECC_SRC to the ecc-baseline directory of the User-Device repository}"
MVN="${MVN:-mvn}"
if [ -n "$JAVA_HOME" ]; then PATH="$JAVA_HOME/bin:$PATH"; fi
OUT="$HERE/build-ecc"; rm -rf "$OUT"; mkdir -p "$OUT"
( cd "$READER_REPO" && "$MVN" -q compile && "$MVN" -q dependency:build-classpath -Dmdep.outputFile="$OUT/cp.txt" >/dev/null )
CP="$READER_REPO/target/classes:$(cat "$OUT/cp.txt")"
UD="$PHONE_ECC_SRC/app/src/main/java/com/example/ailiro_ud"
SRC=("$HERE/harness/org/example/FakeNfcChannel.java")
while IFS= read -r f; do SRC+=("$f"); done < <(find "$HERE/android-standins" "$HERE/harness-ecc" -name '*.java' ! -name 'IPQCSigner.java')
for f in "$UD"/*.java; do
  case "$(basename "$f")" in AuthActivity.java|MainActivity.java|FirstFragment.java|SecondFragment.java|PublicKeyActivity.java|AliroApp.java) ;; *) SRC+=("$f");; esac
done
javac -nowarn -encoding UTF-8 -d "$OUT/classes" -cp "$CP" "${SRC[@]}" 2>&1 | grep -v '^注\|^Note' || true
[ -f "$OUT/classes/org/example/EccChainSimulation.class" ] || { echo "compilation failed"; exit 2; }
cd "$READER_REPO"
java -Dfile.encoding=UTF-8 -cp "$OUT/classes:$CP" org.example.EccChainSimulation \
  "$READER_REPO/src/main/resources/cert" "$PHONE_ECC_SRC/app/src/main/assets" "${1:-5}"
