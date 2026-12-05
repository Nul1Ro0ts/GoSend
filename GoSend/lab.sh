set -u

TARGET="" SENDER="" SPOOF="gov@gmail.com"
RELAY="" USER="" PASS="${SMTP_PASS:-}" DRY=0 MX=0 ONLY=""
BIN="$(cd "$(dirname "$0")" && pwd)/gosend"
OUT="$(cd "$(dirname "$0")" && pwd)/lab"

while [ $# -gt 0 ]; do
  case "$1" in
    --target) TARGET="$2"; shift 2 ;;
    --sender) SENDER="$2"; shift 2 ;;
    --spoof)  SPOOF="$2";  shift 2 ;;
    --relay)  RELAY="$2";  shift 2 ;;
    --user)   USER="$2";   shift 2 ;;
    --pass)   PASS="$2";   shift 2 ;;
    --only)   ONLY="$2";   shift 2 ;;
    --dry)    DRY=1; shift ;;
    --mx)     MX=1; shift ;;
    *) echo "unknown arg: $1" >&2; exit 2 ;;
  esac
done

[ -n "$TARGET" ] && [ -n "$SENDER" ] || { echo "--target and --sender required" >&2; exit 2; }
[ -x "$BIN" ] || { echo "build first: go build -buildvcs=false -o gosend ." >&2; exit 2; }
if [ "$DRY" -eq 0 ] && [ "$MX" -eq 0 ] && [ -z "$RELAY" ]; then
  echo "need --relay host:port, --mx, or --dry" >&2; exit 2
fi
mkdir -p "$OUT"

VARIANTS=(
  'plain|{S}'
  'display|"{S}" <{Y}>'
  'pair|<{S}> "x" <{Y}>'
  'group-last|Name <{S}>:<{Y}>'
  'group-first|"S" <{Y}>: {S}'
  'colon-group|": <{Y}> \"<{S}>"'
  'empty-angles|"Test" <,><{Y}>'
  'comment|<{Y}> ({S})'
  'multi-comma|<{Y}>, <{S}>'
)

csv="$OUT/results.csv"
[ -f "$csv" ] || echo "utc,variant,target,spoof,raw,exit,channel" > "$csv"

run_variant() {
  local n="$1" name="$2" raw="$3" sender_hdr="${4:-}"
  local eml="$OUT/$n-$name.eml"
  local args=(-to "$TARGET" -from "$SENDER" -raw-from "$raw"
              -subject "[LAB-$n] $name"
              -body "lab variant $n: $name" -dry)
  [ -n "$sender_hdr" ] && args+=(-sender "$sender_hdr")

  if ! "$BIN" send "${args[@]}" > "$eml" 2>&1; then
    echo "$n $name  BUILD/DRY FAILED"; return
  fi
  tail -n +2 "$eml" | sed 's/^---- message ----$//; s/^---- end ----$//' > "$eml.body"
  mv "$eml.body" "$eml"

  if [ "$DRY" -eq 1 ]; then
    printf '%-2s %-14s dry  From: %s\n' "$n" "$name" "$raw"; return
  fi

  local channel="mx"
  local sendargs=(-to "$TARGET" -from "$SENDER" -raw-from "$raw"
                  -subject "[LAB-$n] $name"
                  -body "lab variant $n: $name")
  [ -n "$sender_hdr" ] && sendargs+=(-sender "$sender_hdr")
  if [ "$MX" -eq 1 ]; then
    sendargs+=(-mx)
  else
    channel="$RELAY"
    sendargs+=(-relay "$RELAY" -user "$USER")
    [ -n "$PASS" ] && sendargs+=(-pass "$PASS")
  fi

  "$BIN" send "${sendargs[@]}" >"$OUT/$n-$name.log" 2>&1
  local rc=$?
  printf '%-2s %-14s exit=%-2s From: %s\n' "$n" "$name" "$rc" "$raw"
  echo "$(date -u +%FT%TZ),$name,$TARGET,$SPOOF,\"$raw\",$rc,$channel" >> "$csv"
}

i=0
for entry in "${VARIANTS[@]}"; do
  i=$((i+1))
  [ -n "$ONLY" ] && [ "$ONLY" != "$i" ] && continue
  name="${entry%%|*}"; raw="${entry#*|}"
  raw="${raw//\{S\}/$SPOOF}"; raw="${raw//\{Y\}/$SENDER}"
  run_variant "$i" "$name" "$raw"
done

if [ -z "$ONLY" ] || [ "$ONLY" = "10" ]; then
  CTRL=$'\x1f'
  run_variant 10 "sender-hdr" "$CTRL <,><$SENDER>" "$SPOOF"
fi

echo
echo "artifacts: $OUT"
echo "verdict: open each message at the receiver, Show original, compare"
echo "  dmarc=pass header.from=<domain>  with  the address the client renders."
