#!/usr/bin/env bash
#
# monitor_named.sh - samples CPU time, memory and network usage of a running
# process (named by default) at a fixed interval. On Ctrl+C it prints the total
# CPU time used while monitoring and exits.
#
# Output files:
#   <LABEL>.stats  header with run info, one table row per interval, summary
#   <LABEL>.pcap   DNS traffic captured with tcpdump (only with -p)

set -u

PROC_NAME=named
PID=
LABEL=
INTERVAL=1
CAPTURE=0
IFACE=any
QUERIES=
FORCE=0
FILTER='port 53 and (udp or tcp)'
ORIG_ARGS="$*"

usage() {
    cat <<EOF
Usage: $0 [options]

Samples a running process every interval and writes a table to LABEL.stats.
Press Ctrl+C to stop; the total CPU time is then added to the file.

Options:
  -l LABEL     label for the output files LABEL.stats and LABEL.pcap
               (default: <name>_YYYYmmdd_HHMMSS)
  -i SECONDS   sampling interval, decimals allowed (default: 1)
  -p           also capture DNS traffic with tcpdump into LABEL.pcap
               (filter: $FILTER)
  -I IFACE     interface for tcpdump and the RX/TX columns
               (default: any = all interfaces, including lo)
  -n NAME      name of the process to monitor (default: named)
  -P PID       monitor this PID instead of looking up NAME
  -q QUERIES   number of queries sent during the run; adds CPU time per
               query to the summary
  -F           overwrite existing output files
  -h           show this help

Columns (one row per interval):
  TIME    seconds since monitoring started
  UTIME   user-mode CPU time used during the interval (CPU-seconds, all threads)
  STIME   kernel-mode CPU time used during the interval (CPU-seconds)
  Memory  resident memory (RSS) at the end of the interval (KiB)
  RX, TX  bytes received / sent on IFACE during the interval
EOF
}

die() { echo "Error: $*" >&2; exit 1; }

while getopts ":l:i:pI:n:P:q:Fh" opt; do
    case $opt in
        l) LABEL=$OPTARG ;;
        i) INTERVAL=$OPTARG ;;
        p) CAPTURE=1 ;;
        I) IFACE=$OPTARG ;;
        n) PROC_NAME=$OPTARG ;;
        P) PID=$OPTARG ;;
        q) QUERIES=$OPTARG ;;
        F) FORCE=1 ;;
        h) usage; exit 0 ;;
        :) die "option -$OPTARG needs a value (see -h)" ;;
        \?) die "unknown option -$OPTARG (see -h)" ;;
    esac
done
shift $((OPTIND - 1))
(( $# == 0 )) || die "unexpected argument '$1' (see -h)"

# ---------------------------------------------------------------- validation

# interval -> integer microseconds (bash has no floating point)
[[ $INTERVAL =~ ^([0-9]+)(\.([0-9]{1,6}))?$ ]] \
    || die "interval must be a number of seconds, e.g. 1 or 0.5"
frac="${BASH_REMATCH[3]}000000"
INTERVAL_US=$(( 10#${BASH_REMATCH[1]} * 1000000 + 10#${frac:0:6} ))
(( INTERVAL_US >= 10000 )) || die "interval must be at least 0.01 s"

if [[ -n $QUERIES ]]; then
    [[ $QUERIES =~ ^[1-9][0-9]*$ ]] || die "-q needs a positive whole number"
fi

WARNINGS=()
if [[ -n $PID ]]; then
    [[ $PID =~ ^[0-9]+$ ]] || die "-P needs a numeric PID"
else
    PID=$(pgrep -o -x "$PROC_NAME") \
        || die "no running process called '$PROC_NAME' (start it first, or use -P PID)"
    count=$(pgrep -c -x "$PROC_NAME")
    if (( count > 1 )); then
        WARNINGS+=("$count processes called '$PROC_NAME' are running; monitoring the oldest (PID $PID)")
    fi
fi
[[ -r /proc/$PID/stat ]] || die "no process with PID $PID"
read -r COMM < "/proc/$PID/comm"
CMDLINE=$(tr '\0' ' ' < "/proc/$PID/cmdline")

if [[ $IFACE != any ]] && ! grep -q "^ *${IFACE}:" "/proc/$PID/net/dev"; then
    avail=$(awk -F: 'NR > 2 { gsub(/ /, "", $1); printf "%s ", $1 }' "/proc/$PID/net/dev")
    die "interface '$IFACE' not found in PID $PID's network namespace (available: $avail)"
fi

if [[ -z $LABEL ]]; then
    printf -v LABEL '%s_%(%Y%m%d_%H%M%S)T' "$COMM" -1
fi
STATS="$LABEL.stats"
PCAP="$LABEL.pcap"
if (( ! FORCE )); then
    [[ -e $STATS ]] && die "'$STATS' already exists; choose another label (-l) or overwrite with -F"
    (( CAPTURE )) && [[ -e $PCAP ]] && die "'$PCAP' already exists; choose another label (-l) or overwrite with -F"
fi

TCK=$(getconf CLK_TCK)
PAGE_KB=$(( $(getconf PAGESIZE) / 1024 ))

# ------------------------------------------------------------------- helpers

# NOW_US = current time in microseconds since the epoch
now_us() {
    if [[ -n ${EPOCHREALTIME:-} ]]; then
        NOW_US=${EPOCHREALTIME//[!0-9]/}       # bash 5+, no subprocess
    else
        NOW_US=$(date +%s%6N)
    fi
}

# format integers as seconds with 3 decimals into variable $1
ticks_to_s() { local ms=$(( $2 * 1000 / TCK )); printf -v "$1" '%d.%03d' $(( ms / 1000 )) $(( ms % 1000 )); }
us_to_s()    { printf -v "$1" '%d.%03d' $(( $2 / 1000000 )) $(( $2 % 1000000 / 1000 )); }
us_to_s6()   { printf -v "$1" '%d.%06d' $(( $2 / 1000000 )) $(( $2 % 1000000 )); }

# write a line to the stats file and the terminal
out() { printf '%s\n' "$*" >&3; printf '%s\n' "$*"; }

# Read the current counters into S_*. Uses only bash builtins, so Ctrl+C
# cannot interrupt it half-way. Returns 1 if the process has gone.
#   /proc/PID/stat: after the ") " that ends the name, index 11 = utime (field 14),
#   12 = stime (field 15), 17 = num_threads (field 20), 21 = rss in pages (field 24)
#   /proc/PID/net/dev: per interface, value 0 = rx bytes, value 8 = tx bytes
sample() {
    local line f name data
    read -r line 2>/dev/null < "/proc/$PID/stat" || return 1
    read -r -a f <<< "${line##*) }"
    S_UTIME=${f[11]}
    S_STIME=${f[12]}
    S_THREADS=${f[17]}
    S_RSS_KB=$(( f[21] * PAGE_KB ))

    S_RX=0; S_TX=0
    while IFS=: read -r name data; do
        [[ -n $data ]] || continue                     # header lines
        name=${name//[[:space:]]/}
        if [[ $IFACE == any || $name == "$IFACE" ]]; then
            read -r -a f <<< "$data"
            (( S_RX += f[0], S_TX += f[8] ))
        fi
    done 2>/dev/null < "/proc/$PID/net/dev" || return 1
    return 0
}

ROW_FMT='%10s %9s %9s %12s %14s %14s\n'
PEAK_RSS_KB=0

# print one table row: change since the previous sample (P_*)
emit_row() {
    local t u s row
    us_to_s    t $(( NOW_US - START_US ))
    ticks_to_s u $(( S_UTIME - P_UTIME ))
    ticks_to_s s $(( S_STIME - P_STIME ))
    printf -v row "$ROW_FMT" "$t" "$u" "$s" "$S_RSS_KB" $(( S_RX - P_RX )) $(( S_TX - P_TX ))
    printf '%s' "$row" >&3
    printf '%s' "$row"
    P_UTIME=$S_UTIME; P_STIME=$S_STIME; P_RX=$S_RX; P_TX=$S_TX
    LAST_US=$NOW_US
    (( S_RSS_KB > PEAK_RSS_KB )) && PEAK_RSS_KB=$S_RSS_KB
}

# ------------------------------------------------------------ signal handling

STOP=0
STOP_REASON=
SLEEP_PID=
TCPDUMP_PID=
TD_ERR=
trap 'STOP=1; STOP_REASON="Ctrl+C (SIGINT)"' INT
trap 'STOP=1; STOP_REASON="SIGTERM"' TERM
trap 'STOP=1; STOP_REASON="SIGHUP"' HUP
cleanup() {
    [[ -n $SLEEP_PID ]] && kill "$SLEEP_PID" 2>/dev/null
    [[ -n $TCPDUMP_PID ]] && kill -INT "$TCPDUMP_PID" 2>/dev/null
    [[ -n $TD_ERR ]] && rm -f "$TD_ERR"
}
trap cleanup EXIT

exec 3>"$STATS" || die "cannot write '$STATS'"

# ------------------------------------------------------------------- tcpdump

if (( CAPTURE )); then
    command -v tcpdump >/dev/null || die "tcpdump not found"
    TD_ERR=$(mktemp)
    # -U: write each packet to the file immediately, so the pcap is complete
    # -Z root: stop tcpdump switching to its own user, which may not be
    #          allowed to write in this directory
    td_args=(-i "$IFACE" -U -w "$PCAP")
    (( EUID == 0 )) && td_args+=(-Z root)
    TD_CMD="tcpdump ${td_args[*]} '$FILTER'"
    tcpdump "${td_args[@]}" "$FILTER" 2>"$TD_ERR" &
    TCPDUMP_PID=$!
    # wait (up to 5 s) until tcpdump is capturing, so no early packets are missed
    for _ in $(seq 50); do
        grep -q 'listening on' "$TD_ERR" && break
        if ! kill -0 "$TCPDUMP_PID" 2>/dev/null; then
            cat "$TD_ERR" >&2
            TCPDUMP_PID=
            die "tcpdump failed to start (it usually needs root)"
        fi
        sleep 0.1
    done
fi

# -------------------------------------------------------------------- header

sample || die "PID $PID exited before monitoring started"
now_us
START_US=$NOW_US
LAST_US=$NOW_US
B_UTIME=$S_UTIME; B_STIME=$S_STIME; B_RX=$S_RX; B_TX=$S_TX
P_UTIME=$S_UTIME; P_STIME=$S_STIME; P_RX=$S_RX; P_TX=$S_TX
PEAK_RSS_KB=$S_RSS_KB

NAMED_VER=
command -v named >/dev/null && NAMED_VER=$(named -v 2>&1 | head -n1)

printf -v START_STR '%(%Y-%m-%d %H:%M:%S %z)T' $(( START_US / 1000000 ))
us_to_s6 start_epoch "$START_US"
us_to_s interval_str "$INTERVAL_US"

out "# monitor_named.sh"
out "# Label:              $LABEL"
out "# Monitor command:    $0 $ORIG_ARGS"
out "# Started:            $START_STR (epoch $start_epoch)"
out "# Host / kernel:      $(hostname) / $(uname -r)"
out "# CPUs:               $(nproc)"
out "# Monitored PID:      $PID ($COMM)"
out "# Command line:       $CMDLINE"
[[ -n $NAMED_VER ]] && out "# named version:      $NAMED_VER"
out "# Threads at start:   $S_THREADS"
out "# CPU time at start:  utime $B_UTIME ticks, stime $B_STIME ticks (counted since the process started)"
out "# RSS at start:       $S_RSS_KB KiB"
out "# Interval:           $interval_str s"
out "# Clock ticks:        $TCK per second (CPU time resolution $(( 1000 / TCK )) ms)"
out "# RX/TX source:       /proc/$PID/net/dev, interface: $IFACE (interface totals, not just this process)"
if (( CAPTURE )); then
    out "# Packet capture:     $PCAP"
    out "# tcpdump filter:     $FILTER"
    out "# tcpdump command:    $TD_CMD (PID $TCPDUMP_PID)"
else
    out "# Packet capture:     off (use -p to enable)"
fi
[[ -n $QUERIES ]] && out "# Queries (-q):       $QUERIES"
for w in "${WARNINGS[@]}"; do out "# WARNING:            $w"; done
out "# Columns: TIME = s since start; UTIME, STIME = CPU-s used in the interval;"
out "#          Memory = RSS in KiB; RX, TX = bytes in the interval"
out "#"
printf -v hdr "$ROW_FMT" TIME UTIME STIME Memory RX TX
printf '%s' "$hdr" >&3
printf '%s' "$hdr"

# ----------------------------------------------------------------- main loop

GONE=0
k=1
while (( ! STOP )); do
    # sleep until the next slot, measured from the start, so timing doesn't drift
    now_us
    wait_us=$(( START_US + k * INTERVAL_US - NOW_US ))
    if (( wait_us > 0 )); then
        us_to_s6 secs "$wait_us"
        sleep "$secs" &
        SLEEP_PID=$!
        wait "$SLEEP_PID" 2>/dev/null          # returns at once on Ctrl+C
        kill "$SLEEP_PID" 2>/dev/null
        SLEEP_PID=
    fi
    (( STOP )) && break

    if ! sample; then
        GONE=1
        STOP_REASON="process $PID exited"
        break
    fi
    now_us
    emit_row
    k=$(( k + 1 ))
    # if the machine was too busy and we missed slots, skip ahead
    if (( NOW_US - START_US >= k * INTERVAL_US )); then
        k=$(( (NOW_US - START_US) / INTERVAL_US + 1 ))
    fi
done

# final (partial) interval, so CPU time up to the moment of stopping is counted
PARTIAL=0
if (( ! GONE )); then
    if sample; then
        now_us
        if (( NOW_US > LAST_US )); then
            emit_row
            PARTIAL=1
        fi
    else
        GONE=1
        STOP_REASON="$STOP_REASON; process $PID had already exited"
    fi
fi

# ------------------------------------------------------------------- summary

E_US=$(( LAST_US - START_US ))
TU=$(( P_UTIME - B_UTIME ))
TS=$(( P_STIME - B_STIME ))
TC=$(( TU + TS ))
CPU_US=$(( TC * 1000000 / TCK ))

us_to_s    e_str  "$E_US"
ticks_to_s tu_str "$TU"
ticks_to_s ts_str "$TS"
ticks_to_s tc_str "$TC"

out "#"
out "# ===== Summary ====="
printf -v end_str '%(%Y-%m-%d %H:%M:%S %z)T' -1
out "# Stopped:            $end_str ($STOP_REASON)"
(( PARTIAL )) && out "# Note:               the last row covers a partial interval"
out "# Elapsed (wall):     $e_str s"
out "# Total UTIME:        $tu_str s  ($TU ticks)"
out "# Total STIME:        $ts_str s  ($TS ticks)"
out "# Total CPU (U+S):    $tc_str s  ($TC ticks)"
if (( E_US > 0 )); then
    pct10=$(( CPU_US * 1000 / E_US ))
    out "# Average CPU:        $(( pct10 / 10 )).$(( pct10 % 10 )) % of one core"
fi
if [[ -n $QUERIES ]]; then
    per_q=$(( CPU_US / QUERIES ))                       # microseconds per query
    printf -v per_q_str '%d.%03d' $(( per_q / 1000 )) $(( per_q % 1000 ))
    out "# CPU per query:      $per_q_str ms  ($QUERIES queries)"
fi
out "# Peak RSS (sampled): $PEAK_RSS_KB KiB"
if (( ! GONE )); then
    hwm=$(awk '/^VmHWM:/ { print $2 }' "/proc/$PID/status" 2>/dev/null)
    [[ -n $hwm ]] && out "# Peak RSS (VmHWM):   $hwm KiB (highest since the process started)"
fi
out "# Total RX / TX:      $(( P_RX - B_RX )) / $(( P_TX - B_TX )) bytes on $IFACE"

if [[ -n $TCPDUMP_PID ]]; then
    kill -INT "$TCPDUMP_PID" 2>/dev/null
    wait "$TCPDUMP_PID" 2>/dev/null
    TCPDUMP_PID=
    out "# pcap file:          $PCAP ($(stat -c %s "$PCAP" 2>/dev/null || echo 0) bytes)"
    while IFS= read -r l; do
        [[ $l == *packet* ]] && out "#   tcpdump: $l"
    done < "$TD_ERR"
fi
out "# Stats file:         $STATS"