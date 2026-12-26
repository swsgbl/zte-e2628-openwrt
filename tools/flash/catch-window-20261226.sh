#!/usr/bin/env bash
# catch-window-20261226.sh  start | --stop | status        (2026-12-26 03:50; review 38's suggestion "接窗口";
#                                                      04:56 the safe --stop; 05:30 the state file - review 40)
# The window catcher for the time in which the version header of slot B is blank: the pause between the trial start
# and Part B's continuation, while the image runs and nothing else uses the serial port.
# e2628uart.py 'enter --wait' holds the port and WAITS for U-Boot's boot-mode banner; it sends nothing until the
# banner is there (do_enter, the branch without --resume: wait_for only). If the board restarts in that time - the
# trial image panics or oopses (it is up again 1 s later), or the power blinks - the tool sees the banner, sends
# '1' into the 3 s window and the password, and leaves U-Boot at its prompt: the vendor firmware does NOT start, so
# the kept layer is not overwritten. Without it such a restart boots the vendor firmware (the header is blank).
# Then nothing more runs by itself - the board sits at U-Boot's prompt; from this PC:
#   flash-part-b-20261223.sh <port> --image <the collected folder of the image being flashed> --keep <the script-21 record of the image installed before it> --from-stage 2 --at-uboot
# (or --from-stage 3 --at-uboot when the version header was already written from the running image: stage 2c tells).
#   start   starts the loop below in the background (log out\serial-20261221\catch-window-<time>.log, the PID in
#           catch-window.pid, the log's name in catch-window.logpath). The loop runs 'enter --port COMx --wait 7200'
#           again when the tool ended without a banner while the image still answers over SSH (a line of the image's
#           console that looks like a prompt ends the tool: "already past the boot-mode window"); when the board does
#           not answer AND no window was caught, the loop ends with ALARM.
#   --stop  ends it - before Part B's continuation, which needs the port. rc 0 also when none was running. Only while
#           the board answers over SSH (2026-12-26, review 39: a catch in progress must not be interrupted - the
#           board could then go on into the vendor firmware); otherwise rc 3 and nothing is killed, unless --force.
#   status  three things on three lines, for scripts: line 1 "the window catcher runs (pid N)" or "no window
#           catcher runs"; line 2 "state: waiting | WINDOW CAUGHT <time> | ALARM <time> | stopped <time> | unknown"
#           (the state file is written by the loop itself and reset by every start, so it is never an old catcher's);
#           then the last lines of the log that belongs to it (2026-12-26 05:30, review 40: the newest log could be
#           an earlier catcher's - a rehearsal's - and its WINDOW CAUGHT said nothing about now).
# Not verified (2026-12-26 03:50): the serial module is not on the PC, and the catch itself cannot be rehearsed
# without a restart of the board. It is a net under the plan, not part of it: nothing else is left out for it.
# usage (Git Bash): bash catch-window-20261226.sh start | --stop [--force] | status        (PORT=COMx to override)
set -u
U=${E2628_WORK:?set E2628_WORK to the working folder that holds uart/ and out/ (Git Bash form, /d/...)}/uart
S=${E2628_SCRIPTS:?set E2628_SCRIPTS to the folder that holds the helper scripts (Git Bash form, /d/...)}
O=${O:-$U/../out/serial-20261221}            # (the test sets O to a scratch folder)
PIDFILE=$O/catch-window.pid
LOGPATH=$O/catch-window.logpath
STATEF=$O/catch-window.state
PORT=${PORT:?the serial port of the USB-TTL adapter (its COMn name on Windows, /dev/ttyUSB0 elsewhere)}
PY="$U/.venv/Scripts/python.exe"
kill_tool() {       # the tool's own process holds the port: end it by its command line (the pattern lives in this file, not in a shell's command line)
	powershell -NoProfile -Command "Get-CimInstance Win32_Process -Filter \"Name='python.exe'\" | Where-Object { \$_.CommandLine -match 'e2628uart\.py enter --port' -and \$_.CommandLine -match '--wait 7200' } | ForEach-Object { Stop-Process -Id \$_.ProcessId -Force; 'ended the waiting tool (pid ' + \$_.ProcessId + ')' }" | tr -d '\r'
}
running() { [ -s "$PIDFILE" ] && kill -0 "$(cat "$PIDFILE")" 2>/dev/null; }
case "${1:-}" in
start)
	if running; then echo "the window catcher runs already (pid $(cat "$PIDFILE"))"; exit 0; fi
	echo "not running  $(date '+%H:%M:%S')" > "$STATEF"      # never an earlier catcher's state, whatever happens next
	ports=$("$PY" -I "$U/e2628uart.py" ports 2>&1 | tr -d '\r')
	case "$ports" in *"$PORT"*) ;; *) echo "RESULT: not started - the serial port $PORT is not there (is the USB-TTL module plugged in?)"; exit 2 ;; esac
	T=$(date +%H%M%S); L=$O/catch-window-$T.log
	echo waiting > "$STATEF"                # from this moment the state is THIS catcher's, never an earlier one's
	(
		n=0
		while [ $n -lt 200 ]; do
			n=$((n + 1))
			echo "catcher run $n  $(date '+%H:%M:%S')  waiting for U-Boot's boot-mode banner on $PORT"
			(cd "$U" && "$PY" -I -u e2628uart.py enter --port "$PORT" --wait 7200)
			rc=$?
			if [ $rc = 0 ]; then
				echo "WINDOW CAUGHT  $(date '+%H:%M:%S')" > "$STATEF"
				echo "WINDOW CAUGHT  $(date '+%H:%M:%S') - the board restarted and sits at U-Boot's prompt (the tool sent '1' and the password); nothing more runs by itself"
				exit 0
			fi
			if bash "$S/ssh-e2628-20261224.sh" 'cut -d. -f1 /proc/uptime' > /dev/null 2>&1; then
				[ -s "$PIDFILE" ] || { echo "stopped  $(date '+%H:%M:%S')" > "$STATEF"; echo "stopped  $(date '+%H:%M:%S')"; exit 0; }
				echo "catcher run $n ended without a banner (rc $rc); the image still answers over SSH - starting again"
				sleep 1
				continue
			fi
			echo "ALARM  $(date '+%H:%M:%S')" > "$STATEF"
			echo "ALARM  $(date '+%H:%M:%S') - the catcher ended (rc $rc) and the board does not answer over SSH: no window was caught. If the board restarted, the vendor firmware may be starting - look at the tool's lines above (its own log is in uart\logs) and at the board's console"
			exit 1
		done
		echo "ALARM  $(date '+%H:%M:%S')  200 runs without a banner" > "$STATEF"
		echo "ALARM - 200 runs without a banner; starting it again is by hand"
		exit 1
	) > "$L" 2>&1 &
	echo $! > "$PIDFILE"
	echo "$L" > "$LOGPATH"
	echo "window catcher started: pid $!  log $L"
	;;
--stop)
	FORCE=0; [ "${2:-}" = --force ] && FORCE=1
	pid=
	if running; then pid=$(cat "$PIDFILE"); fi
	if [ -n "$pid" ] && [ "$FORCE" = 0 ]; then
		# (2026-12-26 04:56, review 39) the catcher may be in the middle of a catch - the board restarted, the tool
		# is sending '1' and the password: killing it then could let the bootloader go on into the vendor firmware.
		# A board that answers over SSH is not restarting: only then the catcher is stopped by this command.
		if ! bash "$S/ssh-e2628-20261224.sh" true > /dev/null 2>&1; then
			echo "RESULT: NOT stopped - the window catcher runs (pid $pid) and the board does not answer over SSH: it may be restarting and the tool may be catching the boot window right now. Look at its state first: $0 status. To stop it anyway: $0 --stop --force"
			exit 3
		fi
	fi
	rm -f "$PIDFILE"                    # first: the loop reads it before it starts the tool again
	[ -z "$pid" ] || kill "$pid" 2>/dev/null
	kill_tool
	if [ -n "$pid" ]; then
		echo "stopped by hand  $(date '+%H:%M:%S')" > "$STATEF"
		echo "RESULT: the window catcher is stopped (it was pid $pid); the port is free"
	else
		echo "RESULT: no window catcher was running; the port is free"
	fi
	;;
status)
	if running; then echo "the window catcher runs (pid $(cat "$PIDFILE"))"; else echo "no window catcher runs"; fi
	if [ -s "$STATEF" ]; then echo "state: $(cut -c1-80 "$STATEF")"; else echo "state: unknown"; fi
	old=
	running || old=" (an earlier catcher's log - it says nothing about now)"
	L=
	[ -s "$LOGPATH" ] && L=$(head -n 1 "$LOGPATH")
	[ -n "$L" ] && [ -f "$L" ] || L=$(ls -t "$O"/catch-window-*.log 2>/dev/null | head -n 1)
	[ -z "$L" ] || { echo "last lines of $(basename "$L")$old:"; tail -n 4 "$L" | cut -c1-200; }
	;;
*) echo "usage: $0 start | --stop [--force] | status" >&2; exit 2 ;;
esac
